use agy_lazy_contracts::{
    AgyLazyError, ErrorCode, McpCallOutcome, McpProxyConfig, McpServerConfig, McpToolDescriptor,
    McpTransportKind, McpTransportPort,
};
use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::process::Stdio;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MCP_SESSION_HEADER: &str = "mcp-session-id";
const CLIENT_NAME: &str = "agy-lazy";
const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Concrete lazy MCP transport pool supporting Stdio and Streamable HTTP (MCP 2025-03-26).
pub struct LazyMcpTransport {
    config: McpProxyConfig,
    http_client: reqwest::Client,
    pool: Mutex<HashMap<String, PoolEntry>>,
    spawn_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

struct PoolEntry {
    session: Arc<ServerSession>,
    last_used: Instant,
}

enum ServerSession {
    Stdio(Box<StdioSession>),
    StreamableHttp(HttpSession),
}

impl ServerSession {
    async fn call_tool(
        &self,
        tool_name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<Value, AgyLazyError> {
        match self {
            Self::Stdio(session) => session.call_tool(tool_name, arguments, timeout).await,
            Self::StreamableHttp(session) => session.call_tool(tool_name, arguments, timeout).await,
        }
    }

    async fn shutdown(&self) {
        match self {
            Self::Stdio(session) => session.shutdown().await,
            Self::StreamableHttp(session) => session.shutdown().await,
        }
    }
}

struct StdioIo {
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    child: Child,
    next_id: u64,
}

struct StdioSession {
    server_name: String,
    io: Mutex<StdioIo>,
}

impl StdioSession {
    async fn spawn(
        server_name: &str,
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        timeout: Duration,
    ) -> Result<Self, AgyLazyError> {
        let mut cmd = Command::new(command);
        cmd.args(args)
            .envs(env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterSpawnFailed,
                format!("failed to spawn MCP server '{server_name}' ({command}): {err}"),
            )
        })?;

        let stdin = child.stdin.take().ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterSpawnFailed,
                format!("missing stdin pipe for MCP server '{server_name}'"),
            )
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterSpawnFailed,
                format!("missing stdout pipe for MCP server '{server_name}'"),
            )
        })?;
        if let Some(stderr) = child.stderr.take() {
            let name = server_name.to_string();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    tracing::debug!(
                        target: "agy_lazy_downstream_stderr",
                        server = %name,
                        "{line}"
                    );
                }
            });
        }

        let mut io = StdioIo {
            stdin,
            stdout: BufReader::new(stdout),
            child,
            next_id: 1,
        };

        let init_id = io.next_id;
        io.next_id += 1;
        let handshake = tokio::time::timeout(
            timeout,
            perform_stdio_handshake(&mut io.stdin, &mut io.stdout, init_id),
        )
        .await;

        match handshake {
            Ok(Ok(())) => Ok(Self {
                server_name: server_name.to_string(),
                io: Mutex::new(io),
            }),
            Ok(Err(err)) => {
                let _ = io.child.kill().await;
                Err(err)
            }
            Err(_) => {
                let _ = io.child.kill().await;
                Err(AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!("MCP server '{server_name}' handshake timed out"),
                ))
            }
        }
    }

    async fn call_tool(
        &self,
        tool_name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<Value, AgyLazyError> {
        let mut io = self.io.lock().await;
        let req_id = io.next_id;
        io.next_id += 1;
        let request = build_tool_call_request(req_id, tool_name, arguments);

        let io_ref = &mut *io;
        let result = tokio::time::timeout(
            timeout,
            send_stdio_request(&mut io_ref.stdin, &mut io_ref.stdout, req_id, &request),
        )
        .await;

        match result {
            Ok(inner) => inner,
            Err(_) => {
                tracing::warn!(
                    server = %self.server_name,
                    tool = %tool_name,
                    "stdio tool call timed out"
                );
                Err(AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!(
                        "call to '{tool_name}' on server '{}' timed out after {}ms",
                        self.server_name,
                        timeout.as_millis()
                    ),
                ))
            }
        }
    }

    async fn shutdown(&self) {
        let mut io = self.io.lock().await;
        let _ = io.stdin.shutdown().await;
        let _ = tokio::time::timeout(Duration::from_millis(250), io.child.wait()).await;
        let _ = io.child.kill().await;
    }
}

struct HttpSession {
    server_name: String,
    url: String,
    headers: BTreeMap<String, String>,
    client: reqwest::Client,
    session_id: Mutex<Option<String>>,
    next_id: AtomicU64,
}

impl HttpSession {
    async fn connect(
        server_name: &str,
        url: &str,
        headers: &BTreeMap<String, String>,
        client: reqwest::Client,
        timeout: Duration,
    ) -> Result<Self, AgyLazyError> {
        let session = Self {
            server_name: server_name.to_string(),
            url: url.to_string(),
            headers: headers.clone(),
            client,
            session_id: Mutex::new(None),
            next_id: AtomicU64::new(1),
        };

        let init_id = session.next_id.fetch_add(1, Ordering::SeqCst);
        let init_req = build_initialize_request(init_id);
        let _ = session
            .post_jsonrpc(&init_req, Some(init_id), timeout)
            .await?;

        let initialized_note = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let _ = session
            .post_jsonrpc(&initialized_note, None, timeout)
            .await?;

        Ok(session)
    }

    async fn call_tool(
        &self,
        tool_name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<Value, AgyLazyError> {
        let req_id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let req = build_tool_call_request(req_id, tool_name, arguments);
        let response = self.post_jsonrpc(&req, Some(req_id), timeout).await?;
        extract_jsonrpc_result(&response, &self.server_name)
    }

    async fn post_jsonrpc(
        &self,
        body: &Value,
        expected_id: Option<u64>,
        timeout: Duration,
    ) -> Result<Value, AgyLazyError> {
        let header_map = self.build_request_headers().await?;
        let send_fut = self
            .client
            .post(&self.url)
            .headers(header_map)
            .json(body)
            .send();

        let response = tokio::time::timeout(timeout, send_fut)
            .await
            .map_err(|_| {
                AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!(
                        "Streamable HTTP request to '{}' timed out after {}ms",
                        self.server_name,
                        timeout.as_millis()
                    ),
                )
            })?
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!(
                        "Streamable HTTP request to '{}' failed: {err}",
                        self.server_name
                    ),
                )
            })?;

        if let Some(sid) = response
            .headers()
            .get(MCP_SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            let mut guard = self.session_id.lock().await;
            *guard = Some(sid.to_string());
        }

        let status = response.status();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if !status.is_success() {
            let err_body = response.text().await.unwrap_or_default();
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!(
                    "Streamable HTTP server '{}' returned HTTP {status}: {err_body}",
                    self.server_name
                ),
            ));
        }

        if expected_id.is_none() {
            return Ok(Value::Null);
        }

        let text = tokio::time::timeout(timeout, response.text())
            .await
            .map_err(|_| {
                AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!(
                        "Streamable HTTP body read from '{}' timed out",
                        self.server_name
                    ),
                )
            })?
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!(
                        "failed to read HTTP response from '{}': {err}",
                        self.server_name
                    ),
                )
            })?;

        let target_id = expected_id.unwrap_or_default();
        if content_type.contains("text/event-stream") {
            parse_sse_response(&text, target_id, &self.server_name)
        } else {
            serde_json::from_str::<Value>(&text).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!(
                        "invalid JSON response from Streamable HTTP server '{}': {err}",
                        self.server_name
                    ),
                )
            })
        }
    }

    async fn build_request_headers(&self) -> Result<HeaderMap, AgyLazyError> {
        let mut map = HeaderMap::new();
        map.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        for (key, value) in &self.headers {
            let name = HeaderName::from_str(key).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "invalid header name '{key}' for '{}': {err}",
                        self.server_name
                    ),
                )
            })?;
            let val = HeaderValue::from_str(value).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "invalid header value for '{key}' on '{}': {err}",
                        self.server_name
                    ),
                )
            })?;
            map.insert(name, val);
        }
        if let Some(sid) = self.session_id.lock().await.clone() {
            let val = HeaderValue::from_str(&sid).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!("invalid Mcp-Session-Id from '{}': {err}", self.server_name),
                )
            })?;
            map.insert(HeaderName::from_static(MCP_SESSION_HEADER), val);
        }
        Ok(map)
    }

    async fn shutdown(&self) {
        let sid = self.session_id.lock().await.take();
        if let Some(sid) = sid {
            if let Ok(val) = HeaderValue::from_str(&sid) {
                let _ = tokio::time::timeout(
                    Duration::from_millis(250),
                    self.client
                        .delete(&self.url)
                        .header(HeaderName::from_static(MCP_SESSION_HEADER), val)
                        .send(),
                )
                .await;
            }
        }
    }
}

impl LazyMcpTransport {
    pub fn new(config: McpProxyConfig) -> Result<Self, AgyLazyError> {
        let http_client = reqwest::Client::builder().build().map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("failed to initialize Streamable HTTP client: {err}"),
            )
        })?;
        Ok(Self {
            config,
            http_client,
            pool: Mutex::new(HashMap::new()),
            spawn_locks: Mutex::new(HashMap::new()),
        })
    }

    /// Returns the number of currently warm downstream server sessions.
    pub async fn active_count(&self) -> usize {
        self.pool.lock().await.len()
    }

    async fn spawn_lock_for(&self, server_name: &str) -> Arc<Mutex<()>> {
        let mut locks = self.spawn_locks.lock().await;
        locks
            .entry(server_name.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn get_or_spawn(
        &self,
        server: &McpServerConfig,
        timeout: Duration,
    ) -> Result<(Arc<ServerSession>, bool), AgyLazyError> {
        if let Some(session) = self.lookup_and_touch(&server.name).await {
            return Ok((session, false));
        }

        let lock = self.spawn_lock_for(&server.name).await;
        let _guard = lock.lock().await;

        if let Some(session) = self.lookup_and_touch(&server.name).await {
            return Ok((session, false));
        }

        let max_servers = self.config.max_concurrent_servers as usize;
        if self.pool.lock().await.len() >= max_servers {
            let _ = self.shutdown_idle().await;
        }
        if self.pool.lock().await.len() >= max_servers {
            return Err(AgyLazyError::new(
                ErrorCode::RouterConcurrencyLimit,
                format!(
                    "max_concurrent_servers ({max_servers}) reached; cannot spawn '{}'",
                    server.name
                ),
            ));
        }

        let session = match &server.transport {
            McpTransportKind::Stdio { command, args, env } => Arc::new(ServerSession::Stdio(
                Box::new(StdioSession::spawn(&server.name, command, args, env, timeout).await?),
            )),
            McpTransportKind::StreamableHttp { url, headers } => {
                Arc::new(ServerSession::StreamableHttp(
                    HttpSession::connect(
                        &server.name,
                        url,
                        headers,
                        self.http_client.clone(),
                        timeout,
                    )
                    .await?,
                ))
            }
        };

        let mut pool = self.pool.lock().await;
        pool.insert(
            server.name.clone(),
            PoolEntry {
                session: session.clone(),
                last_used: Instant::now(),
            },
        );
        Ok((session, true))
    }

    async fn lookup_and_touch(&self, server_name: &str) -> Option<Arc<ServerSession>> {
        let mut pool = self.pool.lock().await;
        let entry = pool.get_mut(server_name)?;
        entry.last_used = Instant::now();
        Some(entry.session.clone())
    }

    async fn evict_server(&self, server_name: &str) {
        let removed = self.pool.lock().await.remove(server_name);
        if let Some(entry) = removed {
            entry.session.shutdown().await;
        }
    }
}

#[async_trait]
impl McpTransportPort for LazyMcpTransport {
    async fn list_tools(
        &self,
        _server: &McpServerConfig,
        _timeout_ms: u64,
    ) -> Result<Vec<McpToolDescriptor>, AgyLazyError> {
        Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            "not yet implemented in Wave 1",
        ))
    }

    async fn call_tool(
        &self,
        server: &McpServerConfig,
        tool_name: &str,
        arguments: Value,
        timeout_ms: u64,
    ) -> Result<McpCallOutcome, AgyLazyError> {
        let start = Instant::now();
        let eff_ms = if timeout_ms > 0 {
            timeout_ms
        } else {
            self.config.call_timeout_ms
        };
        let timeout = Duration::from_millis(eff_ms);

        let (session, spawned_cold) = self.get_or_spawn(server, timeout).await?;
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTimeout,
                format!("call to '{tool_name}' on '{}' timed out", server.name),
            ));
        }

        match session.call_tool(tool_name, arguments, remaining).await {
            Ok(content) => {
                let _ = self.lookup_and_touch(&server.name).await;
                let latency_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                Ok(McpCallOutcome {
                    content,
                    latency_ms,
                    spawned_cold,
                })
            }
            Err(err) => {
                if err.code == ErrorCode::RouterTimeout
                    && matches!(server.transport, McpTransportKind::Stdio { .. })
                {
                    self.evict_server(&server.name).await;
                }
                Err(err)
            }
        }
    }

    async fn shutdown_idle(&self) -> usize {
        let idle_limit = Duration::from_secs(self.config.idle_timeout_sec);
        let to_shutdown: Vec<Arc<ServerSession>> = {
            let mut pool = self.pool.lock().await;
            let expired: Vec<String> = pool
                .iter()
                .filter(|(_, entry)| entry.last_used.elapsed() >= idle_limit)
                .map(|(name, _)| name.clone())
                .collect();
            expired
                .into_iter()
                .filter_map(|name| pool.remove(&name).map(|e| e.session))
                .collect()
        };

        let count = to_shutdown.len();
        for session in to_shutdown {
            session.shutdown().await;
        }
        count
    }

    async fn shutdown_all(&self) {
        let sessions: Vec<Arc<ServerSession>> = {
            let mut pool = self.pool.lock().await;
            pool.drain().map(|(_, entry)| entry.session).collect()
        };
        for session in sessions {
            session.shutdown().await;
        }
    }
}

fn build_initialize_request(id: u64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": CLIENT_NAME,
                "version": CLIENT_VERSION
            }
        }
    })
}

fn build_tool_call_request(id: u64, tool_name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments
        }
    })
}

async fn perform_stdio_handshake<W, R>(
    writer: &mut W,
    reader: &mut R,
    init_id: u64,
) -> Result<(), AgyLazyError>
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    let init_req = build_initialize_request(init_id);
    let _ = send_stdio_request(writer, reader, init_id, &init_req).await?;

    let initialized_note = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    write_json_line(writer, &initialized_note).await
}

async fn send_stdio_request<W, R>(
    writer: &mut W,
    reader: &mut R,
    expected_id: u64,
    request: &Value,
) -> Result<Value, AgyLazyError>
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    write_json_line(writer, request).await?;

    let mut line = String::new();
    loop {
        line.clear();
        let bytes = reader.read_line(&mut line).await.map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("failed to read stdio response: {err}"),
            )
        })?;
        if bytes == 0 {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                "downstream stdio MCP server closed stdout unexpectedly",
            ));
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let value: Value = serde_json::from_str(trimmed).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("invalid JSON-RPC line from stdio MCP server: {err}"),
            )
        })?;

        if value.get("id").and_then(Value::as_u64) == Some(expected_id) {
            return extract_jsonrpc_result(&value, "stdio");
        }
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &Value,
) -> Result<(), AgyLazyError> {
    let mut encoded = serde_json::to_vec(payload).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("failed to encode JSON-RPC payload: {err}"),
        )
    })?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await.map_err(|err| {
        AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("failed to write stdio JSON-RPC line: {err}"),
        )
    })?;
    writer.flush().await.map_err(|err| {
        AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("failed to flush stdio JSON-RPC line: {err}"),
        )
    })
}

fn extract_jsonrpc_result(response: &Value, server_name: &str) -> Result<Value, AgyLazyError> {
    if let Some(err_obj) = response.get("error") {
        let message = err_obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("downstream JSON-RPC error");
        let mut details = serde_json::Map::new();
        details.insert("jsonrpc_error".to_string(), err_obj.clone());
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("MCP server '{server_name}' returned error: {message}"),
        )
        .with_details(details));
    }
    Ok(response.get("result").cloned().unwrap_or(Value::Null))
}

/// Parses an MCP Streamable HTTP SSE (`text/event-stream`) body and returns
/// the JSON-RPC response matching `expected_id`.
pub(crate) fn parse_sse_response(
    body: &str,
    expected_id: u64,
    server_name: &str,
) -> Result<Value, AgyLazyError> {
    let mut data_lines: Vec<&str> = Vec::new();

    for raw_line in body.lines().chain(std::iter::once("")) {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if !data_lines.is_empty() {
                let payload = data_lines.join("\n");
                data_lines.clear();
                if let Ok(value) = serde_json::from_str::<Value>(&payload) {
                    if value.get("id").and_then(Value::as_u64) == Some(expected_id) {
                        return Ok(value);
                    }
                }
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }

    Err(AgyLazyError::new(
        ErrorCode::RouterTransportError,
        format!(
            "SSE stream from '{server_name}' did not contain a JSON-RPC response for id {expected_id}"
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn parse_sse_response_extracts_matching_event_and_skips_comments() {
        let sse = "\
: keepalive\n\
event: message\n\
data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\
\n\
event: message\n\
data: {\"jsonrpc\":\"2.0\",\"id\":7,\n\
data: \"result\":{\"ok\":true}}\n\
\n";

        let parsed = parse_sse_response(sse, 7, "mock").expect("parsed SSE");
        assert_eq!(parsed["result"]["ok"], true);
    }

    #[tokio::test]
    async fn stdio_handshake_and_tool_call_skip_notifications() {
        let (client_io, server_io) = duplex(8192);
        let (mut client_read, mut client_write) = tokio::io::split(client_io);
        let (server_read, mut server_write) = tokio::io::split(server_io);
        let mut client_buf = BufReader::new(&mut client_read);
        let mut server_buf = BufReader::new(server_read);

        let server_task = tokio::spawn(async move {
            let mut line = String::new();
            server_buf.read_line(&mut line).await.unwrap();
            let init: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(init["method"], "initialize");
            write_json_line(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "id": init["id"], "result": {"protocolVersion": MCP_PROTOCOL_VERSION}}),
            )
            .await
            .unwrap();

            line.clear();
            server_buf.read_line(&mut line).await.unwrap();
            let note: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(note["method"], "notifications/initialized");

            line.clear();
            server_buf.read_line(&mut line).await.unwrap();
            let call: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(call["method"], "tools/call");
            write_json_line(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"log": "hi"}}),
            )
            .await
            .unwrap();
            write_json_line(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "id": call["id"], "result": {"echo": call["params"]["arguments"]}}),
            )
            .await
            .unwrap();
        });

        perform_stdio_handshake(&mut client_write, &mut client_buf, 1)
            .await
            .expect("handshake ok");
        let call = build_tool_call_request(2, "echo", json!({"msg": "ping"}));
        let res = send_stdio_request(&mut client_write, &mut client_buf, 2, &call)
            .await
            .expect("call ok");
        assert_eq!(res["echo"]["msg"], "ping");
        server_task.await.unwrap();
    }

    async fn spawn_mock_http_server(
        use_sse: bool,
        delay_ms: u64,
        session_id: &'static str,
    ) -> (String, Arc<Mutex<Vec<Option<String>>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_sessions = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = seen_sessions.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let seen = seen_clone.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let method = request_line.split_whitespace().next().unwrap_or("");
                    let mut content_length = 0usize;
                    let mut req_sid = None;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let trimmed = hdr.trim();
                        if trimmed.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = trimmed.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            } else if k.eq_ignore_ascii_case(MCP_SESSION_HEADER) {
                                req_sid = Some(v.trim().to_string());
                            }
                        }
                    }

                    seen.lock().await.push(req_sid);

                    if method == "DELETE" {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }

                    let mut body_buf = vec![0u8; content_length];
                    if content_length > 0 {
                        use tokio::io::AsyncReadExt;
                        let _ = reader.read_exact(&mut body_buf).await;
                    }
                    let req: Value = serde_json::from_slice(&body_buf).unwrap_or(Value::Null);
                    let req_method = req["method"].as_str().unwrap_or("");

                    if req_method == "notifications/initialized" {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }

                    if req_method == "tools/call" && delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }

                    let rpc_resp = json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": if req_method == "initialize" {
                            json!({"protocolVersion": MCP_PROTOCOL_VERSION})
                        } else {
                            json!({"method": req_method, "args": req["params"]["arguments"]})
                        }
                    });
                    let rpc_str = serde_json::to_string(&rpc_resp).unwrap();

                    let (ctype, payload) = if use_sse {
                        (
                            "text/event-stream",
                            format!("event: message\ndata: {rpc_str}\n\n"),
                        )
                    } else {
                        ("application/json", rpc_str)
                    };

                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nMcp-Session-Id: {session_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = write_half.write_all(resp.as_bytes()).await;
                });
            }
        });

        (format!("http://{addr}/mcp"), seen_sessions)
    }

    #[tokio::test]
    async fn streamable_http_json_propagates_session_and_reaps_idle() {
        let (url, seen_sessions) = spawn_mock_http_server(false, 0, "sess-123").await;
        let transport = LazyMcpTransport::new(McpProxyConfig {
            idle_timeout_sec: 0,
            call_timeout_ms: 5_000,
            max_concurrent_servers: 2,
        })
        .unwrap();

        let server = McpServerConfig {
            name: "http-json".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url,
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };

        let first = transport
            .call_tool(&server, "sum", json!({"a": 1}), 5_000)
            .await
            .expect("first call");
        assert!(first.spawned_cold);
        assert_eq!(first.content["args"]["a"], 1);

        let second = transport
            .call_tool(&server, "sum", json!({"a": 2}), 5_000)
            .await
            .expect("second call");
        assert!(!second.spawned_cold);
        assert_eq!(second.content["args"]["a"], 2);

        let sessions = seen_sessions.lock().await.clone();
        assert_eq!(sessions[0], None);
        assert_eq!(sessions[1].as_deref(), Some("sess-123"));
        assert_eq!(sessions[2].as_deref(), Some("sess-123"));
        assert_eq!(sessions[3].as_deref(), Some("sess-123"));

        let reaped = transport.shutdown_idle().await;
        assert_eq!(reaped, 1);
        assert_eq!(transport.active_count().await, 0);
    }

    #[tokio::test]
    async fn streamable_http_sse_and_concurrency_limit_and_timeout() {
        let (sse_url, _) = spawn_mock_http_server(true, 0, "sess-sse").await;
        let (slow_url, _) = spawn_mock_http_server(false, 350, "sess-slow").await;

        let transport = LazyMcpTransport::new(McpProxyConfig {
            idle_timeout_sec: 300,
            call_timeout_ms: 5_000,
            max_concurrent_servers: 1,
        })
        .unwrap();

        let sse_server = McpServerConfig {
            name: "http-sse".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: sse_url,
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };
        let slow_server = McpServerConfig {
            name: "http-slow".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: slow_url,
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };

        let out = transport
            .call_tool(&sse_server, "ping", json!({"x": true}), 5_000)
            .await
            .expect("sse call ok");
        assert_eq!(out.content["args"]["x"], true);

        let capped = transport
            .call_tool(&slow_server, "wait", json!({}), 5_000)
            .await
            .expect_err("should reject at concurrency limit");
        assert_eq!(capped.code, ErrorCode::RouterConcurrencyLimit);
        assert!(capped.retryable);

        transport.shutdown_all().await;
        assert_eq!(transport.active_count().await, 0);

        let timed_out = transport
            .call_tool(&slow_server, "wait", json!({}), 100)
            .await
            .expect_err("should time out");
        assert_eq!(timed_out.code, ErrorCode::RouterTimeout);
        assert!(timed_out.retryable);

        transport.shutdown_all().await;
    }

    #[tokio::test]
    async fn stdio_subprocess_lazy_spawn_drains_stderr_and_shuts_down() {
        #[cfg(unix)]
        let (cmd, args) = (
            "sh".to_string(),
            vec![
                "-c".to_string(),
                r#"while IFS= read -r line; do
  echo "stderr-log" >&2
  case "$line" in
    *'"method":"initialize"'*)
      echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}'
      ;;
    *'"method":"tools/call"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"ok\":true}}"
      ;;
  esac
done"#
                    .to_string(),
            ],
        );

        #[cfg(windows)]
        let (cmd, args) = (
            "powershell".to_string(),
            vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                r#"$ErrorActionPreference='Stop'
while ($null -ne ($line = [Console]::In.ReadLine())) {
  [Console]::Error.WriteLine('stderr-log')
  $msg = $line | ConvertFrom-Json
  if ($msg.method -eq 'initialize') {
    [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $msg.id + ',"result":{"protocolVersion":"2025-03-26"}}')
    [Console]::Out.Flush()
  } elseif ($msg.method -eq 'tools/call') {
    [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $msg.id + ',"result":{"ok":true}}')
    [Console]::Out.Flush()
  }
}"#
                .to_string(),
            ],
        );

        let transport = LazyMcpTransport::new(McpProxyConfig {
            idle_timeout_sec: 0,
            call_timeout_ms: 10_000,
            max_concurrent_servers: 2,
        })
        .unwrap();

        let server = McpServerConfig {
            name: "stdio-mock".to_string(),
            transport: McpTransportKind::Stdio {
                command: cmd,
                args,
                env: BTreeMap::new(),
            },
            source: "test".to_string(),
        };

        let first = transport
            .call_tool(&server, "hello", json!({}), 10_000)
            .await
            .expect("cold stdio call");
        assert!(first.spawned_cold);
        assert_eq!(first.content["ok"], true);

        let second = transport
            .call_tool(&server, "hello", json!({}), 10_000)
            .await
            .expect("warm stdio call");
        assert!(!second.spawned_cold);
        assert_eq!(second.content["ok"], true);

        assert_eq!(transport.shutdown_idle().await, 1);
        assert_eq!(transport.active_count().await, 0);
    }
}
