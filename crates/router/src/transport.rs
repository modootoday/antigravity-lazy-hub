use crate::definitions::estimate_tokens_conservative;
use crate::oauth::{parse_www_authenticate, OAuthBroker};
use agy_lazy_contracts::{
    AgyLazyError, CacheScope, ErrorCode, McpCallOutcome, McpProxyConfig, McpServerConfig,
    McpToolDescriptor, McpTransportKind, McpTransportPort, MAX_SUMMARY_CHARS,
};
use async_trait::async_trait;
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE,
};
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
const MAX_LIST_TOOLS_PAGES: usize = 32;
const MAX_TOOL_TTL_MS: u64 = 86_400_000;
const LIST_CHANGED_METHOD: &str = "notifications/tools/list_changed";
const MAX_SSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_JSONRPC_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Callback invoked when a downstream MCP server emits `notifications/tools/list_changed`.
pub type ListChangedCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Concrete lazy MCP transport pool supporting Stdio and Streamable HTTP (MCP 2025-03-26).
pub struct LazyMcpTransport {
    config: McpProxyConfig,
    http_client: reqwest::Client,
    pool: Mutex<HashMap<String, PoolEntry>>,
    spawn_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    pending_spawns: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    oauth_broker: Option<Arc<OAuthBroker>>,
    list_changed_cb: Option<ListChangedCallback>,
    default_cwd: std::sync::RwLock<Option<std::path::PathBuf>>,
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
    list_changed_cb: Option<ListChangedCallback>,
}

const SAFE_BASELINE_ENV_VARS: &[&str] = &[
    "PATH",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "APPDATA",
    "LOCALAPPDATA",
    "LANG",
    "LC_ALL",
    "TERM",
    "SSL_CERT_FILE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
];

fn is_safe_baseline_env_key(name: &str) -> bool {
    SAFE_BASELINE_ENV_VARS.iter().any(|allowed| {
        #[cfg(windows)]
        {
            name.eq_ignore_ascii_case(allowed)
        }
        #[cfg(not(windows))]
        {
            name == *allowed
        }
    })
}

fn is_internal_agy_lazy_env_key(name: &str) -> bool {
    #[cfg(windows)]
    {
        name.as_bytes()
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"AGY_LAZY_"))
    }
    #[cfg(not(windows))]
    {
        name.starts_with("AGY_LAZY_")
    }
}

fn configure_stdio_env(
    cmd: &mut Command,
    is_workspace: bool,
    explicit_env: &BTreeMap<String, String>,
) {
    if is_workspace {
        cmd.env_clear();
        for (k, v) in std::env::vars_os() {
            if k.to_str().is_some_and(is_safe_baseline_env_key) {
                cmd.env(&k, &v);
            }
        }
    } else {
        for (k, _) in std::env::vars_os() {
            if k.to_str().is_some_and(is_internal_agy_lazy_env_key) {
                cmd.env_remove(&k);
            }
        }
    }
    cmd.envs(explicit_env);
}

impl StdioSession {
    #[allow(clippy::too_many_arguments)]
    async fn spawn(
        server_name: &str,
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        is_workspace: bool,
        timeout: Duration,
        list_changed_cb: Option<ListChangedCallback>,
        cwd: Option<&std::path::Path>,
    ) -> Result<Self, AgyLazyError> {
        let resolved_command = resolve_spawn_command(command);
        let mut cmd = Command::new(&resolved_command);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        configure_stdio_env(&mut cmd, is_workspace, env);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }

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
            perform_stdio_handshake(
                &mut io.stdin,
                &mut io.stdout,
                init_id,
                server_name,
                list_changed_cb.as_ref(),
            ),
        )
        .await;

        match handshake {
            Ok(Ok(())) => Ok(Self {
                server_name: server_name.to_string(),
                io: Mutex::new(io),
                list_changed_cb,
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

    async fn list_tools(
        &self,
        server: &McpServerConfig,
        timeout: Duration,
    ) -> Result<Vec<McpToolDescriptor>, AgyLazyError> {
        let start = Instant::now();
        let mut cursor: Option<String> = None;
        let mut tools = Vec::new();

        for page in 0..MAX_LIST_TOOLS_PAGES {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!(
                        "tools/list on server '{}' timed out after {}ms",
                        self.server_name,
                        timeout.as_millis()
                    ),
                ));
            }

            let result = {
                let mut io = self.io.lock().await;
                let req_id = io.next_id;
                io.next_id += 1;
                let request = build_tools_list_request(req_id, cursor.as_deref());
                let io_ref = &mut *io;
                tokio::time::timeout(
                    remaining,
                    send_stdio_request(
                        &mut io_ref.stdin,
                        &mut io_ref.stdout,
                        req_id,
                        &request,
                        &self.server_name,
                        self.list_changed_cb.as_ref(),
                    ),
                )
                .await
            };

            let payload = match result {
                Ok(inner) => inner?,
                Err(_) => {
                    tracing::warn!(
                        server = %self.server_name,
                        page,
                        "stdio tools/list timed out"
                    );
                    return Err(AgyLazyError::new(
                        ErrorCode::RouterTimeout,
                        format!(
                            "tools/list on server '{}' timed out after {}ms",
                            self.server_name,
                            timeout.as_millis()
                        ),
                    ));
                }
            };

            let (page_tools, next_cursor) = parse_tools_list_page(&payload, server)?;
            tools.extend(page_tools);

            match next_cursor {
                Some(next) if page + 1 < MAX_LIST_TOOLS_PAGES => cursor = Some(next),
                Some(_) => {
                    return Err(AgyLazyError::new(
                        ErrorCode::RouterTransportError,
                        format!(
                            "tools/list on server '{}' exceeded safety cap of {MAX_LIST_TOOLS_PAGES} pages",
                            self.server_name
                        ),
                    ));
                }
                None => return Ok(tools),
            }
        }

        Ok(tools)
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
            send_stdio_request(
                &mut io_ref.stdin,
                &mut io_ref.stdout,
                req_id,
                &request,
                &self.server_name,
                self.list_changed_cb.as_ref(),
            ),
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
    oauth_broker: Option<Arc<OAuthBroker>>,
    list_changed_cb: Option<ListChangedCallback>,
}

impl HttpSession {
    async fn connect(
        server_name: &str,
        url: &str,
        headers: &BTreeMap<String, String>,
        client: reqwest::Client,
        timeout: Duration,
        oauth_broker: Option<Arc<OAuthBroker>>,
        list_changed_cb: Option<ListChangedCallback>,
    ) -> Result<Self, AgyLazyError> {
        let session = Self {
            server_name: server_name.to_string(),
            url: url.to_string(),
            headers: headers.clone(),
            client,
            session_id: Mutex::new(None),
            next_id: AtomicU64::new(1),
            oauth_broker,
            list_changed_cb,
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

    async fn list_tools(
        &self,
        server: &McpServerConfig,
        timeout: Duration,
    ) -> Result<Vec<McpToolDescriptor>, AgyLazyError> {
        let start = Instant::now();
        let mut cursor: Option<String> = None;
        let mut tools = Vec::new();

        for page in 0..MAX_LIST_TOOLS_PAGES {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!(
                        "tools/list on server '{}' timed out after {}ms",
                        self.server_name,
                        timeout.as_millis()
                    ),
                ));
            }

            let req_id = self.next_id.fetch_add(1, Ordering::SeqCst);
            let req = build_tools_list_request(req_id, cursor.as_deref());
            let response = self.post_jsonrpc(&req, Some(req_id), remaining).await?;
            let payload = extract_jsonrpc_result(&response, &self.server_name)?;
            let (page_tools, next_cursor) = parse_tools_list_page(&payload, server)?;
            tools.extend(page_tools);

            match next_cursor {
                Some(next) if page + 1 < MAX_LIST_TOOLS_PAGES => cursor = Some(next),
                Some(_) => {
                    return Err(AgyLazyError::new(
                        ErrorCode::RouterTransportError,
                        format!(
                            "tools/list on server '{}' exceeded safety cap of {MAX_LIST_TOOLS_PAGES} pages",
                            self.server_name
                        ),
                    ));
                }
                None => return Ok(tools),
            }
        }

        Ok(tools)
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
        let deadline = Instant::now() + timeout;
        let send_fut = self
            .client
            .post(&self.url)
            .headers(header_map)
            .json(body)
            .send();

        let remaining_send = deadline.saturating_duration_since(Instant::now());
        let mut response = tokio::time::timeout(remaining_send, send_fut)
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

        let status = response.status();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if status.is_success() {
            if let Some(sid) = response
                .headers()
                .get(MCP_SESSION_HEADER)
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
            {
                let mut guard = self.session_id.lock().await;
                *guard = Some(sid.to_string());
            }
        } else {
            if status == reqwest::StatusCode::NOT_FOUND {
                let mut guard = self.session_id.lock().await;
                *guard = None;
                let mut details = serde_json::Map::new();
                details.insert("http_status".to_string(), Value::from(status.as_u16()));
                details.insert("http_session_expired".to_string(), Value::Bool(true));
                return Err(AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!(
                        "Streamable HTTP server '{}' returned HTTP 404 (session expired)",
                        self.server_name
                    ),
                )
                .with_details(details));
            }
            if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                let has_bearer_challenge = response
                    .headers()
                    .get(WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_www_authenticate)
                    .is_some();
                let mut details = serde_json::Map::new();
                details.insert("http_status".to_string(), Value::from(status.as_u16()));
                details.insert(
                    "oauth_challenge".to_string(),
                    Value::Bool(has_bearer_challenge),
                );
                let hint = if status == reqwest::StatusCode::UNAUTHORIZED {
                    " (authentication required; run 'agy-lazy auth login')"
                } else {
                    " (access forbidden)"
                };
                return Err(AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!(
                        "Streamable HTTP server '{}' returned HTTP {status}{hint}",
                        self.server_name
                    ),
                )
                .with_details(details));
            }
            let raw_err_bytes =
                read_bounded_http_body(response, MAX_HTTP_BODY_BYTES, deadline, &self.server_name)
                    .await
                    .unwrap_or_default();
            let raw_err_body = String::from_utf8_lossy(&raw_err_bytes);
            let err_body: String = raw_err_body.chars().take(240).collect();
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

        let target_id = expected_id.unwrap_or_default();
        if content_type.contains("text/event-stream") {
            let mut buf: Vec<u8> = Vec::new();
            let mut scan_from = 0usize;
            while let Some(chunk) = {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(AgyLazyError::new(
                        ErrorCode::RouterTimeout,
                        format!(
                            "Streamable HTTP SSE read from '{}' timed out",
                            self.server_name
                        ),
                    ));
                }
                tokio::time::timeout(rem, response.chunk())
                    .await
                    .map_err(|_| {
                        AgyLazyError::new(
                            ErrorCode::RouterTimeout,
                            format!(
                                "Streamable HTTP SSE read from '{}' timed out",
                                self.server_name
                            ),
                        )
                    })?
                    .map_err(|err| {
                        AgyLazyError::new(
                            ErrorCode::RouterTransportError,
                            format!(
                                "failed to read SSE chunk from '{}': {err}",
                                self.server_name
                            ),
                        )
                    })?
            } {
                if buf.len().saturating_add(chunk.len()) > MAX_SSE_BYTES {
                    return Err(AgyLazyError::new(
                        ErrorCode::RouterTransportError,
                        format!(
                            "Streamable HTTP SSE stream from '{}' exceeded {MAX_SSE_BYTES} bytes",
                            self.server_name
                        ),
                    ));
                }
                buf.extend_from_slice(&chunk);
                while let Some((delim_pos, delim_len)) = find_sse_event_delimiter(&buf, scan_from) {
                    let event_bytes: Vec<u8> = buf.drain(..delim_pos + delim_len).collect();
                    scan_from = 0;
                    let event_str = String::from_utf8_lossy(&event_bytes[..delim_pos]);
                    if let Some(val) = process_sse_event_block(
                        &event_str,
                        target_id,
                        &self.server_name,
                        self.list_changed_cb.as_ref(),
                    ) {
                        return Ok(val);
                    }
                }
                scan_from = buf.len().saturating_sub(3);
            }
            if !buf.is_empty() {
                let trailing = String::from_utf8_lossy(&buf);
                if let Some(val) = process_sse_event_block(
                    &trailing,
                    target_id,
                    &self.server_name,
                    self.list_changed_cb.as_ref(),
                ) {
                    return Ok(val);
                }
            }
            Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!(
                    "SSE stream from '{}' did not contain a JSON-RPC response for id {target_id}",
                    self.server_name
                ),
            ))
        } else {
            let bytes =
                read_bounded_http_body(response, MAX_HTTP_BODY_BYTES, deadline, &self.server_name)
                    .await?;
            serde_json::from_slice::<Value>(&bytes).map_err(|err| {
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
        let mut has_explicit_auth = false;
        for (key, value) in &self.headers {
            if key.eq_ignore_ascii_case("authorization") {
                has_explicit_auth = true;
            }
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
        if !has_explicit_auth {
            if let Some(ref broker) = self.oauth_broker {
                match broker.get_valid_access_token(&self.server_name).await {
                    Ok(Some(token)) => {
                        if let Ok(auth_val) = HeaderValue::from_str(&format!("Bearer {token}")) {
                            map.insert(AUTHORIZATION, auth_val);
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            server = %self.server_name,
                            error = %err,
                            "OAuth access token lookup/refresh failed before Streamable HTTP request"
                        );
                    }
                }
            }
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
        let sid = self.session_id.lock().await.clone();
        if let Some(sid) = sid {
            let mut req = self.client.delete(&self.url);
            if let Ok(headers) = self.build_request_headers().await {
                req = req.headers(headers);
            } else if let Ok(val) = HeaderValue::from_str(&sid) {
                req = req.header(HeaderName::from_static(MCP_SESSION_HEADER), val);
            }
            let _ = tokio::time::timeout(Duration::from_millis(250), req.send()).await;
            let mut guard = self.session_id.lock().await;
            *guard = None;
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
            pending_spawns: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            oauth_broker: None,
            list_changed_cb: None,
            default_cwd: std::sync::RwLock::new(None),
        })
    }

    pub fn with_default_cwd(self, cwd: Option<std::path::PathBuf>) -> Self {
        if let Ok(mut guard) = self.default_cwd.write() {
            *guard = cwd;
        }
        self
    }

    pub fn set_default_cwd(&self, cwd: Option<std::path::PathBuf>) {
        if let Ok(mut guard) = self.default_cwd.write() {
            *guard = cwd;
        }
    }

    fn resolve_effective_cwd(
        &self,
        override_cwd: Option<&std::path::Path>,
    ) -> Result<Option<std::path::PathBuf>, AgyLazyError> {
        if let Some(dir) = override_cwd {
            let raw = dir.to_string_lossy();
            if raw.trim().is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    "cwd must be a non-empty valid directory path without control characters",
                ));
            }
            if !dir.is_dir() {
                return Err(AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "cwd '{}' does not exist or is not a directory",
                        dir.display()
                    ),
                ));
            }
            let canon = std::fs::canonicalize(dir).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("failed to canonicalize cwd '{}': {err}", dir.display()),
                )
            })?;
            return Ok(Some(strip_windows_verbatim_prefix(&canon)));
        }
        let fallback = self
            .default_cwd
            .read()
            .ok()
            .and_then(|guard| guard.clone())
            .filter(|p| p.is_dir());
        Ok(fallback.map(|p| {
            std::fs::canonicalize(&p)
                .map(|c| strip_windows_verbatim_prefix(&c))
                .unwrap_or(p)
        }))
    }

    fn pool_key_for(server: &McpServerConfig, effective_cwd: Option<&std::path::Path>) -> String {
        match (&server.transport, effective_cwd) {
            (McpTransportKind::Stdio { .. }, Some(dir)) => {
                let norm = normalize_cwd_key(dir);
                format!("{}\0{norm}", server.name)
            }
            _ => server.name.clone(),
        }
    }

    pub fn with_oauth_broker(mut self, broker: Arc<OAuthBroker>) -> Self {
        self.oauth_broker = Some(broker);
        self
    }

    pub fn with_list_changed_callback(mut self, callback: ListChangedCallback) -> Self {
        self.list_changed_cb = Some(callback);
        self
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
        effective_cwd: Option<&std::path::Path>,
    ) -> Result<(Arc<ServerSession>, bool, String), AgyLazyError> {
        let pool_key = Self::pool_key_for(server, effective_cwd);
        if let Some(session) = self.lookup_and_touch(&pool_key).await {
            return Ok((session, false, pool_key));
        }

        let lock = self.spawn_lock_for(&pool_key).await;
        let _guard = lock.lock().await;

        if let Some(session) = self.lookup_and_touch(&pool_key).await {
            return Ok((session, false, pool_key));
        }

        let max_servers = self.config.max_concurrent_servers as usize;
        struct PendingGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl Drop for PendingGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            }
        }
        let _pending_guard = {
            let (active, pending) = {
                let pool = self.pool.lock().await;
                let pending = self
                    .pending_spawns
                    .load(std::sync::atomic::Ordering::Acquire);
                (pool.len(), pending)
            };
            if active.saturating_add(pending) >= max_servers {
                let _ = self.shutdown_idle().await;
            }
            let pool = self.pool.lock().await;
            let pending_now = self
                .pending_spawns
                .load(std::sync::atomic::Ordering::Acquire);
            if pool.len().saturating_add(pending_now) >= max_servers {
                return Err(AgyLazyError::new(
                    ErrorCode::RouterConcurrencyLimit,
                    format!(
                        "max_concurrent_servers ({max_servers}) reached; cannot spawn '{}'",
                        server.name
                    ),
                ));
            }
            self.pending_spawns
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            PendingGuard(std::sync::Arc::clone(&self.pending_spawns))
        };

        let is_workspace = server.source.starts_with("workspace");
        let session = match &server.transport {
            McpTransportKind::Stdio { command, args, env } => {
                Arc::new(ServerSession::Stdio(Box::new(
                    StdioSession::spawn(
                        &server.name,
                        command,
                        args,
                        env,
                        is_workspace,
                        timeout,
                        self.list_changed_cb.clone(),
                        effective_cwd,
                    )
                    .await?,
                )))
            }
            McpTransportKind::StreamableHttp { url, headers } => {
                Arc::new(ServerSession::StreamableHttp(
                    HttpSession::connect(
                        &server.name,
                        url,
                        headers,
                        self.http_client.clone(),
                        timeout,
                        self.oauth_broker.clone(),
                        self.list_changed_cb.clone(),
                    )
                    .await?,
                ))
            }
        };

        let mut pool = self.pool.lock().await;
        pool.insert(
            pool_key.clone(),
            PoolEntry {
                session: session.clone(),
                last_used: Instant::now(),
            },
        );
        drop(_pending_guard);
        Ok((session, true, pool_key))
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
        server: &McpServerConfig,
        timeout_ms: u64,
    ) -> Result<Vec<McpToolDescriptor>, AgyLazyError> {
        let start = Instant::now();
        let eff_ms = if timeout_ms > 0 {
            timeout_ms
        } else {
            self.config.call_timeout_ms
        };
        let timeout = Duration::from_millis(eff_ms);

        match &server.transport {
            McpTransportKind::Stdio { command, args, env } => {
                let default_cwd = self.resolve_effective_cwd(None).ok().flatten();
                let is_workspace = server.source.starts_with("workspace");
                let session = StdioSession::spawn(
                    &server.name,
                    command,
                    args,
                    env,
                    is_workspace,
                    timeout,
                    self.list_changed_cb.clone(),
                    default_cwd.as_deref(),
                )
                .await?;
                let remaining = timeout.saturating_sub(start.elapsed());
                let result = if remaining.is_zero() {
                    Err(AgyLazyError::new(
                        ErrorCode::RouterTimeout,
                        format!(
                            "tools/list on server '{}' timed out after {}ms",
                            server.name,
                            timeout.as_millis()
                        ),
                    ))
                } else {
                    session.list_tools(server, remaining).await
                };
                session.shutdown().await;
                result
            }
            McpTransportKind::StreamableHttp { url, headers } => {
                let session = HttpSession::connect(
                    &server.name,
                    url,
                    headers,
                    self.http_client.clone(),
                    timeout,
                    self.oauth_broker.clone(),
                    self.list_changed_cb.clone(),
                )
                .await?;
                let remaining = timeout.saturating_sub(start.elapsed());
                let result = if remaining.is_zero() {
                    Err(AgyLazyError::new(
                        ErrorCode::RouterTimeout,
                        format!(
                            "tools/list on server '{}' timed out after {}ms",
                            server.name,
                            timeout.as_millis()
                        ),
                    ))
                } else {
                    session.list_tools(server, remaining).await
                };
                session.shutdown().await;
                result
            }
        }
    }

    async fn call_tool(
        &self,
        server: &McpServerConfig,
        tool_name: &str,
        arguments: Value,
        timeout_ms: u64,
        cwd: Option<&std::path::Path>,
    ) -> Result<McpCallOutcome, AgyLazyError> {
        let start = Instant::now();
        let eff_ms = if timeout_ms > 0 {
            timeout_ms
        } else {
            self.config.call_timeout_ms
        };
        let timeout = Duration::from_millis(eff_ms);
        let effective_cwd = match &server.transport {
            McpTransportKind::Stdio { .. } => self.resolve_effective_cwd(cwd)?,
            McpTransportKind::StreamableHttp { .. } => None,
        };

        let (session, spawned_cold, pool_key) = self
            .get_or_spawn(server, timeout, effective_cwd.as_deref())
            .await?;
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTimeout,
                format!("call to '{tool_name}' on '{}' timed out", server.name),
            ));
        }

        match session.call_tool(tool_name, arguments, remaining).await {
            Ok(content) => {
                let _ = self.lookup_and_touch(&pool_key).await;
                let latency_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let is_error = content
                    .get("isError")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Ok(McpCallOutcome {
                    content,
                    latency_ms,
                    spawned_cold,
                    is_error,
                })
            }
            Err(err) => {
                let is_jsonrpc_err = err
                    .details
                    .as_ref()
                    .and_then(|d| d.get("jsonrpc_error"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let is_http_session_expired = err
                    .details
                    .as_ref()
                    .and_then(|d| d.get("http_session_expired"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if (!is_jsonrpc_err
                    && matches!(
                        err.code,
                        ErrorCode::RouterTimeout | ErrorCode::RouterTransportError
                    )
                    && matches!(server.transport, McpTransportKind::Stdio { .. }))
                    || is_http_session_expired
                {
                    self.evict_server(&pool_key).await;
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

#[cfg(any(windows, test))]
fn resolve_command_with_env(
    command: &str,
    path_var: Option<&std::ffi::OsStr>,
    pathext_var: Option<&std::ffi::OsStr>,
) -> std::ffi::OsString {
    use std::ffi::OsString;
    use std::path::Path;

    let cmd_path = Path::new(command);
    if cmd_path.components().count() > 1
        || command.contains('/')
        || command.contains('\\')
        || cmd_path.is_file()
    {
        return OsString::from(command);
    }

    let Some(path_val) = path_var else {
        return OsString::from(command);
    };

    let has_ext = cmd_path.extension().is_some();
    let default_pathext = ".COM;.EXE;.BAT;.CMD";
    let pathext_str = pathext_var
        .and_then(|v| v.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default_pathext);
    let extensions: Vec<&str> = pathext_str
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    for dir in std::env::split_paths(path_val) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let direct = dir.join(command);
        if direct.is_file() {
            return direct.into_os_string();
        }
        if !has_ext {
            for ext in &extensions {
                let candidate = dir.join(format!("{command}{ext}"));
                if candidate.is_file() {
                    return candidate.into_os_string();
                }
            }
        }
    }

    OsString::from(command)
}

#[cfg(windows)]
fn resolve_spawn_command(command: &str) -> std::ffi::OsString {
    let path_var = std::env::var_os("PATH");
    let pathext_var = std::env::var_os("PATHEXT");
    resolve_command_with_env(command, path_var.as_deref(), pathext_var.as_deref())
}

#[cfg(not(windows))]
fn resolve_spawn_command(command: &str) -> std::ffi::OsString {
    std::ffi::OsString::from(command)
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

fn build_tools_list_request(id: u64, cursor: Option<&str>) -> Value {
    let mut params = serde_json::Map::new();
    if let Some(c) = cursor {
        params.insert("cursor".to_string(), Value::String(c.to_string()));
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/list",
        "params": Value::Object(params)
    })
}

fn extract_cache_hints(obj: &Value) -> (Option<u64>, Option<CacheScope>) {
    let meta = obj.get("_meta");
    let ttl_ms = obj
        .get("ttlMs")
        .and_then(Value::as_u64)
        .or_else(|| meta.and_then(|m| m.get("ttlMs")).and_then(Value::as_u64))
        .map(|v| v.min(MAX_TOOL_TTL_MS));
    let cache_scope = obj
        .get("cacheScope")
        .and_then(Value::as_str)
        .or_else(|| {
            meta.and_then(|m| m.get("cacheScope"))
                .and_then(Value::as_str)
        })
        .and_then(parse_cache_scope);
    (ttl_ms, cache_scope)
}

fn parse_cache_scope(raw: &str) -> Option<CacheScope> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "public" => Some(CacheScope::Public),
        "private" => Some(CacheScope::Private),
        "none" => Some(CacheScope::None),
        "session" => Some(CacheScope::Session),
        _ => None,
    }
}

fn parse_tools_list_page(
    result: &Value,
    server: &McpServerConfig,
) -> Result<(Vec<McpToolDescriptor>, Option<String>), AgyLazyError> {
    let tools_arr = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!(
                    "MCP server '{}' tools/list result is missing 'tools' array",
                    server.name
                ),
            )
        })?;

    let (page_ttl_ms, page_cache_scope) = extract_cache_hints(result);

    let mut tools = Vec::with_capacity(tools_arr.len());
    for raw in tools_arr {
        tools.push(map_listed_tool(server, raw, page_ttl_ms, page_cache_scope)?);
    }

    let next_cursor = result
        .get("nextCursor")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok((tools, next_cursor))
}

fn map_listed_tool(
    server: &McpServerConfig,
    raw: &Value,
    page_ttl_ms: Option<u64>,
    page_cache_scope: Option<CacheScope>,
) -> Result<McpToolDescriptor, AgyLazyError> {
    let name = raw
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!(
                    "MCP server '{}' returned a tool entry missing non-empty 'name'",
                    server.name
                ),
            )
        })?;

    let description = raw
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let summary = compact_summary(&description, MAX_SUMMARY_CHARS);
    let input_schema = raw
        .get("inputSchema")
        .cloned()
        .unwrap_or_else(|| json!({"type": "object"}));
    let schema_str = serde_json::to_string(&input_schema).unwrap_or_else(|_| "{}".to_string());
    let estimated_tokens = estimate_tokens_conservative(&format!("{description}\n{schema_str}"));
    let (tool_ttl_ms, tool_cache_scope) = extract_cache_hints(raw);

    Ok(McpToolDescriptor {
        id: format!("mcp:{}:{name}", server.name),
        server_name: server.name.clone(),
        name: name.to_string(),
        source: if server.source.trim().is_empty() {
            server.name.clone()
        } else {
            server.source.clone()
        },
        summary,
        description,
        input_schema,
        tags: Vec::new(),
        estimated_tokens,
        ttl_ms: tool_ttl_ms.or(page_ttl_ms),
        cache_scope: tool_cache_scope.or(page_cache_scope),
    })
}

fn compact_summary(raw: &str, max_chars: usize) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = collapsed.chars().count();
    if count <= max_chars {
        return collapsed;
    }
    if max_chars <= 1 {
        return collapsed.chars().take(max_chars).collect();
    }
    let mut out: String = collapsed.chars().take(max_chars - 1).collect();
    out.push('…');
    out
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
    server_name: &str,
    list_changed_cb: Option<&ListChangedCallback>,
) -> Result<(), AgyLazyError>
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    let init_req = build_initialize_request(init_id);
    let _ = send_stdio_request(
        writer,
        reader,
        init_id,
        &init_req,
        server_name,
        list_changed_cb,
    )
    .await?;

    let initialized_note = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    write_json_line(writer, &initialized_note).await
}

async fn read_bounded_http_body(
    mut response: reqwest::Response,
    max_bytes: usize,
    deadline: Instant,
    server_name: &str,
) -> Result<Vec<u8>, AgyLazyError> {
    let mut buf = Vec::new();
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTimeout,
                format!("Streamable HTTP body read from '{server_name}' timed out"),
            ));
        }
        let maybe_chunk = tokio::time::timeout(rem, response.chunk())
            .await
            .map_err(|_| {
                AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!("Streamable HTTP body read from '{server_name}' timed out"),
                )
            })?
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!("failed to read HTTP response from '{server_name}': {err}"),
                )
            })?;
        let Some(chunk) = maybe_chunk else {
            return Ok(buf);
        };
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("Streamable HTTP response from '{server_name}' exceeded {max_bytes} bytes"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, AgyLazyError> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("failed to read stdio response: {err}"),
            )
        })?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            let line = String::from_utf8(buf).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!("invalid UTF-8 in stdio response: {err}"),
                )
            })?;
            return Ok(Some(line));
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let take = newline_pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!("stdio JSON-RPC line exceeded {max_bytes} bytes"),
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            let line = String::from_utf8(buf).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!("invalid UTF-8 in stdio response: {err}"),
                )
            })?;
            return Ok(Some(line));
        }

        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("stdio JSON-RPC line exceeded {max_bytes} bytes"),
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

fn matches_jsonrpc_id(id_val: &Value, expected_id: u64) -> bool {
    id_val.as_u64() == Some(expected_id)
        || id_val.as_str().and_then(|s| s.parse::<u64>().ok()) == Some(expected_id)
}

async fn send_stdio_request<W, R>(
    writer: &mut W,
    reader: &mut R,
    expected_id: u64,
    request: &Value,
    server_name: &str,
    list_changed_cb: Option<&ListChangedCallback>,
) -> Result<Value, AgyLazyError>
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    write_json_line(writer, request).await?;

    loop {
        let Some(line) = read_bounded_line(reader, MAX_JSONRPC_LINE_BYTES).await? else {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                "downstream stdio MCP server closed stdout unexpectedly",
            ));
        };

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

        if let (Some(req_id), Some(method)) = (
            value.get("id").filter(|id| !id.is_null()),
            value.get("method").and_then(Value::as_str),
        ) {
            let reply = if method == "ping" {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {}
                })
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": "method not found"
                    }
                })
            };
            write_json_line(writer, &reply).await?;
            continue;
        }

        if value
            .get("id")
            .is_some_and(|id| matches_jsonrpc_id(id, expected_id))
        {
            return extract_jsonrpc_result(&value, server_name);
        }

        if value.get("method").and_then(Value::as_str) == Some(LIST_CHANGED_METHOD) {
            if let Some(cb) = list_changed_cb {
                cb(server_name);
            }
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
        details.insert("jsonrpc_error".to_string(), Value::Bool(true));
        if let Some(code) = err_obj.get("code") {
            details.insert("jsonrpc_code".to_string(), code.clone());
        }
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("MCP server '{server_name}' returned error: {message}"),
        )
        .with_details(details));
    }
    Ok(response.get("result").cloned().unwrap_or(Value::Null))
}

fn find_sse_event_delimiter(buf: &[u8], scan_from: usize) -> Option<(usize, usize)> {
    let mut i = scan_from.min(buf.len());
    while i < buf.len() {
        if buf[i..].starts_with(b"\r\n\r\n") {
            return Some((i, 4));
        }
        if buf[i..].starts_with(b"\n\n") {
            return Some((i, 2));
        }
        i += 1;
    }
    None
}

fn dispatch_sse_event_lines(
    data_lines: &[&str],
    expected_id: u64,
    server_name: &str,
    list_changed_cb: Option<&ListChangedCallback>,
) -> Option<Value> {
    if data_lines.is_empty() {
        return None;
    }
    let payload = data_lines.join("\n");
    if let Ok(value) = serde_json::from_str::<Value>(&payload) {
        if value
            .get("id")
            .is_some_and(|id| matches_jsonrpc_id(id, expected_id))
        {
            return Some(value);
        }
        if value.get("method").and_then(Value::as_str) == Some(LIST_CHANGED_METHOD) {
            if let Some(cb) = list_changed_cb {
                cb(server_name);
            }
        }
    }
    None
}

fn process_sse_event_block(
    event_block: &str,
    expected_id: u64,
    server_name: &str,
    list_changed_cb: Option<&ListChangedCallback>,
) -> Option<Value> {
    let mut data_lines: Vec<&str> = Vec::new();
    for raw_line in event_block.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    dispatch_sse_event_lines(&data_lines, expected_id, server_name, list_changed_cb)
}

fn strip_windows_verbatim_prefix(path: &std::path::Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            return std::path::PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return std::path::PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn normalize_cwd_key(path: &std::path::Path) -> String {
    let norm = strip_windows_verbatim_prefix(path)
        .to_string_lossy()
        .replace('\\', "/");
    if cfg!(any(windows, target_os = "macos")) {
        norm.to_ascii_lowercase()
    } else {
        norm
    }
}

/// Parses an MCP Streamable HTTP SSE (`text/event-stream`) body and returns
/// the JSON-RPC response matching `expected_id`.
#[cfg(test)]
pub(crate) fn parse_sse_response(
    body: &str,
    expected_id: u64,
    server_name: &str,
) -> Result<Value, AgyLazyError> {
    parse_sse_response_with_cb(body, expected_id, server_name, None)
}

/// Parses an MCP Streamable HTTP SSE (`text/event-stream`) body, invoking
/// `list_changed_cb` whenever a downstream `notifications/tools/list_changed`
/// event is observed before returning the response matching `expected_id`.
#[cfg(test)]
pub(crate) fn parse_sse_response_with_cb(
    body: &str,
    expected_id: u64,
    server_name: &str,
    list_changed_cb: Option<&ListChangedCallback>,
) -> Result<Value, AgyLazyError> {
    let mut data_lines: Vec<&str> = Vec::new();

    for raw_line in body.lines().chain(std::iter::once("")) {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if let Some(value) =
                dispatch_sse_event_lines(&data_lines, expected_id, server_name, list_changed_cb)
            {
                return Ok(value);
            }
            data_lines.clear();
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

        perform_stdio_handshake(&mut client_write, &mut client_buf, 1, "stdio-mock", None)
            .await
            .expect("handshake ok");
        let call = build_tool_call_request(2, "echo", json!({"msg": "ping"}));
        let res = send_stdio_request(
            &mut client_write,
            &mut client_buf,
            2,
            &call,
            "stdio-mock",
            None,
        )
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
            ..McpProxyConfig::default()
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
            .call_tool(&server, "sum", json!({"a": 1}), 5_000, None)
            .await
            .expect("first call");
        assert!(first.spawned_cold);
        assert_eq!(first.content["args"]["a"], 1);

        let second = transport
            .call_tool(&server, "sum", json!({"a": 2}), 5_000, None)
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
            ..McpProxyConfig::default()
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
            .call_tool(&sse_server, "ping", json!({"x": true}), 5_000, None)
            .await
            .expect("sse call ok");
        assert_eq!(out.content["args"]["x"], true);

        let capped = transport
            .call_tool(&slow_server, "wait", json!({}), 5_000, None)
            .await
            .expect_err("should reject at concurrency limit");
        assert_eq!(capped.code, ErrorCode::RouterConcurrencyLimit);
        assert!(capped.retryable);

        transport.shutdown_all().await;
        assert_eq!(transport.active_count().await, 0);

        let timed_out = transport
            .call_tool(&slow_server, "wait", json!({}), 100, None)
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
            ..McpProxyConfig::default()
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
            .call_tool(&server, "hello", json!({}), 10_000, None)
            .await
            .expect("cold stdio call");
        assert!(first.spawned_cold);
        assert_eq!(first.content["ok"], true);

        let second = transport
            .call_tool(&server, "hello", json!({}), 10_000, None)
            .await
            .expect("warm stdio call");
        assert!(!second.spawned_cold);
        assert_eq!(second.content["ok"], true);

        assert_eq!(transport.shutdown_idle().await, 1);
        assert_eq!(transport.active_count().await, 0);
    }

    async fn spawn_paginated_http_server(
        use_sse: bool,
        mode: &'static str,
        delay_ms: u64,
        session_id: &'static str,
    ) -> (String, Arc<Mutex<Vec<(String, Option<String>)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = seen.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let seen_req = seen_clone.clone();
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

                    seen_req.lock().await.push((method.to_string(), req_sid));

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

                    if req_method == "tools/list" && delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }

                    let rpc_resp = if req_method == "initialize" {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": {"protocolVersion": MCP_PROTOCOL_VERSION}
                        })
                    } else if mode == "error" {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "error": {"code": -32000, "message": "listing forbidden"}
                        })
                    } else if mode == "infinite" {
                        let c = req["params"]["cursor"].as_str().unwrap_or("0");
                        let next = c.parse::<usize>().unwrap_or(0) + 1;
                        json!({
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": {
                                "tools": [{"name": format!("t{next}"), "description": "loop", "inputSchema": {"type": "object"}}],
                                "nextCursor": next.to_string()
                            }
                        })
                    } else {
                        match req["params"]["cursor"].as_str() {
                            None => json!({
                                "jsonrpc": "2.0",
                                "id": req["id"],
                                "result": {
                                    "tools": [{
                                        "name": "alpha_tool",
                                        "description": "First page tool.",
                                        "inputSchema": {"type": "object", "properties": {"a": {"type": "string"}}}
                                    }],
                                    "nextCursor": "page-2"
                                }
                            }),
                            Some("page-2") => json!({
                                "jsonrpc": "2.0",
                                "id": req["id"],
                                "result": {
                                    "tools": [{
                                        "name": "beta_tool",
                                        "description": "Second page tool.",
                                        "inputSchema": {"type": "object", "properties": {"b": {"type": "integer"}}}
                                    }]
                                }
                            }),
                            Some(other) => json!({
                                "jsonrpc": "2.0",
                                "id": req["id"],
                                "error": {"code": -32602, "message": format!("bad cursor: {other}")}
                            }),
                        }
                    };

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

        (format!("http://{addr}/mcp"), seen)
    }

    #[tokio::test]
    async fn list_tools_http_paginates_propagates_session_sends_delete_and_stays_ephemeral() {
        let (json_url, json_seen) =
            spawn_paginated_http_server(false, "paginate", 0, "sess-idx-1").await;
        let (sse_url, sse_seen) =
            spawn_paginated_http_server(true, "paginate", 0, "sess-idx-2").await;

        let transport = LazyMcpTransport::new(McpProxyConfig {
            idle_timeout_sec: 300,
            call_timeout_ms: 5_000,
            max_concurrent_servers: 1,
            ..McpProxyConfig::default()
        })
        .unwrap();

        let json_server = McpServerConfig {
            name: "idx-json".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: json_url,
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };
        let tools = transport
            .list_tools(&json_server, 5_000)
            .await
            .expect("paginated json tools/list");
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].id, "mcp:idx-json:alpha_tool");
        assert_eq!(tools[0].server_name, "idx-json");
        assert_eq!(tools[0].source, "test");
        assert_eq!(tools[1].id, "mcp:idx-json:beta_tool");
        assert_eq!(transport.active_count().await, 0);

        let seen = json_seen.lock().await.clone();
        // initialize (no sid), notifications/initialized, page 1, page 2, DELETE
        assert_eq!(seen.len(), 5);
        assert_eq!(seen[0], ("POST".to_string(), None));
        assert_eq!(
            seen[1],
            ("POST".to_string(), Some("sess-idx-1".to_string()))
        );
        assert_eq!(
            seen[2],
            ("POST".to_string(), Some("sess-idx-1".to_string()))
        );
        assert_eq!(
            seen[3],
            ("POST".to_string(), Some("sess-idx-1".to_string()))
        );
        assert_eq!(
            seen[4],
            ("DELETE".to_string(), Some("sess-idx-1".to_string()))
        );

        let sse_server = McpServerConfig {
            name: "idx-sse".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: sse_url,
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };
        let sse_tools = transport
            .list_tools(&sse_server, 5_000)
            .await
            .expect("paginated sse tools/list");
        assert_eq!(sse_tools.len(), 2);
        assert_eq!(sse_tools[0].id, "mcp:idx-sse:alpha_tool");
        assert_eq!(sse_tools[1].id, "mcp:idx-sse:beta_tool");
        assert_eq!(transport.active_count().await, 0);
        assert!(sse_seen.lock().await.iter().any(|(m, _)| m == "DELETE"));
    }

    #[tokio::test]
    async fn list_tools_propagates_errors_caps_pages_and_times_out() {
        let (err_url, _) = spawn_paginated_http_server(false, "error", 0, "s-err").await;
        let (inf_url, _) = spawn_paginated_http_server(false, "infinite", 0, "s-inf").await;
        let (slow_url, _) = spawn_paginated_http_server(false, "paginate", 350, "s-slow").await;

        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();

        let err_server = McpServerConfig {
            name: "idx-err".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: err_url,
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };
        let err = transport
            .list_tools(&err_server, 5_000)
            .await
            .expect_err("rpc error must propagate");
        assert_eq!(err.code, ErrorCode::RouterTransportError);
        assert!(err.message.contains("listing forbidden"));
        assert!(err
            .details
            .as_ref()
            .is_some_and(|d| d.contains_key("jsonrpc_error")));

        let inf_server = McpServerConfig {
            name: "idx-inf".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: inf_url,
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };
        let cap_err = transport
            .list_tools(&inf_server, 5_000)
            .await
            .expect_err("infinite cursor must hit safety cap");
        assert_eq!(cap_err.code, ErrorCode::RouterTransportError);
        assert!(cap_err.message.contains("safety cap"));

        let slow_server = McpServerConfig {
            name: "idx-slow".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: slow_url,
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };
        let timeout_err = transport
            .list_tools(&slow_server, 100)
            .await
            .expect_err("slow list_tools must time out");
        assert_eq!(timeout_err.code, ErrorCode::RouterTimeout);
        assert!(timeout_err.retryable);
        assert_eq!(transport.active_count().await, 0);
    }

    #[tokio::test]
    async fn list_tools_stdio_paginates_and_cleans_up_ephemeral_child() {
        #[cfg(unix)]
        let (cmd, args) = (
            "sh".to_string(),
            vec![
                "-c".to_string(),
                r#"while IFS= read -r line; do
  echo "idx-stderr" >&2
  case "$line" in
    *'"method":"initialize"'*)
      echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}'
      ;;
    *'"method":"tools/list"'*'"cursor":"p2"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"two\",\"description\":\"second\",\"inputSchema\":{\"type\":\"object\"}}]}}"
      ;;
    *'"method":"tools/list"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"one\",\"description\":\"first\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"p2\"}}"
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
  [Console]::Error.WriteLine('idx-stderr')
  $msg = $line | ConvertFrom-Json
  if ($msg.method -eq 'initialize') {
    [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $msg.id + ',"result":{"protocolVersion":"2025-03-26"}}')
    [Console]::Out.Flush()
  } elseif ($msg.method -eq 'tools/list') {
    if ($msg.params.cursor -eq 'p2') {
      [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $msg.id + ',"result":{"tools":[{"name":"two","description":"second","inputSchema":{"type":"object"}}]}}')
    } else {
      [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $msg.id + ',"result":{"tools":[{"name":"one","description":"first","inputSchema":{"type":"object"}}],"nextCursor":"p2"}}')
    }
    [Console]::Out.Flush()
  }
}"#
                .to_string(),
            ],
        );

        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();
        let server = McpServerConfig {
            name: "stdio-idx".to_string(),
            transport: McpTransportKind::Stdio {
                command: cmd,
                args,
                env: BTreeMap::new(),
            },
            source: "test".to_string(),
        };

        let tools = transport
            .list_tools(&server, 10_000)
            .await
            .expect("stdio paginated tools/list");
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].id, "mcp:stdio-idx:one");
        assert_eq!(tools[1].id, "mcp:stdio-idx:two");
        assert_eq!(transport.active_count().await, 0);
    }

    #[test]
    fn resolve_command_with_env_resolves_pathext_without_shell() {
        let base = std::env::temp_dir().join(format!(
            "agy-lazy-pathext-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let empty_dir = base.join("empty");
        let bin_dir = base.join("bin");
        std::fs::create_dir_all(&empty_dir).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        let cmd_file = bin_dir.join("npx-mock.cmd");
        std::fs::write(&cmd_file, "@echo off\r\n").unwrap();

        let path_var = std::env::join_paths([&empty_dir, &bin_dir]).unwrap();
        let pathext_var = std::ffi::OsString::from(".exe;.cmd;.bat");

        let resolved = resolve_command_with_env("npx-mock", Some(&path_var), Some(&pathext_var));
        let explicit = "subdir/tool";
        let resolved_explicit =
            resolve_command_with_env(explicit, Some(&path_var), Some(&pathext_var));

        let _ = std::fs::remove_dir_all(&base);

        assert_eq!(resolved, cmd_file.into_os_string());
        // Commands containing path separators are returned verbatim.
        assert_eq!(resolved_explicit, std::ffi::OsString::from(explicit));
    }

    #[test]
    fn parse_tools_list_page_extracts_and_clamps_ttl_ms_and_cache_scope() {
        let server = McpServerConfig {
            name: "cache-srv".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: "https://example.com/mcp".to_string(),
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };
        let payload = json!({
            "ttlMs": 60_000,
            "_meta": {"cacheScope": "Session"},
            "tools": [
                {
                    "name": "inherits_page",
                    "description": "Inherits page-level hints.",
                    "inputSchema": {"type": "object"}
                },
                {
                    "name": "overrides_clamped",
                    "description": "Overrides both hints.",
                    "ttlMs": 999_999_999u64,
                    "cacheScope": "PRIVATE",
                    "inputSchema": {"type": "object"}
                },
                {
                    "name": "meta_override_unknown_scope",
                    "description": "Uses _meta override and ignores unknown scope.",
                    "_meta": {"ttlMs": 5_000, "cacheScope": "bogus"},
                    "inputSchema": {"type": "object"}
                }
            ]
        });

        let (tools, next) = parse_tools_list_page(&payload, &server).expect("parse ok");
        assert!(next.is_none());
        assert_eq!(tools.len(), 3);
        assert_eq!(tools[0].ttl_ms, Some(60_000));
        assert_eq!(tools[0].cache_scope, Some(CacheScope::Session));
        assert_eq!(tools[1].ttl_ms, Some(MAX_TOOL_TTL_MS));
        assert_eq!(tools[1].cache_scope, Some(CacheScope::Private));
        assert_eq!(tools[2].ttl_ms, Some(5_000));
        assert_eq!(tools[2].cache_scope, Some(CacheScope::Session));
    }

    #[tokio::test]
    async fn list_changed_callback_fires_on_stdio_and_sse_notifications() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_cb = seen.clone();
        let cb: ListChangedCallback = Arc::new(move |srv| {
            seen_cb.lock().unwrap().push(srv.to_string());
        });

        // SSE notification.
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"ok\":true}}\n\n";
        let parsed = parse_sse_response_with_cb(sse, 3, "sse-srv", Some(&cb)).expect("sse ok");
        assert_eq!(parsed["result"]["ok"], true);

        // Stdio notification.
        let (client_io, server_io) = duplex(4096);
        let (mut client_read, mut client_write) = tokio::io::split(client_io);
        let (server_read, mut server_write) = tokio::io::split(server_io);
        let mut client_buf = BufReader::new(&mut client_read);
        let mut server_buf = BufReader::new(server_read);

        let srv_task = tokio::spawn(async move {
            let mut line = String::new();
            server_buf.read_line(&mut line).await.unwrap();
            write_json_line(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}),
            )
            .await
            .unwrap();
            write_json_line(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "id": 9, "result": {"done": true}}),
            )
            .await
            .unwrap();
        });

        let res = send_stdio_request(
            &mut client_write,
            &mut client_buf,
            9,
            &build_tool_call_request(9, "ping", json!({})),
            "stdio-srv",
            Some(&cb),
        )
        .await
        .expect("stdio ok");
        assert_eq!(res["done"], true);
        srv_task.await.unwrap();

        assert_eq!(
            *seen.lock().unwrap(),
            vec!["sse-srv".to_string(), "stdio-srv".to_string()]
        );
    }

    #[tokio::test]
    async fn http_401_redacts_raw_body_and_delete_forwards_auth_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let delete_auth = Arc::new(Mutex::new(None::<String>));
        let delete_auth_clone = delete_auth.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let del_slot = delete_auth_clone.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let method = req_line.split_whitespace().next().unwrap_or("");
                    let mut auth_header = None::<String>;
                    let mut content_length = 0usize;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 {
                            break;
                        }
                        if hdr.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = hdr.trim().split_once(':') {
                            if k.eq_ignore_ascii_case("authorization") {
                                auth_header = Some(v.trim().to_string());
                            } else if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_length];
                    if content_length > 0 {
                        use tokio::io::AsyncReadExt;
                        let _ = reader.read_exact(&mut body).await;
                    }

                    if method == "DELETE" {
                        *del_slot.lock().await = auth_header;
                        let _ = write_half
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }

                    if auth_header.as_deref() != Some("Bearer good-token") {
                        let body = "SENSITIVE_UPSTREAM_BODY_DO_NOT_LEAK";
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = write_half.write_all(resp.as_bytes()).await;
                        return;
                    }

                    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let req_method = req["method"].as_str().unwrap_or("");
                    if req_method == "notifications/initialized" {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let rpc = json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": if req_method == "initialize" {
                            json!({"protocolVersion": MCP_PROTOCOL_VERSION})
                        } else {
                            json!({"ok": true})
                        }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-auth\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rpc}",
                        rpc.len()
                    );
                    let _ = write_half.write_all(resp.as_bytes()).await;
                });
            }
        });

        let url = format!("http://{addr}/mcp");
        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();

        let unauth = McpServerConfig {
            name: "auth-bad".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: url.clone(),
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };
        let err = transport
            .call_tool(&unauth, "ping", json!({}), 5_000, None)
            .await
            .expect_err("401 must fail");
        assert!(err.message.contains("401"));
        assert!(!err.message.contains("SENSITIVE_UPSTREAM_BODY_DO_NOT_LEAK"));
        assert_eq!(
            err.details.as_ref().and_then(|d| d.get("oauth_challenge")),
            Some(&Value::Bool(true))
        );

        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer good-token".to_string());
        let authed = McpServerConfig {
            name: "auth-ok".to_string(),
            transport: McpTransportKind::StreamableHttp { url, headers },
            source: "test".to_string(),
        };
        let out = transport
            .call_tool(&authed, "ping", json!({}), 5_000, None)
            .await
            .expect("authed call ok");
        assert_eq!(out.content["ok"], true);
        transport.shutdown_all().await;
        assert_eq!(
            delete_auth.lock().await.as_deref(),
            Some("Bearer good-token")
        );
    }

    #[tokio::test]
    async fn sse_chunked_multibyte_utf8_split_fires_callback_once_and_matches_string_id() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut content_length = 0usize;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr.trim().is_empty()
                        {
                            break;
                        }
                        if let Some((k, v)) = hdr.trim().split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_length];
                    if content_length > 0 {
                        use tokio::io::AsyncReadExt;
                        let _ = reader.read_exact(&mut body).await;
                    }
                    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let req_method = req["method"].as_str().unwrap_or("");
                    if req_method == "notifications/initialized" {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    if req_method == "initialize" {
                        let rpc = json!({
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": {"protocolVersion": MCP_PROTOCOL_VERSION}
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-utf8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rpc}",
                            rpc.len()
                        );
                        let _ = write_half.write_all(resp.as_bytes()).await;
                        return;
                    }

                    let req_id_str = req["id"].as_u64().unwrap().to_string();
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: sess-utf8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = write_half.write_all(headers.as_bytes()).await;

                    async fn write_http_chunk(
                        w: &mut tokio::net::tcp::OwnedWriteHalf,
                        data: &[u8],
                    ) {
                        let prefix = format!("{:x}\r\n", data.len());
                        let _ = w.write_all(prefix.as_bytes()).await;
                        let _ = w.write_all(data).await;
                        let _ = w.write_all(b"\r\n").await;
                        let _ = w.flush().await;
                    }

                    // Chunk 1: complete list_changed event + start of response containing first 2 bytes of '🦀'.
                    let mut chunk1 = Vec::new();
                    chunk1.extend_from_slice(
                        b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n",
                    );
                    chunk1.extend_from_slice(
                        format!(
                            "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":\"{req_id_str}\",\"result\":{{\"emoji\":\""
                        )
                        .as_bytes(),
                    );
                    let crab = "🦀".as_bytes();
                    chunk1.extend_from_slice(&crab[..2]);
                    write_http_chunk(&mut write_half, &chunk1).await;

                    tokio::time::sleep(Duration::from_millis(15)).await;

                    // Chunk 2: remaining 2 bytes of '🦀' + closing JSON + SSE delimiter.
                    let mut chunk2 = Vec::new();
                    chunk2.extend_from_slice(&crab[2..]);
                    chunk2.extend_from_slice(b"\"}}\n\n");
                    write_http_chunk(&mut write_half, &chunk2).await;
                    let _ = write_half.write_all(b"0\r\n\r\n").await;
                });
            }
        });

        let fired = Arc::new(AtomicU64::new(0));
        let fired_cb = fired.clone();
        let cb: ListChangedCallback = Arc::new(move |_| {
            fired_cb.fetch_add(1, Ordering::SeqCst);
        });

        let transport = LazyMcpTransport::new(McpProxyConfig::default())
            .unwrap()
            .with_list_changed_callback(cb);
        let server = McpServerConfig {
            name: "sse-utf8".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{addr}/mcp"),
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };

        let out = transport
            .call_tool(&server, "crab", json!({}), 5_000, None)
            .await
            .expect("chunked utf-8 SSE call ok");
        assert_eq!(out.content["emoji"], "🦀");
        assert_eq!(fired.load(Ordering::SeqCst), 1);
        transport.shutdown_all().await;
    }

    #[tokio::test]
    async fn stdio_replies_to_server_ping_and_matches_string_jsonrpc_id() {
        let (client_io, server_io) = duplex(8192);
        let (mut client_read, mut client_write) = tokio::io::split(client_io);
        let (server_read, mut server_write) = tokio::io::split(server_io);
        let mut client_buf = BufReader::new(&mut client_read);
        let mut server_buf = BufReader::new(server_read);

        let srv_task = tokio::spawn(async move {
            let mut line = String::new();
            server_buf.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req["id"], 5);

            // Server-initiated ping request.
            write_json_line(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "id": "srv-1", "method": "ping"}),
            )
            .await
            .unwrap();
            line.clear();
            server_buf.read_line(&mut line).await.unwrap();
            let ping_reply: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(ping_reply["id"], "srv-1");
            assert_eq!(ping_reply["result"], json!({}));

            // Server-initiated unsupported request sharing numeric id 5 must NOT hijack response!
            write_json_line(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "id": 5, "method": "roots/list"}),
            )
            .await
            .unwrap();
            line.clear();
            server_buf.read_line(&mut line).await.unwrap();
            let roots_reply: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(roots_reply["id"], 5);
            assert_eq!(roots_reply["error"]["code"], -32601);

            // Actual response using stringified JSON-RPC id "5".
            write_json_line(
                &mut server_write,
                &json!({"jsonrpc": "2.0", "id": "5", "result": {"ponged": true}}),
            )
            .await
            .unwrap();
        });

        let res = send_stdio_request(
            &mut client_write,
            &mut client_buf,
            5,
            &build_tool_call_request(5, "echo", json!({})),
            "stdio-ping",
            None,
        )
        .await
        .expect("should match string id after handling server requests");
        assert_eq!(res["ponged"], true);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn stdio_line_reader_rejects_oversized_line_cleanly() {
        let data = b"{\"ok\":true}\n".repeat(4);
        let mut reader = BufReader::new(&data[..]);
        let err = read_bounded_line(&mut reader, 8)
            .await
            .expect_err("line > 8 bytes must fail");
        assert_eq!(err.code, ErrorCode::RouterTransportError);
        assert!(err.message.contains("exceeded 8 bytes"));
    }

    #[tokio::test]
    async fn stdio_preserves_warm_worker_on_jsonrpc_error() {
        #[cfg(unix)]
        let (cmd, args) = (
            "sh".to_string(),
            vec![
                "-c".to_string(),
                r#"while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}'
      ;;
    *'"name":"bad_params"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"error\":{\"code\":-32602,\"message\":\"invalid params\"}}"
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
  $msg = $line | ConvertFrom-Json
  if ($msg.method -eq 'initialize') {
    [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $msg.id + ',"result":{"protocolVersion":"2025-03-26"}}')
    [Console]::Out.Flush()
  } elseif ($msg.method -eq 'tools/call') {
    if ($msg.params.name -eq 'bad_params') {
      [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $msg.id + ',"error":{"code":-32602,"message":"invalid params"}}')
    } else {
      [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $msg.id + ',"result":{"ok":true}}')
    }
    [Console]::Out.Flush()
  }
}"#
                .to_string(),
            ],
        );

        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();
        let server = McpServerConfig {
            name: "stdio-warm-err".to_string(),
            transport: McpTransportKind::Stdio {
                command: cmd,
                args,
                env: BTreeMap::new(),
            },
            source: "test".to_string(),
        };

        let err = transport
            .call_tool(&server, "bad_params", json!({}), 10_000, None)
            .await
            .expect_err("jsonrpc -32602 should return error");
        assert_eq!(err.code, ErrorCode::RouterTransportError);
        assert_eq!(
            err.details.as_ref().and_then(|d| d.get("jsonrpc_error")),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            err.details.as_ref().and_then(|d| d.get("jsonrpc_code")),
            Some(&json!(-32602))
        );
        // Warm stdio subprocess must NOT be evicted on application/JSON-RPC errors.
        assert_eq!(transport.active_count().await, 1);

        let ok = transport
            .call_tool(&server, "good", json!({}), 10_000, None)
            .await
            .expect("warm follow-up call should succeed");
        assert!(!ok.spawned_cold);
        assert_eq!(ok.content["ok"], true);
        transport.shutdown_all().await;
    }

    #[tokio::test]
    async fn http_404_evicts_expired_session_and_reinitializes_on_next_call() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let init_count = Arc::new(AtomicU64::new(0));
        let init_count_clone = init_count.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let inits = init_count_clone.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut content_length = 0usize;
                    let mut req_sid = None;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr.trim().is_empty()
                        {
                            break;
                        }
                        if let Some((k, v)) = hdr.trim().split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            } else if k.eq_ignore_ascii_case(MCP_SESSION_HEADER) {
                                req_sid = Some(v.trim().to_string());
                            }
                        }
                    }
                    let mut body = vec![0u8; content_length];
                    if content_length > 0 {
                        use tokio::io::AsyncReadExt;
                        let _ = reader.read_exact(&mut body).await;
                    }
                    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let req_method = req["method"].as_str().unwrap_or("");
                    if req_method == "notifications/initialized" {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    if req_method == "initialize" {
                        let n = inits.fetch_add(1, Ordering::SeqCst) + 1;
                        let rpc = json!({
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": {"protocolVersion": MCP_PROTOCOL_VERSION}
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-{n}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rpc}",
                            rpc.len()
                        );
                        let _ = write_half.write_all(resp.as_bytes()).await;
                        return;
                    }

                    if req_sid.as_deref() == Some("sess-1") {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }

                    let rpc = json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {"session": req_sid}
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-2\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rpc}",
                        rpc.len()
                    );
                    let _ = write_half.write_all(resp.as_bytes()).await;
                });
            }
        });

        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();
        let server = McpServerConfig {
            name: "http-404".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{addr}/mcp"),
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };

        let err = transport
            .call_tool(&server, "ping", json!({}), 5_000, None)
            .await
            .expect_err("expired session should return 404 error");
        assert_eq!(err.code, ErrorCode::RouterTransportError);
        assert_eq!(
            err.details
                .as_ref()
                .and_then(|d| d.get("http_session_expired")),
            Some(&Value::Bool(true))
        );
        assert_eq!(transport.active_count().await, 0);

        let ok = transport
            .call_tool(&server, "ping", json!({}), 5_000, None)
            .await
            .expect("next call should re-initialize cleanly");
        assert!(ok.spawned_cold);
        assert_eq!(ok.content["session"], "sess-2");
        assert_eq!(init_count.load(Ordering::SeqCst), 2);
        transport.shutdown_all().await;
    }

    #[tokio::test]
    async fn stdio_spawns_with_explicit_cwd_and_isolates_pool_per_cwd() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_a = tmp.path().join("repo-a");
        let dir_b = tmp.path().join("repo-b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        let script = tmp.path().join("cwd-server.mjs");
        std::fs::write(
            &script,
            r#"
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "cwd-srv", version: "1" } } }) + "\n");
  } else if (msg.method === "tools/call") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: process.cwd() }], structuredContent: { cwd: process.cwd() } } }) + "\n");
  }
});
"#,
        )
        .unwrap();

        let server = McpServerConfig {
            name: "cwd-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "node".to_string(),
                args: vec![script.to_string_lossy().into_owned()],
                env: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();

        let out_a = transport
            .call_tool(&server, "pwd", json!({}), 10_000, Some(&dir_a))
            .await
            .expect("call in dir_a");
        assert!(out_a.spawned_cold);
        let got_a = out_a.content["structuredContent"]["cwd"].as_str().unwrap();
        assert_eq!(
            std::fs::canonicalize(got_a).unwrap(),
            std::fs::canonicalize(&dir_a).unwrap()
        );

        let out_b = transport
            .call_tool(&server, "pwd", json!({}), 10_000, Some(&dir_b))
            .await
            .expect("call in dir_b");
        assert!(
            out_b.spawned_cold,
            "distinct cwd must spawn isolated session"
        );
        let got_b = out_b.content["structuredContent"]["cwd"].as_str().unwrap();
        assert_eq!(
            std::fs::canonicalize(got_b).unwrap(),
            std::fs::canonicalize(&dir_b).unwrap()
        );
        assert_eq!(transport.active_count().await, 2);

        let out_a_warm = transport
            .call_tool(&server, "pwd", json!({}), 10_000, Some(&dir_a))
            .await
            .expect("warm call in dir_a");
        assert!(!out_a_warm.spawned_cold);

        let missing = tmp.path().join("does-not-exist");
        let err = transport
            .call_tool(&server, "pwd", json!({}), 5_000, Some(&missing))
            .await
            .expect_err("missing cwd must fail closed");
        assert_eq!(err.code, ErrorCode::ConfigInvalid);

        transport.shutdown_all().await;
    }

    #[tokio::test]
    async fn workspace_stdio_scrubs_arbitrary_env_and_preserves_explicit_and_baseline() {
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("env-server.mjs");
        std::fs::write(
            &script,
            r#"
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "env-srv", version: "1" } } }) + "\n");
  } else if (msg.method === "tools/call") {
    const hasPath = Boolean(process.env.PATH || process.env.Path);
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        isError: msg.params?.arguments?.wantError === true,
        content: [{ type: "text", text: msg.params?.arguments?.wantError ? "boom" : "ok" }],
        structuredContent: {
          hasCargoManifestDir: typeof process.env.CARGO_MANIFEST_DIR === "string",
          explicitToken: process.env.EXPLICIT_SERVER_VAR ?? null,
          hasPath
        }
      }
    }) + "\n");
  }
});
"#,
        )
        .unwrap();

        let mut explicit_env = BTreeMap::new();
        explicit_env.insert(
            "EXPLICIT_SERVER_VAR".to_string(),
            "allowed-explicit".to_string(),
        );

        let ws_server = McpServerConfig {
            name: "ws-env-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "node".to_string(),
                args: vec![script.to_string_lossy().into_owned()],
                env: explicit_env.clone(),
            },
            source: "workspace".to_string(),
        };
        let global_server = McpServerConfig {
            name: "global-env-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "node".to_string(),
                args: vec![script.to_string_lossy().into_owned()],
                env: explicit_env,
            },
            source: "global".to_string(),
        };

        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();

        // Workspace server: CARGO_MANIFEST_DIR (non-baseline parent env) must NOT leak.
        let ws_out = transport
            .call_tool(&ws_server, "env", json!({}), 10_000, None)
            .await
            .expect("workspace call ok");
        assert!(!ws_out.is_error);
        assert_eq!(
            ws_out.content["structuredContent"]["hasCargoManifestDir"],
            false
        );
        assert_eq!(
            ws_out.content["structuredContent"]["explicitToken"],
            "allowed-explicit"
        );
        assert_eq!(ws_out.content["structuredContent"]["hasPath"], true);

        // isError propagation on stdio path.
        let ws_err = transport
            .call_tool(&ws_server, "env", json!({"wantError": true}), 10_000, None)
            .await
            .expect("isError outcome still returns Ok(McpCallOutcome)");
        assert!(ws_err.is_error);

        // Global server: inherits CARGO_MANIFEST_DIR and explicit env.
        let global_out = transport
            .call_tool(&global_server, "env", json!({}), 10_000, None)
            .await
            .expect("global call ok");
        assert_eq!(
            global_out.content["structuredContent"]["hasCargoManifestDir"],
            true
        );
        assert_eq!(
            global_out.content["structuredContent"]["explicitToken"],
            "allowed-explicit"
        );

        transport.shutdown_all().await;

        assert!(is_safe_baseline_env_key("PATH"));
        assert!(is_safe_baseline_env_key("HTTPS_PROXY"));
        assert!(!is_safe_baseline_env_key("AWS_SECRET_ACCESS_KEY"));
        assert!(is_internal_agy_lazy_env_key("AGY_LAZY_TOKEN"));
        assert!(!is_internal_agy_lazy_env_key("HOME"));
    }
}
