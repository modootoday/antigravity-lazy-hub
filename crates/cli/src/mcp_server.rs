use crate::runtime::AppRuntime;
use agy_lazy_contracts::{AgyLazyError, ErrorCode, McpTransportPort};
use agy_lazy_router::{canonicalize_json, ListChangedCallback};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const SERVER_NAME: &str = "agy-lazy";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_JSONRPC_LINE_BYTES: usize = 16 * 1024 * 1024;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// Serves the unified 3-meta-tool MCP JSON-RPC 2.0 protocol over `stdin`/`stdout`.
///
/// Never emits non-protocol text to `stdout`; all diagnostics go strictly to `stderr`.
pub async fn serve_stdio(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
) -> Result<(), AgyLazyError> {
    let (notify_tx, notify_rx) = mpsc::unbounded_channel::<Value>();
    let list_changed_cb: ListChangedCallback = Arc::new(move |server_name: &str| {
        tracing::debug!(
            server = %server_name,
            "downstream MCP server emitted notifications/tools/list_changed"
        );
        let _ = notify_tx.send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/tools/list_changed"
        }));
    });

    let app = Arc::new(AppRuntime::load_with_list_changed(
        workspace,
        explicit_config,
        Some(list_changed_cb),
    )?);

    let idle_timeout_sec = app.config.mcp_proxy.idle_timeout_sec;
    let reaper_handle = if idle_timeout_sec > 0 {
        let transport = Arc::clone(&app.transport);
        let interval_sec = (idle_timeout_sec / 2).clamp(1, 30);
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_sec));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let reaped = transport.shutdown_idle().await;
                if reaped > 0 {
                    tracing::debug!(reaped, "reaped idle downstream MCP sessions");
                }
            }
        }))
    } else {
        None
    };

    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    let result = serve_loop_with_io(Arc::clone(&app), stdin, stdout, notify_rx).await;

    if let Some(handle) = reaper_handle {
        handle.abort();
        let _ = handle.await;
    }

    app.shutdown_transport().await;
    result
}

async fn serve_loop_with_io<R, W>(
    app: Arc<AppRuntime>,
    reader: R,
    writer: W,
    notify_rx: mpsc::UnboundedReceiver<Value>,
) -> Result<(), AgyLazyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    serve_loop_with_io_bounded(app, reader, writer, notify_rx, MAX_JSONRPC_LINE_BYTES).await
}

async fn serve_loop_with_io_bounded<R, W>(
    app: Arc<AppRuntime>,
    reader: R,
    mut writer: W,
    mut notify_rx: mpsc::UnboundedReceiver<Value>,
    max_line_bytes: usize,
) -> Result<(), AgyLazyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf_reader = BufReader::new(reader);
    let (resp_tx, mut resp_rx) = mpsc::unbounded_channel::<Value>();
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut notify_open = true;
    let mut line_buf = Vec::new();
    let mut discarding = false;
    let mut disconnected = false;

    loop {
        tokio::select! {
            line_res = read_bounded_line(&mut buf_reader, &mut line_buf, &mut discarding, max_line_bytes) => {
                let bounded = line_res.map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::RouterTransportError,
                        format!("failed reading stdin JSON-RPC frame: {err}"),
                    )
                })?;
                match bounded {
                    BoundedLine::Eof => break,
                    BoundedLine::TooLong => {
                        let frame = jsonrpc_error(
                            Value::Null,
                            -32600,
                            "request line exceeds maximum size",
                        );
                        if !write_ndjson_frame_or_disconnect(&mut writer, &frame).await? {
                            disconnected = true;
                            break;
                        }
                    }
                    BoundedLine::Line(bytes) => {
                        let text = match std::str::from_utf8(&bytes) {
                            Ok(s) => s,
                            Err(err) => {
                                let frame = jsonrpc_error(
                                    Value::Null,
                                    -32700,
                                    format!("parse error: invalid UTF-8: {err}"),
                                );
                                if !write_ndjson_frame_or_disconnect(&mut writer, &frame).await? {
                                    disconnected = true;
                                    break;
                                }
                                continue;
                            }
                        };
                        let trimmed = text.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<Value>(trimmed) {
                            Ok(msg) => {
                                let app_cloned = Arc::clone(&app);
                                let tx = resp_tx.clone();
                                tasks.spawn(async move {
                                    if let Some(frame) = handle_message(&app_cloned, msg).await {
                                        let _ = tx.send(frame);
                                    }
                                });
                            }
                            Err(err) => {
                                let frame = jsonrpc_error(
                                    Value::Null,
                                    -32700,
                                    format!("parse error: {err}"),
                                );
                                if !write_ndjson_frame_or_disconnect(&mut writer, &frame).await? {
                                    disconnected = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            maybe_resp = resp_rx.recv() => {
                if let Some(frame) = maybe_resp {
                    if !write_ndjson_frame_or_disconnect(&mut writer, &frame).await? {
                        disconnected = true;
                        break;
                    }
                }
            }
            maybe_notif = notify_rx.recv(), if notify_open => {
                match maybe_notif {
                    Some(notif) => {
                        if !write_ndjson_frame_or_disconnect(&mut writer, &notif).await? {
                            disconnected = true;
                            break;
                        }
                    }
                    None => {
                        notify_open = false;
                    }
                }
            }
            Some(join_res) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(err) = join_res {
                    tracing::warn!(error = %err, "JSON-RPC request task failed");
                }
            }
        }
    }

    drop(resp_tx);
    if !disconnected && !tasks.is_empty() {
        let drain_deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
        loop {
            if tasks.is_empty() {
                break;
            }
            tokio::select! {
                maybe_resp = resp_rx.recv() => {
                    match maybe_resp {
                        Some(frame) => {
                            if !write_ndjson_frame_or_disconnect(&mut writer, &frame).await? {
                                disconnected = true;
                                break;
                            }
                        }
                        None => break,
                    }
                }
                maybe_notif = notify_rx.recv(), if notify_open => {
                    match maybe_notif {
                        Some(notif) => {
                            if !write_ndjson_frame_or_disconnect(&mut writer, &notif).await? {
                                disconnected = true;
                                break;
                            }
                        }
                        None => notify_open = false,
                    }
                }
                res = tasks.join_next() => {
                    if let Some(Err(err)) = res {
                        tracing::warn!(error = %err, "JSON-RPC request task failed during shutdown");
                    }
                }
                _ = tokio::time::sleep_until(drain_deadline) => {
                    tracing::warn!("timed out draining in-flight JSON-RPC tasks on stdin EOF; aborting remaining tasks");
                    tasks.abort_all();
                    break;
                }
            }
        }
    }

    if disconnected {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        return Ok(());
    }

    while let Ok(frame) = resp_rx.try_recv() {
        if !write_ndjson_frame_or_disconnect(&mut writer, &frame).await? {
            return Ok(());
        }
    }
    while let Ok(notif) = notify_rx.try_recv() {
        if !write_ndjson_frame_or_disconnect(&mut writer, &notif).await? {
            return Ok(());
        }
    }

    Ok(())
}

/// Cancel-safe bounded NDJSON line reader: `line_buf` and `discarding` live in the caller
/// across `tokio::select!` branches so partial chunks are never lost on branch cancellation.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line_buf: &mut Vec<u8>,
    discarding: &mut bool,
    max_bytes: usize,
) -> Result<BoundedLine, std::io::Error> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if *discarding {
                line_buf.clear();
                *discarding = false;
                return Ok(BoundedLine::TooLong);
            }
            if line_buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line(std::mem::take(line_buf)));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let consume_len = nl_pos + 1;
            if *discarding {
                reader.consume(consume_len);
                line_buf.clear();
                *discarding = false;
                return Ok(BoundedLine::TooLong);
            }
            if line_buf.len().saturating_add(nl_pos) > max_bytes {
                reader.consume(consume_len);
                line_buf.clear();
                *discarding = false;
                return Ok(BoundedLine::TooLong);
            }
            line_buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(consume_len);
            if line_buf.last() == Some(&b'\r') {
                line_buf.pop();
            }
            return Ok(BoundedLine::Line(std::mem::take(line_buf)));
        }

        let len = available.len();
        if *discarding {
            reader.consume(len);
            continue;
        }
        if line_buf.len().saturating_add(len) > max_bytes {
            *line_buf = Vec::new();
            *discarding = true;
            reader.consume(len);
            continue;
        }
        line_buf.extend_from_slice(available);
        reader.consume(len);
    }
}

fn is_disconnect_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
    )
}

/// Writes an NDJSON frame, returning `Ok(false)` on normal client disconnect IO errors
/// (`BrokenPipe`, `UnexpectedEof`, `ConnectionReset`).
async fn write_ndjson_frame_or_disconnect<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Value,
) -> Result<bool, AgyLazyError> {
    let mut serialized = serde_json::to_string(frame).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("failed serializing JSON-RPC frame: {err}"),
        )
    })?;
    serialized.push('\n');
    if let Err(err) = writer.write_all(serialized.as_bytes()).await {
        if is_disconnect_io_error(&err) {
            return Ok(false);
        }
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("failed writing stdout JSON-RPC frame: {err}"),
        ));
    }
    if let Err(err) = writer.flush().await {
        if is_disconnect_io_error(&err) {
            return Ok(false);
        }
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("failed flushing stdout JSON-RPC frame: {err}"),
        ));
    }
    Ok(true)
}

async fn handle_message(app: &AppRuntime, msg: Value) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "invalid JSON-RPC request: frame must be a JSON object",
        ));
    };

    let id = obj.get("id").cloned();
    let method = match obj.get("method") {
        Some(Value::String(m)) => m.as_str(),
        Some(_) => {
            return Some(jsonrpc_error(
                id.unwrap_or(Value::Null),
                -32600,
                "invalid JSON-RPC request: method must be a string",
            ));
        }
        None => {
            return Some(jsonrpc_error(
                id.unwrap_or(Value::Null),
                -32600,
                "invalid JSON-RPC request: missing method",
            ));
        }
    };

    // Notifications (objects with `method` and no `id`) expect no reply frame.
    let req_id = match id {
        Some(i) => i,
        None => {
            tracing::debug!(method = %method, "received MCP notification");
            return None;
        }
    };

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            if let Some(dir) = extract_initialize_workspace_dir(&params) {
                app.set_client_workspace_cwd(dir);
            }
            Some(jsonrpc_ok(
                req_id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {
                            "listChanged": true
                        }
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                }),
            ))
        }
        "ping" => Some(jsonrpc_ok(req_id, json!({}))),
        "tools/list" => {
            let tools = app.router.list_tools();
            let result = canonicalize_json(&json!({ "tools": tools }));
            Some(canonicalize_json(&jsonrpc_ok(req_id, result)))
        }
        "tools/call" => {
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(
                    req_id,
                    -32602,
                    "tools/call requires string params.name",
                ));
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let tool_result = match app.router.dispatch_json(tool_name, arguments).await {
                Ok(payload) => {
                    let is_error = payload
                        .get("ok")
                        .and_then(Value::as_bool)
                        .is_some_and(|ok| !ok);
                    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
                    json!({
                        "content": [
                            { "type": "text", "text": text }
                        ],
                        "structuredContent": payload,
                        "isError": is_error
                    })
                }
                Err(err) => {
                    let env = err.into_envelope();
                    let payload = serde_json::to_value(&env).unwrap_or_else(|_| json!({}));
                    let text = serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_string());
                    json!({
                        "content": [
                            { "type": "text", "text": text }
                        ],
                        "structuredContent": payload,
                        "isError": true
                    })
                }
            };
            Some(jsonrpc_ok(req_id, tool_result))
        }
        _ => Some(jsonrpc_error(
            req_id,
            -32601,
            format!("method not found: {method}"),
        )),
    }
}

fn decode_file_uri_to_dir(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let slash = rest.find('/')?;
    let authority = &rest[..slash];
    let encoded_path = &rest[slash..];

    // Reject non-local authorities (e.g. `file://evil-host/rel`, `file://attacker/share`).
    if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
        return None;
    }
    if encoded_path.contains(['?', '#']) {
        return None;
    }

    let mut bytes = Vec::with_capacity(encoded_path.len());
    let raw_bytes = encoded_path.as_bytes();
    let mut i = 0;
    while i < raw_bytes.len() {
        if raw_bytes[i] == b'%' {
            if i + 2 >= raw_bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&raw_bytes[i + 1..i + 3]).ok()?;
            let val = u8::from_str_radix(hex, 16).ok()?;
            if val < 0x20 || val == 0x7f {
                return None;
            }
            bytes.push(val);
            i += 3;
            continue;
        }
        if raw_bytes[i] < 0x20 || raw_bytes[i] == 0x7f {
            return None;
        }
        bytes.push(raw_bytes[i]);
        i += 1;
    }
    let decoded = String::from_utf8(bytes).ok()?;

    // Reject UNC / network-share / double-slash prefixes BEFORE touching the filesystem
    // so crafted URIs can never trigger outbound SMB/NTLM probes on Windows.
    if decoded.starts_with("//")
        || decoded.starts_with("/\\")
        || decoded.starts_with("\\\\")
        || decoded.starts_with("\\/")
    {
        return None;
    }

    #[cfg(windows)]
    let candidate = {
        let b = decoded.as_bytes();
        if b.len() < 3
            || b[0] != b'/'
            || !b[1].is_ascii_alphabetic()
            || b[2] != b':'
            || (b.len() > 3 && b[3] != b'/')
        {
            return None;
        }
        let path_str = decoded[1..].replace('/', "\\");
        let pb = PathBuf::from(path_str);
        if !pb.is_absolute() {
            return None;
        }
        let mut comps = pb.components();
        match comps.next() {
            Some(std::path::Component::Prefix(p))
                if matches!(p.kind(), std::path::Prefix::Disk(_)) => {}
            _ => return None,
        }
        if comps.any(|c| matches!(c, std::path::Component::ParentDir)) {
            return None;
        }
        pb
    };
    #[cfg(not(windows))]
    let candidate = {
        if !decoded.starts_with('/') || decoded.contains('\\') {
            return None;
        }
        let pb = PathBuf::from(&decoded);
        if !pb.is_absolute()
            || pb
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        pb
    };

    candidate.is_dir().then_some(candidate)
}

fn extract_initialize_workspace_dir(params: &Value) -> Option<PathBuf> {
    if let Some(root_uri) = params.get("rootUri").and_then(Value::as_str) {
        if let Some(dir) = decode_file_uri_to_dir(root_uri) {
            return Some(dir);
        }
    }
    if let Some(folders) = params.get("workspaceFolders").and_then(Value::as_array) {
        for folder in folders {
            if let Some(uri) = folder.get("uri").and_then(Value::as_str) {
                if let Some(dir) = decode_file_uri_to_dir(uri) {
                    return Some(dir);
                }
            }
        }
    }
    None
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::DEFAULT_CACHE_REL;
    use agy_lazy_contracts::{McpServerConfig, McpToolDescriptor, McpTransportKind};
    use agy_lazy_discovery::{current_unix_ms, SchemaCache};
    use std::collections::BTreeMap;
    use std::fs;
    use tokio::io::AsyncReadExt;

    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    #[test]
    fn app_runtime_is_send_sync_static() {
        assert_send_sync_static::<AppRuntime>();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn initialize_advertises_list_changed_and_tools_list_is_canonical() {
        let tmp = tempfile::tempdir().unwrap();
        let app = AppRuntime::load(tmp.path().to_path_buf(), None).unwrap();

        let init_resp = handle_message(
            &app,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        )
        .await
        .expect("init response");
        assert_eq!(
            init_resp["result"]["capabilities"]["tools"]["listChanged"],
            json!(true)
        );

        let list_resp = handle_message(
            &app,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        )
        .await
        .expect("tools/list response");
        let serialized = serde_json::to_string(&list_resp).unwrap();
        let canonical = serde_json::to_string(&canonicalize_json(&list_resp)).unwrap();
        assert_eq!(serialized, canonical);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn serve_loop_multiplexes_list_changed_notifications_as_ndjson() {
        let tmp = tempfile::tempdir().unwrap();
        let app = Arc::new(AppRuntime::load(tmp.path().to_path_buf(), None).unwrap());

        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/tools/list_changed"
        }))
        .unwrap();
        drop(tx);

        let (mut client_write, server_read) = tokio::io::duplex(4096);
        let (server_write, mut client_read) = tokio::io::duplex(4096);

        let server_task =
            tokio::spawn(
                async move { serve_loop_with_io(app, server_read, server_write, rx).await },
            );

        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
            .await
            .unwrap();
        client_write.shutdown().await.unwrap();

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        server_task.await.unwrap().unwrap();

        let frames: Vec<Value> = output
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid NDJSON frame"))
            .collect();
        assert_eq!(frames.len(), 2);
        assert!(frames
            .iter()
            .any(|f| f.get("method").and_then(Value::as_str)
                == Some("notifications/tools/list_changed")));
        assert!(frames.iter().any(|f| f.get("id") == Some(&json!(1))));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn non_object_and_empty_object_frames_return_invalid_request_error() {
        let tmp = tempfile::tempdir().unwrap();
        let app = Arc::new(AppRuntime::load(tmp.path().to_path_buf(), None).unwrap());
        let (_tx, rx) = mpsc::unbounded_channel();

        let (mut client_write, server_read) = tokio::io::duplex(4096);
        let (server_write, mut client_read) = tokio::io::duplex(4096);

        let server_task =
            tokio::spawn(
                async move { serve_loop_with_io(app, server_read, server_write, rx).await },
            );

        client_write
            .write_all(
                b"[1,2,3]\n42\n{}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n",
            )
            .await
            .unwrap();
        client_write.shutdown().await.unwrap();

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        server_task.await.unwrap().unwrap();

        let frames: Vec<Value> = output
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid NDJSON"))
            .collect();
        assert_eq!(frames.len(), 4);
        assert_eq!(
            frames
                .iter()
                .filter(|f| f["error"]["code"] == json!(-32600))
                .count(),
            3
        );
        assert!(frames
            .iter()
            .any(|f| f["id"] == json!(9) && f["result"] == json!({})));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oversized_request_line_returns_32600_and_recovers_on_next_line() {
        let tmp = tempfile::tempdir().unwrap();
        let app = Arc::new(AppRuntime::load(tmp.path().to_path_buf(), None).unwrap());
        let (_tx, rx) = mpsc::unbounded_channel();

        let (mut client_write, server_read) = tokio::io::duplex(4096);
        let (server_write, mut client_read) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            serve_loop_with_io_bounded(app, server_read, server_write, rx, 64).await
        });

        let oversized = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
            "x".repeat(128)
        );
        client_write.write_all(oversized.as_bytes()).await.unwrap();
        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n")
            .await
            .unwrap();
        client_write.shutdown().await.unwrap();

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        server_task.await.unwrap().unwrap();

        let frames: Vec<Value> = output
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid NDJSON"))
            .collect();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0]["error"]["code"], json!(-32600));
        assert!(frames[0]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("maximum size"));
        assert_eq!(frames[1]["id"], json!(2));
        assert_eq!(frames[1]["result"], json!({}));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn closed_writer_on_eof_returns_ok_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let app = Arc::new(AppRuntime::load(tmp.path().to_path_buf(), None).unwrap());
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/tools/list_changed"
        }))
        .unwrap();
        drop(tx);

        let (mut client_write, server_read) = tokio::io::duplex(4096);
        let (server_write, client_read) = tokio::io::duplex(4096);
        drop(client_read);
        client_write.shutdown().await.unwrap();

        let result = serve_loop_with_io(app, server_read, server_write, rx).await;
        assert!(
            result.is_ok(),
            "expected clean EOF on closed writer: {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_ping_completes_while_slow_tools_call_is_in_flight() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
        let release_slow = Arc::new(tokio::sync::Notify::new());
        let release_slow_srv = Arc::clone(&release_slow);

        let mock_http = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            release_slow_srv.notified().await;
            drop(socket);
        });

        let tmp = tempfile::tempdir().unwrap();
        let agents_dir = tmp.path().join(".agents");
        let cache_dir = tmp.path().join(DEFAULT_CACHE_REL);
        fs::create_dir_all(&agents_dir).unwrap();
        fs::write(
            agents_dir.join("mcp_config.json"),
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "slow-http": {
                        "serverUrl": format!("http://{addr}/mcp")
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let srv = McpServerConfig {
            name: "slow-http".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{addr}/mcp"),
                headers: BTreeMap::new(),
            },
            source: "workspace".to_string(),
        };
        let tool = McpToolDescriptor {
            id: "mcp:slow-http:slow_op".to_string(),
            server_name: "slow-http".to_string(),
            name: "slow_op".to_string(),
            source: "workspace".to_string(),
            summary: "Slow HTTP op".to_string(),
            description: "Slow HTTP op".to_string(),
            input_schema: json!({"type": "object"}),
            tags: vec![],
            estimated_tokens: 15,
            ttl_ms: None,
            cache_scope: None,
        };
        SchemaCache::new(cache_dir, 3600)
            .store_scoped(&srv, "workspace", &[tool], current_unix_ms(), None)
            .unwrap();

        let app = Arc::new(AppRuntime::load(tmp.path().to_path_buf(), None).unwrap());
        let (_tx, rx) = mpsc::unbounded_channel();
        let (mut client_write, server_read) = tokio::io::duplex(8192);
        let (server_write, client_read) = tokio::io::duplex(8192);
        let mut client_lines = BufReader::new(client_read).lines();

        let server_task =
            tokio::spawn(
                async move { serve_loop_with_io(app, server_read, server_write, rx).await },
            );

        // 1. Start slow tools/call (id=1) and wait until mock TCP listener accepts it.
        client_write
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"lazy_call\",\"arguments\":{\"id\":\"mcp:slow-http:slow_op\",\"arguments\":{}}}}\n",
            )
            .await
            .unwrap();
        accepted_rx.await.unwrap();

        // 2. Send ping (id=2) while id=1 is blocked on slow HTTP and assert id=2 returns first!
        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n")
            .await
            .unwrap();

        let first_line = tokio::time::timeout(Duration::from_secs(2), client_lines.next_line())
            .await
            .expect("ping must not be head-of-line blocked")
            .unwrap()
            .expect("ping frame");
        let first_json: Value = serde_json::from_str(&first_line).unwrap();
        assert_eq!(first_json["id"], json!(2));
        assert_eq!(first_json["result"], json!({}));

        // 3. Release slow request and verify id=1 completes cleanly.
        release_slow.notify_one();
        client_write.shutdown().await.unwrap();

        let second_line = tokio::time::timeout(Duration::from_secs(2), client_lines.next_line())
            .await
            .expect("slow request completes after release")
            .unwrap()
            .expect("slow frame");
        let second_json: Value = serde_json::from_str(&second_line).unwrap();
        assert_eq!(second_json["id"], json!(1));

        mock_http.await.unwrap();
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn decode_file_uri_rejects_unc_foreign_authority_traversal_and_control_chars() {
        for bad in [
            "file:////attacker.example/share",
            "file://localhost//attacker.example/share",
            "file://%2F%2Fattacker.example/share",
            "file:///%2Fattacker.example/share",
            "file://localhost/%2Fattacker.example/share",
            "file://evil-host/rel",
            "file://attacker.example/share",
            "file:///C:/Windows/../Users",
            "file:///C:/Users/test%00",
            "file:///C:/Users/test\n",
            "file:///C:/Users?foo=bar",
            "file:///C:/Users#frag",
            "https://example.com/dir",
            "file:///relative",
        ] {
            assert!(
                decode_file_uri_to_dir(bad).is_none(),
                "expected malicious/invalid URI to be rejected: {bad}"
            );
        }

        let tmp = tempfile::tempdir().unwrap();
        let spaced = tmp.path().join("my workspace");
        std::fs::create_dir_all(&spaced).unwrap();
        let norm = spaced
            .to_string_lossy()
            .replace('\\', "/")
            .replace(' ', "%20");
        let uri = if norm.starts_with('/') {
            format!("file://{norm}")
        } else {
            format!("file:///{norm}")
        };
        let got = decode_file_uri_to_dir(&uri).expect("valid local dir URI must decode");
        assert_eq!(
            std::fs::canonicalize(got).unwrap(),
            std::fs::canonicalize(&spaced).unwrap()
        );
    }
}
