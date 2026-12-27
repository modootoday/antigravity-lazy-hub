use crate::runtime::AppRuntime;
use agy_lazy_contracts::{AgyLazyError, ErrorCode, McpTransportPort};
use agy_lazy_router::{canonicalize_json, ListChangedCallback};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const SERVER_NAME: &str = "agy-lazy";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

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

    let app =
        AppRuntime::load_with_list_changed(workspace, explicit_config, Some(list_changed_cb))?;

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
    let result = serve_loop_with_io(&app, stdin, stdout, notify_rx).await;

    if let Some(handle) = reaper_handle {
        handle.abort();
        let _ = handle.await;
    }

    app.shutdown_transport().await;
    result
}

async fn serve_loop_with_io<R, W>(
    app: &AppRuntime,
    reader: R,
    mut writer: W,
    mut notify_rx: mpsc::UnboundedReceiver<Value>,
) -> Result<(), AgyLazyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = BufReader::new(reader).lines();
    let mut notify_open = true;

    loop {
        tokio::select! {
            line_res = lines.next_line() => {
                let maybe_line = line_res.map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::RouterTransportError,
                        format!("failed reading stdin JSON-RPC frame: {err}"),
                    )
                })?;
                let Some(line) = maybe_line else {
                    break;
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                let response = match serde_json::from_str::<Value>(trimmed) {
                    Ok(msg) => handle_message(app, msg).await,
                    Err(err) => Some(jsonrpc_error(
                        Value::Null,
                        -32700,
                        format!("parse error: {err}"),
                    )),
                };

                if let Some(frame) = response {
                    write_ndjson_frame(&mut writer, &frame).await?;
                }
            }
            maybe_notif = notify_rx.recv(), if notify_open => {
                match maybe_notif {
                    Some(notif) => {
                        write_ndjson_frame(&mut writer, &notif).await?;
                    }
                    None => {
                        notify_open = false;
                    }
                }
            }
        }
    }

    while let Ok(notif) = notify_rx.try_recv() {
        write_ndjson_frame(&mut writer, &notif).await?;
    }

    Ok(())
}

async fn write_ndjson_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Value,
) -> Result<(), AgyLazyError> {
    let mut serialized = serde_json::to_string(frame).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("failed serializing JSON-RPC frame: {err}"),
        )
    })?;
    serialized.push('\n');
    writer
        .write_all(serialized.as_bytes())
        .await
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("failed writing stdout JSON-RPC frame: {err}"),
            )
        })?;
    writer.flush().await.map_err(|err| {
        AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("failed flushing stdout JSON-RPC frame: {err}"),
        )
    })
}

async fn handle_message(app: &AppRuntime, msg: Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = match msg.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return id.map(|req_id| {
                jsonrpc_error(req_id, -32600, "invalid JSON-RPC request: missing method")
            });
        }
    };

    // Notifications omit `id` and expect no reply frame.
    let req_id = match id {
        Some(i) => i,
        None => {
            tracing::debug!(method = %method, "received MCP notification");
            return None;
        }
    };

    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => Some(jsonrpc_ok(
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
        )),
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
    use tokio::io::AsyncReadExt;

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
        let app = AppRuntime::load(tmp.path().to_path_buf(), None).unwrap();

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
                async move { serve_loop_with_io(&app, server_read, server_write, rx).await },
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
}
