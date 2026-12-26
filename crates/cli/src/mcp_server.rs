use crate::runtime::AppRuntime;
use agy_lazy_contracts::{AgyLazyError, ErrorCode, McpTransportPort};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const SERVER_NAME: &str = "agy-lazy";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Serves the unified 3-meta-tool MCP JSON-RPC 2.0 protocol over `stdin`/`stdout`.
///
/// Never emits non-protocol text to `stdout`; all diagnostics go strictly to `stderr`.
pub async fn serve_stdio(app: AppRuntime) -> Result<(), AgyLazyError> {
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

    let result = serve_loop(&app).await;

    if let Some(handle) = reaper_handle {
        handle.abort();
        let _ = handle.await;
    }

    app.shutdown_transport().await;
    result
}

async fn serve_loop(app: &AppRuntime) -> Result<(), AgyLazyError> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await.map_err(|err| {
        AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("failed reading stdin JSON-RPC frame: {err}"),
        )
    })? {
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
            let mut serialized = serde_json::to_string(&frame).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::SchemaInvalid,
                    format!("failed serializing JSON-RPC frame: {err}"),
                )
            })?;
            serialized.push('\n');
            stdout
                .write_all(serialized.as_bytes())
                .await
                .map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::RouterTransportError,
                        format!("failed writing stdout JSON-RPC frame: {err}"),
                    )
                })?;
            stdout.flush().await.map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!("failed flushing stdout JSON-RPC frame: {err}"),
                )
            })?;
        }
    }

    Ok(())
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
                    "tools": {}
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
            Some(jsonrpc_ok(req_id, json!({ "tools": tools })))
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
