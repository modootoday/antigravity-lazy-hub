use crate::runtime::{
    default_global_config_dir, default_workspace_config_path, AppRuntime, DEFAULT_CACHE_REL,
    DEFAULT_CONFIG_ROOT_REL, DEFAULT_GLOBAL_CONFIG_CANDIDATES,
};
use agy_lazy_contracts::{AgyLazyError, ErrorCode, McpServerConfig, McpTransportPort, PinTier};
use agy_lazy_router::{canonicalize_json, LazyMcpTransport, ListChangedCallback};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};

const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const SERVER_NAME: &str = "agy-lazy";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_JSONRPC_LINE_BYTES: usize = 16 * 1024 * 1024;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const RELOAD_POLL_INTERVAL: Duration = Duration::from_secs(2);

type FileStatStamp = (PathBuf, Option<(u64, Option<SystemTime>)>);
type InFlightMap = HashMap<String, (u64, Arc<AtomicBool>, AbortHandle)>;

struct InFlightGuard {
    in_flight: Arc<std::sync::Mutex<InFlightMap>>,
    key: String,
    seq: u64,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&self.key).is_some_and(|(s, _, _)| *s == self.seq) {
            map.remove(&self.key);
        }
    }
}
type AppSlot = Arc<std::sync::RwLock<Arc<AppRuntime>>>;
type TransportSlot = Arc<std::sync::RwLock<Arc<LazyMcpTransport>>>;
type CwdSlot = Arc<std::sync::RwLock<Option<PathBuf>>>;
type ToolsHashSlot = Arc<std::sync::Mutex<[u8; 32]>>;

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

fn negotiate_protocol_version(params: &Value) -> &'static str {
    let requested = params.get("protocolVersion").and_then(Value::as_str);
    requested
        .and_then(|req| {
            SUPPORTED_MCP_PROTOCOL_VERSIONS
                .iter()
                .copied()
                .find(|&supported| supported == req)
        })
        .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION)
}

fn canonical_id_key(id: &Value) -> String {
    serde_json::to_string(&canonicalize_json(id)).unwrap_or_else(|_| id.to_string())
}

pub(crate) fn compute_tools_list_hash(app: &AppRuntime) -> [u8; 32] {
    let tools = app.router.list_tools();
    let canonical = canonicalize_json(&json!({ "tools": tools }));
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hasher.finalize().into()
}

pub(crate) fn emit_list_changed_if_changed(
    app: &AppRuntime,
    last_tools_hash: &ToolsHashSlot,
    notify_tx: &mpsc::UnboundedSender<Value>,
) -> bool {
    let next_hash = compute_tools_list_hash(app);
    let mut guard = last_tools_hash.lock().unwrap_or_else(|e| e.into_inner());
    if *guard == next_hash {
        return false;
    }
    *guard = next_hash;
    drop(guard);
    let _ = notify_tx.send(json!({
        "jsonrpc": "2.0",
        "method": "notifications/tools/list_changed"
    }));
    true
}

fn stat_stamp(path: &Path) -> FileStatStamp {
    let meta = std::fs::metadata(path)
        .ok()
        .map(|m| (m.len(), m.modified().ok()));
    (path.to_path_buf(), meta)
}

fn collect_reload_extra_paths(app: &AppRuntime) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(ref script) = app.config.lua_policy.script_path {
        let trimmed = script.trim();
        if !trimmed.is_empty() {
            paths.push(PathBuf::from(trimmed));
        }
    }
    if let Some(emb) = app
        .config
        .retrieval
        .as_ref()
        .and_then(|r| r.embeddings_path.as_ref())
    {
        let trimmed = emb.trim();
        if !trimmed.is_empty() {
            paths.push(PathBuf::from(trimmed));
        }
    }
    paths
}

fn collect_reload_fingerprint(
    workspace: &Path,
    explicit_config: Option<&Path>,
    global_root: Option<&Path>,
    extra_paths: &[PathBuf],
    trust_file_override: Option<&Path>,
    adapter_cfg: Option<&agy_lazy_contracts::AdapterConfig>,
) -> Vec<FileStatStamp> {
    let default_adapter_cfg = agy_lazy_contracts::AdapterConfig::default();
    let eff_adapter_cfg = adapter_cfg.unwrap_or(&default_adapter_cfg);
    let mut paths: BTreeSet<PathBuf> = BTreeSet::new();

    if let Some(tf) = trust_file_override {
        paths.insert(tf.to_path_buf());
    } else {
        paths.insert(crate::trust::resolve_trust_file_path(workspace));
    }

    for extra in extra_paths {
        paths.insert(extra.clone());
    }

    if let Some(g_root) = global_root {
        let g_adapter = agy_lazy_adapter::AntigravityAdapter::new_with_scope(
            g_root.to_path_buf(),
            eff_adapter_cfg,
            agy_lazy_contracts::ProjectionScope::Global,
        );
        paths.insert(g_adapter.snapshot_dir().join("inventory.json"));
        paths.insert(g_root.join(DEFAULT_CACHE_REL).join(".index-stamp"));
    }

    let ws_adapter = agy_lazy_adapter::AntigravityAdapter::new_with_scope(
        workspace.join(DEFAULT_CONFIG_ROOT_REL),
        eff_adapter_cfg,
        agy_lazy_contracts::ProjectionScope::Workspace,
    );
    paths.insert(ws_adapter.snapshot_dir().join("inventory.json"));
    paths.insert(workspace.join(DEFAULT_CACHE_REL).join(".index-stamp"));

    if let Some(explicit) = explicit_config {
        paths.insert(explicit.to_path_buf());
    } else {
        if let Some(g_root) = global_root {
            for rel in DEFAULT_GLOBAL_CONFIG_CANDIDATES {
                paths.insert(g_root.join(rel));
            }
        }
        for rel in crate::runtime::DEFAULT_CONFIG_CANDIDATES {
            paths.insert(workspace.join(rel));
        }
        if let Some(ws_cfg) = default_workspace_config_path(workspace) {
            paths.insert(ws_cfg);
        }
    }

    paths.into_iter().map(|p| stat_stamp(&p)).collect()
}

fn diff_removed_or_modified_servers(
    old_servers: &[McpServerConfig],
    new_servers: &[McpServerConfig],
) -> Vec<String> {
    let new_map: BTreeMap<&str, &McpServerConfig> =
        new_servers.iter().map(|s| (s.name.as_str(), s)).collect();
    let mut changed = Vec::new();
    for old_srv in old_servers {
        match new_map.get(old_srv.name.as_str()) {
            Some(new_srv) if *new_srv == old_srv => {}
            _ => changed.push(old_srv.name.clone()),
        }
    }
    changed
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn reload_runtime_once(
    app_slot: &AppSlot,
    transport_slot: &TransportSlot,
    last_tools_hash: &ToolsHashSlot,
    notify_tx: &mpsc::UnboundedSender<Value>,
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    list_changed_cb: Option<ListChangedCallback>,
    global_config_root_override: Option<PathBuf>,
    trust_file_override: Option<PathBuf>,
    client_cwd_slot: Option<&CwdSlot>,
    reaper_tx: Option<&tokio::sync::watch::Sender<(Arc<LazyMcpTransport>, u64)>>,
) -> Result<(bool, Vec<String>), AgyLazyError> {
    let old_app = app_slot.read().unwrap_or_else(|e| e.into_inner()).clone();
    let old_transport = transport_slot
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    let transport_for_build = Arc::clone(&old_transport);
    let ws_clone = workspace.clone();
    let cfg_clone = explicit_config.clone();
    let cb_clone = list_changed_cb.clone();
    let global_clone = global_config_root_override.clone();
    let trust_clone = trust_file_override.clone();
    let mut new_app = tokio::task::spawn_blocking(move || {
        AppRuntime::load_with_shared_transport(
            ws_clone,
            cfg_clone,
            cb_clone,
            global_clone,
            trust_clone,
            Some(transport_for_build),
        )
    })
    .await
    .map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("in-process reload task failed: {err}"),
        )
    })??;

    let transport_settings_changed = old_app.config.mcp_proxy != new_app.config.mcp_proxy
        || old_app.config.oauth_broker != new_app.config.oauth_broker;
    if transport_settings_changed {
        new_app = tokio::task::spawn_blocking(move || {
            AppRuntime::load_with_shared_transport(
                workspace,
                explicit_config,
                list_changed_cb,
                global_config_root_override,
                trust_file_override,
                None,
            )
        })
        .await
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("in-process transport rebuild task failed: {err}"),
            )
        })??;
    }

    // Re-read client_cwd_slot AFTER spawn_blocking so an `initialize` arriving during reload wins.
    if let Some(slot) = client_cwd_slot {
        if let Some(cwd) = slot.read().unwrap_or_else(|e| e.into_inner()).clone() {
            new_app.set_client_workspace_cwd(cwd);
        }
    }

    let evicted = diff_removed_or_modified_servers(&old_app.servers, &new_app.servers);
    let new_transport = Arc::clone(&new_app.transport);
    let new_idle_timeout_sec = new_app.config.mcp_proxy.idle_timeout_sec;
    let new_arc = Arc::new(new_app);

    // Swap slots BEFORE evicting/shutting down old transports so concurrent readers never observe
    // an old server config routed to an already-evicted transport.
    {
        let mut slot = app_slot.write().unwrap_or_else(|e| e.into_inner());
        *slot = Arc::clone(&new_arc);
    }
    if transport_settings_changed {
        {
            let mut t_slot = transport_slot.write().unwrap_or_else(|e| e.into_inner());
            *t_slot = Arc::clone(&new_transport);
        }
        if let Some(slot) = client_cwd_slot {
            if let Some(cwd) = slot.read().unwrap_or_else(|e| e.into_inner()).clone() {
                new_arc.set_client_workspace_cwd(cwd);
            }
        }
        if let Some(tx) = reaper_tx {
            let _ = tx.send((new_transport, new_idle_timeout_sec));
        }
        old_transport
            .shutdown_graceful(Duration::from_secs(5))
            .await;
    } else {
        for server_name in &evicted {
            old_transport.evict_server(server_name).await;
        }
    }

    let list_changed = emit_list_changed_if_changed(&new_arc, last_tools_hash, notify_tx);
    Ok((list_changed, evicted))
}

/// Serves the unified 3-meta-tool MCP JSON-RPC 2.0 protocol over `stdin`/`stdout`.
///
/// Never emits non-protocol text to `stdout`; all diagnostics go strictly to `stderr`.
pub async fn serve_stdio(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
) -> Result<(), AgyLazyError> {
    let (notify_tx, notify_rx) = mpsc::unbounded_channel::<Value>();
    let app_slot_cell: Arc<OnceLock<AppSlot>> = Arc::new(OnceLock::new());
    let last_hash_cell: Arc<OnceLock<ToolsHashSlot>> = Arc::new(OnceLock::new());
    let cb_app_cell = Arc::clone(&app_slot_cell);
    let cb_hash_cell = Arc::clone(&last_hash_cell);
    let cb_notify_tx = notify_tx.clone();
    let list_changed_cb: ListChangedCallback = Arc::new(move |server_name: &str| {
        tracing::debug!(
            server = %server_name,
            "downstream MCP server emitted notifications/tools/list_changed"
        );
        if let (Some(slot), Some(hash_slot)) = (cb_app_cell.get(), cb_hash_cell.get()) {
            let current = slot.read().unwrap_or_else(|e| e.into_inner()).clone();
            emit_list_changed_if_changed(&current, hash_slot, &cb_notify_tx);
        }
    });

    let initial_app = Arc::new(AppRuntime::load_with_list_changed(
        workspace.clone(),
        explicit_config.clone(),
        Some(Arc::clone(&list_changed_cb)),
    )?);
    let transport_slot: TransportSlot =
        Arc::new(std::sync::RwLock::new(Arc::clone(&initial_app.transport)));
    let last_tools_hash: ToolsHashSlot =
        Arc::new(std::sync::Mutex::new(compute_tools_list_hash(&initial_app)));
    let app_slot: AppSlot = Arc::new(std::sync::RwLock::new(Arc::clone(&initial_app)));
    let client_cwd_slot: CwdSlot = Arc::new(std::sync::RwLock::new(None));

    let _ = app_slot_cell.set(Arc::clone(&app_slot));
    let _ = last_hash_cell.set(Arc::clone(&last_tools_hash));

    let (reaper_tx, mut reaper_rx) = tokio::sync::watch::channel((
        Arc::clone(&initial_app.transport),
        initial_app.config.mcp_proxy.idle_timeout_sec,
    ));
    let reaper_handle = tokio::spawn(async move {
        loop {
            let (transport, idle_timeout_sec) = reaper_rx.borrow().clone();
            if idle_timeout_sec == 0 {
                if reaper_rx.changed().await.is_err() {
                    break;
                }
                continue;
            }
            let interval_sec = (idle_timeout_sec / 2).clamp(1, 30);
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_sec));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let reaped = transport.shutdown_idle().await;
                        if reaped > 0 {
                            tracing::debug!(reaped, "reaped idle downstream MCP sessions");
                        }
                    }
                    res = reaper_rx.changed() => {
                        if res.is_err() {
                            return;
                        }
                        break;
                    }
                }
            }
        }
    });

    let reload_handle = {
        let global_root = default_global_config_dir();
        let init_extra = collect_reload_extra_paths(&initial_app);
        let init_ws = workspace.clone();
        let init_cfg = explicit_config.clone();
        let init_g = global_root.clone();
        let init_adapter_cfg = initial_app.config.adapter.clone();
        let mut last_fp = tokio::task::spawn_blocking(move || {
            collect_reload_fingerprint(
                &init_ws,
                init_cfg.as_deref(),
                init_g.as_deref(),
                &init_extra,
                None,
                Some(&init_adapter_cfg),
            )
        })
        .await
        .unwrap_or_default();
        let poll_slot = Arc::clone(&app_slot);
        let poll_transport_slot = Arc::clone(&transport_slot);
        let poll_hash = Arc::clone(&last_tools_hash);
        let poll_notify = notify_tx.clone();
        let poll_cwd = Arc::clone(&client_cwd_slot);
        let poll_reaper_tx = reaper_tx.clone();
        let poll_ws = workspace.clone();
        let poll_cfg = explicit_config.clone();
        let poll_cb = Arc::clone(&list_changed_cb);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(RELOAD_POLL_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let (extra_paths, fp_adapter_cfg) = {
                    let cur = poll_slot.read().unwrap_or_else(|e| e.into_inner());
                    (collect_reload_extra_paths(&cur), cur.config.adapter.clone())
                };
                let fp_ws = poll_ws.clone();
                let fp_cfg = poll_cfg.clone();
                let fp_g = global_root.clone();
                let Ok(next_fp) = tokio::task::spawn_blocking(move || {
                    collect_reload_fingerprint(
                        &fp_ws,
                        fp_cfg.as_deref(),
                        fp_g.as_deref(),
                        &extra_paths,
                        None,
                        Some(&fp_adapter_cfg),
                    )
                })
                .await
                else {
                    continue;
                };
                if next_fp == last_fp {
                    continue;
                }
                match reload_runtime_once(
                    &poll_slot,
                    &poll_transport_slot,
                    &poll_hash,
                    &poll_notify,
                    poll_ws.clone(),
                    poll_cfg.clone(),
                    Some(Arc::clone(&poll_cb)),
                    None,
                    None,
                    Some(&poll_cwd),
                    Some(&poll_reaper_tx),
                )
                .await
                {
                    Ok((list_changed, evicted)) => {
                        last_fp = next_fp;
                        tracing::debug!(
                            list_changed,
                            evicted = ?evicted,
                            "reloaded agy-lazy runtime in-process"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "in-process reload failed; keeping previous runtime active"
                        );
                    }
                }
            }
        })
    };

    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    let result = serve_loop_with_io(
        Arc::clone(&app_slot),
        stdin,
        stdout,
        notify_rx,
        Some(Arc::clone(&client_cwd_slot)),
    )
    .await;

    reload_handle.abort();
    let _ = reload_handle.await;

    reaper_handle.abort();
    let _ = reaper_handle.await;

    let final_transport = transport_slot
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    final_transport.shutdown_all().await;
    result
}

async fn serve_loop_with_io<R, W>(
    app_slot: AppSlot,
    reader: R,
    writer: W,
    notify_rx: mpsc::UnboundedReceiver<Value>,
    client_cwd_slot: Option<Arc<std::sync::RwLock<Option<PathBuf>>>>,
) -> Result<(), AgyLazyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    serve_loop_with_io_bounded(
        app_slot,
        reader,
        writer,
        notify_rx,
        MAX_JSONRPC_LINE_BYTES,
        client_cwd_slot,
    )
    .await
}

async fn serve_loop_with_io_bounded<R, W>(
    app_slot: AppSlot,
    reader: R,
    mut writer: W,
    mut notify_rx: mpsc::UnboundedReceiver<Value>,
    max_line_bytes: usize,
    client_cwd_slot: Option<Arc<std::sync::RwLock<Option<PathBuf>>>>,
) -> Result<(), AgyLazyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf_reader = BufReader::new(reader);
    let (resp_tx, mut resp_rx) = mpsc::unbounded_channel::<Value>();
    let mut tasks: JoinSet<()> = JoinSet::new();
    let in_flight: Arc<std::sync::Mutex<InFlightMap>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let next_seq = AtomicU64::new(1);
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
                                if let Some(obj) = msg.as_object() {
                                    let is_jsonrpc_2 =
                                        obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
                                    let is_notification = is_jsonrpc_2 && obj.get("id").is_none();
                                    if is_notification {
                                        if let Some(method) = obj.get("method").and_then(Value::as_str) {
                                            match method {
                                                "notifications/cancelled" => {
                                                    if let Some(cancel_id) = obj
                                                        .get("params")
                                                        .and_then(|p| p.get("requestId"))
                                                        .filter(|v| !v.is_null())
                                                    {
                                                        let key = canonical_id_key(cancel_id);
                                                        let entry = in_flight
                                                            .lock()
                                                            .unwrap_or_else(|e| e.into_inner())
                                                            .remove(&key);
                                                        if let Some((_seq, cancelled, handle)) = entry {
                                                            cancelled.store(true, Ordering::Release);
                                                            handle.abort();
                                                            tracing::debug!(request_id = %key, "aborted cancelled JSON-RPC request");
                                                        }
                                                    }
                                                    continue;
                                                }
                                                "notifications/roots/list_changed" => {
                                                    tracing::debug!("received notifications/roots/list_changed");
                                                    continue;
                                                }
                                                _ => {
                                                    tracing::debug!(method = %method, "received MCP notification");
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }

                                let req_id_key = msg
                                    .as_object()
                                    .and_then(|o| o.get("id"))
                                    .filter(|v| !v.is_null())
                                    .map(canonical_id_key);
                                let app_cloned = app_slot
                                    .read()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .clone();
                                let cwd_slot_cloned = client_cwd_slot.clone();
                                let tx = resp_tx.clone();
                                let cancelled_flag = Arc::new(AtomicBool::new(false));
                                let cancelled_for_task = Arc::clone(&cancelled_flag);
                                let seq = next_seq.fetch_add(1, Ordering::Relaxed);
                                let in_flight_for_task = Arc::clone(&in_flight);
                                if let Some(key) = req_id_key {
                                    let is_duplicate = {
                                        let map =
                                            in_flight.lock().unwrap_or_else(|e| e.into_inner());
                                        map.contains_key(&key)
                                    };
                                    if is_duplicate {
                                        let dup_id = msg
                                            .get("id")
                                            .cloned()
                                            .unwrap_or(Value::Null);
                                        let frame = jsonrpc_error(
                                            dup_id,
                                            -32600,
                                            format!(
                                                "invalid JSON-RPC request: duplicate in-flight id {key}"
                                            ),
                                        );
                                        if !write_ndjson_frame_or_disconnect(&mut writer, &frame)
                                            .await?
                                        {
                                            disconnected = true;
                                            break;
                                        }
                                        continue;
                                    }
                                    let key_for_task = key.clone();
                                    let mut map =
                                        in_flight.lock().unwrap_or_else(|e| e.into_inner());
                                    let abort_handle = tasks.spawn(async move {
                                        let _guard = InFlightGuard {
                                            in_flight: in_flight_for_task,
                                            key: key_for_task,
                                            seq,
                                        };
                                        let reply = handle_message_with_cwd_slot(
                                            &app_cloned,
                                            msg,
                                            cwd_slot_cloned.as_deref(),
                                        )
                                        .await;
                                        drop(_guard);
                                        if let Some(frame) = reply {
                                            if !cancelled_for_task.load(Ordering::Acquire) {
                                                let _ = tx.send(frame);
                                            }
                                        }
                                    });
                                    map.insert(key, (seq, cancelled_flag, abort_handle));
                                } else {
                                    tasks.spawn(async move {
                                        let reply = handle_message_with_cwd_slot(
                                            &app_cloned,
                                            msg,
                                            cwd_slot_cloned.as_deref(),
                                        )
                                        .await;
                                        if let Some(frame) = reply {
                                            if !cancelled_for_task.load(Ordering::Acquire) {
                                                let _ = tx.send(frame);
                                            }
                                        }
                                    });
                                }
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

#[cfg(test)]
async fn handle_message(app: &AppRuntime, msg: Value) -> Option<Value> {
    handle_message_with_cwd_slot(app, msg, None).await
}

async fn handle_message_with_cwd_slot(
    app: &AppRuntime,
    msg: Value,
    client_cwd_slot: Option<&std::sync::RwLock<Option<PathBuf>>>,
) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "invalid JSON-RPC request: frame must be a JSON object",
        ));
    };

    let id = obj.get("id").cloned();
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "invalid JSON-RPC request: jsonrpc must be \"2.0\"",
        ));
    }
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
        Some(Value::Null) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "invalid JSON-RPC request: id must not be null",
            ));
        }
        Some(i) => i,
        None => {
            tracing::debug!(method = %method, "received MCP notification");
            return None;
        }
    };

    let parse_object_params = |p: Option<&Value>| -> Result<Value, Value> {
        match p {
            None | Some(Value::Null) => Ok(json!({})),
            Some(v @ Value::Object(_)) => Ok(v.clone()),
            Some(_) => Err(jsonrpc_error(
                req_id.clone(),
                -32602,
                format!("invalid JSON-RPC params for '{method}': expected an object"),
            )),
        }
    };

    match method {
        "initialize" => {
            let params = match parse_object_params(obj.get("params")) {
                Ok(p) => p,
                Err(err) => return Some(err),
            };
            if let Some(dir) = extract_initialize_workspace_dir(&params) {
                if let Some(slot) = client_cwd_slot {
                    *slot.write().unwrap_or_else(|e| e.into_inner()) = Some(dir.clone());
                }
                app.set_client_workspace_cwd(dir);
            }
            let protocol_version = negotiate_protocol_version(&params);
            Some(jsonrpc_ok(
                req_id,
                json!({
                    "protocolVersion": protocol_version,
                    "capabilities": {
                        "logging": {},
                        "resources": {},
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
        "ping" => {
            if let Err(err) = parse_object_params(obj.get("params")) {
                return Some(err);
            }
            Some(jsonrpc_ok(req_id, json!({})))
        }
        "logging/setLevel" => {
            let params = match parse_object_params(obj.get("params")) {
                Ok(p) => p,
                Err(err) => return Some(err),
            };
            if let Some(level) = params.get("level") {
                if !level.is_string() {
                    return Some(jsonrpc_error(
                        req_id,
                        -32602,
                        "logging/setLevel requires string params.level",
                    ));
                }
            }
            Some(jsonrpc_ok(req_id, json!({})))
        }
        "resources/list" => {
            if let Err(err) = parse_object_params(obj.get("params")) {
                return Some(err);
            }
            let excluded_ids: BTreeSet<&str> = app
                .catalog_items
                .iter()
                .filter(|item| item.tier == PinTier::Excluded)
                .map(|item| item.id.as_str())
                .collect();
            let mut sorted_skills: Vec<_> = app.skills.iter().collect();
            sorted_skills.sort_by(|a, b| a.id.cmp(&b.id));
            let mut seen_ids = BTreeSet::new();
            let mut resources = Vec::new();
            for skill in sorted_skills {
                if !seen_ids.insert(skill.id.as_str()) {
                    continue;
                }
                if excluded_ids.contains(skill.id.as_str()) {
                    continue;
                }
                let enc_id = percent_encode_component(&skill.id);
                for rel_path in app.skill_resources.list_skill_resources(&skill.id) {
                    let uri = format!("agy-lazy://skill/{}/{}", enc_id, encode_rel_path(&rel_path));
                    let mime_type = guess_mime(&rel_path);
                    resources.push(json!({
                        "uri": uri,
                        "name": rel_path,
                        "mimeType": mime_type
                    }));
                }
            }
            Some(jsonrpc_ok(req_id, json!({ "resources": resources })))
        }
        "resources/read" => {
            let params = match parse_object_params(obj.get("params")) {
                Ok(p) => p,
                Err(err) => return Some(err),
            };
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(jsonrpc_error(
                    req_id,
                    -32602,
                    "resources/read requires string params.uri",
                ));
            };
            let (skill_id, rel_path) = match parse_skill_resource_uri(uri) {
                Ok(parsed) => parsed,
                Err(msg) => return Some(jsonrpc_error(req_id, -32602, msg)),
            };
            if !app.skills.iter().any(|s| s.id == skill_id) {
                return Some(jsonrpc_error(
                    req_id,
                    -32002,
                    format!("skill resource not found: {uri}"),
                ));
            }
            if app
                .catalog_items
                .iter()
                .any(|item| item.id == skill_id && item.tier == PinTier::Excluded)
            {
                return Some(jsonrpc_error(
                    req_id,
                    -32002,
                    format!("skill resource '{skill_id}' is excluded by policy"),
                ));
            }
            match app
                .skill_resources
                .read_skill_resource(&skill_id, &rel_path)
            {
                Ok(bytes) => {
                    let mime_type = guess_mime(&rel_path);
                    let content_entry = match String::from_utf8(bytes) {
                        Ok(text) => json!({
                            "uri": uri,
                            "mimeType": mime_type,
                            "text": text
                        }),
                        Err(err) => json!({
                            "uri": uri,
                            "mimeType": mime_type,
                            "blob": BASE64_STANDARD.encode(err.into_bytes())
                        }),
                    };
                    Some(jsonrpc_ok(req_id, json!({ "contents": [content_entry] })))
                }
                Err(err) => {
                    let code = match err.code {
                        ErrorCode::RouterNotFound => -32002,
                        ErrorCode::SchemaInvalid => -32602,
                        _ => -32603,
                    };
                    Some(jsonrpc_error(
                        req_id,
                        code,
                        format!("{}: {}", err.code.as_str(), err.message),
                    ))
                }
            }
        }
        "tools/list" => {
            if let Err(err) = parse_object_params(obj.get("params")) {
                return Some(err);
            }
            let tools = app.router.list_tools();
            let result = canonicalize_json(&json!({ "tools": tools }));
            Some(canonicalize_json(&jsonrpc_ok(req_id, result)))
        }
        "tools/call" => {
            let params = match parse_object_params(obj.get("params")) {
                Ok(p) => p,
                Err(err) => return Some(err),
            };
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
                Ok(payload) => build_tool_call_result(tool_name, payload),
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

fn build_tool_call_result(tool_name: &str, mut payload: Value) -> Value {
    let is_error = payload
        .get("ok")
        .and_then(Value::as_bool)
        .is_some_and(|ok| !ok);
    let mut lifted_blocks: Vec<Value> = Vec::new();
    let mut lifted_meta: Option<Value> = None;

    if tool_name == "lazy_call" {
        if let Some(inner_obj) = payload.get_mut("content").and_then(Value::as_object_mut) {
            let has_non_text = inner_obj
                .get("content")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().any(|b| {
                        b.get("type").and_then(Value::as_str).is_some_and(|t| {
                            matches!(t, "image" | "audio" | "resource" | "resource_link")
                        })
                    })
                });
            let has_meta = inner_obj.get("_meta").is_some_and(|m| m.is_object());
            if has_non_text || has_meta {
                if has_meta {
                    lifted_meta = inner_obj.remove("_meta").filter(|m| m.is_object());
                }
                if let Some(blocks) = inner_obj.get_mut("content").and_then(Value::as_array_mut) {
                    for block in blocks.iter_mut() {
                        let lifted_type = block
                            .get("type")
                            .and_then(Value::as_str)
                            .filter(|t| {
                                matches!(*t, "image" | "audio" | "resource" | "resource_link")
                            })
                            .map(str::to_string);
                        if let Some(t) = lifted_type {
                            let orig =
                                std::mem::replace(block, json!({ "type": t, "_lifted": true }));
                            lifted_blocks.push(orig);
                        }
                    }
                }
            }
        }
    }

    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    let mut outer_content = Vec::with_capacity(1 + lifted_blocks.len());
    outer_content.push(json!({ "type": "text", "text": text }));
    outer_content.extend(lifted_blocks);

    let mut out = json!({
        "content": outer_content,
        "structuredContent": payload,
        "isError": is_error
    });
    if let Some(meta) = lifted_meta {
        if let Some(map) = out.as_object_mut() {
            map.insert("_meta".to_string(), meta);
        }
    }
    out
}

fn percent_encode_component(raw: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(*byte as char);
        } else {
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

fn encode_rel_path(rel_path: &str) -> String {
    rel_path
        .split('/')
        .map(percent_encode_component)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_decode_strict(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding in URI".to_string());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "invalid percent-encoding hex in URI".to_string())?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| "invalid percent-encoding hex in URI".to_string())?;
            if val < 0x20 || val == 0x7f {
                return Err("control character not allowed in URI".to_string());
            }
            out.push(val);
            i += 3;
        } else {
            if bytes[i] < 0x20 || bytes[i] == 0x7f {
                return Err("control character not allowed in URI".to_string());
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid UTF-8 in URI".to_string())
}

fn parse_skill_resource_uri(uri: &str) -> Result<(String, String), String> {
    let rest = uri.strip_prefix("agy-lazy://skill/").ok_or_else(|| {
        "invalid skill resource URI: must start with agy-lazy://skill/".to_string()
    })?;
    if rest.contains(['?', '#']) {
        return Err("invalid skill resource URI: query and fragment are not allowed".to_string());
    }
    let Some((enc_id, enc_rel)) = rest.split_once('/') else {
        return Err("invalid skill resource URI: missing resource relative path".to_string());
    };
    if enc_id.is_empty() || enc_rel.is_empty() {
        return Err("invalid skill resource URI: empty skill id or relative path".to_string());
    }
    let skill_id = percent_decode_strict(enc_id)?;
    if skill_id.trim().is_empty() {
        return Err("invalid skill resource URI: empty skill id".to_string());
    }

    let mut decoded_segments = Vec::new();
    for seg in enc_rel.split('/') {
        let decoded = percent_decode_strict(seg)?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains(':')
        {
            return Err(
                "invalid skill resource URI: path traversal or invalid segment".to_string(),
            );
        }
        decoded_segments.push(decoded);
    }
    if decoded_segments
        .last()
        .is_some_and(|s| crate::runtime::is_skill_md_name(s))
    {
        return Err(
            "invalid skill resource URI: SKILL.md cannot be read via resources/read".to_string(),
        );
    }

    Ok((skill_id, decoded_segments.join("/")))
}

fn guess_mime(rel_path: &str) -> &'static str {
    let ext = rel_path
        .rsplit('.')
        .next()
        .filter(|_| rel_path.contains('.'))
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("md" | "markdown") => "text/markdown",
        Some("txt" | "log" | "rs" | "py" | "sh" | "ps1" | "lua") => "text/plain",
        Some("json") => "application/json",
        Some("toml") => "application/toml",
        Some("yaml" | "yml") => "application/yaml",
        Some("html" | "htm") => "text/html",
        Some("css") => "text/css",
        Some("js" | "mjs") => "text/javascript",
        Some("ts") => "text/typescript",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("wav") => "audio/wav",
        Some("mp3") => "audio/mpeg",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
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
        let app_slot: AppSlot = Arc::new(std::sync::RwLock::new(Arc::new(
            AppRuntime::load(tmp.path().to_path_buf(), None).unwrap(),
        )));

        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/tools/list_changed"
        }))
        .unwrap();
        drop(tx);

        let (mut client_write, server_read) = tokio::io::duplex(4096);
        let (server_write, mut client_read) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            serve_loop_with_io(app_slot, server_read, server_write, rx, None).await
        });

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
        let app_slot: AppSlot = Arc::new(std::sync::RwLock::new(Arc::new(
            AppRuntime::load(tmp.path().to_path_buf(), None).unwrap(),
        )));
        let (_tx, rx) = mpsc::unbounded_channel();

        let (mut client_write, server_read) = tokio::io::duplex(4096);
        let (server_write, mut client_read) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            serve_loop_with_io(app_slot, server_read, server_write, rx, None).await
        });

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
        let app_slot: AppSlot = Arc::new(std::sync::RwLock::new(Arc::new(
            AppRuntime::load(tmp.path().to_path_buf(), None).unwrap(),
        )));
        let (_tx, rx) = mpsc::unbounded_channel();

        let (mut client_write, server_read) = tokio::io::duplex(4096);
        let (server_write, mut client_read) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            serve_loop_with_io_bounded(app_slot, server_read, server_write, rx, 64, None).await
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
        let app_slot: AppSlot = Arc::new(std::sync::RwLock::new(Arc::new(
            AppRuntime::load(tmp.path().to_path_buf(), None).unwrap(),
        )));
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

        let result = serve_loop_with_io(app_slot, server_read, server_write, rx, None).await;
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

        let cfg_path = tmp.path().join("explicit-config.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_global = false\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trusted.json");
        crate::trust::trust_workspace(tmp.path(), &trust_file).unwrap();
        let app_slot: AppSlot = Arc::new(std::sync::RwLock::new(Arc::new(
            AppRuntime::load_with_trust_file(
                tmp.path().to_path_buf(),
                Some(cfg_path),
                None,
                None,
                Some(trust_file),
            )
            .unwrap(),
        )));
        let (_tx, rx) = mpsc::unbounded_channel();
        let (mut client_write, server_read) = tokio::io::duplex(8192);
        let (server_write, client_read) = tokio::io::duplex(8192);
        let mut client_lines = BufReader::new(client_read).lines();

        let server_task = tokio::spawn(async move {
            serve_loop_with_io(app_slot, server_read, server_write, rx, None).await
        });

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

    #[tokio::test(flavor = "multi_thread")]
    async fn resources_list_and_read_exclude_and_deny_excluded_skills() {
        let tmp = tempfile::tempdir().unwrap();
        let skills_root = tmp.path().join(".agents").join("skills");
        let allowed_dir = skills_root.join("allowed-skill");
        let excluded_dir = skills_root.join("blocked-skill");
        fs::create_dir_all(allowed_dir.join("references")).unwrap();
        fs::create_dir_all(excluded_dir.join("references")).unwrap();
        fs::write(
            allowed_dir.join("SKILL.md"),
            "---\nname: allowed-skill\ndescription: Allowed.\n---\n# Allowed\n",
        )
        .unwrap();
        fs::write(
            allowed_dir.join("references").join("guide.md"),
            b"allowed guide",
        )
        .unwrap();
        fs::write(
            excluded_dir.join("SKILL.md"),
            "---\nname: blocked-skill\ndescription: Blocked.\n---\n# Blocked\n",
        )
        .unwrap();
        fs::write(
            excluded_dir.join("references").join("secret.md"),
            b"blocked secret",
        )
        .unwrap();

        let cfg_dir = tmp.path().join(".agy-lazy");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("config.toml"),
            "schema_version = 1\n[discovery]\ninclude_global = false\n[pinning]\ndefault_tier = \"lazy\"\npinned = []\nexcluded = [\"skill:blocked-skill\"]\nmax_pinned_tokens = 2000\nmax_meta_tool_tokens = 400\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(tmp.path(), &trust_file).unwrap();

        let app = Arc::new(
            AppRuntime::load_with_trust_file(
                tmp.path().to_path_buf(),
                None,
                None,
                None,
                Some(trust_file),
            )
            .unwrap(),
        );
        let list_resp = handle_message(
            &app,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": {} }),
        )
        .await
        .unwrap();
        let resources = list_resp["result"]["resources"].as_array().unwrap();
        assert!(resources
            .iter()
            .any(|r| r["uri"] == "agy-lazy://skill/skill%3Aallowed-skill/references/guide.md"));
        assert!(!resources
            .iter()
            .any(|r| r["uri"].as_str().unwrap_or("").contains("blocked-skill")));

        let read_blocked = handle_message(
            &app,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": { "uri": "agy-lazy://skill/skill%3Ablocked-skill/references/secret.md" }
            }),
        )
        .await
        .unwrap();
        assert_eq!(read_blocked["error"]["code"], json!(-32002));
        assert!(read_blocked["error"]["message"]
            .as_str()
            .unwrap()
            .contains("excluded"));
    }

    #[test]
    fn parse_skill_resource_uri_rejects_encoded_slash_and_backslash() {
        for bad in [
            "agy-lazy://skill/skill%3Ademo/..%2Fsecret.md",
            "agy-lazy://skill/skill%3Ademo/sub%2F..%2Fsecret.md",
            "agy-lazy://skill/skill%3Ademo/sub%5Csecret.md",
        ] {
            assert!(
                parse_skill_resource_uri(bad).is_err(),
                "expected URI with encoded separator to be rejected: {bad}"
            );
        }
        let ok = parse_skill_resource_uri("agy-lazy://skill/skill%3Ademo/references/guide.md")
            .expect("valid URI");
        assert_eq!(
            ok,
            ("skill:demo".to_string(), "references/guide.md".to_string())
        );
    }

    #[test]
    fn build_tool_call_result_ignores_non_object_meta() {
        for non_obj in [
            json!("bad"),
            json!(123),
            json!(["a"]),
            json!(true),
            json!(null),
        ] {
            let payload = json!({
                "ok": true,
                "id": "mcp:srv:op",
                "content": {
                    "content": [{ "type": "text", "text": "hi" }],
                    "_meta": non_obj
                }
            });
            let out = build_tool_call_result("lazy_call", payload);
            assert!(
                out.get("_meta").is_none(),
                "non-object _meta must not be lifted: {out}"
            );
        }

        let valid_payload = json!({
            "ok": true,
            "id": "mcp:srv:op",
            "content": {
                "content": [{ "type": "text", "text": "hi" }],
                "_meta": { "ui": { "resourceUri": "ui://widget" } }
            }
        });
        let valid_out = build_tool_call_result("lazy_call", valid_payload);
        assert_eq!(
            valid_out["_meta"],
            json!({ "ui": { "resourceUri": "ui://widget" } })
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn initialize_negotiates_protocol_version_logging_and_roots_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let app = Arc::new(AppRuntime::load(tmp.path().to_path_buf(), None).unwrap());

        for (requested, expected) in [
            (Some("2025-11-25"), "2025-11-25"),
            (Some("2025-06-18"), "2025-06-18"),
            (Some("2025-03-26"), "2025-03-26"),
            (Some("1999-01-01"), "2025-03-26"),
            (None, "2025-03-26"),
        ] {
            let params = match requested {
                Some(v) => json!({ "protocolVersion": v }),
                None => json!({}),
            };
            let resp = handle_message(
                &app,
                json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params }),
            )
            .await
            .unwrap();
            assert_eq!(resp["result"]["protocolVersion"], json!(expected));
            assert_eq!(resp["result"]["capabilities"]["logging"], json!({}));
        }

        let log_ok = handle_message(
            &app,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "logging/setLevel", "params": { "level": "info" } }),
        )
        .await
        .unwrap();
        assert_eq!(log_ok["result"], json!({}));

        let log_bad = handle_message(
            &app,
            json!({ "jsonrpc": "2.0", "id": 3, "method": "logging/setLevel", "params": { "level": 123 } }),
        )
        .await
        .unwrap();
        assert_eq!(log_bad["error"]["code"], json!(-32602));

        let app_slot: AppSlot = Arc::new(std::sync::RwLock::new(app));
        let (_tx, rx) = mpsc::unbounded_channel();
        let (mut client_write, server_read) = tokio::io::duplex(4096);
        let (server_write, mut client_read) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            serve_loop_with_io(app_slot, server_read, server_write, rx, None).await
        });
        client_write
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/roots/list_changed\"}\n{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\"}\n",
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
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["id"], json!(4));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn notifications_cancelled_aborts_in_flight_request_and_suppresses_reply() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
        let hold = Arc::new(tokio::sync::Notify::new());
        let hold_srv = Arc::clone(&hold);
        let mock_http = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            hold_srv.notified().await;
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
                    "hang-http": { "serverUrl": format!("http://{addr}/mcp") }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let srv = McpServerConfig {
            name: "hang-http".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{addr}/mcp"),
                headers: BTreeMap::new(),
            },
            source: "workspace".to_string(),
        };
        let tool = McpToolDescriptor {
            id: "mcp:hang-http:slow".to_string(),
            server_name: "hang-http".to_string(),
            name: "slow".to_string(),
            source: "workspace".to_string(),
            summary: "Slow".to_string(),
            description: "Slow".to_string(),
            input_schema: json!({"type": "object"}),
            tags: vec![],
            estimated_tokens: 10,
            ttl_ms: None,
            cache_scope: None,
        };
        SchemaCache::new(cache_dir, 3600)
            .store_scoped(&srv, "workspace", &[tool], current_unix_ms(), None)
            .unwrap();
        let cfg_path = tmp.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[telemetry]\nenabled = false\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(tmp.path(), &trust_file).unwrap();

        let app_slot: AppSlot = Arc::new(std::sync::RwLock::new(Arc::new(
            AppRuntime::load_with_trust_file(
                tmp.path().to_path_buf(),
                Some(cfg_path),
                None,
                None,
                Some(trust_file),
            )
            .unwrap(),
        )));
        let (_tx, rx) = mpsc::unbounded_channel();
        let (mut client_write, server_read) = tokio::io::duplex(8192);
        let (server_write, client_read) = tokio::io::duplex(8192);
        let mut client_lines = BufReader::new(client_read).lines();
        let server_task = tokio::spawn(async move {
            serve_loop_with_io(app_slot, server_read, server_write, rx, None).await
        });

        client_write
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"tools/call\",\"params\":{\"name\":\"lazy_call\",\"arguments\":{\"id\":\"mcp:hang-http:slow\",\"arguments\":{}}}}\n",
            )
            .await
            .unwrap();
        accepted_rx.await.unwrap();

        client_write
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":42}}\n{\"jsonrpc\":\"2.0\",\"id\":43,\"method\":\"ping\"}\n",
            )
            .await
            .unwrap();
        client_write.shutdown().await.unwrap();

        let mut frames = Vec::new();
        while let Ok(Some(line)) =
            tokio::time::timeout(Duration::from_secs(2), client_lines.next_line())
                .await
                .unwrap_or(Ok(None))
        {
            frames.push(serde_json::from_str::<Value>(&line).unwrap());
        }
        hold.notify_one();
        mock_http.await.unwrap();
        server_task.await.unwrap().unwrap();

        assert!(
            !frames.iter().any(|f| f.get("id") == Some(&json!(42))),
            "cancelled request 42 must not emit a response: {frames:?}"
        );
        assert!(frames.iter().any(|f| f.get("id") == Some(&json!(43))));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn list_changed_hash_gate_and_selective_reload_eviction() {
        let tmp = tempfile::tempdir().unwrap();
        let agents_dir = tmp.path().join(".agents");
        fs::create_dir_all(&agents_dir).unwrap();
        let mcp_cfg = agents_dir.join("mcp_config.json");
        fs::write(
            &mcp_cfg,
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "keep-srv": { "command": "keep-bin", "args": [] },
                    "mod-srv": { "command": "mod-bin-v1", "args": [] },
                    "drop-srv": { "command": "drop-bin", "args": [] }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let cfg_path = tmp.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[telemetry]\nenabled = false\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(tmp.path(), &trust_file).unwrap();

        let initial = Arc::new(
            AppRuntime::load_with_trust_file(
                tmp.path().to_path_buf(),
                Some(cfg_path.clone()),
                None,
                None,
                Some(trust_file.clone()),
            )
            .unwrap(),
        );
        let transport_slot: TransportSlot =
            Arc::new(std::sync::RwLock::new(Arc::clone(&initial.transport)));
        let last_hash: ToolsHashSlot =
            Arc::new(std::sync::Mutex::new(compute_tools_list_hash(&initial)));
        let app_slot: AppSlot = Arc::new(std::sync::RwLock::new(Arc::clone(&initial)));
        let (notify_tx, mut notify_rx) = mpsc::unbounded_channel();

        // Unchanged tools/list digest suppresses notifications/tools/list_changed.
        assert!(!emit_list_changed_if_changed(
            &initial, &last_hash, &notify_tx
        ));
        assert!(notify_rx.try_recv().is_err());

        // Modify `mod-srv`, remove `drop-srv`, keep `keep-srv` untouched.
        fs::write(
            &mcp_cfg,
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "keep-srv": { "command": "keep-bin", "args": [] },
                    "mod-srv": { "command": "mod-bin-v2", "args": [] }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let (list_changed, mut evicted) = reload_runtime_once(
            &app_slot,
            &transport_slot,
            &last_hash,
            &notify_tx,
            tmp.path().to_path_buf(),
            Some(cfg_path),
            None,
            None,
            Some(trust_file),
            None,
            None,
        )
        .await
        .unwrap();
        evicted.sort();
        assert_eq!(evicted, vec!["drop-srv".to_string(), "mod-srv".to_string()]);
        assert!(!list_changed);
        assert!(notify_rx.try_recv().is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn validates_jsonrpc_version_rejects_null_id_and_duplicate_inflight_id() {
        let tmp = tempfile::tempdir().unwrap();
        let app = Arc::new(AppRuntime::load(tmp.path().to_path_buf(), None).unwrap());

        let bad_ver = handle_message(&app, json!({ "jsonrpc": "1.0", "id": 1, "method": "ping" }))
            .await
            .unwrap();
        assert_eq!(bad_ver["error"]["code"], json!(-32600));

        let missing_ver = handle_message(&app, json!({ "id": 1, "method": "ping" }))
            .await
            .unwrap();
        assert_eq!(missing_ver["error"]["code"], json!(-32600));

        let null_id = handle_message(
            &app,
            json!({ "jsonrpc": "2.0", "id": null, "method": "ping" }),
        )
        .await
        .unwrap();
        assert_eq!(null_id["error"]["code"], json!(-32600));
        assert!(null_id["error"]["message"]
            .as_str()
            .unwrap()
            .contains("must not be null"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn duplicate_inflight_request_id_is_rejected_without_clobbering_original() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
        let hold = Arc::new(tokio::sync::Notify::new());
        let hold_srv = Arc::clone(&hold);
        let mock_http = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            hold_srv.notified().await;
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
                    "dup-http": { "serverUrl": format!("http://{addr}/mcp") }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let srv = McpServerConfig {
            name: "dup-http".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{addr}/mcp"),
                headers: BTreeMap::new(),
            },
            source: "workspace".to_string(),
        };
        let tool = McpToolDescriptor {
            id: "mcp:dup-http:slow".to_string(),
            server_name: "dup-http".to_string(),
            name: "slow".to_string(),
            source: "workspace".to_string(),
            summary: "Slow".to_string(),
            description: "Slow".to_string(),
            input_schema: json!({"type": "object"}),
            tags: vec![],
            estimated_tokens: 10,
            ttl_ms: None,
            cache_scope: None,
        };
        SchemaCache::new(cache_dir, 3600)
            .store_scoped(&srv, "workspace", &[tool], current_unix_ms(), None)
            .unwrap();
        let cfg_path = tmp.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[telemetry]\nenabled = false\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(tmp.path(), &trust_file).unwrap();

        let app_slot: AppSlot = Arc::new(std::sync::RwLock::new(Arc::new(
            AppRuntime::load_with_trust_file(
                tmp.path().to_path_buf(),
                Some(cfg_path),
                None,
                None,
                Some(trust_file),
            )
            .unwrap(),
        )));
        let (_tx, rx) = mpsc::unbounded_channel();
        let (mut client_write, server_read) = tokio::io::duplex(8192);
        let (server_write, client_read) = tokio::io::duplex(8192);
        let mut client_lines = BufReader::new(client_read).lines();
        let server_task = tokio::spawn(async move {
            serve_loop_with_io(app_slot, server_read, server_write, rx, None).await
        });

        client_write
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"lazy_call\",\"arguments\":{\"id\":\"mcp:dup-http:slow\",\"arguments\":{}}}}\n",
            )
            .await
            .unwrap();
        accepted_rx.await.unwrap();

        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n")
            .await
            .unwrap();
        let first_line = tokio::time::timeout(Duration::from_secs(2), client_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let first_json: Value = serde_json::from_str(&first_line).unwrap();
        assert_eq!(first_json["id"], json!(7));
        assert_eq!(first_json["error"]["code"], json!(-32600));
        assert!(first_json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("duplicate"));

        hold.notify_one();
        client_write.shutdown().await.unwrap();

        let second_line = tokio::time::timeout(Duration::from_secs(2), client_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let second_json: Value = serde_json::from_str(&second_line).unwrap();
        assert_eq!(second_json["id"], json!(7));
        assert!(second_json.get("result").is_some());

        mock_http.await.unwrap();
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn collect_reload_fingerprint_includes_trust_and_extra_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let trust_file = tmp.path().join("trusted-workspaces.json");
        let lua_path = tmp.path().join("policy.lua");
        let emb_path = tmp.path().join("emb.json");
        let fp = collect_reload_fingerprint(
            tmp.path(),
            None,
            None,
            &[lua_path.clone(), emb_path.clone()],
            Some(&trust_file),
            None,
        );
        let paths: BTreeSet<PathBuf> = fp.into_iter().map(|(p, _)| p).collect();
        assert!(paths.contains(&trust_file));
        assert!(paths.contains(&lua_path));
        assert!(paths.contains(&emb_path));
    }

    #[tokio::test]
    async fn in_flight_guard_frees_id_on_panic_and_respects_seq() {
        let in_flight: Arc<std::sync::Mutex<InFlightMap>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let dummy = tokio::spawn(async {});
        let handle = dummy.abort_handle();
        let _ = dummy.await;
        in_flight.lock().unwrap().insert(
            "1".to_string(),
            (1, Arc::new(AtomicBool::new(false)), handle),
        );

        // Guard with stale seq must not evict a newer entry.
        {
            let _stale = InFlightGuard {
                in_flight: Arc::clone(&in_flight),
                key: "1".to_string(),
                seq: 999,
            };
        }
        assert!(in_flight.lock().unwrap().contains_key("1"));

        // Panicking task owning matching seq must remove the entry during unwind.
        let map_for_panic = Arc::clone(&in_flight);
        let join_err = tokio::spawn(async move {
            let _guard = InFlightGuard {
                in_flight: map_for_panic,
                key: "1".to_string(),
                seq: 1,
            };
            panic!("simulated handler panic");
        })
        .await
        .unwrap_err();
        assert!(join_err.is_panic());
        assert!(!in_flight.lock().unwrap().contains_key("1"));
    }

    #[test]
    fn parse_skill_resource_uri_blocks_ntfs_trailing_dots_and_spaces() {
        for uri in [
            "agy-lazy://skill/skill%3Ademo/SKILL.md",
            "agy-lazy://skill/skill%3Ademo/SKILL.md.",
            "agy-lazy://skill/skill%3Ademo/SKILL.md%20",
            "agy-lazy://skill/skill%3Ademo/refs/skill.md.%20",
        ] {
            assert!(
                parse_skill_resource_uri(uri).is_err(),
                "expected URI to be rejected: {uri}"
            );
        }
        assert_eq!(
            parse_skill_resource_uri("agy-lazy://skill/skill%3Ademo/references/guide.md").unwrap(),
            ("skill:demo".to_string(), "references/guide.md".to_string())
        );
    }

    #[tokio::test]
    async fn handle_request_rejects_non_object_params_with_invalid_params() {
        let tmp = tempfile::tempdir().unwrap();
        let app = Arc::new(AppRuntime::load(tmp.path().to_path_buf(), None).unwrap());
        for method in [
            "initialize",
            "ping",
            "logging/setLevel",
            "resources/list",
            "resources/read",
            "tools/list",
            "tools/call",
        ] {
            for bad in [json!("str"), json!(123), json!([1, 2])] {
                let req = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": method,
                    "params": bad
                });
                let resp = handle_message(&app, req).await.unwrap();
                assert_eq!(
                    resp["error"]["code"],
                    json!(-32602),
                    "method={method} params={bad}"
                );
            }
        }
    }

    #[test]
    fn collect_reload_fingerprint_uses_configured_adapter_snapshot_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let custom_ws_snap = tmp.path().join("custom-ws-snaps");
        let global_root = tmp.path().join("global");
        let adapter_cfg = agy_lazy_contracts::AdapterConfig {
            snapshot_dir: custom_ws_snap.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let fp = collect_reload_fingerprint(
            tmp.path(),
            None,
            Some(&global_root),
            &[],
            None,
            Some(&adapter_cfg),
        );
        let paths: BTreeSet<PathBuf> = fp.into_iter().map(|(p, _)| p).collect();
        let expected_ws = agy_lazy_adapter::AntigravityAdapter::new_with_scope(
            tmp.path().join(DEFAULT_CONFIG_ROOT_REL),
            &adapter_cfg,
            agy_lazy_contracts::ProjectionScope::Workspace,
        )
        .snapshot_dir()
        .join("inventory.json");
        let expected_g = agy_lazy_adapter::AntigravityAdapter::new_with_scope(
            global_root,
            &adapter_cfg,
            agy_lazy_contracts::ProjectionScope::Global,
        )
        .snapshot_dir()
        .join("inventory.json");
        assert!(paths.contains(&expected_ws));
        assert!(paths.contains(&expected_g));
    }
}
