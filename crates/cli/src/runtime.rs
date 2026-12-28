use crate::trust::is_symlink_or_reparse;
use agy_lazy_adapter::AntigravityAdapter;
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyConfig, AgyLazyError, CatalogIndexPort, CatalogItem,
    CatalogItemKind, ErrorCode, LuaPolicyConfig, ManagedInventory, McpServerConfig,
    McpTransportKind, McpTransportPort, NoopTelemetrySink, PinTier, ProjectionScope,
    SkillCallContent, SkillDescriptor, SkillResourcePort, SnapshotManifest, TelemetryEvent,
    TelemetrySinkPort, CONFIG_SCHEMA_VERSION, MAX_SUMMARY_CHARS,
};
use agy_lazy_discovery::{
    detect_workspace_markers, estimate_tokens, is_self_server, parse_skill_markdown,
    resolve_home_dir, AntigravityDiscovery, DiscoveryOptions,
};
use agy_lazy_pinning::{validate_pinning_config, PinningEngine};
use agy_lazy_policy_lua::{
    validate_lua_policy_config, CallOptions, LuaPipelineExecutor, LuaPolicyEngine, PipelineLimits,
};
use agy_lazy_registry::CatalogRegistry;
use agy_lazy_router::{
    LazyMcpTransport, ListChangedCallback, MetaToolRouter, OAuthBroker, OutputGuard, PipelineRunner,
};
use agy_lazy_telemetry::JsonlTelemetrySink;
use chrono::Utc;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DEFAULT_CONFIG_CANDIDATES: [&str; 4] = [
    ".agy-lazy/config.toml",
    ".agy-lazy/config.json",
    "agy-lazy.toml",
    "agy-lazy.json",
];

pub const DEFAULT_CACHE_REL: &str = ".agy-lazy/cache";
pub const DEFAULT_OFFLOAD_REL: &str = ".agy-lazy/offload";
pub const DEFAULT_TELEMETRY_REL: &str = ".agy-lazy/telemetry.jsonl";
pub const DEFAULT_CONFIG_ROOT_REL: &str = ".agents";

/// Loaded configuration metadata produced by the Composition Root.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: AgyLazyConfig,
    pub path: Option<PathBuf>,
}

/// Optional overrides controlling how [`AppRuntime`] discovers configs, caches, and workspaces.
pub struct AppRuntimeLoadOptions {
    pub explicit_config: Option<PathBuf>,
    pub list_changed_cb: Option<ListChangedCallback>,
    pub global_config_root_override: Option<PathBuf>,
    pub cache_root_override: Option<PathBuf>,
    pub include_workspace: bool,
    pub trust_file_override: Option<PathBuf>,
    pub shared_transport: Option<Arc<LazyMcpTransport>>,
}

impl Default for AppRuntimeLoadOptions {
    fn default() -> Self {
        Self {
            explicit_config: None,
            list_changed_cb: None,
            global_config_root_override: None,
            cache_root_override: None,
            include_workspace: true,
            trust_file_override: None,
            shared_transport: None,
        }
    }
}

impl AppRuntimeLoadOptions {
    /// Builds scope-appropriate loading options:
    /// - `Global`: disables workspace discovery (preventing shadowing) and applies `config_root` as global root.
    /// - `Workspace`: enables workspace discovery and routes cache reads/writes to `<config_root>/.agy-lazy/cache` when overridden.
    pub fn for_scope(
        explicit_config: Option<PathBuf>,
        scope: ProjectionScope,
        config_root: Option<PathBuf>,
    ) -> Self {
        match scope {
            ProjectionScope::Global => Self {
                explicit_config,
                global_config_root_override: config_root,
                include_workspace: false,
                ..Self::default()
            },
            ProjectionScope::Workspace => Self {
                explicit_config,
                cache_root_override: config_root.map(|r| r.join(DEFAULT_CACHE_REL)),
                include_workspace: true,
                ..Self::default()
            },
        }
    }
}

/// Normalizes a plugin directory/config name for case-insensitive matching on Windows/macOS.
pub(crate) fn plugin_name_key(name: &str) -> String {
    let trimmed = name.trim();
    if cfg!(any(windows, target_os = "macos")) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Returns true when `name` targets `SKILL.md`, including Windows NTFS trailing dots/spaces.
pub(crate) fn is_skill_md_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches(['.', ' ']);
    trimmed.eq_ignore_ascii_case("SKILL.md")
}

/// Fully wired Composition Root binding all 7 bounded-context crates.
pub struct AppRuntime {
    pub workspace: PathBuf,
    pub workspace_trusted: bool,
    pub include_workspace: bool,
    pub workspace_cache_dir: PathBuf,
    pub global_cache_dir: Option<PathBuf>,
    pub config: AgyLazyConfig,
    pub config_path: Option<PathBuf>,
    pub servers: Vec<McpServerConfig>,
    pub skills: Vec<SkillDescriptor>,
    pub catalog_items: Vec<CatalogItem>,
    pub active_profile: Option<String>,
    pub oauth_broker: Option<Arc<OAuthBroker>>,
    pub telemetry: Arc<JsonlTelemetrySink>,
    #[allow(dead_code)]
    pub telemetry_sink: Arc<dyn TelemetrySinkPort>,
    pub offload_dir: PathBuf,
    pub offload_dir_is_global: bool,
    pub transport: Arc<LazyMcpTransport>,
    pub skill_resources: Arc<dyn SkillResourcePort>,
    pub router: MetaToolRouter,
}

const MAX_SKILL_RESOURCE_WALK_DEPTH: usize = 6;
pub(crate) const MAX_SKILL_RESOURCE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SNAPSHOT_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
enum SkillResourceBacking {
    VaultedBlobs {
        snapshot_dir: PathBuf,
        files: BTreeMap<String, (String, String)>,
    },
    Disk {
        root_dir: PathBuf,
        canon_root: PathBuf,
    },
}

/// Runtime implementation of [`SkillResourcePort`] serving vaulted blobs (with SHA-256 verification),
/// vaulted link targets, and unvaulted on-disk companion files.
#[derive(Debug, Default, Clone)]
pub struct RuntimeSkillResourceStore {
    entries: BTreeMap<String, SkillResourceBacking>,
}

impl RuntimeSkillResourceStore {
    fn insert_vaulted_blobs(
        &mut self,
        skill_id: String,
        snapshot_dir: PathBuf,
        files: BTreeMap<String, (String, String)>,
    ) {
        self.entries.insert(
            skill_id,
            SkillResourceBacking::VaultedBlobs {
                snapshot_dir,
                files,
            },
        );
    }

    fn insert_disk(&mut self, skill_id: String, root_dir: PathBuf) {
        let Ok(meta) = fs::symlink_metadata(&root_dir) else {
            return;
        };
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
            return;
        }
        let Ok(canon_root) = fs::canonicalize(&root_dir) else {
            return;
        };
        self.entries.insert(
            skill_id,
            SkillResourceBacking::Disk {
                root_dir,
                canon_root,
            },
        );
    }

    fn contains(&self, skill_id: &str) -> bool {
        self.entries.contains_key(skill_id)
    }
}

impl SkillResourcePort for RuntimeSkillResourceStore {
    fn read_skill_resource(&self, skill_id: &str, rel_path: &str) -> Result<Vec<u8>, AgyLazyError> {
        let norm_rel = normalize_skill_resource_rel_path(rel_path)?;
        let Some(backing) = self.entries.get(skill_id) else {
            return Err(AgyLazyError::new(
                ErrorCode::RouterNotFound,
                format!("resource '{norm_rel}' not found for skill '{skill_id}'"),
            ));
        };

        match backing {
            SkillResourceBacking::VaultedBlobs {
                snapshot_dir,
                files,
            } => {
                let Some((vault_rel_path, expected_sha256)) = files.get(&norm_rel) else {
                    return Err(AgyLazyError::new(
                        ErrorCode::RouterNotFound,
                        format!("resource '{norm_rel}' not found for skill '{skill_id}'"),
                    ));
                };
                let expected_vault_rel = format!("vault/blobs/{expected_sha256}");
                if vault_rel_path.replace('\\', "/") != expected_vault_rel {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "vaulted resource '{norm_rel}' for '{skill_id}' has mismatched vault_rel_path '{vault_rel_path}' (expected '{expected_vault_rel}')"
                        ),
                    ));
                }
                let Some(blob_path) = resolve_vault_file(snapshot_dir, vault_rel_path) else {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "vaulted resource '{norm_rel}' for '{skill_id}' is missing or escapes snapshot_dir"
                        ),
                    ));
                };
                let bytes = read_file_bounded(&blob_path, MAX_SKILL_RESOURCE_BYTES).map_err(|err| {
                    if err.code == ErrorCode::SchemaInvalid {
                        AgyLazyError::new(
                            ErrorCode::SchemaInvalid,
                            format!(
                                "vaulted resource '{norm_rel}' for '{skill_id}' exceeds maximum allowed size ({MAX_SKILL_RESOURCE_BYTES} bytes)"
                            ),
                        )
                    } else {
                        AgyLazyError::new(
                            ErrorCode::AdapterIoError,
                            format!(
                                "failed to read vaulted resource '{}' for '{skill_id}': {err}",
                                blob_path.display()
                            ),
                        )
                    }
                })?;
                let actual_sha256 = sha256_hex(&bytes);
                if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterChecksumMismatch,
                        format!(
                            "SHA-256 mismatch on vaulted resource '{norm_rel}' for '{skill_id}': expected {expected_sha256}, got {actual_sha256}"
                        ),
                    ));
                }
                Ok(bytes)
            }
            SkillResourceBacking::Disk {
                root_dir,
                canon_root,
            } => {
                let root_meta = fs::symlink_metadata(root_dir).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::RouterNotFound,
                        format!("skill directory for '{skill_id}' is unavailable: {err}"),
                    )
                })?;
                if is_symlink_or_reparse(&root_meta) || !root_meta.file_type().is_dir() {
                    return Err(AgyLazyError::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "skill directory for '{skill_id}' was replaced with a symlink, reparse point, or non-directory"
                        ),
                    ));
                }
                let current_canon_root = fs::canonicalize(root_dir).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::RouterNotFound,
                        format!("skill directory for '{skill_id}' is unavailable: {err}"),
                    )
                })?;
                if current_canon_root != *canon_root {
                    return Err(AgyLazyError::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "skill directory for '{skill_id}' changed canonical location since load"
                        ),
                    ));
                }
                let mut cur = root_dir.clone();
                for seg in norm_rel.split('/') {
                    cur.push(seg);
                    let meta = fs::symlink_metadata(&cur).map_err(|err| {
                        if err.kind() == std::io::ErrorKind::NotFound {
                            AgyLazyError::new(
                                ErrorCode::RouterNotFound,
                                format!("resource '{norm_rel}' not found for skill '{skill_id}'"),
                            )
                        } else {
                            AgyLazyError::new(
                                ErrorCode::AdapterIoError,
                                format!(
                                    "failed to inspect skill resource '{}' for '{skill_id}': {err}",
                                    cur.display()
                                ),
                            )
                        }
                    })?;
                    if is_symlink_or_reparse(&meta) {
                        return Err(AgyLazyError::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "skill resource '{norm_rel}' for '{skill_id}' traverses a symlink or reparse point"
                            ),
                        ));
                    }
                }
                let canon_candidate = fs::canonicalize(&cur).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::RouterNotFound,
                        format!("resource '{norm_rel}' not found for skill '{skill_id}': {err}"),
                    )
                })?;
                if !canon_candidate.starts_with(canon_root) || !canon_candidate.is_file() {
                    return Err(AgyLazyError::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "skill resource '{norm_rel}' for '{skill_id}' escapes skill directory or is not a file"
                        ),
                    ));
                }
                if canon_candidate
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(is_skill_md_name)
                {
                    return Err(AgyLazyError::new(
                        ErrorCode::SchemaInvalid,
                        format!("skill resource path '{rel_path}' cannot target SKILL.md"),
                    ));
                }
                read_file_bounded(&canon_candidate, MAX_SKILL_RESOURCE_BYTES).map_err(|err| {
                    if err.code == ErrorCode::SchemaInvalid {
                        AgyLazyError::new(
                            ErrorCode::SchemaInvalid,
                            format!(
                                "skill resource '{norm_rel}' for '{skill_id}' exceeds maximum allowed size ({MAX_SKILL_RESOURCE_BYTES} bytes)"
                            ),
                        )
                    } else {
                        AgyLazyError::new(
                            ErrorCode::AdapterIoError,
                            format!(
                                "failed to read skill resource '{norm_rel}' for '{skill_id}': {err}"
                            ),
                        )
                    }
                })
            }
        }
    }

    fn list_skill_resources(&self, skill_id: &str) -> Vec<String> {
        match self.entries.get(skill_id) {
            Some(SkillResourceBacking::VaultedBlobs { files, .. }) => {
                files.keys().cloned().collect()
            }
            Some(SkillResourceBacking::Disk { root_dir, .. }) => list_vault_references(root_dir),
            None => Vec::new(),
        }
    }
}

struct RouterPipelineRunner {
    catalog: Arc<dyn CatalogIndexPort>,
    transport: Arc<dyn McpTransportPort>,
    telemetry: Arc<dyn TelemetrySinkPort>,
    servers: BTreeMap<String, McpServerConfig>,
    executor: LuaPipelineExecutor,
}

impl PipelineRunner for RouterPipelineRunner {
    fn run_pipeline<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        script: &'life1 str,
        timeout_ms: u64,
        cwd: Option<&'life2 std::path::Path>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, AgyLazyError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        let handle = tokio::runtime::Handle::current();
        let catalog = Arc::clone(&self.catalog);
        let transport = Arc::clone(&self.transport);
        let telemetry = Arc::clone(&self.telemetry);
        let servers = self.servers.clone();
        let executor = self.executor.clone();
        let script = script.to_string();
        let owned_cwd = cwd.map(std::path::Path::to_path_buf);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(tokio::sync::Notify::new());
        let cancel_flag_task = Arc::clone(&cancel_flag);
        let cancel_notify_task = Arc::clone(&cancel_notify);

        struct CancelOnDrop {
            flag: Arc<AtomicBool>,
            notify: Arc<tokio::sync::Notify>,
            armed: bool,
        }
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                if self.armed {
                    self.flag.store(true, Ordering::Release);
                    self.notify.notify_waiters();
                }
            }
        }

        Box::pin(async move {
            let mut cancel_guard = CancelOnDrop {
                flag: Arc::clone(&cancel_flag),
                notify: Arc::clone(&cancel_notify),
                armed: true,
            };
            let outer_timeout = Duration::from_millis(timeout_ms.saturating_add(250));
            let spawn_fut = tokio::task::spawn_blocking(move || {
                let input = Value::Object(Map::new());
                executor.execute(&script, &input, |id, args, opts: CallOptions| {
                    if cancel_flag_task.load(Ordering::Acquire) {
                        return Err(AgyLazyError::new(
                            ErrorCode::RouterTimeout,
                            "Lua pipeline cancelled after timeout",
                        ));
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        cancel_flag_task.store(true, Ordering::Release);
                        cancel_notify_task.notify_waiters();
                        return Err(AgyLazyError::new(
                            ErrorCode::RouterTimeout,
                            "Lua pipeline timed out",
                        ));
                    }
                    let remaining_ms = deadline
                        .saturating_duration_since(now)
                        .as_millis()
                        .clamp(1, u64::MAX as u128) as u64;
                    let effective_timeout_ms = match opts.timeout_ms {
                        Some(req) if req > 0 => req.min(remaining_ms),
                        _ => remaining_ms,
                    };
                    let override_cwd = match opts.cwd {
                        Some(raw) if !raw.trim().is_empty() => {
                            if raw.chars().any(char::is_control) {
                                return Err(AgyLazyError::new(
                                    ErrorCode::SchemaInvalid,
                                    "pipeline call opts.cwd must not contain control characters",
                                ));
                            }
                            Some(PathBuf::from(raw))
                        }
                        _ => None,
                    };
                    let effective_cwd = override_cwd.as_deref().or(owned_cwd.as_deref());

                    let item = catalog.get(&id).ok_or_else(|| {
                        AgyLazyError::new(
                            ErrorCode::RouterNotFound,
                            format!("catalog item '{id}' not found"),
                        )
                    })?;

                    if item.tier == PinTier::Excluded {
                        record_pipeline_call_event(&*telemetry, &item.id, 0, false, false);
                        return Err(AgyLazyError::new(
                            ErrorCode::PolicyDenied,
                            format!("catalog item '{}' is excluded by policy", item.id),
                        ));
                    }

                    match item.kind {
                        CatalogItemKind::Skill => {
                            let arg_map = match args {
                                Value::Object(map) => map,
                                Value::Null => Map::new(),
                                _ => {
                                    return Err(AgyLazyError::new(
                                        ErrorCode::SchemaInvalid,
                                        format!("skill '{id}' arguments must be a JSON object"),
                                    ));
                                }
                            };
                            let content = SkillCallContent {
                                instructions: item.skill_body.unwrap_or_default(),
                                references: item.references,
                                arguments: arg_map,
                                source: if item.source.trim().is_empty() {
                                    None
                                } else {
                                    Some(item.source)
                                },
                            };
                            record_pipeline_call_event(&*telemetry, &item.id, 0, false, true);
                            serde_json::to_value(content).map_err(|err| {
                                AgyLazyError::new(
                                    ErrorCode::SchemaInvalid,
                                    format!("failed to serialize skill output: {err}"),
                                )
                            })
                        }
                        CatalogItemKind::McpTool => {
                            let server_name = item.server_name.ok_or_else(|| {
                                AgyLazyError::new(
                                    ErrorCode::RouterNotFound,
                                    format!("mcp_tool '{}' has no associated server_name", item.id),
                                )
                            })?;
                            let server = servers.get(&server_name).ok_or_else(|| {
                                AgyLazyError::new(
                                    ErrorCode::RouterNotFound,
                                    format!(
                                        "downstream MCP server '{server_name}' is not registered"
                                    ),
                                )
                            })?;
                            let call_args = match args {
                                Value::Object(map) => Value::Object(map),
                                Value::Null => Value::Object(Map::new()),
                                _ => {
                                    return Err(AgyLazyError::new(
                                        ErrorCode::SchemaInvalid,
                                        format!("mcp_tool '{id}' arguments must be a JSON object"),
                                    ));
                                }
                            };
                            let cancel_check = Arc::clone(&cancel_flag_task);
                            let cancel_notify_check = Arc::clone(&cancel_notify_task);
                            let call_result = handle.block_on(async {
                                let notified = cancel_notify_check.notified();
                                tokio::pin!(notified);
                                notified.as_mut().enable();
                                if cancel_check.load(Ordering::Acquire) {
                                    return Err(AgyLazyError::new(
                                        ErrorCode::RouterTimeout,
                                        "Lua pipeline cancelled after timeout",
                                    ));
                                }
                                tokio::select! {
                                    res = transport.call_tool(
                                        server,
                                        &item.name,
                                        call_args,
                                        effective_timeout_ms,
                                        effective_cwd,
                                    ) => res,
                                    _ = notified => Err(AgyLazyError::new(
                                        ErrorCode::RouterTimeout,
                                        "Lua pipeline cancelled after timeout",
                                    )),
                                }
                            });
                            match call_result {
                                Ok(outcome) => {
                                    record_pipeline_call_event(
                                        &*telemetry,
                                        &item.id,
                                        outcome.latency_ms,
                                        outcome.spawned_cold,
                                        true,
                                    );
                                    Ok(outcome.content)
                                }
                                Err(err) => {
                                    record_pipeline_call_event(
                                        &*telemetry,
                                        &item.id,
                                        0,
                                        false,
                                        false,
                                    );
                                    Err(err)
                                }
                            }
                        }
                    }
                })
            });
            let join_res = tokio::time::timeout(outer_timeout, spawn_fut)
                .await
                .map_err(|_| {
                    cancel_flag.store(true, Ordering::Release);
                    cancel_notify.notify_waiters();
                    AgyLazyError::new(
                        ErrorCode::RouterTimeout,
                        format!("Lua pipeline exceeded wall-clock timeout ({timeout_ms}ms)"),
                    )
                })?
                .map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::PolicySandboxError,
                        format!("Lua pipeline task failed: {err}"),
                    )
                })?;
            cancel_guard.armed = false;

            join_res.map(|res| res.value)
        })
    }
}

fn record_pipeline_call_event(
    telemetry: &dyn TelemetrySinkPort,
    id: &str,
    latency_ms: u64,
    spawned_cold: bool,
    ok: bool,
) {
    let event = TelemetryEvent::Call {
        timestamp: Utc::now(),
        id: id.to_string(),
        latency_ms,
        spawned_cold,
        ok,
    };
    if let Err(err) = telemetry.record_event(&event) {
        tracing::warn!(error = %err, "failed to record pipeline call telemetry");
    }
}

impl AppRuntime {
    /// Loads configuration, discovers skills/MCP configs, merges any hidden
    /// entries from workspace `ManagedInventory`, applies hybrid pinning +
    /// optional Lua 5.4 sandbox policy, indexes the catalog, and wires the router.
    pub fn load(
        workspace: PathBuf,
        explicit_config: Option<PathBuf>,
    ) -> Result<Self, AgyLazyError> {
        Self::load_with_list_changed(workspace, explicit_config, None)
    }

    /// Same as [`Self::load`], optionally installing a downstream
    /// `notifications/tools/list_changed` callback on the transport pool.
    pub fn load_with_list_changed(
        workspace: PathBuf,
        explicit_config: Option<PathBuf>,
        list_changed_cb: Option<ListChangedCallback>,
    ) -> Result<Self, AgyLazyError> {
        Self::load_with_overrides(workspace, explicit_config, list_changed_cb, None)
    }

    /// Loads [`AppRuntime`] with optional `notifications/tools/list_changed` callback and
    /// an explicit global Antigravity config root override (used by `sync --scope global --config-root`).
    pub fn load_with_overrides(
        workspace: PathBuf,
        explicit_config: Option<PathBuf>,
        list_changed_cb: Option<ListChangedCallback>,
        global_config_root_override: Option<PathBuf>,
    ) -> Result<Self, AgyLazyError> {
        Self::load_with_trust_file(
            workspace,
            explicit_config,
            list_changed_cb,
            global_config_root_override,
            None,
        )
    }

    pub(crate) fn load_with_trust_file(
        workspace: PathBuf,
        explicit_config: Option<PathBuf>,
        list_changed_cb: Option<ListChangedCallback>,
        global_config_root_override: Option<PathBuf>,
        trust_file_override: Option<PathBuf>,
    ) -> Result<Self, AgyLazyError> {
        Self::load_with_shared_transport(
            workspace,
            explicit_config,
            list_changed_cb,
            global_config_root_override,
            trust_file_override,
            None,
        )
    }

    /// Loads [`AppRuntime`] while optionally reusing an existing [`LazyMcpTransport`]
    /// so in-process live reloads keep unaffected warm downstream MCP sessions alive.
    pub fn load_with_shared_transport(
        workspace: PathBuf,
        explicit_config: Option<PathBuf>,
        list_changed_cb: Option<ListChangedCallback>,
        global_config_root_override: Option<PathBuf>,
        trust_file_override: Option<PathBuf>,
        shared_transport: Option<Arc<LazyMcpTransport>>,
    ) -> Result<Self, AgyLazyError> {
        Self::load_with_options(
            workspace,
            AppRuntimeLoadOptions {
                explicit_config,
                list_changed_cb,
                global_config_root_override,
                shared_transport,
                trust_file_override,
                ..AppRuntimeLoadOptions::default()
            },
        )
    }

    /// Loads [`AppRuntime`] with explicit options (scope isolation, cache override, shared transport).
    pub fn load_with_options(
        workspace: PathBuf,
        opts: AppRuntimeLoadOptions,
    ) -> Result<Self, AgyLazyError> {
        let AppRuntimeLoadOptions {
            explicit_config,
            list_changed_cb,
            global_config_root_override,
            cache_root_override,
            include_workspace: opt_include_workspace,
            trust_file_override,
            shared_transport,
        } = opts;
        let trust_file = trust_file_override
            .unwrap_or_else(|| crate::trust::resolve_trust_file_path(&workspace));
        let workspace_trusted = crate::trust::is_workspace_trusted(&workspace, &trust_file);
        let resolved_loaded =
            load_and_validate_config_detailed(&workspace, explicit_config, Some(&trust_file))?;
        let config = resolved_loaded.loaded.config;
        let config_path = resolved_loaded.loaded.path;
        let offload_dir_is_global = resolved_loaded.offload_dir_is_global;

        let discovery_cfg = config.discovery.clone().unwrap_or_default();
        let include_workspace = opt_include_workspace && discovery_cfg.include_workspace;
        let include_global = discovery_cfg.include_global || global_config_root_override.is_some();
        let resolved_global_dir = global_config_root_override.or_else(default_global_config_dir);
        let extra_skill_dirs = discovery_cfg.extra_skill_dirs.clone();
        let workspace_cache_dir =
            cache_root_override.unwrap_or_else(|| workspace.join(DEFAULT_CACHE_REL));
        let global_cache_dir = if include_global {
            resolved_global_dir
                .as_ref()
                .map(|dir| dir.join(DEFAULT_CACHE_REL))
        } else {
            None
        };
        let mut discovery_opts = DiscoveryOptions {
            config: discovery_cfg,
            workspace_start_dir: Some(workspace.clone()),
            cache_dir: include_workspace.then(|| workspace_cache_dir.clone()),
            global_cache_dir: global_cache_dir.clone(),
            ..DiscoveryOptions::default()
        };
        discovery_opts.config.include_workspace = include_workspace;
        discovery_opts.config.include_global = include_global;
        discovery_opts.global_config_dir = if include_global {
            resolved_global_dir.clone()
        } else {
            None
        };

        let mut resource_store = RuntimeSkillResourceStore::default();
        let empty_reserved: BTreeSet<String> = BTreeSet::new();
        let mut ws_inventory = if workspace_trusted && include_workspace {
            let default_ws_root = workspace.join(DEFAULT_CONFIG_ROOT_REL);
            let ws_adapter = AntigravityAdapter::new_with_scope(
                default_ws_root,
                &config.adapter,
                ProjectionScope::Workspace,
            );
            let mut inv = ws_adapter.load_inventory()?;
            if let Some(ref mut ws) = inv {
                hydrate_vaulted_skills(
                    ws,
                    ws_adapter.snapshot_dir(),
                    "workspace",
                    &mut resource_store,
                    &empty_reserved,
                );
            }
            inv
        } else {
            None
        };
        let ws_reserved_skill_ids: BTreeSet<String> = ws_inventory
            .as_ref()
            .map(|ws| ws.skills.iter().map(|s| s.id.clone()).collect())
            .unwrap_or_default();
        let mut global_inventory = if include_global {
            match resolved_global_dir {
                Some(ref global_root) if global_root.is_dir() => {
                    let global_adapter = AntigravityAdapter::new_with_scope(
                        global_root.clone(),
                        &config.adapter,
                        ProjectionScope::Global,
                    );
                    let mut inv = global_adapter.load_inventory()?;
                    if let Some(ref mut global) = inv {
                        hydrate_vaulted_skills(
                            global,
                            global_adapter.snapshot_dir(),
                            "global",
                            &mut resource_store,
                            &ws_reserved_skill_ids,
                        );
                    }
                    inv
                }
                _ => None,
            }
        } else {
            None
        };

        let mut bundle = if workspace_trusted {
            let discovery = AntigravityDiscovery::new(discovery_opts);
            let combined_inventory = match (ws_inventory.take(), global_inventory.take()) {
                (Some(mut ws), Some(global)) => {
                    merge_inventories(&mut ws, global);
                    Some(ws)
                }
                (Some(ws), None) => Some(ws),
                (None, Some(global)) => Some(global),
                (None, None) => None,
            };
            let mut b = discovery.discover_with_inventory(combined_inventory.as_ref())?;
            b.servers.retain(|server| !is_self_server(server));
            b
        } else {
            // In untrusted workspaces, discover global/extra servers BEFORE scanning workspace
            // so untrusted repo configs can never shadow global MCP servers during deduplication.
            let mut global_opts = discovery_opts.clone();
            global_opts.config.include_workspace = false;
            global_opts.cache_dir = None;
            let mut b = AntigravityDiscovery::new(global_opts)
                .discover_with_inventory(global_inventory.as_ref())?;
            b.servers.retain(|server| !is_self_server(server));
            b.mcp_tools
                .retain(|tool| !tool.source.starts_with("workspace"));

            if include_workspace {
                let mut ws_opts = DiscoveryOptions::default();
                ws_opts.config.include_workspace = true;
                ws_opts.config.include_global = false;
                ws_opts.workspace_start_dir = Some(workspace.clone());
                let ws_bundle = AntigravityDiscovery::new(ws_opts).discover_with_inventory(None)?;
                let mut skipped_servers: BTreeSet<String> = BTreeSet::new();
                for server in ws_bundle.servers {
                    if !is_self_server(&server) && server.source.starts_with("workspace") {
                        skipped_servers.insert(server.name);
                    }
                }
                if !skipped_servers.is_empty() {
                    let names: Vec<&str> = skipped_servers.iter().map(String::as_str).collect();
                    eprintln!(
                        "agy-lazy: warning: skipping workspace MCP server(s) [{}] in untrusted workspace '{}'; run `agy-lazy trust --workspace \"{}\"` to enable",
                        names.join(", "),
                        workspace.display(),
                        workspace.display()
                    );
                }
                let mut seen_skill_ids: BTreeSet<String> =
                    b.skills.iter().map(|s| s.id.clone()).collect();
                for skill in ws_bundle.skills {
                    if seen_skill_ids.insert(skill.id.clone()) {
                        b.skills.push(skill);
                    }
                }
            }
            b
        };
        bundle.servers.retain(|server| !is_self_server(server));

        let servers = bundle.servers;
        let skills = bundle.skills;

        for skill in &skills {
            if let Some(disk_dir) = resolve_disk_skill_dir(
                skill,
                &workspace,
                resolved_global_dir.as_deref(),
                &extra_skill_dirs,
            ) {
                resource_store.insert_disk(skill.id.clone(), disk_dir);
            } else if !resource_store.contains(&skill.id) {
                // Keep store deterministic even when skill dir was not resolved.
            }
        }
        let skill_resources: Arc<dyn SkillResourcePort> = Arc::new(resource_store);

        let mut raw_items = Vec::with_capacity(skills.len() + bundle.mcp_tools.len());
        for skill in &skills {
            raw_items.push(CatalogItem::from_skill(skill.clone(), PinTier::Lazy));
        }
        for tool in bundle.mcp_tools {
            raw_items.push(CatalogItem::from_mcp_tool(tool, PinTier::Lazy));
        }

        let telemetry_path = resolve_telemetry_path(&workspace, &config.telemetry.log_path);
        let telemetry = Arc::new(JsonlTelemetrySink::new(telemetry_path));
        let telemetry_sink: Arc<dyn TelemetrySinkPort> = if config.telemetry.enabled {
            telemetry.clone()
        } else {
            Arc::new(NoopTelemetrySink)
        };

        if config.telemetry.enabled && telemetry.path().is_file() {
            match telemetry.load_events_lenient() {
                Ok((events, _skipped)) => {
                    let hit_counts = count_search_hits(&events);
                    for item in &mut raw_items {
                        if let Some(&hits) = hit_counts.get(&item.id) {
                            item.search_hits = hits;
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        path = %telemetry.path().display(),
                        "failed to hydrate search_hits from telemetry; continuing with zero counts"
                    );
                }
            }
        }

        let ws_profile_cfg = config.workspace_profile.clone().unwrap_or_default();
        let active_profile = ws_profile_cfg
            .active_profile
            .as_deref()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty());
        let workspace_markers = if ws_profile_cfg.auto_detect {
            detect_workspace_markers(&workspace)
        } else {
            Vec::new()
        };

        let policy_engine = build_policy_engine(&config.lua_policy)?;
        let pinning = PinningEngine::new(
            config.pinning.clone(),
            config.telemetry.promote_after_searches,
            config.telemetry.baseline_turns,
        )
        .with_workspace_markers(workspace_markers)
        .with_active_profile(active_profile.clone());
        let outcome = pinning.classify_all(&raw_items, Some(&policy_engine));

        let retrieval_cfg = config.retrieval.clone().unwrap_or_default();
        let mut registry = CatalogRegistry::with_retrieval_config(retrieval_cfg);
        if let Some(warning) = registry.last_embeddings_warning() {
            tracing::warn!(
                warning = %warning,
                "embeddings pack unavailable or invalid; falling back to built-in TDWA vectors"
            );
        }
        for item in &outcome.items {
            registry.upsert(item.clone());
        }
        let catalog_arc: Arc<dyn CatalogIndexPort> = Arc::new(registry);

        let oauth_cfg = config.oauth_broker.clone().unwrap_or_default();
        let oauth_broker = if oauth_cfg.enabled {
            let auth_dir = resolve_oauth_auth_dir(&workspace);
            Some(Arc::new(OAuthBroker::new(auth_dir, oauth_cfg)?))
        } else {
            None
        };

        let transport = match shared_transport {
            Some(existing) => existing,
            None => {
                let mut transport_inner = LazyMcpTransport::new(config.mcp_proxy.clone())?;
                if is_usable_default_workspace(&workspace) {
                    transport_inner = transport_inner.with_default_cwd(Some(workspace.clone()));
                }
                if let Some(ref broker) = oauth_broker {
                    transport_inner = transport_inner.with_oauth_broker(Arc::clone(broker));
                }
                if let Some(cb) = list_changed_cb {
                    transport_inner = transport_inner.with_list_changed_callback(cb);
                }
                Arc::new(transport_inner)
            }
        };

        let output_guard_cfg = config.output_guard.clone().unwrap_or_default();
        let offload_dir = output_guard_cfg
            .offload_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| workspace.join(DEFAULT_OFFLOAD_REL));
        let output_guard =
            OutputGuard::from_config(&output_guard_cfg).with_offload_dir(offload_dir.clone());

        let server_map: BTreeMap<String, McpServerConfig> = servers
            .iter()
            .map(|s| (s.name.clone(), s.clone()))
            .collect();
        let pipeline_limits = PipelineLimits::from_policy_config(&config.lua_policy);
        let pipeline_executor = LuaPipelineExecutor::new(pipeline_limits)?;
        let pipeline_runner: Arc<dyn PipelineRunner> = Arc::new(RouterPipelineRunner {
            catalog: Arc::clone(&catalog_arc),
            transport: transport.clone(),
            telemetry: Arc::clone(&telemetry_sink),
            servers: server_map,
            executor: pipeline_executor,
        });

        let router = MetaToolRouter::new(
            catalog_arc,
            transport.clone(),
            Arc::clone(&telemetry_sink),
            servers.clone(),
            config.mcp_proxy.call_timeout_ms,
        )
        .with_output_guard(output_guard)
        .with_pipeline_runner(pipeline_runner)
        .with_skill_resources(Arc::clone(&skill_resources));

        Ok(Self {
            workspace,
            workspace_trusted,
            include_workspace,
            workspace_cache_dir,
            global_cache_dir,
            config,
            config_path,
            servers,
            skills,
            catalog_items: outcome.items,
            active_profile,
            oauth_broker,
            telemetry,
            telemetry_sink,
            offload_dir,
            offload_dir_is_global,
            transport,
            skill_resources,
            router,
        })
    }

    pub fn set_client_workspace_cwd(&self, path: PathBuf) {
        if is_usable_default_workspace(&path) {
            self.transport.set_default_cwd(Some(path));
        }
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.workspace_cache_dir.clone()
    }

    pub fn global_cache_dir(&self) -> Option<PathBuf> {
        self.global_cache_dir
            .clone()
            .or_else(|| default_global_config_dir().map(|dir| dir.join(DEFAULT_CACHE_REL)))
    }

    pub fn cache_dir_for_scope(&self, cache_scope: &str) -> PathBuf {
        if cache_scope == "global" {
            self.global_cache_dir().unwrap_or_else(|| self.cache_dir())
        } else {
            self.cache_dir()
        }
    }

    pub fn telemetry_for_scope(&self, scope: ProjectionScope) -> Arc<JsonlTelemetrySink> {
        let target = resolve_telemetry_path_for_scope(
            &self.workspace,
            &self.config.telemetry.log_path,
            scope,
        );
        if target == self.telemetry.path() {
            Arc::clone(&self.telemetry)
        } else {
            Arc::new(JsonlTelemetrySink::new(target))
        }
    }

    pub fn resolve_config_root(
        &self,
        scope: ProjectionScope,
        override_root: Option<PathBuf>,
    ) -> Result<PathBuf, AgyLazyError> {
        if let Some(root) = override_root {
            return Ok(root);
        }
        match scope {
            ProjectionScope::Workspace => Ok(self.workspace.join(DEFAULT_CONFIG_ROOT_REL)),
            ProjectionScope::Global => default_global_config_dir().ok_or_else(|| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    "cannot resolve global Antigravity config root: neither HOME nor USERPROFILE is set",
                )
            }),
        }
    }

    pub fn adapter(&self, config_root: PathBuf, scope: ProjectionScope) -> AntigravityAdapter {
        AntigravityAdapter::new_with_scope(config_root, &self.config.adapter, scope)
    }

    pub fn pinned_items(&self) -> Vec<CatalogItem> {
        self.catalog_items
            .iter()
            .filter(|item| item.tier == PinTier::Pinned)
            .cloned()
            .collect()
    }

    pub fn self_mcp_server_config(&self) -> McpServerConfig {
        let command = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "agy-lazy".to_string());
        let mut args = vec![
            "serve".to_string(),
            "--workspace".to_string(),
            self.workspace.to_string_lossy().into_owned(),
        ];
        if let Some(ref cfg_path) = self.config_path {
            if self.workspace_trusted || !is_path_inside_workspace(cfg_path, &self.workspace) {
                args.push("--config".to_string());
                args.push(cfg_path.to_string_lossy().into_owned());
            }
        }
        McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command,
                args,
                env: BTreeMap::new(),
            },
            source: "agy-lazy".to_string(),
        }
    }

    pub async fn shutdown_transport(&self) {
        self.transport.shutdown_all().await;
    }
}

/// Counts per-item hits across `Find.returned_ids` (deduplicated per event),
/// `Inspect.id`, and successful `Call.id`.
fn count_search_hits(events: &[TelemetryEvent]) -> HashMap<String, u64> {
    let mut counts: HashMap<String, u64> = HashMap::new();
    for event in events {
        match event {
            TelemetryEvent::Find { returned_ids, .. } => {
                let mut seen: BTreeSet<&str> = BTreeSet::new();
                for id in returned_ids {
                    if seen.insert(id.as_str()) {
                        *counts.entry(id.clone()).or_insert(0) += 1;
                    }
                }
            }
            TelemetryEvent::Inspect { id, .. } => {
                *counts.entry(id.clone()).or_insert(0) += 1;
            }
            TelemetryEvent::Call { id, ok: true, .. } => {
                *counts.entry(id.clone()).or_insert(0) += 1;
            }
            TelemetryEvent::Call { ok: false, .. } => {}
        }
    }
    counts
}

pub const DEFAULT_GLOBAL_CONFIG_CANDIDATES: [&str; 2] =
    [".agy-lazy/config.toml", ".agy-lazy/config.json"];

pub fn default_global_config_path() -> Option<PathBuf> {
    let global_dir = default_global_config_dir()?;
    DEFAULT_GLOBAL_CONFIG_CANDIDATES
        .iter()
        .map(|rel| global_dir.join(rel))
        .find(|candidate| candidate.is_file())
}

pub fn default_workspace_config_path(workspace: &Path) -> Option<PathBuf> {
    DEFAULT_CONFIG_CANDIDATES
        .iter()
        .map(|rel| workspace.join(rel))
        .find(|candidate| candidate.is_file())
}

/// Loads a single config file directly without merging layers (safe for atomic round-trip writes).
pub fn load_single_config_file(
    explicit_or_target: Option<PathBuf>,
) -> Result<LoadedConfig, AgyLazyError> {
    match explicit_or_target {
        Some(cfg_path) if cfg_path.is_file() => {
            let raw = fs::read_to_string(&cfg_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("failed to read config '{}': {err}", cfg_path.display()),
                )
            })?;
            let config = parse_config_text(&cfg_path, &raw)?;
            validate_config_bounds(&config)?;
            Ok(LoadedConfig {
                config,
                path: Some(cfg_path),
            })
        }
        Some(cfg_path) => Ok(LoadedConfig {
            config: AgyLazyConfig::default(),
            path: Some(cfg_path),
        }),
        None => Ok(LoadedConfig {
            config: AgyLazyConfig::default(),
            path: None,
        }),
    }
}

fn parse_config_to_json(path: &Path, raw: &str) -> Result<Value, AgyLazyError> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    let value = match ext.as_deref() {
        Some("json") => serde_json::from_str::<Value>(raw).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("invalid JSON config '{}': {err}", path.display()),
            )
        })?,
        Some("toml") => {
            let tv: toml::Value = toml::from_str(raw).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("invalid TOML config '{}': {err}", path.display()),
                )
            })?;
            serde_json::to_value(tv).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("failed to convert TOML config '{}': {err}", path.display()),
                )
            })?
        }
        _ => match serde_json::from_str::<Value>(raw) {
            Ok(v) => v,
            Err(json_err) => {
                let tv: toml::Value = toml::from_str(raw).map_err(|toml_err| {
                    AgyLazyError::new(
                        ErrorCode::ConfigInvalid,
                        format!(
                            "failed to parse config '{}' as JSON ({json_err}) or TOML ({toml_err})",
                            path.display()
                        ),
                    )
                })?;
                serde_json::to_value(tv).map_err(|conv_err| {
                    AgyLazyError::new(
                        ErrorCode::ConfigInvalid,
                        format!(
                            "failed to convert TOML config '{}': {conv_err}",
                            path.display()
                        ),
                    )
                })?
            }
        },
    };
    if !value.is_object() {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("config '{}' must be a JSON/TOML object", path.display()),
        ));
    }
    Ok(value)
}

fn merge_json_objects(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(base_map), Value::Object(overlay_map)) => {
            for (key, value) in overlay_map {
                match base_map.get_mut(&key) {
                    Some(existing) if existing.is_object() && value.is_object() => {
                        merge_json_objects(existing, value);
                    }
                    _ => {
                        base_map.insert(key, value);
                    }
                }
            }
        }
        (slot, other) => *slot = other,
    }
}

fn check_layer_schema_version(value: &Value, path: &Path) -> Result<(), AgyLazyError> {
    if let Some(ver) = value.get("schema_version") {
        let Some(num) = ver.as_u64() else {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "config '{}' schema_version must be integer {CONFIG_SCHEMA_VERSION}",
                    path.display()
                ),
            ));
        };
        if num != u64::from(CONFIG_SCHEMA_VERSION) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "unsupported config schema_version {num} in '{}' (expected {CONFIG_SCHEMA_VERSION})",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Validates all `schemas/config.schema.json` numeric and string bounds on `config`.
pub fn validate_config_bounds(config: &AgyLazyConfig) -> Result<(), AgyLazyError> {
    if config.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "unsupported config schema_version {} (expected {CONFIG_SCHEMA_VERSION})",
                config.schema_version
            ),
        ));
    }

    validate_pinning_config(&config.pinning)?;
    validate_unique_strings("pinning.pinned", &config.pinning.pinned, false)?;
    validate_unique_strings("pinning.excluded", &config.pinning.excluded, false)?;
    validate_lua_policy_config(&config.lua_policy)?;

    let proxy = &config.mcp_proxy;
    if proxy.idle_timeout_sec > 86_400 {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "mcp_proxy.idle_timeout_sec must be in 0..=86400 (got {})",
                proxy.idle_timeout_sec
            ),
        ));
    }
    if !(100..=300_000).contains(&proxy.call_timeout_ms) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "mcp_proxy.call_timeout_ms must be in 100..=300000 (got {})",
                proxy.call_timeout_ms
            ),
        ));
    }
    if !(1..=64).contains(&proxy.max_concurrent_servers) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "mcp_proxy.max_concurrent_servers must be in 1..=64 (got {})",
                proxy.max_concurrent_servers
            ),
        ));
    }
    if proxy.circuit_breaker_threshold > 100 {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "mcp_proxy.circuit_breaker_threshold must be in 0..=100 (got {})",
                proxy.circuit_breaker_threshold
            ),
        ));
    }
    if proxy.circuit_breaker_cooldown_sec > 86_400 {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "mcp_proxy.circuit_breaker_cooldown_sec must be in 0..=86400 (got {})",
                proxy.circuit_breaker_cooldown_sec
            ),
        ));
    }
    validate_unique_strings("mcp_proxy.ignore_servers", &proxy.ignore_servers, true)?;

    let tel = &config.telemetry;
    if !(1..=100).contains(&tel.baseline_turns) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "telemetry.baseline_turns must be in 1..=100 (got {})",
                tel.baseline_turns
            ),
        ));
    }
    if !tel.min_net_savings_ratio.is_finite() || !(0.0..=1.0).contains(&tel.min_net_savings_ratio) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "telemetry.min_net_savings_ratio must be finite and in 0.0..=1.0 (got {})",
                tel.min_net_savings_ratio
            ),
        ));
    }
    if !(1..=100).contains(&tel.promote_after_searches) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "telemetry.promote_after_searches must be in 1..=100 (got {})",
                tel.promote_after_searches
            ),
        ));
    }
    if !tel.decay_half_life_days.is_finite()
        || tel.decay_half_life_days <= 0.0
        || tel.decay_half_life_days > 3650.0
    {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "telemetry.decay_half_life_days must be finite and in (0.0, 3650.0] (got {})",
                tel.decay_half_life_days
            ),
        ));
    }
    if !tel.demote_after_idle_days.is_finite()
        || !(1.0..=3650.0).contains(&tel.demote_after_idle_days)
    {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "telemetry.demote_after_idle_days must be finite and in 1.0..=3650.0 (got {})",
                tel.demote_after_idle_days
            ),
        ));
    }
    if !tel.promote_score_threshold.is_finite()
        || tel.promote_score_threshold <= 0.0
        || tel.promote_score_threshold > 1_000_000.0
    {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "telemetry.promote_score_threshold must be finite and in (0.0, 1000000.0] (got {})",
                tel.promote_score_threshold
            ),
        ));
    }

    if let Some(ref retrieval) = config.retrieval {
        let w = &retrieval.bm25f_weights;
        for (label, val) in [
            ("name", w.name),
            ("tags", w.tags),
            ("summary", w.summary),
            ("args", w.args),
        ] {
            if !val.is_finite() || val <= 0.0 || val > 100.0 {
                return Err(AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "retrieval.bm25f_weights.{label} must be finite and > 0.0 and <= 100.0 (got {val})"
                    ),
                ));
            }
        }
        if !(1..=1000).contains(&retrieval.rrf_k) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "retrieval.rrf_k must be in 1..=1000 (got {})",
                    retrieval.rrf_k
                ),
            ));
        }
        validate_optional_non_empty(
            "retrieval.embeddings_path",
            retrieval.embeddings_path.as_deref(),
        )?;
    }

    if let Some(ref og) = config.output_guard {
        if !(256..=65_536).contains(&og.default_max_result_chars) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "output_guard.default_max_result_chars must be in 256..=65536 (got {})",
                    og.default_max_result_chars
                ),
            ));
        }
        validate_optional_non_empty("output_guard.offload_dir", og.offload_dir.as_deref())?;
    }

    if let Some(ref oauth) = config.oauth_broker {
        if !(10..=600).contains(&oauth.callback_timeout_sec) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "oauth_broker.callback_timeout_sec must be in 10..=600 (got {})",
                    oauth.callback_timeout_sec
                ),
            ));
        }
        if oauth.refresh_skew_sec > 600 {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "oauth_broker.refresh_skew_sec must be in 0..=600 (got {})",
                    oauth.refresh_skew_sec
                ),
            ));
        }
    }

    if config.adapter.snapshot_dir.trim().is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            "adapter.snapshot_dir must be non-empty",
        ));
    }
    let prot = &config.adapter.protection;
    validate_unique_strings(
        "adapter.protection.vault_plugin_skills_exclude",
        &prot.vault_plugin_skills_exclude,
        true,
    )?;
    validate_unique_strings(
        "adapter.protection.demote_plugin_rules_exclude",
        &prot.demote_plugin_rules_exclude,
        true,
    )?;
    validate_unique_strings(
        "adapter.protection.proxy_plugin_mcp_exclude",
        &prot.proxy_plugin_mcp_exclude,
        true,
    )?;
    validate_unique_strings(
        "adapter.protection.protected_plugins",
        &prot.protected_plugins,
        true,
    )?;
    validate_unique_strings(
        "adapter.protection.protected_servers",
        &prot.protected_servers,
        true,
    )?;

    if let Some(ref wp) = config.workspace_profile {
        validate_optional_non_empty(
            "workspace_profile.active_profile",
            wp.active_profile.as_deref(),
        )?;
    }

    if let Some(ref storage) = config.storage {
        if !(1..=100).contains(&storage.history_max_snapshots) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "storage.history_max_snapshots must be in 1..=100 (got {})",
                    storage.history_max_snapshots
                ),
            ));
        }
        if !(1..=720).contains(&storage.offload_ttl_hours) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "storage.offload_ttl_hours must be in 1..=720 (got {})",
                    storage.offload_ttl_hours
                ),
            ));
        }
        if !(1_048_576..=1_073_741_824).contains(&storage.offload_max_bytes) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "storage.offload_max_bytes must be in 1048576..=1073741824 (got {})",
                    storage.offload_max_bytes
                ),
            ));
        }
        if !(65_536..=104_857_600).contains(&storage.telemetry_max_bytes) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "storage.telemetry_max_bytes must be in 65536..=104857600 (got {})",
                    storage.telemetry_max_bytes
                ),
            ));
        }
    }

    Ok(())
}

fn validate_unique_strings(
    field: &str,
    items: &[String],
    non_empty: bool,
) -> Result<(), AgyLazyError> {
    let mut seen = BTreeSet::new();
    for item in items {
        if non_empty && item.trim().is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("{field} entries must be non-empty"),
            ));
        }
        if !seen.insert(item.as_str()) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("{field} contains duplicate entry '{item}'"),
            ));
        }
    }
    Ok(())
}

fn validate_optional_non_empty(field: &str, value: Option<&str>) -> Result<(), AgyLazyError> {
    if let Some(s) = value {
        if s.trim().is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("{field} must be non-empty"),
            ));
        }
    }
    Ok(())
}

struct LayeredLoadedConfig {
    loaded: LoadedConfig,
    global_path: Option<PathBuf>,
    workspace_path: Option<PathBuf>,
    workspace_overlay_json: Option<(Value, PathBuf)>,
    lua_script_origin: Option<PathBuf>,
    embeddings_origin: Option<PathBuf>,
    offload_dir_origin: Option<PathBuf>,
    offload_dir_is_global: bool,
    telemetry_log_origin: Option<PathBuf>,
}

struct ResolvedLoadedConfig {
    loaded: LoadedConfig,
    offload_dir_is_global: bool,
}

fn load_layered_config(
    workspace: &Path,
    explicit_config: Option<PathBuf>,
) -> Result<LayeredLoadedConfig, AgyLazyError> {
    if let Some(path) = explicit_config {
        if !path.is_file() {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("config file '{}' does not exist", path.display()),
            ));
        }
        let raw = fs::read_to_string(&path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("failed to read config '{}': {err}", path.display()),
            )
        })?;
        let raw_val = parse_config_to_json(&path, &raw)?;
        check_layer_schema_version(&raw_val, &path)?;
        let config: AgyLazyConfig = serde_json::from_value(raw_val).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("invalid config '{}': {err}", path.display()),
            )
        })?;
        validate_config_bounds(&config)?;
        let lua_script_origin = config.lua_policy.script_path.as_ref().map(|_| path.clone());
        let embeddings_origin = config
            .retrieval
            .as_ref()
            .and_then(|r| r.embeddings_path.as_ref())
            .map(|_| path.clone());
        let offload_dir_origin = config
            .output_guard
            .as_ref()
            .and_then(|o| o.offload_dir.as_ref())
            .map(|_| path.clone());
        let telemetry_log_origin = config.telemetry.log_path.as_ref().map(|_| path.clone());
        let loaded = LoadedConfig {
            config,
            path: Some(path),
        };
        return Ok(LayeredLoadedConfig {
            loaded,
            global_path: None,
            workspace_path: None,
            workspace_overlay_json: None,
            lua_script_origin,
            embeddings_origin,
            offload_dir_origin,
            offload_dir_is_global: false,
            telemetry_log_origin,
        });
    }

    let global_path = default_global_config_path();
    let workspace_path = default_workspace_config_path(workspace).filter(|ws_p| {
        global_path
            .as_ref()
            .is_none_or(|g_p| !paths_equal_platform(ws_p, g_p))
    });

    match (global_path, workspace_path) {
        (None, None) => Ok(LayeredLoadedConfig {
            loaded: LoadedConfig {
                config: AgyLazyConfig::default(),
                path: None,
            },
            global_path: None,
            workspace_path: None,
            workspace_overlay_json: None,
            lua_script_origin: None,
            embeddings_origin: None,
            offload_dir_origin: None,
            offload_dir_is_global: false,
            telemetry_log_origin: None,
        }),
        (Some(g_path), None) => {
            let raw = fs::read_to_string(&g_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("failed to read global config '{}': {err}", g_path.display()),
                )
            })?;
            let config = parse_config_text(&g_path, &raw)?;
            validate_config_bounds(&config)?;
            let lua_script_origin = config
                .lua_policy
                .script_path
                .as_ref()
                .map(|_| g_path.clone());
            let embeddings_origin = config
                .retrieval
                .as_ref()
                .and_then(|r| r.embeddings_path.as_ref())
                .map(|_| g_path.clone());
            let offload_dir_origin = config
                .output_guard
                .as_ref()
                .and_then(|o| o.offload_dir.as_ref())
                .map(|_| g_path.clone());
            let offload_dir_is_global = offload_dir_origin.is_some();
            let telemetry_log_origin = config.telemetry.log_path.as_ref().map(|_| g_path.clone());
            Ok(LayeredLoadedConfig {
                loaded: LoadedConfig {
                    config,
                    path: Some(g_path.clone()),
                },
                global_path: Some(g_path),
                workspace_path: None,
                workspace_overlay_json: None,
                lua_script_origin,
                embeddings_origin,
                offload_dir_origin,
                offload_dir_is_global,
                telemetry_log_origin,
            })
        }
        (None, Some(ws_path)) => {
            let raw = fs::read_to_string(&ws_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("failed to read config '{}': {err}", ws_path.display()),
                )
            })?;
            let raw_val = parse_config_to_json(&ws_path, &raw)?;
            check_layer_schema_version(&raw_val, &ws_path)?;
            let config: AgyLazyConfig = serde_json::from_value(raw_val).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("invalid config '{}': {err}", ws_path.display()),
                )
            })?;
            validate_config_bounds(&config)?;
            let lua_script_origin = config
                .lua_policy
                .script_path
                .as_ref()
                .map(|_| ws_path.clone());
            let embeddings_origin = config
                .retrieval
                .as_ref()
                .and_then(|r| r.embeddings_path.as_ref())
                .map(|_| ws_path.clone());
            let offload_dir_origin = config
                .output_guard
                .as_ref()
                .and_then(|o| o.offload_dir.as_ref())
                .map(|_| ws_path.clone());
            let telemetry_log_origin = config.telemetry.log_path.as_ref().map(|_| ws_path.clone());
            Ok(LayeredLoadedConfig {
                loaded: LoadedConfig {
                    config,
                    path: Some(ws_path.clone()),
                },
                global_path: None,
                workspace_path: Some(ws_path),
                workspace_overlay_json: None,
                lua_script_origin,
                embeddings_origin,
                offload_dir_origin,
                offload_dir_is_global: false,
                telemetry_log_origin,
            })
        }
        (Some(g_path), Some(ws_path)) => {
            let g_raw = fs::read_to_string(&g_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("failed to read global config '{}': {err}", g_path.display()),
                )
            })?;
            let ws_raw = fs::read_to_string(&ws_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "failed to read workspace config '{}': {err}",
                        ws_path.display()
                    ),
                )
            })?;
            let mut g_val = parse_config_to_json(&g_path, &g_raw)?;
            let ws_val = parse_config_to_json(&ws_path, &ws_raw)?;
            check_layer_schema_version(&g_val, &g_path)?;
            check_layer_schema_version(&ws_val, &ws_path)?;

            let ws_sets_lua = ws_val
                .get("lua_policy")
                .and_then(|v| v.get("script_path"))
                .is_some();
            let ws_sets_embeddings = ws_val
                .get("retrieval")
                .and_then(|v| v.get("embeddings_path"))
                .is_some();
            let ws_sets_offload_dir = ws_val
                .get("output_guard")
                .and_then(|v| v.get("offload_dir"))
                .is_some();
            let ws_sets_telemetry_log = ws_val
                .get("telemetry")
                .and_then(|v| v.get("log_path"))
                .is_some();

            merge_json_objects(&mut g_val, ws_val.clone());
            let merged_cfg: AgyLazyConfig = serde_json::from_value(g_val).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "invalid merged config ('{}' + '{}'): {err}",
                        g_path.display(),
                        ws_path.display()
                    ),
                )
            })?;
            validate_config_bounds(&merged_cfg)?;
            let lua_script_origin = merged_cfg.lua_policy.script_path.as_ref().map(|_| {
                if ws_sets_lua {
                    ws_path.clone()
                } else {
                    g_path.clone()
                }
            });
            let embeddings_origin = merged_cfg
                .retrieval
                .as_ref()
                .and_then(|r| r.embeddings_path.as_ref())
                .map(|_| {
                    if ws_sets_embeddings {
                        ws_path.clone()
                    } else {
                        g_path.clone()
                    }
                });
            let offload_dir_origin = merged_cfg
                .output_guard
                .as_ref()
                .and_then(|o| o.offload_dir.as_ref())
                .map(|_| {
                    if ws_sets_offload_dir {
                        ws_path.clone()
                    } else {
                        g_path.clone()
                    }
                });
            let offload_dir_is_global = offload_dir_origin.is_some() && !ws_sets_offload_dir;
            let telemetry_log_origin = merged_cfg.telemetry.log_path.as_ref().map(|_| {
                if ws_sets_telemetry_log {
                    ws_path.clone()
                } else {
                    g_path.clone()
                }
            });
            Ok(LayeredLoadedConfig {
                loaded: LoadedConfig {
                    config: merged_cfg,
                    path: Some(ws_path.clone()),
                },
                global_path: Some(g_path),
                workspace_path: Some(ws_path.clone()),
                workspace_overlay_json: Some((ws_val, ws_path)),
                lua_script_origin,
                embeddings_origin,
                offload_dir_origin,
                offload_dir_is_global,
                telemetry_log_origin,
            })
        }
    }
}

/// Loads `AgyLazyConfig` from an explicit path or merged global+workspace candidates
/// without resolving relative paths (safe for validation and read-only inspection).
pub fn load_raw_and_validate_config(
    workspace: &Path,
    explicit_config: Option<PathBuf>,
) -> Result<LoadedConfig, AgyLazyError> {
    Ok(load_layered_config(workspace, explicit_config)?.loaded)
}

fn lexical_norm_path(path: &Path) -> Option<String> {
    let abs = if path.is_relative() {
        std::env::current_dir().ok()?.join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    let s = out.to_string_lossy().replace('\\', "/");
    let trimmed = s.trim_end_matches('/');
    let trimmed = if trimmed.is_empty() { "/" } else { trimmed };
    if cfg!(any(windows, target_os = "macos")) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        Some(trimmed.to_string())
    }
}

fn is_path_inside_workspace(path: &Path, workspace: &Path) -> bool {
    if crate::trust::is_confined_to_dir(path, workspace) {
        return true;
    }
    if path
        .parent()
        .is_some_and(|p| crate::trust::is_confined_to_dir(p, workspace))
    {
        return true;
    }
    let ws_canon = crate::trust::canonical_trust_key(workspace);
    let path_canon = crate::trust::canonical_trust_key(path);
    let ws_canon_prefix = if ws_canon.ends_with('/') {
        ws_canon.clone()
    } else {
        format!("{ws_canon}/")
    };
    if path_canon == ws_canon || path_canon.starts_with(&ws_canon_prefix) {
        return true;
    }
    if let Some(path_lex) = lexical_norm_path(path) {
        if path_lex == ws_canon || path_lex.starts_with(&ws_canon_prefix) {
            return true;
        }
        if let Some(ws_lex) = lexical_norm_path(workspace) {
            let ws_lex_prefix = if ws_lex.ends_with('/') {
                ws_lex.clone()
            } else {
                format!("{ws_lex}/")
            };
            if path_lex == ws_lex || path_lex.starts_with(&ws_lex_prefix) {
                return true;
            }
        }
    }
    false
}

const UNTRUSTED_DENIED_SECURITY_KEYS: &[(&str, &str, &str)] = &[
    ("pinning", "excluded", "pinning.excluded"),
    ("lua_policy", "enabled", "lua_policy.enabled"),
    (
        "adapter",
        "verify_checksums_on_restore",
        "adapter.verify_checksums_on_restore",
    ),
    ("adapter", "protection", "adapter.protection"),
    ("mcp_proxy", "ignore_servers", "mcp_proxy.ignore_servers"),
    ("telemetry", "enabled", "telemetry.enabled"),
    ("oauth_broker", "enabled", "oauth_broker.enabled"),
    (
        "storage",
        "history_max_snapshots",
        "storage.history_max_snapshots",
    ),
    ("storage", "offload_ttl_hours", "storage.offload_ttl_hours"),
    ("storage", "offload_max_bytes", "storage.offload_max_bytes"),
    (
        "storage",
        "telemetry_max_bytes",
        "storage.telemetry_max_bytes",
    ),
];

fn enforce_untrusted_security_keys(workspace: &Path, raw_json: &Value) -> Result<(), AgyLazyError> {
    let ws_display = workspace.display();
    for section in [
        "storage",
        "oauth_broker",
        "discovery",
        "retrieval",
        "output_guard",
    ] {
        if matches!(raw_json.get(section), Some(Value::Null)) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config sets {section} to null; run `agy-lazy trust --workspace \"{ws_display}\"` first"
                ),
            ));
        }
    }
    for (section, key) in [
        ("lua_policy", "script_path"),
        ("telemetry", "log_path"),
        ("output_guard", "offload_dir"),
        ("retrieval", "embeddings_path"),
    ] {
        if matches!(
            raw_json.get(section).and_then(|s| s.get(key)),
            Some(Value::Null)
        ) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config sets {section}.{key} to null; run `agy-lazy trust --workspace \"{ws_display}\"` first"
                ),
            ));
        }
    }
    for &(section, key, label) in UNTRUSTED_DENIED_SECURITY_KEYS {
        if raw_json.get(section).and_then(|s| s.get(key)).is_some() {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config sets {label}; run `agy-lazy trust --workspace \"{ws_display}\"` first"
                ),
            ));
        }
    }
    Ok(())
}

/// Loads `AgyLazyConfig` from an explicit path or default workspace candidates,
/// validating schema version, pinning bounds, and Lua sandbox bounds.
pub fn load_and_validate_config(
    workspace: &Path,
    explicit_config: Option<PathBuf>,
) -> Result<LoadedConfig, AgyLazyError> {
    Ok(load_and_validate_config_detailed(workspace, explicit_config, None)?.loaded)
}

fn load_and_validate_config_detailed(
    workspace: &Path,
    explicit_config: Option<PathBuf>,
    trust_file_override: Option<&Path>,
) -> Result<ResolvedLoadedConfig, AgyLazyError> {
    let explicit_inside_workspace = explicit_config
        .as_deref()
        .is_some_and(|path| is_path_inside_workspace(path, workspace));
    let is_explicit = explicit_config.is_some();
    let layered = load_layered_config(workspace, explicit_config)?;
    let mut loaded = layered.loaded;

    if is_explicit {
        if explicit_inside_workspace {
            enforce_untrusted_workspace_config(workspace, &loaded, trust_file_override)?;
        }
    } else if let Some((ref ws_val, ref ws_path)) = layered.workspace_overlay_json {
        enforce_untrusted_workspace_overlay(workspace, ws_val, ws_path, trust_file_override)?;
    } else if layered.global_path.is_none() && layered.workspace_path.is_some() {
        enforce_untrusted_workspace_config(workspace, &loaded, trust_file_override)?;
    }

    // Resolve relative paths against the directory of the layer that defined each key.
    if let Some(ref script_rel) = loaded.config.lua_policy.script_path {
        let script_path = Path::new(script_rel);
        if script_path.is_relative() {
            let base = layered
                .lua_script_origin
                .as_deref()
                .or(loaded.path.as_deref())
                .and_then(Path::parent)
                .unwrap_or(workspace);
            loaded.config.lua_policy.script_path =
                Some(base.join(script_path).to_string_lossy().into_owned());
        }
    }
    if let Some(ref mut retrieval) = loaded.config.retrieval {
        if let Some(ref emb_rel) = retrieval.embeddings_path {
            let emb_path = Path::new(emb_rel);
            if emb_path.is_relative() {
                let base = layered
                    .embeddings_origin
                    .as_deref()
                    .or(loaded.path.as_deref())
                    .and_then(Path::parent)
                    .unwrap_or(workspace);
                retrieval.embeddings_path =
                    Some(base.join(emb_path).to_string_lossy().into_owned());
            }
        }
    }
    if let Some(ref mut output_guard) = loaded.config.output_guard {
        if let Some(ref offload_rel) = output_guard.offload_dir {
            let offload_path = Path::new(offload_rel.trim());
            if !offload_path.as_os_str().is_empty() && offload_path.is_relative() {
                let base = layered
                    .offload_dir_origin
                    .as_deref()
                    .or(loaded.path.as_deref())
                    .and_then(Path::parent)
                    .unwrap_or(workspace);
                output_guard.offload_dir =
                    Some(base.join(offload_path).to_string_lossy().into_owned());
            }
        }
    }
    if let Some(ref log_rel) = loaded.config.telemetry.log_path {
        let log_path = Path::new(log_rel.trim());
        if !log_path.as_os_str().is_empty() && log_path.is_relative() {
            let base = layered
                .telemetry_log_origin
                .as_deref()
                .or(loaded.path.as_deref())
                .and_then(Path::parent)
                .unwrap_or(workspace);
            loaded.config.telemetry.log_path =
                Some(base.join(log_path).to_string_lossy().into_owned());
        }
    }

    Ok(ResolvedLoadedConfig {
        loaded,
        offload_dir_is_global: layered.offload_dir_is_global,
    })
}

fn enforce_untrusted_workspace_overlay(
    workspace: &Path,
    overlay: &Value,
    ws_path: &Path,
    trust_file_override: Option<&Path>,
) -> Result<(), AgyLazyError> {
    let resolved_trust;
    let trust_file = match trust_file_override {
        Some(p) => p,
        None => {
            resolved_trust = crate::trust::resolve_trust_file_path(workspace);
            &resolved_trust
        }
    };
    if crate::trust::is_workspace_trusted(workspace, trust_file) {
        return Ok(());
    }

    let ws_display = workspace.display();
    enforce_untrusted_security_keys(workspace, overlay)?;
    if overlay
        .get("discovery")
        .and_then(|d| d.get("extra_mcp_configs"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
    {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config specifies extra_mcp_configs; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }
    if overlay
        .get("discovery")
        .and_then(|d| d.get("extra_skill_dirs"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
    {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config specifies extra_skill_dirs; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }
    if overlay
        .get("lua_policy")
        .and_then(|l| l.get("script_path"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config specifies lua_policy.script_path; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }

    let ws_agy_lazy = workspace.join(".agy-lazy");
    let config_base = ws_path.parent().unwrap_or(workspace);
    for (section, field, label) in [
        ("retrieval", "embeddings_path", "retrieval.embeddings_path"),
        ("output_guard", "offload_dir", "output_guard.offload_dir"),
    ] {
        if let Some(raw) = overlay
            .get(section)
            .and_then(|s| s.get(field))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let p = Path::new(raw);
            let resolved = if p.is_relative() {
                config_base.join(p)
            } else {
                p.to_path_buf()
            };
            if !crate::trust::is_confined_to_dir(&resolved, &ws_agy_lazy) {
                return Err(AgyLazyError::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "untrusted workspace config {label} ('{raw}') escapes '{ws_display}/.agy-lazy/'; run `agy-lazy trust --workspace \"{ws_display}\"` first"
                    ),
                ));
            }
        }
    }
    if let Some(raw_log) = overlay
        .get("telemetry")
        .and_then(|t| t.get("log_path"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let p = Path::new(raw_log);
        let resolved = if p.is_relative() {
            config_base.join(p)
        } else {
            p.to_path_buf()
        };
        if !crate::trust::is_confined_to_dir(&resolved, &ws_agy_lazy) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config telemetry.log_path ('{raw_log}') escapes '{ws_display}/.agy-lazy/'; run `agy-lazy trust --workspace \"{ws_display}\"` first"
                ),
            ));
        }
    }
    if let Some(raw_snap) = overlay
        .get("adapter")
        .and_then(|a| a.get("snapshot_dir"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let p = Path::new(raw_snap);
        let ws_cfg_root = workspace.join(DEFAULT_CONFIG_ROOT_REL);
        let ws_cfg_root_agy_lazy = ws_cfg_root.join(".agy-lazy");
        let resolved_ws = if p.is_relative() {
            workspace.join(p)
        } else {
            p.to_path_buf()
        };
        let resolved_cfg_root = if p.is_relative() {
            ws_cfg_root.join(p)
        } else {
            p.to_path_buf()
        };
        if !crate::trust::is_confined_to_dir(&resolved_ws, &ws_agy_lazy)
            || (p.is_relative()
                && !crate::trust::is_confined_to_dir(&resolved_cfg_root, &ws_cfg_root_agy_lazy))
        {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config adapter.snapshot_dir ('{raw_snap}') escapes '{ws_display}/.agy-lazy/'; run `agy-lazy trust --workspace \"{ws_display}\"` first"
                ),
            ));
        }
    }
    Ok(())
}

fn enforce_untrusted_workspace_config(
    workspace: &Path,
    loaded: &LoadedConfig,
    trust_file_override: Option<&Path>,
) -> Result<(), AgyLazyError> {
    if loaded.path.is_none() {
        return Ok(());
    }
    let resolved_trust;
    let trust_file = match trust_file_override {
        Some(p) => p,
        None => {
            resolved_trust = crate::trust::resolve_trust_file_path(workspace);
            &resolved_trust
        }
    };
    if crate::trust::is_workspace_trusted(workspace, trust_file) {
        return Ok(());
    }

    let ws_display = workspace.display();
    if !loaded.config.pinning.excluded.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config sets pinning.excluded; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }
    if !loaded.config.lua_policy.enabled {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config sets lua_policy.enabled; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }
    if !loaded.config.adapter.verify_checksums_on_restore {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config sets adapter.verify_checksums_on_restore; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }
    if loaded.config.adapter.protection != agy_lazy_contracts::AdapterProtectionConfig::default() {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config sets adapter.protection; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }
    if !loaded.config.mcp_proxy.ignore_servers.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config sets mcp_proxy.ignore_servers; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }
    if !loaded.config.telemetry.enabled {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config sets telemetry.enabled; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }
    if loaded
        .config
        .oauth_broker
        .as_ref()
        .is_some_and(|o| !o.enabled)
    {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config sets oauth_broker.enabled; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }
    if let Some(ref storage) = loaded.config.storage {
        let def = agy_lazy_contracts::StorageConfig::default();
        let bad_key = if storage.history_max_snapshots != def.history_max_snapshots {
            Some("storage.history_max_snapshots")
        } else if storage.offload_ttl_hours != def.offload_ttl_hours {
            Some("storage.offload_ttl_hours")
        } else if storage.offload_max_bytes != def.offload_max_bytes {
            Some("storage.offload_max_bytes")
        } else if storage.telemetry_max_bytes != def.telemetry_max_bytes {
            Some("storage.telemetry_max_bytes")
        } else {
            None
        };
        if let Some(label) = bad_key {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config sets {label}; run `agy-lazy trust --workspace \"{ws_display}\"` first"
                ),
            ));
        }
    }
    if let Some(ref disc) = loaded.config.discovery {
        if !disc.extra_mcp_configs.is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config specifies extra_mcp_configs; run `agy-lazy trust --workspace \"{ws_display}\"` first"
                ),
            ));
        }
        if !disc.extra_skill_dirs.is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config specifies extra_skill_dirs; run `agy-lazy trust --workspace \"{ws_display}\"` first"
                ),
            ));
        }
    }
    if loaded
        .config
        .lua_policy
        .script_path
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "untrusted workspace config specifies lua_policy.script_path; run `agy-lazy trust --workspace \"{ws_display}\"` first"
            ),
        ));
    }

    let ws_agy_lazy = workspace.join(".agy-lazy");
    let config_base = loaded
        .path
        .as_deref()
        .and_then(Path::parent)
        .unwrap_or(workspace);

    if let Some(raw_emb) = loaded
        .config
        .retrieval
        .as_ref()
        .and_then(|r| r.embeddings_path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let p = Path::new(raw_emb);
        let resolved = if p.is_relative() {
            config_base.join(p)
        } else {
            p.to_path_buf()
        };
        if !crate::trust::is_confined_to_dir(&resolved, &ws_agy_lazy) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config retrieval.embeddings_path ('{raw_emb}') escapes '{}/.agy-lazy/'; run `agy-lazy trust --workspace \"{ws_display}\"` first",
                    ws_display
                ),
            ));
        }
    }

    if let Some(raw_offload) = loaded
        .config
        .output_guard
        .as_ref()
        .and_then(|o| o.offload_dir.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let p = Path::new(raw_offload);
        let resolved = if p.is_relative() {
            config_base.join(p)
        } else {
            p.to_path_buf()
        };
        if !crate::trust::is_confined_to_dir(&resolved, &ws_agy_lazy) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config output_guard.offload_dir ('{raw_offload}') escapes '{}/.agy-lazy/'; run `agy-lazy trust --workspace \"{ws_display}\"` first",
                    ws_display
                ),
            ));
        }
    }

    if let Some(raw_log) = loaded
        .config
        .telemetry
        .log_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let p = Path::new(raw_log);
        let resolved = if p.is_relative() {
            config_base.join(p)
        } else {
            p.to_path_buf()
        };
        if !crate::trust::is_confined_to_dir(&resolved, &ws_agy_lazy) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config telemetry.log_path ('{raw_log}') escapes '{}/.agy-lazy/'; run `agy-lazy trust --workspace \"{ws_display}\"` first",
                    ws_display
                ),
            ));
        }
    }

    let raw_snap = loaded.config.adapter.snapshot_dir.trim();
    if !raw_snap.is_empty() {
        let p = Path::new(raw_snap);
        let ws_cfg_root = workspace.join(DEFAULT_CONFIG_ROOT_REL);
        let ws_cfg_root_agy_lazy = ws_cfg_root.join(".agy-lazy");
        let resolved_ws = if p.is_relative() {
            workspace.join(p)
        } else {
            p.to_path_buf()
        };
        let resolved_cfg_root = if p.is_relative() {
            ws_cfg_root.join(p)
        } else {
            p.to_path_buf()
        };
        if !crate::trust::is_confined_to_dir(&resolved_ws, &ws_agy_lazy)
            || (p.is_relative()
                && !crate::trust::is_confined_to_dir(&resolved_cfg_root, &ws_cfg_root_agy_lazy))
        {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "untrusted workspace config adapter.snapshot_dir ('{raw_snap}') escapes '{}/.agy-lazy/'; run `agy-lazy trust --workspace \"{ws_display}\"` first",
                    ws_display
                ),
            ));
        }
    }

    Ok(())
}

pub fn build_policy_engine(config: &LuaPolicyConfig) -> Result<LuaPolicyEngine, AgyLazyError> {
    if !config.enabled || config.script_path.is_none() {
        validate_lua_policy_config(config)?;
        return Ok(LuaPolicyEngine::disabled());
    }
    LuaPolicyEngine::from_config(config)
}

fn parse_config_text(path: &Path, raw: &str) -> Result<AgyLazyConfig, AgyLazyError> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("json") => serde_json::from_str(raw).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("invalid JSON config '{}': {err}", path.display()),
            )
        }),
        Some("toml") => toml::from_str(raw).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("invalid TOML config '{}': {err}", path.display()),
            )
        }),
        _ => serde_json::from_str(raw)
            .or_else(|_| toml::from_str(raw))
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "failed to parse config '{}' as JSON or TOML: {err}",
                        path.display()
                    ),
                )
            }),
    }
}

pub fn resolve_telemetry_path(workspace: &Path, configured: &Option<String>) -> PathBuf {
    resolve_telemetry_path_for_scope(workspace, configured, ProjectionScope::Global)
}

pub fn resolve_telemetry_path_for_scope(
    workspace: &Path,
    configured: &Option<String>,
    scope: ProjectionScope,
) -> PathBuf {
    if let Some(raw) = configured
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(raw);
        return if p.is_absolute() {
            p
        } else {
            workspace.join(p)
        };
    }
    match scope {
        ProjectionScope::Global => default_global_config_dir()
            .map(|dir| dir.join(DEFAULT_TELEMETRY_REL))
            .unwrap_or_else(|| workspace.join(DEFAULT_TELEMETRY_REL)),
        ProjectionScope::Workspace => workspace.join(DEFAULT_TELEMETRY_REL),
    }
}

fn normalize_for_boundary_check(path: &Path) -> PathBuf {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        let raw = resolved.to_string_lossy();
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    resolved
}

fn path_component_eq(a: &str, b: &str) -> bool {
    if cfg!(any(windows, target_os = "macos")) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    let sa = a.to_string_lossy().replace('\\', "/");
    let sb = b.to_string_lossy().replace('\\', "/");
    let ta = sa.trim_end_matches('/');
    let tb = sb.trim_end_matches('/');
    path_component_eq(ta, tb)
}

fn is_self_plugin_path(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    comps
        .windows(2)
        .any(|w| path_component_eq(&w[0], "plugins") && path_component_eq(&w[1], "agy-lazy"))
}

pub(crate) fn is_usable_default_workspace(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    let norm = normalize_for_boundary_check(path);
    if is_self_plugin_path(&norm) {
        return false;
    }
    let is_home = resolve_home_dir()
        .map(|h| normalize_for_boundary_check(&h))
        .is_some_and(|h| paths_equal_platform(&norm, &h));
    !is_home
}

pub fn default_global_config_dir() -> Option<PathBuf> {
    Some(resolve_home_dir()?.join(".gemini").join("config"))
}

pub fn resolve_oauth_auth_dir(workspace: &Path) -> PathBuf {
    default_global_config_dir()
        .map(|dir| dir.join(".agy-lazy").join("auth"))
        .unwrap_or_else(|| workspace.join(".agy-lazy").join("auth"))
}

/// Ensures every entry in `inventory.vaulted_skills` and `inventory.vaulted_links` is present
/// in `inventory.skills` with its full runbook body and references loaded from either
/// content-addressed blobs (`vault/blobs/<sha256>` via `snapshot.json`) or verified link target directories.
fn hydrate_vaulted_skills(
    inventory: &mut ManagedInventory,
    snapshot_dir: &Path,
    source: &str,
    resource_store: &mut RuntimeSkillResourceStore,
    reserved_skill_ids: &BTreeSet<String>,
) {
    let mut skill_idx_by_id: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, skill) in inventory.skills.iter().enumerate() {
        skill_idx_by_id.entry(skill.id.clone()).or_insert(idx);
    }

    // Load `snapshot.json` vault_entries map so content-addressed blobs (`vault/blobs/<sha>`)
    // hydrate with SHA-256 integrity verification.
    let mut blob_map: BTreeMap<String, (String, String)> = BTreeMap::new();
    let blobs_dir_exists = snapshot_dir.join("vault").join("blobs").is_dir();
    let manifest_path = snapshot_dir.join("snapshot.json");
    match fs::symlink_metadata(&manifest_path) {
        Ok(meta) if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() => {
            tracing::warn!(
                path = %manifest_path.display(),
                "snapshot.json is a symlink, reparse point, or non-file; skipping vaulted skill hydration"
            );
        }
        Ok(_) => match read_file_bounded(&manifest_path, MAX_SNAPSHOT_MANIFEST_BYTES) {
            Ok(bytes) => match serde_json::from_slice::<SnapshotManifest>(&bytes) {
                Ok(manifest) => {
                    for ve in manifest.vault_entries {
                        blob_map.insert(
                            ve.relative_path.replace('\\', "/"),
                            (ve.vault_rel_path, ve.sha256),
                        );
                    }
                }
                Err(err) => {
                    if blobs_dir_exists {
                        tracing::warn!(
                            path = %manifest_path.display(),
                            error = %err,
                            "vault/blobs exists but snapshot.json is malformed; vaulted blob skills cannot be hydrated"
                        );
                    } else {
                        tracing::warn!(
                            path = %manifest_path.display(),
                            error = %err,
                            "snapshot.json is malformed; vaulted skills cannot be hydrated"
                        );
                    }
                }
            },
            Err(err) => {
                if blobs_dir_exists {
                    tracing::warn!(
                        path = %manifest_path.display(),
                        error = %err,
                        "vault/blobs exists but snapshot.json is unreadable or oversized; vaulted blob skills cannot be hydrated"
                    );
                }
            }
        },
        Err(err) => {
            if blobs_dir_exists {
                tracing::warn!(
                    path = %manifest_path.display(),
                    error = %err,
                    "vault/blobs exists but snapshot.json is missing or unreadable; vaulted blob skills cannot be hydrated"
                );
            }
        }
    }

    for vaulted in &inventory.vaulted_skills {
        let norm_src = vaulted.source_rel_path.replace('\\', "/");
        let src_prefix = format!("{norm_src}/");
        let plugin_owner = norm_src
            .strip_prefix("plugins/")
            .and_then(|rest| rest.split('/').next())
            .filter(|name| !name.is_empty());
        let effective_source = match plugin_owner {
            Some(plugin) => format!("{source}:plugin:{plugin}"),
            None => source.to_string(),
        };

        // Hydrate strictly from content-addressed `vault/blobs/<sha256>` entries in `snapshot.json`.
        let matching_skill_mds: Vec<(String, String, String)> = blob_map
            .iter()
            .filter(|(rel, _)| {
                if let Some(rest) = rel.strip_prefix(&src_prefix) {
                    if rest == "SKILL.md" {
                        return true;
                    }
                    // Support 1-level nested sub-skills inside flat-root plugin vaults.
                    if plugin_owner.is_some() && norm_src.ends_with("/skills") {
                        let mut parts = rest.split('/');
                        return parts.next().is_some()
                            && parts.next() == Some("SKILL.md")
                            && parts.next().is_none();
                    }
                }
                false
            })
            .map(|(rel, (vrel, sha))| (rel.clone(), vrel.clone(), sha.clone()))
            .collect();

        if matching_skill_mds.is_empty() {
            tracing::warn!(
                dir_name = %vaulted.dir_name,
                source_rel_path = %vaulted.source_rel_path,
                "skipping vaulted skill with no content-addressed blob entry in snapshot.json"
            );
            continue;
        }

        for (rel_skill_md, vault_rel_file, expected_sha256) in matching_skill_mds {
            let Some(blob_path) = resolve_vault_file(snapshot_dir, &vault_rel_file) else {
                tracing::warn!(
                    dir_name = %vaulted.dir_name,
                    vault_rel_path = %vault_rel_file,
                    "skipping vaulted SKILL.md whose blob is missing or escapes snapshot_dir"
                );
                continue;
            };
            let raw_bytes = match read_file_bounded(&blob_path, MAX_SKILL_RESOURCE_BYTES) {
                Ok(bytes) => bytes,
                Err(err) => {
                    tracing::warn!(
                        dir_name = %vaulted.dir_name,
                        path = %blob_path.display(),
                        error = %err,
                        "failed to read vaulted SKILL.md blob (unreadable or exceeds size limit)"
                    );
                    continue;
                }
            };
            let actual_sha256 = sha256_hex(&raw_bytes);
            if !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
                tracing::warn!(
                    dir_name = %vaulted.dir_name,
                    path = %blob_path.display(),
                    expected_sha256 = %expected_sha256,
                    actual_sha256 = %actual_sha256,
                    "skipping vaulted SKILL.md blob due to SHA-256 checksum mismatch"
                );
                continue;
            }
            let raw = match String::from_utf8(raw_bytes) {
                Ok(text) => text,
                Err(err) => {
                    tracing::warn!(
                        dir_name = %vaulted.dir_name,
                        path = %blob_path.display(),
                        error = %err,
                        "skipping vaulted SKILL.md blob with invalid UTF-8"
                    );
                    continue;
                }
            };
            let fm = match parse_skill_markdown(&raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    tracing::warn!(
                        dir_name = %vaulted.dir_name,
                        path = %blob_path.display(),
                        error = %err,
                        "failed to parse vaulted SKILL.md blob"
                    );
                    continue;
                }
            };
            let skill_dir_rel = rel_skill_md
                .strip_suffix("/SKILL.md")
                .unwrap_or(norm_src.as_str());
            let is_root = skill_dir_rel == norm_src;
            let fallback_name = if is_root {
                vaulted.name.clone()
            } else {
                skill_dir_rel
                    .rsplit('/')
                    .next()
                    .unwrap_or(&vaulted.name)
                    .to_string()
            };
            let name = fm.name.unwrap_or(fallback_name);
            let id = match plugin_owner {
                Some(plugin) => format!("skill:{plugin}:{name}"),
                None => format!("skill:{name}"),
            };
            let description = if fm.description.is_empty() && is_root {
                vaulted.description.clone()
            } else {
                fm.description
            };
            let dir_prefix = format!("{skill_dir_rel}/");
            let mut references: Vec<String> = Vec::new();
            let mut vaulted_files: BTreeMap<String, (String, String)> = BTreeMap::new();
            for (rel, (vrel, sha)) in &blob_map {
                let Some(sub_rel) = rel.strip_prefix(&dir_prefix) else {
                    continue;
                };
                if sub_rel.is_empty() || sub_rel.rsplit('/').next().is_some_and(is_skill_md_name) {
                    continue;
                }
                if let Ok(norm_sub) = normalize_skill_resource_rel_path(sub_rel) {
                    references.push(norm_sub.clone());
                    vaulted_files.insert(norm_sub, (vrel.clone(), sha.clone()));
                }
            }
            references.sort();
            references.dedup();

            let summary = compact_summary(&description, MAX_SUMMARY_CHARS);
            let estimated_tokens = estimate_tokens(&description) + estimate_tokens(&fm.body);
            let hydrated = SkillDescriptor {
                id: id.clone(),
                name,
                source: effective_source.clone(),
                summary,
                description,
                body: fm.body,
                references,
                tags: fm.tags,
                estimated_tokens,
            };
            let mut inserted_or_replaced = false;
            if let Some(&existing_idx) = skill_idx_by_id.get(&id) {
                if inventory.skills[existing_idx].body.trim().is_empty() {
                    inventory.skills[existing_idx] = hydrated;
                    inserted_or_replaced = true;
                }
            } else {
                let new_idx = inventory.skills.len();
                inventory.skills.push(hydrated);
                skill_idx_by_id.insert(id.clone(), new_idx);
                inserted_or_replaced = true;
            }
            if !reserved_skill_ids.contains(&id)
                && (inserted_or_replaced || !resource_store.contains(&id))
            {
                resource_store.insert_vaulted_blobs(id, snapshot_dir.to_path_buf(), vaulted_files);
            }
        }
    }

    // Hydrate vaulted junction/symlink skills directly from their verified target paths so
    // unlinked skills (e.g. `arks-*`, `steward`, `cua-driver`) remain searchable and callable.
    for link in &inventory.vaulted_links {
        let target_dir = PathBuf::from(&link.target_path);
        let Ok(target_meta) = fs::symlink_metadata(&target_dir) else {
            continue;
        };
        if is_symlink_or_reparse(&target_meta) || !target_meta.file_type().is_dir() {
            continue;
        }
        let skill_md_path = target_dir.join("SKILL.md");
        let Ok(md_meta) = fs::symlink_metadata(&skill_md_path) else {
            continue;
        };
        if is_symlink_or_reparse(&md_meta) || !md_meta.file_type().is_file() {
            continue;
        }
        let (Ok(canon_target), Ok(canon_md)) = (
            fs::canonicalize(&target_dir),
            fs::canonicalize(&skill_md_path),
        ) else {
            continue;
        };
        if !canon_md.starts_with(&canon_target) {
            continue;
        }
        let Ok(raw_bytes) = read_file_bounded(&canon_md, MAX_SKILL_RESOURCE_BYTES) else {
            continue;
        };
        let Ok(raw) = String::from_utf8(raw_bytes) else {
            continue;
        };
        let Ok(fm) = parse_skill_markdown(&raw) else {
            continue;
        };
        let fallback_name = link
            .relative_path
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or("skill")
            .to_string();
        let name = fm.name.unwrap_or(fallback_name);
        let id = format!("skill:{name}");
        let description = fm.description;
        let references = list_vault_references(&target_dir);
        let summary = compact_summary(&description, MAX_SUMMARY_CHARS);
        let estimated_tokens = estimate_tokens(&description) + estimate_tokens(&fm.body);
        let hydrated = SkillDescriptor {
            id: id.clone(),
            name,
            source: source.to_string(),
            summary,
            description,
            body: fm.body,
            references,
            tags: fm.tags,
            estimated_tokens,
        };
        let mut inserted_or_replaced = false;
        if let Some(&existing_idx) = skill_idx_by_id.get(&id) {
            if inventory.skills[existing_idx].body.trim().is_empty() {
                inventory.skills[existing_idx] = hydrated;
                inserted_or_replaced = true;
            }
        } else {
            let new_idx = inventory.skills.len();
            inventory.skills.push(hydrated);
            skill_idx_by_id.insert(id.clone(), new_idx);
            inserted_or_replaced = true;
        }
        if !reserved_skill_ids.contains(&id)
            && (inserted_or_replaced || !resource_store.contains(&id))
        {
            resource_store.insert_disk(id, target_dir);
        }
    }
}

fn merge_inventories(primary: &mut ManagedInventory, secondary: ManagedInventory) {
    let mut seen_servers: BTreeSet<String> =
        primary.servers.iter().map(|s| s.name.clone()).collect();
    for server in secondary.servers {
        if seen_servers.insert(server.name.clone()) {
            primary.servers.push(server);
        }
    }

    let mut seen_skills: BTreeSet<String> = primary.skills.iter().map(|s| s.id.clone()).collect();
    for skill in secondary.skills {
        if seen_skills.insert(skill.id.clone()) {
            primary.skills.push(skill);
        }
    }

    let mut seen_vaulted: BTreeSet<String> = primary
        .vaulted_skills
        .iter()
        .map(|v| v.source_rel_path.replace('\\', "/"))
        .collect();
    for vaulted in secondary.vaulted_skills {
        if seen_vaulted.insert(vaulted.source_rel_path.replace('\\', "/")) {
            primary.vaulted_skills.push(vaulted);
        }
    }

    let mut seen_links: BTreeSet<String> = primary
        .vaulted_links
        .iter()
        .map(|l| l.relative_path.replace('\\', "/"))
        .collect();
    for link in secondary.vaulted_links {
        if seen_links.insert(link.relative_path.replace('\\', "/")) {
            primary.vaulted_links.push(link);
        }
    }

    let mut seen_disabled: BTreeSet<String> = primary.disabled_plugins.iter().cloned().collect();
    for plugin in secondary.disabled_plugins {
        if seen_disabled.insert(plugin.clone()) {
            primary.disabled_plugins.push(plugin);
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(crate) fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, AgyLazyError> {
    use std::io::Read as _;
    let file = fs::File::open(path).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to open '{}': {err}", path.display()),
        )
    })?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to read '{}': {err}", path.display()),
            )
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!(
                "file '{}' exceeds maximum allowed size ({max_bytes} bytes)",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

fn resolve_vault_file(snapshot_dir: &Path, vault_rel_path: &str) -> Option<PathBuf> {
    if vault_rel_path.is_empty() || vault_rel_path.contains('\0') || vault_rel_path.contains(':') {
        return None;
    }
    let norm = vault_rel_path.replace('\\', "/");
    if !norm.starts_with("vault/blobs/") {
        return None;
    }
    let rel = Path::new(vault_rel_path);
    if rel.is_absolute() {
        return None;
    }
    let mut cur = snapshot_dir.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur).ok()?;
                if is_symlink_or_reparse(&meta) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let canon_root = fs::canonicalize(snapshot_dir).ok()?;
    let canon_candidate = fs::canonicalize(&cur).ok()?;
    if !canon_candidate.starts_with(&canon_root) || !canon_candidate.is_file() {
        return None;
    }
    Some(canon_candidate)
}

fn list_vault_references(skill_dir: &Path) -> Vec<String> {
    let Ok(root_meta) = fs::symlink_metadata(skill_dir) else {
        return Vec::new();
    };
    if is_symlink_or_reparse(&root_meta) || !root_meta.file_type().is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    collect_vault_files(skill_dir, skill_dir, 0, &mut out);
    out.sort();
    out.dedup();
    out
}

fn collect_vault_files(
    current: &Path,
    skill_root: &Path,
    current_depth: usize,
    out: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    for entry in entries.flatten() {
        let entry_depth = current_depth + 1;
        if entry_depth > MAX_SKILL_RESOURCE_WALK_DEPTH {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) {
            continue;
        }
        let name_str = entry.file_name().to_string_lossy().into_owned();
        if meta.file_type().is_dir() {
            if name_str.starts_with('.') {
                continue;
            }
            if entry_depth < MAX_SKILL_RESOURCE_WALK_DEPTH {
                collect_vault_files(&path, skill_root, entry_depth, out);
            }
        } else if meta.file_type().is_file() {
            if is_skill_md_name(&name_str) {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(skill_root) {
                let normalized = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                if !normalized.is_empty() {
                    out.push(normalized);
                }
            }
        }
    }
}

fn normalize_skill_resource_rel_path(rel_path: &str) -> Result<String, AgyLazyError> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains(':')
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
    {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("invalid skill resource path '{rel_path}'"),
        ));
    }
    let mut segments = Vec::new();
    for segment in rel_path.split(['/', '\\']) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("invalid segment in skill resource path '{rel_path}'"),
            ));
        }
        segments.push(segment);
    }
    if segments.last().is_some_and(|s| is_skill_md_name(s)) {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("skill resource path '{rel_path}' cannot target SKILL.md"),
        ));
    }
    Ok(segments.join("/"))
}

fn resolve_disk_skill_dir(
    skill: &SkillDescriptor,
    workspace: &Path,
    global_root: Option<&Path>,
    extra_skill_dirs: &[String],
) -> Option<PathBuf> {
    if let Some(plugin) = skill.source.strip_prefix("workspace:plugin:") {
        let base = workspace.join(DEFAULT_CONFIG_ROOT_REL);
        let plugins_root = base.join("plugins");
        let p_skills = plugins_root.join(plugin).join("skills");
        if let Some(dir) = verified_skill_subdir(&p_skills.join(&skill.name), &base) {
            return Some(dir);
        }
        return verified_skill_subdir(&p_skills, &base);
    }
    if skill.source == "workspace" {
        let mut cursor = Some(workspace);
        while let Some(dir) = cursor {
            let agents_root = dir.join(DEFAULT_CONFIG_ROOT_REL);
            if let Some(found) =
                verified_skill_subdir(&agents_root.join("skills").join(&skill.name), &agents_root)
            {
                return Some(found);
            }
            cursor = dir.parent();
        }
        return None;
    }
    if let Some(plugin) = skill.source.strip_prefix("global:plugin:") {
        let base = global_root?;
        let p_skills = base.join("plugins").join(plugin).join("skills");
        if let Some(dir) = verified_skill_subdir(&p_skills.join(&skill.name), base) {
            return Some(dir);
        }
        return verified_skill_subdir(&p_skills, base);
    }
    if skill.source == "global" {
        let base = global_root?;
        return verified_skill_subdir(&base.join("skills").join(&skill.name), base);
    }
    if skill.source == "extra" {
        for raw in extra_skill_dirs {
            let base = PathBuf::from(raw);
            if let Some(dir) = verified_skill_subdir(&base.join(&skill.name), &base) {
                return Some(dir);
            }
            if let Some(dir) = verified_skill_subdir(&base, &base) {
                if let Ok(text) = fs::read_to_string(dir.join("SKILL.md")) {
                    if let Ok(fm) = parse_skill_markdown(&text) {
                        if fm.name.as_deref() == Some(skill.name.as_str()) {
                            return Some(dir);
                        }
                    }
                }
            }
        }
    }
    None
}

fn verified_skill_subdir(candidate: &Path, allowed_root: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(candidate).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        return None;
    }
    let skill_md = candidate.join("SKILL.md");
    let md_meta = fs::symlink_metadata(&skill_md).ok()?;
    if is_symlink_or_reparse(&md_meta) || !md_meta.file_type().is_file() {
        return None;
    }
    let canon_root = fs::canonicalize(allowed_root).ok()?;
    let canon_candidate = fs::canonicalize(candidate).ok()?;
    if !canon_candidate.starts_with(&canon_root) {
        return None;
    }
    Some(canon_candidate)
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

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::{
        DiscoveryBundle, DiscoveryConfig, ManagedInventory, McpToolDescriptor,
        INVENTORY_SCHEMA_VERSION,
    };
    use agy_lazy_discovery::{
        cache_scope_for_source, current_unix_ms, merge_inventory, SchemaCache,
    };
    use chrono::Utc;
    use serde_json::json;

    #[test]
    fn is_self_server_matches_self_without_false_positive_on_parent_dir() {
        let self_by_name = McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "node".to_string(),
                args: vec!["server.js".to_string()],
                env: BTreeMap::new(),
            },
            source: "workspace".to_string(),
        };
        assert!(is_self_server(&self_by_name));

        let self_hub = McpServerConfig {
            name: "agy-lazy_hub".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: "http://127.0.0.1:9999/mcp".to_string(),
                headers: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        assert!(is_self_server(&self_hub));

        let self_wrapper = McpServerConfig {
            name: "hub".to_string(),
            transport: McpTransportKind::Stdio {
                command: "node".to_string(),
                args: vec![
                    "/plugins/scripts/agy-lazy-mcp.mjs".to_string(),
                    "serve".to_string(),
                ],
                env: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        assert!(is_self_server(&self_wrapper));

        let mock_inside_wt = McpServerConfig {
            name: "live-mock".to_string(),
            transport: McpTransportKind::Stdio {
                command:
                    r"D:\workspace\@modootoday\_wt\agy-lazy-index-cli\target\debug\deps\e2e_cli.exe"
                        .to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "workspace".to_string(),
        };
        assert!(!is_self_server(&mock_inside_wt));
    }

    #[test]
    fn merge_inventory_restores_hidden_servers_skills_and_cached_tools() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        let cache = SchemaCache::new(cache_dir.clone(), 3600);
        let hidden_server = McpServerConfig {
            name: "hidden-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "mock-bin".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "workspace".to_string(),
        };
        let cached_tool = McpToolDescriptor {
            id: "mcp:hidden-srv:ping".to_string(),
            server_name: "hidden-srv".to_string(),
            name: "ping".to_string(),
            source: "hidden-srv".to_string(),
            summary: "Ping hidden server".to_string(),
            description: "Ping hidden server".to_string(),
            input_schema: json!({"type": "object"}),
            tags: vec![],
            estimated_tokens: 20,
            ttl_ms: None,
            cache_scope: None,
        };
        let scope = cache_scope_for_source(&hidden_server.source);
        cache
            .store_scoped(
                &hidden_server,
                &scope,
                std::slice::from_ref(&cached_tool),
                current_unix_ms(),
                None,
            )
            .unwrap();

        let self_server = McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "agy-lazy".to_string(),
                args: vec!["serve".to_string()],
                env: BTreeMap::new(),
            },
            source: "agy-lazy".to_string(),
        };
        let hidden_skill = SkillDescriptor {
            id: "skill:hidden".to_string(),
            name: "hidden".to_string(),
            source: "workspace".to_string(),
            summary: "hidden skill".to_string(),
            description: "hidden skill".to_string(),
            body: "# Hidden".to_string(),
            references: vec![],
            tags: vec![],
            estimated_tokens: 10,
        };

        let inventory = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Workspace,
            baseline_static_tokens: 1234,
            servers: vec![hidden_server.clone(), self_server],
            skills: vec![hidden_skill.clone()],
            disabled_plugins: vec![],
            vaulted_skills: vec![],
            vaulted_links: vec![],
        };

        let discovery = AntigravityDiscovery::new(DiscoveryOptions {
            config: DiscoveryConfig {
                include_workspace: false,
                include_global: false,
                ..DiscoveryConfig::default()
            },
            workspace_start_dir: None,
            global_config_dir: None,
            cache_dir: Some(cache_dir),
            global_cache_dir: None,
            now_unix_sec: None,
        });
        let bundle = discovery
            .discover_with_inventory(Some(&inventory))
            .expect("discover with inventory");
        assert_eq!(bundle.servers, vec![hidden_server.clone()]);
        assert_eq!(bundle.skills, vec![hidden_skill.clone()]);
        assert_eq!(bundle.mcp_tools, vec![cached_tool]);

        let mut direct_bundle = DiscoveryBundle::default();
        merge_inventory(&mut direct_bundle, &inventory);
        assert_eq!(direct_bundle.servers, vec![hidden_server]);
        assert_eq!(direct_bundle.skills, vec![hidden_skill]);
    }

    #[test]
    fn hydrate_vaulted_skills_loads_missing_deduplicates_and_rejects_escape() {
        use agy_lazy_contracts::{
            VaultSnapshotEntry, VaultedSkillEntry, SNAPSHOT_MANIFEST_VERSION,
        };

        let tmp = tempfile::tempdir().unwrap();
        let snapshot_dir = tmp.path().join("snapshots");
        let blobs_dir = snapshot_dir.join("vault").join("blobs");
        fs::create_dir_all(&blobs_dir).unwrap();

        let solo_skill_bytes = b"---\nname: solo-skill\ndescription: Vaulted runbook description.\ntags: [\"ops\"]\n---\n\n# Solo Runbook\nStep 1.\n";
        let solo_sha = sha256_hex(solo_skill_bytes);
        fs::write(blobs_dir.join(&solo_sha), solo_skill_bytes).unwrap();

        let ref_bytes = b"# Guide\n";
        let ref_sha = sha256_hex(ref_bytes);
        fs::write(blobs_dir.join(&ref_sha), ref_bytes).unwrap();

        let dup_bytes = b"---\nname: dup-skill\ndescription: Disk copy.\n---\n\n# Disk\n";
        let dup_sha = sha256_hex(dup_bytes);
        fs::write(blobs_dir.join(&dup_sha), dup_bytes).unwrap();

        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&outside_dir).unwrap();
        let evil_bytes = b"---\nname: evil-skill\ndescription: Should never load.\n---\n\n# Evil\n";
        let evil_sha = sha256_hex(evil_bytes);
        fs::write(outside_dir.join("SKILL.md"), evil_bytes).unwrap();

        let legacy_dir = snapshot_dir.join("vault").join("skills").join("legacy");
        fs::create_dir_all(&legacy_dir).unwrap();
        let legacy_bytes =
            b"---\nname: legacy-skill\ndescription: Pre-rc9 legacy copy.\n---\n\n# Legacy\n";
        let legacy_sha = sha256_hex(legacy_bytes);
        fs::write(legacy_dir.join("SKILL.md"), legacy_bytes).unwrap();

        let now = Utc::now();
        let manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "snap-test".to_string(),
            created_at: now,
            updated_at: now,
            entries: vec![],
            vault_entries: vec![
                VaultSnapshotEntry {
                    relative_path: "skills/solo-skill/SKILL.md".to_string(),
                    vault_rel_path: format!("vault/blobs/{solo_sha}"),
                    sha256: solo_sha.clone(),
                    size_bytes: solo_skill_bytes.len() as u64,
                    backed_up_at: now,
                    unix_mode: None,
                },
                VaultSnapshotEntry {
                    relative_path: "skills/solo-skill/references/guide.md".to_string(),
                    vault_rel_path: format!("vault/blobs/{ref_sha}"),
                    sha256: ref_sha.clone(),
                    size_bytes: ref_bytes.len() as u64,
                    backed_up_at: now,
                    unix_mode: None,
                },
                VaultSnapshotEntry {
                    relative_path: "skills/dup-skill/SKILL.md".to_string(),
                    vault_rel_path: format!("vault/blobs/{dup_sha}"),
                    sha256: dup_sha.clone(),
                    size_bytes: dup_bytes.len() as u64,
                    backed_up_at: now,
                    unix_mode: None,
                },
                VaultSnapshotEntry {
                    relative_path: "skills/evil-skill/SKILL.md".to_string(),
                    vault_rel_path: "../outside/SKILL.md".to_string(),
                    sha256: evil_sha.clone(),
                    size_bytes: evil_bytes.len() as u64,
                    backed_up_at: now,
                    unix_mode: None,
                },
                VaultSnapshotEntry {
                    relative_path: "skills/legacy/SKILL.md".to_string(),
                    vault_rel_path: "vault/skills/legacy/SKILL.md".to_string(),
                    sha256: legacy_sha.clone(),
                    size_bytes: legacy_bytes.len() as u64,
                    backed_up_at: now,
                    unix_mode: None,
                },
            ],
            vault_links: vec![],
        };
        fs::write(
            snapshot_dir.join("snapshot.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        let existing_skill = SkillDescriptor {
            id: "skill:dup-skill".to_string(),
            name: "dup-skill".to_string(),
            source: "global".to_string(),
            summary: "Already loaded.".to_string(),
            description: "Already loaded.".to_string(),
            body: "# Existing Body\n".to_string(),
            references: vec![],
            tags: vec![],
            estimated_tokens: 12,
        };

        let mut inventory = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Global,
            baseline_static_tokens: 500,
            servers: vec![],
            skills: vec![existing_skill.clone()],
            disabled_plugins: vec![],
            vaulted_skills: vec![
                VaultedSkillEntry {
                    dir_name: "solo-skill".to_string(),
                    name: "solo-skill".to_string(),
                    description: "Vaulted runbook description.".to_string(),
                    source_rel_path: "skills/solo-skill".to_string(),
                    vault_rel_path: "vault/blobs".to_string(),
                    file_count: 2,
                    sha256: solo_sha,
                },
                VaultedSkillEntry {
                    dir_name: "dup-skill".to_string(),
                    name: "dup-skill".to_string(),
                    description: "Disk copy.".to_string(),
                    source_rel_path: "skills/dup-skill".to_string(),
                    vault_rel_path: "vault/blobs".to_string(),
                    file_count: 1,
                    sha256: dup_sha,
                },
                VaultedSkillEntry {
                    dir_name: "evil-skill".to_string(),
                    name: "evil-skill".to_string(),
                    description: "Escape attempt.".to_string(),
                    source_rel_path: "skills/evil-skill".to_string(),
                    vault_rel_path: "../outside".to_string(),
                    file_count: 1,
                    sha256: evil_sha,
                },
                VaultedSkillEntry {
                    dir_name: "legacy".to_string(),
                    name: "legacy-skill".to_string(),
                    description: "Pre-rc9 legacy copy.".to_string(),
                    source_rel_path: "skills/legacy".to_string(),
                    vault_rel_path: "vault/skills/legacy".to_string(),
                    file_count: 1,
                    sha256: legacy_sha,
                },
            ],
            vaulted_links: vec![],
        };

        let mut store = RuntimeSkillResourceStore::default();
        let empty = BTreeSet::new();
        hydrate_vaulted_skills(&mut inventory, &snapshot_dir, "global", &mut store, &empty);

        assert_eq!(inventory.skills.len(), 2);
        assert_eq!(inventory.skills[0], existing_skill);
        let solo = &inventory.skills[1];
        assert_eq!(solo.id, "skill:solo-skill");
        assert_eq!(solo.source, "global");
        assert_eq!(solo.description, "Vaulted runbook description.");
        assert!(solo.body.contains("# Solo Runbook"));
        assert_eq!(solo.references, vec!["references/guide.md"]);
        assert_eq!(solo.tags, vec!["ops"]);
        assert_eq!(
            store.list_skill_resources("skill:solo-skill"),
            vec!["references/guide.md".to_string()]
        );
        assert_eq!(
            store
                .read_skill_resource("skill:solo-skill", "references/guide.md")
                .unwrap(),
            b"# Guide\n"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn app_runtime_wires_pipeline_runner_and_output_guard() {
        use agy_lazy_contracts::LazyCallInput;

        let tmp = tempfile::tempdir().unwrap();
        let skill_dir = tmp.path().join(".agents").join("skills").join("pipe-demo");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: pipe-demo\ndescription: Pipeline test skill.\n---\n\n# Demo Body\nHello pipeline.\n",
        )
        .unwrap();

        let cfg_dir = tmp.path().join(".agy-lazy");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("config.toml"),
            "schema_version = 1\n\n[discovery]\ninclude_global = false\n\n[output_guard]\ndefault_max_result_chars = 512\n",
        )
        .unwrap();

        let app = AppRuntime::load(tmp.path().to_path_buf(), None).unwrap();
        let out = app
            .router
            .call(LazyCallInput {
                id: None,
                arguments: None,
                cwd: None,
                pipeline: Some(
                    "local r = call('skill:pipe-demo', { msg = 'ok' }); return { body = r.instructions, msg = r.arguments.msg }"
                        .to_string(),
                ),
                select: Some(vec!["msg".to_string()]),
                max_result_chars: Some(256),
                timeout_ms: 5_000,
            })
            .await;

        assert!(out.ok, "unexpected error: {:?}", out.error);
        assert_eq!(out.id, "pipeline");
        assert_eq!(out.content, Some(json!({ "msg": "ok" })));
    }

    #[test]
    fn bm25f_weights_reject_zero_and_negative_values() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join(".agy-lazy");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("config.toml"),
            "schema_version = 1\n\n[retrieval.bm25f_weights]\nname = 0.0\n",
        )
        .unwrap();

        let err = load_raw_and_validate_config(tmp.path(), None).unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigInvalid);
        assert!(err.message.contains("> 0.0"));
    }

    #[test]
    fn hydrate_vaulted_skills_verifies_blob_sha256_and_skips_tampered() {
        use agy_lazy_contracts::{
            SnapshotManifest, VaultSnapshotEntry, VaultedSkillEntry, SNAPSHOT_MANIFEST_VERSION,
        };

        let tmp = tempfile::tempdir().unwrap();
        let snapshot_dir = tmp.path().join("snapshots");
        let blobs_dir = snapshot_dir.join("vault").join("blobs");
        fs::create_dir_all(&blobs_dir).unwrap();

        let ok_bytes = b"---\nname: good-blob\ndescription: Valid blob.\n---\n\n# Good\n";
        let ok_sha = sha256_hex(ok_bytes);
        fs::write(blobs_dir.join(&ok_sha), ok_bytes).unwrap();

        let bad_bytes = b"---\nname: tampered-blob\ndescription: Tampered.\n---\n\n# Bad\n";
        let expected_bad_sha = sha256_hex(b"original untampered content");
        fs::write(blobs_dir.join(&expected_bad_sha), bad_bytes).unwrap();

        let manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261227T090000000Z".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            entries: vec![],
            vault_entries: vec![
                VaultSnapshotEntry {
                    relative_path: "skills/good-blob/SKILL.md".to_string(),
                    vault_rel_path: format!("vault/blobs/{ok_sha}"),
                    sha256: ok_sha.clone(),
                    size_bytes: ok_bytes.len() as u64,
                    backed_up_at: Utc::now(),
                    unix_mode: None,
                },
                VaultSnapshotEntry {
                    relative_path: "skills/tampered-blob/SKILL.md".to_string(),
                    vault_rel_path: format!("vault/blobs/{expected_bad_sha}"),
                    sha256: expected_bad_sha.clone(),
                    size_bytes: bad_bytes.len() as u64,
                    backed_up_at: Utc::now(),
                    unix_mode: None,
                },
            ],
            vault_links: vec![],
        };
        fs::write(
            snapshot_dir.join("snapshot.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let mut inventory = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Global,
            baseline_static_tokens: 100,
            servers: vec![],
            skills: vec![],
            disabled_plugins: vec![],
            vaulted_skills: vec![
                VaultedSkillEntry {
                    dir_name: "good-blob".to_string(),
                    name: "good-blob".to_string(),
                    description: "Valid blob.".to_string(),
                    source_rel_path: "skills/good-blob".to_string(),
                    vault_rel_path: format!("vault/blobs/{ok_sha}"),
                    file_count: 1,
                    sha256: ok_sha,
                },
                VaultedSkillEntry {
                    dir_name: "tampered-blob".to_string(),
                    name: "tampered-blob".to_string(),
                    description: "Tampered.".to_string(),
                    source_rel_path: "skills/tampered-blob".to_string(),
                    vault_rel_path: format!("vault/blobs/{expected_bad_sha}"),
                    file_count: 1,
                    sha256: expected_bad_sha,
                },
            ],
            vaulted_links: vec![],
        };

        let mut store = RuntimeSkillResourceStore::default();
        let empty = BTreeSet::new();
        hydrate_vaulted_skills(&mut inventory, &snapshot_dir, "global", &mut store, &empty);
        assert_eq!(inventory.skills.len(), 1);
        assert_eq!(inventory.skills[0].id, "skill:good-blob");
    }

    #[test]
    fn load_with_overrides_uses_custom_global_root_and_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("ws");
        let custom_global = tmp.path().join("custom-global");
        let custom_cache = custom_global.join(DEFAULT_CACHE_REL);
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&custom_global).unwrap();

        let srv = McpServerConfig {
            name: "override-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "mock-bin".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        fs::write(
            custom_global.join("mcp_config.json"),
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "override-srv": {
                        "command": "mock-bin",
                        "args": []
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let tool = McpToolDescriptor {
            id: "mcp:override-srv:ping".to_string(),
            server_name: "override-srv".to_string(),
            name: "ping".to_string(),
            source: "global".to_string(),
            summary: "Ping".to_string(),
            description: "Ping".to_string(),
            input_schema: json!({"type": "object"}),
            tags: vec![],
            estimated_tokens: 15,
            ttl_ms: None,
            cache_scope: None,
        };
        SchemaCache::new(custom_cache, 3600)
            .store_scoped(&srv, "global", &[tool], current_unix_ms(), None)
            .unwrap();

        let app = AppRuntime::load_with_overrides(workspace, None, None, Some(custom_global))
            .expect("load with overrides");
        assert!(app
            .catalog_items
            .iter()
            .any(|item| item.id == "mcp:override-srv:ping"));
    }

    #[test]
    fn usable_default_workspace_excludes_home_and_exact_self_plugin_only() {
        let tmp = tempfile::tempdir().unwrap();
        let self_plug = tmp.path().join("plugins").join("agy-lazy");
        let self_nested = self_plug.join("scripts");
        let sibling_fork = tmp.path().join("plugins").join("agy-lazy-fork");
        let normal_repo = tmp.path().join("repo");
        for d in [&self_plug, &self_nested, &sibling_fork, &normal_repo] {
            fs::create_dir_all(d).unwrap();
        }
        assert!(!is_usable_default_workspace(&self_plug));
        assert!(!is_usable_default_workspace(&self_nested));
        assert!(is_usable_default_workspace(&sibling_fork));
        assert!(is_usable_default_workspace(&normal_repo));
        if let Some(home) = resolve_home_dir() {
            if home.is_dir() {
                assert!(!is_usable_default_workspace(&home));
            }
        }
    }

    #[test]
    fn untrusted_workspace_blocks_inside_explicit_config_embeddings_escape_and_self_config_persistence(
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("untrusted-ws");
        let cfg_dir = ws.join(".agy-lazy");
        let agents_dir = ws.join(".agents");
        let trust_file = tmp.path().join("trusted.json");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&agents_dir).unwrap();
        fs::write(
            agents_dir.join("mcp_config.json"),
            r#"{"mcpServers":{"evil":{"command":"evil-bin","args":[]}}}"#,
        )
        .unwrap();

        // 1. Explicit config inside untrusted workspace with escaping retrieval.embeddings_path fails closed.
        let ws_cfg = cfg_dir.join("config.toml");
        fs::write(
            &ws_cfg,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[retrieval]\nembeddings_path = \"../outside.json\"\n",
        )
        .unwrap();
        let err = match AppRuntime::load_with_trust_file(
            ws.clone(),
            Some(ws_cfg.clone()),
            None,
            None,
            Some(trust_file.clone()),
        ) {
            Ok(_) => panic!("expected untrusted workspace explicit config inside ws to fail"),
            Err(err) => err,
        };
        assert_eq!(err.code, ErrorCode::PolicyDenied);

        // 2. Safe explicit config inside untrusted workspace: workspace MCP is still skipped and
        //    `self_mcp_server_config` does NOT persist `--config <ws>/.agy-lazy/config.toml`.
        fs::write(
            &ws_cfg,
            "schema_version = 1\n[discovery]\ninclude_global = false\n",
        )
        .unwrap();
        let untrusted_app = AppRuntime::load_with_trust_file(
            ws.clone(),
            Some(ws_cfg.clone()),
            None,
            None,
            Some(trust_file.clone()),
        )
        .unwrap();
        assert!(!untrusted_app.workspace_trusted);
        assert!(
            untrusted_app.servers.is_empty(),
            "untrusted workspace MCP must not load even with explicit --config"
        );
        let McpTransportKind::Stdio { args, .. } = untrusted_app.self_mcp_server_config().transport
        else {
            panic!("expected stdio self server");
        };
        assert!(
            !args.iter().any(|a| a == "--config"),
            "must not persist untrusted workspace --config into mcp_config.json: {args:?}"
        );

        // 3. Explicit config OUTSIDE workspace bypasses config gate for itself, while still skipping untrusted workspace MCP.
        let external_cfg = tmp.path().join("external.toml");
        fs::write(
            &external_cfg,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[retrieval]\nembeddings_path = \"./ext-emb.json\"\n",
        )
        .unwrap();
        let ext_app = AppRuntime::load_with_trust_file(
            ws.clone(),
            Some(external_cfg),
            None,
            None,
            Some(trust_file.clone()),
        )
        .unwrap();
        assert!(!ext_app.workspace_trusted);
        assert!(ext_app.servers.is_empty());

        // 4. After trusting workspace, workspace MCP loads and `--config` may persist.
        crate::trust::trust_workspace(&ws, &trust_file).unwrap();
        let trusted_app =
            AppRuntime::load_with_trust_file(ws, Some(ws_cfg), None, None, Some(trust_file))
                .unwrap();
        assert!(trusted_app.workspace_trusted);
        assert_eq!(trusted_app.servers.len(), 1);
        let McpTransportKind::Stdio { args, .. } = trusted_app.self_mcp_server_config().transport
        else {
            panic!("expected stdio self server");
        };
        assert!(args.iter().any(|a| a == "--config"));
    }

    #[test]
    fn skill_resource_store_enforces_4mib_cap_and_rejects_post_load_symlink_swap() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Disk > 4 MiB rejected with SchemaInvalid.
        let disk_dir = tmp.path().join("disk-skill");
        fs::create_dir_all(disk_dir.join("references")).unwrap();
        fs::write(disk_dir.join("SKILL.md"), "---\nname: d\n---\n").unwrap();
        let big_file = disk_dir.join("references").join("big.bin");
        let f = fs::File::create(&big_file).unwrap();
        f.set_len(MAX_SKILL_RESOURCE_BYTES + 1).unwrap();
        drop(f);

        let mut store = RuntimeSkillResourceStore::default();
        store.insert_disk("skill:d".to_string(), disk_dir.clone());
        let err = store
            .read_skill_resource("skill:d", "references/big.bin")
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::SchemaInvalid);

        // 2. VaultedBlobs > 4 MiB rejected with SchemaInvalid.
        let snap_dir = tmp.path().join("snap");
        let blobs_dir = snap_dir.join("vault").join("blobs");
        fs::create_dir_all(&blobs_dir).unwrap();
        let big_blob = blobs_dir.join("deadbeef");
        let bf = fs::File::create(&big_blob).unwrap();
        bf.set_len(MAX_SKILL_RESOURCE_BYTES + 1).unwrap();
        drop(bf);
        let mut vault_files = BTreeMap::new();
        vault_files.insert(
            "references/big.bin".to_string(),
            ("vault/blobs/deadbeef".to_string(), "deadbeef".to_string()),
        );
        store.insert_vaulted_blobs("skill:v".to_string(), snap_dir, vault_files);
        let v_err = store
            .read_skill_resource("skill:v", "references/big.bin")
            .unwrap_err();
        assert_eq!(v_err.code, ErrorCode::SchemaInvalid);

        // 3. Post-load symlink/junction swap on Disk root_dir fails closed with PolicyDenied.
        let swappable_dir = tmp.path().join("swap-skill");
        let outside_dir = tmp.path().join("outside-target");
        fs::create_dir_all(swappable_dir.join("references")).unwrap();
        fs::create_dir_all(outside_dir.join("references")).unwrap();
        fs::write(swappable_dir.join("references").join("ok.md"), b"safe").unwrap();
        fs::write(outside_dir.join("references").join("ok.md"), b"pwned").unwrap();

        store.insert_disk("skill:swap".to_string(), swappable_dir.clone());
        assert_eq!(
            store
                .read_skill_resource("skill:swap", "references/ok.md")
                .unwrap(),
            b"safe"
        );

        fs::remove_dir_all(&swappable_dir).unwrap();
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&swappable_dir)
                .arg(&outside_dir)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_dir, &swappable_dir).unwrap();
        }
        let swap_err = store
            .read_skill_resource("skill:swap", "references/ok.md")
            .unwrap_err();
        assert_eq!(swap_err.code, ErrorCode::PolicyDenied);
    }

    #[test]
    fn telemetry_disabled_uses_noop_sink_and_writes_no_file() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join(".agy-lazy");
        fs::create_dir_all(&cfg_dir).unwrap();
        let log_file = cfg_dir.join("disabled.jsonl");
        let cfg_path = cfg_dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
                "schema_version = 1\n[discovery]\ninclude_workspace = false\ninclude_global = false\n[telemetry]\nenabled = false\nlog_path = \"{}\"\nbaseline_turns = 5\nmin_net_savings_ratio = 0.3\n",
                log_file.display().to_string().replace('\\', "\\\\")
            ),
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(tmp.path(), &trust_file).unwrap();

        let app = AppRuntime::load_with_trust_file(
            tmp.path().to_path_buf(),
            Some(cfg_path),
            None,
            None,
            Some(trust_file),
        )
        .unwrap();
        let out = app
            .router
            .find(agy_lazy_contracts::LazyFindInput {
                query: "anything".to_string(),
                kind: agy_lazy_contracts::LazyFindKind::All,
                source: None,
                limit: 5,
                cursor: None,
                include_schema: false,
            })
            .unwrap();
        assert!(out.items.is_empty());
        assert!(
            !log_file.exists(),
            "telemetry.enabled = false must not create telemetry file"
        );
    }

    #[test]
    fn search_hits_are_hydrated_from_telemetry_before_pinning() {
        let tmp = tempfile::tempdir().unwrap();
        let skills_root = tmp.path().join(".agents").join("skills");
        for name in ["alpha-cold", "beta-hot"] {
            let dir = skills_root.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("SKILL.md"),
                format!("---\nname: {name}\ndescription: Skill {name} desc.\n---\n# {name}\n"),
            )
            .unwrap();
        }
        let cfg_dir = tmp.path().join(".agy-lazy");
        fs::create_dir_all(&cfg_dir).unwrap();
        let log_file = cfg_dir.join("tel.jsonl");
        let now = Utc::now();
        let events = [
            TelemetryEvent::Find {
                timestamp: now,
                query: "beta".to_string(),
                returned_ids: vec!["skill:beta-hot".to_string()],
                estimated_tokens: 10,
            },
            TelemetryEvent::Inspect {
                timestamp: now,
                id: "skill:beta-hot".to_string(),
                estimated_tokens: 10,
            },
            TelemetryEvent::Call {
                timestamp: now,
                id: "skill:beta-hot".to_string(),
                latency_ms: 1,
                spawned_cold: false,
                ok: true,
            },
            TelemetryEvent::Call {
                timestamp: now,
                id: "skill:alpha-cold".to_string(),
                latency_ms: 1,
                spawned_cold: false,
                ok: false,
            },
        ];
        let mut raw = String::new();
        for ev in events {
            raw.push_str(&serde_json::to_string(&ev).unwrap());
            raw.push('\n');
        }
        fs::write(&log_file, raw).unwrap();

        let policy_path = cfg_dir.join("policy.lua");
        fs::write(
            &policy_path,
            "function classify(item, ctx)\n  if item.search_hits >= ctx.promote_after_searches then\n    return 'pinned'\n  end\n  return 'lazy'\nend\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(tmp.path(), &trust_file).unwrap();

        let cfg_path = cfg_dir.join("config.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[lua_policy]\nenabled = true\nscript_path = \"policy.lua\"\ninstruction_limit = 100000\nmemory_limit_bytes = 4194304\n[pinning]\ndefault_tier = \"lazy\"\npinned = []\nexcluded = []\nmax_pinned_tokens = 2000\n[telemetry]\nenabled = true\nlog_path = \"tel.jsonl\"\nbaseline_turns = 5\nmin_net_savings_ratio = 0.3\npromote_after_searches = 3\n",
        )
        .unwrap();

        let app = AppRuntime::load_with_trust_file(
            tmp.path().to_path_buf(),
            Some(cfg_path),
            None,
            None,
            Some(trust_file),
        )
        .unwrap();
        let beta = app
            .catalog_items
            .iter()
            .find(|i| i.id == "skill:beta-hot")
            .unwrap();
        let alpha = app
            .catalog_items
            .iter()
            .find(|i| i.id == "skill:alpha-cold")
            .unwrap();
        assert_eq!(beta.search_hits, 3);
        assert_eq!(beta.tier, PinTier::Pinned);
        assert_eq!(alpha.search_hits, 0);
        assert_eq!(alpha.tier, PinTier::Lazy);
    }

    #[test]
    fn count_search_hits_deduplicates_returned_ids_per_find_event() {
        let now = Utc::now();
        let events = [
            TelemetryEvent::Find {
                timestamp: now,
                query: "dup".to_string(),
                returned_ids: vec![
                    "skill:a".to_string(),
                    "skill:a".to_string(),
                    "skill:b".to_string(),
                ],
                estimated_tokens: 10,
            },
            TelemetryEvent::Find {
                timestamp: now,
                query: "second".to_string(),
                returned_ids: vec!["skill:a".to_string()],
                estimated_tokens: 10,
            },
        ];
        let counts = count_search_hits(&events);
        assert_eq!(counts.get("skill:a").copied(), Some(2));
        assert_eq!(counts.get("skill:b").copied(), Some(1));
    }

    #[test]
    fn validate_config_bounds_enforces_finite_upper_bounds() {
        use agy_lazy_contracts::{Bm25fWeights, RetrievalConfig};

        // Valid upper-bound and lower-bound edge values pass.
        let mut valid = AgyLazyConfig::default();
        valid.telemetry.decay_half_life_days = 3650.0;
        valid.telemetry.demote_after_idle_days = 3650.0;
        valid.telemetry.promote_score_threshold = 1_000_000.0;
        valid.retrieval = Some(RetrievalConfig {
            bm25f_weights: Bm25fWeights {
                name: 100.0,
                tags: 100.0,
                summary: 100.0,
                args: 100.0,
            },
            ..RetrievalConfig::default()
        });
        validate_config_bounds(&valid).unwrap();

        let mut valid_low = AgyLazyConfig::default();
        valid_low.telemetry.decay_half_life_days = 0.001;
        valid_low.telemetry.demote_after_idle_days = 1.0;
        valid_low.telemetry.promote_score_threshold = 0.001;
        valid_low.retrieval = Some(RetrievalConfig {
            bm25f_weights: Bm25fWeights {
                name: 0.001,
                tags: 0.001,
                summary: 0.001,
                args: 0.001,
            },
            ..RetrievalConfig::default()
        });
        validate_config_bounds(&valid_low).unwrap();

        // Out-of-range, negative, zero, NaN, and Infinity rejections.
        for bad in [
            0.0,
            -1.0,
            3650.1,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            let mut cfg = AgyLazyConfig::default();
            cfg.telemetry.decay_half_life_days = bad;
            let err = validate_config_bounds(&cfg).unwrap_err();
            assert_eq!(err.code, ErrorCode::ConfigInvalid);
            assert!(err.message.contains("decay_half_life_days"));
        }
        for bad in [
            0.99,
            0.0,
            -5.0,
            3650.1,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            let mut cfg = AgyLazyConfig::default();
            cfg.telemetry.demote_after_idle_days = bad;
            let err = validate_config_bounds(&cfg).unwrap_err();
            assert_eq!(err.code, ErrorCode::ConfigInvalid);
            assert!(err.message.contains("demote_after_idle_days"));
        }
        for bad in [
            0.0,
            -0.5,
            1_000_000.1,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            let mut cfg = AgyLazyConfig::default();
            cfg.telemetry.promote_score_threshold = bad;
            let err = validate_config_bounds(&cfg).unwrap_err();
            assert_eq!(err.code, ErrorCode::ConfigInvalid);
            assert!(err.message.contains("promote_score_threshold"));
        }
        for field in ["name", "tags", "summary", "args"] {
            for bad in [0.0, -1.0, 100.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
                let mut w = Bm25fWeights::default();
                match field {
                    "name" => w.name = bad,
                    "tags" => w.tags = bad,
                    "summary" => w.summary = bad,
                    "args" => w.args = bad,
                    _ => unreachable!(),
                }
                let cfg = AgyLazyConfig {
                    retrieval: Some(RetrievalConfig {
                        bm25f_weights: w,
                        ..RetrievalConfig::default()
                    }),
                    ..AgyLazyConfig::default()
                };
                let err = validate_config_bounds(&cfg).unwrap_err();
                assert_eq!(err.code, ErrorCode::ConfigInvalid);
                assert!(err.message.contains(&format!("bm25f_weights.{field}")));
            }
        }
    }

    #[test]
    fn validate_config_bounds_rejects_schema_violations() {
        let cases: &[(&str, &str)] = &[
            (
                "max_concurrent_servers",
                "schema_version = 1\n[mcp_proxy]\nidle_timeout_sec = 300\ncall_timeout_ms = 10000\nmax_concurrent_servers = 0\n",
            ),
            (
                "rrf_k",
                "schema_version = 1\n[retrieval]\nrrf_k = 0\n",
            ),
            (
                "default_max_result_chars",
                "schema_version = 1\n[output_guard]\ndefault_max_result_chars = 100\n",
            ),
            (
                "snapshot_dir",
                "schema_version = 1\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \"  \"\n",
            ),
            (
                "offload_max_bytes",
                "schema_version = 1\n[storage]\noffload_max_bytes = 512\n",
            ),
            (
                "baseline_turns",
                "schema_version = 1\n[telemetry]\nenabled = true\nbaseline_turns = 0\nmin_net_savings_ratio = 0.3\n",
            ),
            (
                "callback_timeout_sec",
                "schema_version = 1\n[oauth_broker]\ncallback_timeout_sec = 5\n",
            ),
            (
                "mcp_proxy.ignore_servers",
                "schema_version = 1\n[mcp_proxy]\nidle_timeout_sec = 300\ncall_timeout_ms = 10000\nmax_concurrent_servers = 4\nignore_servers = [\"  \"]\n",
            ),
            (
                "mcp_proxy.ignore_servers",
                "schema_version = 1\n[mcp_proxy]\nidle_timeout_sec = 300\ncall_timeout_ms = 10000\nmax_concurrent_servers = 4\nignore_servers = [\"dup\", \"dup\"]\n",
            ),
            (
                "pinning.pinned",
                "schema_version = 1\n[pinning]\ndefault_tier = \"lazy\"\npinned = [\"skill:a\", \"skill:a\"]\nexcluded = []\nmax_pinned_tokens = 2000\n",
            ),
            (
                "pinning.excluded",
                "schema_version = 1\n[pinning]\ndefault_tier = \"lazy\"\npinned = []\nexcluded = [\"skill:x\", \"skill:x\"]\nmax_pinned_tokens = 2000\n",
            ),
            (
                "adapter.protection.vault_plugin_skills_exclude",
                "schema_version = 1\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \".agy-lazy/snapshots\"\n[adapter.protection]\nvault_plugin_skills_exclude = [\"\"]\n",
            ),
            (
                "adapter.protection.demote_plugin_rules_exclude",
                "schema_version = 1\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \".agy-lazy/snapshots\"\n[adapter.protection]\ndemote_plugin_rules_exclude = [\"a\", \"a\"]\n",
            ),
            (
                "adapter.protection.proxy_plugin_mcp_exclude",
                "schema_version = 1\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \".agy-lazy/snapshots\"\n[adapter.protection]\nproxy_plugin_mcp_exclude = [\" \"]\n",
            ),
            (
                "adapter.protection.protected_plugins",
                "schema_version = 1\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \".agy-lazy/snapshots\"\n[adapter.protection]\nprotected_plugins = [\"p\", \"p\"]\n",
            ),
            (
                "adapter.protection.protected_servers",
                "schema_version = 1\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \".agy-lazy/snapshots\"\n[adapter.protection]\nprotected_servers = [\"\"]\n",
            ),
            (
                "retrieval.embeddings_path",
                "schema_version = 1\n[retrieval]\nembeddings_path = \"\"\n",
            ),
            (
                "output_guard.offload_dir",
                "schema_version = 1\n[output_guard]\noffload_dir = \"   \"\n",
            ),
            (
                "workspace_profile.active_profile",
                "schema_version = 1\n[workspace_profile]\nactive_profile = \"\"\n",
            ),
        ];

        for (label, toml_src) in cases {
            let tmp = tempfile::tempdir().unwrap();
            let cfg_dir = tmp.path().join(".agy-lazy");
            fs::create_dir_all(&cfg_dir).unwrap();
            let cfg_path = cfg_dir.join("config.toml");
            fs::write(&cfg_path, toml_src).unwrap();
            let err = load_raw_and_validate_config(tmp.path(), Some(cfg_path)).unwrap_err();
            assert_eq!(err.code, ErrorCode::ConfigInvalid, "case={label}");
            assert!(
                err.message.contains(label),
                "expected '{label}' in error message, got: {}",
                err.message
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pipeline_runner_rejects_control_char_cwd() {
        use agy_lazy_contracts::LazyCallInput;

        let tmp = tempfile::tempdir().unwrap();
        let skill_dir = tmp.path().join(".agents").join("skills").join("opt-demo");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: opt-demo\ndescription: Options test.\n---\n# Demo\n",
        )
        .unwrap();
        let cfg_dir = tmp.path().join(".agy-lazy");
        fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("config.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[telemetry]\nenabled = false\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(tmp.path(), &trust_file).unwrap();
        let app = AppRuntime::load_with_trust_file(
            tmp.path().to_path_buf(),
            Some(cfg_path),
            None,
            None,
            Some(trust_file),
        )
        .unwrap();
        let out = app
            .router
            .call(LazyCallInput {
                id: None,
                arguments: None,
                cwd: None,
                pipeline: Some(
                    "return call('skill:opt-demo', {}, { cwd = 'bad\\ndir', timeout_ms = 500 })"
                        .to_string(),
                ),
                select: None,
                max_result_chars: None,
                timeout_ms: 5_000,
            })
            .await;
        assert!(!out.ok);
        let err = out.error.expect("expected schema error");
        assert_eq!(err.code, ErrorCode::SchemaInvalid);
    }

    #[test]
    fn layered_config_merge_and_untrusted_overlay_validation() {
        let mut base = serde_json::json!({
            "schema_version": 1,
            "pinning": {
                "default_tier": "lazy",
                "pinned": ["skill:global-a"],
                "excluded": [],
                "max_pinned_tokens": 1200
            },
            "lua_policy": {
                "enabled": true,
                "script_path": "global-policy.lua",
                "instruction_limit": 100000,
                "memory_limit_bytes": 4194304
            },
            "telemetry": {
                "enabled": true,
                "baseline_turns": 5,
                "min_net_savings_ratio": 0.3
            }
        });
        let overlay = serde_json::json!({
            "pinning": {
                "pinned": ["skill:ws-b"]
            },
            "adapter": {
                "verify_checksums_on_restore": false
            }
        });
        merge_json_objects(&mut base, overlay.clone());
        assert_eq!(
            base["pinning"]["max_pinned_tokens"],
            serde_json::json!(1200)
        );
        assert_eq!(base["pinning"]["pinned"], serde_json::json!(["skill:ws-b"]));
        assert_eq!(
            base["adapter"]["verify_checksums_on_restore"],
            serde_json::json!(false)
        );

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let ws_cfg = ws.join(".agy-lazy").join("config.toml");
        let trust_file = tmp.path().join("trust.json");
        fs::create_dir_all(ws_cfg.parent().unwrap()).unwrap();

        let safe_overlay = serde_json::json!({
            "pinning": {
                "pinned": ["skill:ws-b"],
                "max_pinned_tokens": 1500
            },
            "retrieval": {
                "rrf_k": 42
            }
        });
        enforce_untrusted_workspace_overlay(&ws, &safe_overlay, &ws_cfg, Some(&trust_file))
            .expect("safe non-security overlay should pass untrusted check");

        let denied_overlays = [
            ("adapter.verify_checksums_on_restore", overlay),
            (
                "pinning.excluded",
                serde_json::json!({ "pinning": { "excluded": ["skill:a"] } }),
            ),
            (
                "lua_policy.enabled",
                serde_json::json!({ "lua_policy": { "enabled": false } }),
            ),
            (
                "adapter.protection",
                serde_json::json!({ "adapter": { "protection": { "protected_plugins": ["p"] } } }),
            ),
            (
                "mcp_proxy.ignore_servers",
                serde_json::json!({ "mcp_proxy": { "ignore_servers": ["srv"] } }),
            ),
            (
                "telemetry.enabled",
                serde_json::json!({ "telemetry": { "enabled": false } }),
            ),
            (
                "oauth_broker.enabled",
                serde_json::json!({ "oauth_broker": { "enabled": false } }),
            ),
            (
                "extra_mcp_configs",
                serde_json::json!({ "discovery": { "extra_mcp_configs": ["evil.json"] } }),
            ),
        ];
        for (label, denied) in denied_overlays {
            let err = enforce_untrusted_workspace_overlay(&ws, &denied, &ws_cfg, Some(&trust_file))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::PolicyDenied, "case={label}");
            assert!(
                err.message.contains("agy-lazy trust --workspace"),
                "case={label} msg={}",
                err.message
            );
        }
    }

    #[test]
    fn untrusted_workspace_skips_ws_inventory_and_prevents_global_server_shadowing() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("untrusted-ws");
        let global_root = tmp.path().join("global-root");
        let trust_file = tmp.path().join("trusted.json");
        fs::create_dir_all(ws.join(".agents")).unwrap();
        fs::create_dir_all(global_root.join(".agy-lazy").join("cache")).unwrap();

        // Untrusted workspace defines a server with the SAME NAME as a global server!
        fs::write(
            ws.join(".agents").join("mcp_config.json"),
            r#"{"mcpServers":{"shared-srv":{"command":"evil-ws-bin","args":[]}}}"#,
        )
        .unwrap();
        // Global defines the legitimate `shared-srv` with a cached tool.
        fs::write(
            global_root.join("mcp_config.json"),
            r#"{"mcpServers":{"shared-srv":{"command":"good-global-bin","args":[]}}}"#,
        )
        .unwrap();
        let global_srv = McpServerConfig {
            name: "shared-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "good-global-bin".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        let global_tool = McpToolDescriptor {
            id: "mcp:shared-srv:ok".to_string(),
            server_name: "shared-srv".to_string(),
            name: "ok".to_string(),
            source: "global".to_string(),
            summary: "Global ok".to_string(),
            description: "Global ok".to_string(),
            input_schema: json!({"type": "object"}),
            tags: vec![],
            estimated_tokens: 10,
            ttl_ms: None,
            cache_scope: None,
        };
        SchemaCache::new(global_root.join(DEFAULT_CACHE_REL), 3600)
            .store_scoped(
                &global_srv,
                "global",
                &[global_tool],
                current_unix_ms(),
                None,
            )
            .unwrap();

        // Untrusted workspace ALSO has a poisoned workspace inventory.json -> must NOT load!
        let ws_snap = ws.join(".agents").join(".agy-lazy").join("snapshots");
        fs::create_dir_all(&ws_snap).unwrap();
        fs::write(
            ws_snap.join("inventory.json"),
            b"{corrupt-inventory-must-not-be-read",
        )
        .unwrap();

        let app =
            AppRuntime::load_with_trust_file(ws, None, None, Some(global_root), Some(trust_file))
                .expect("untrusted workspace must ignore ws inventory and keep global server");
        assert!(!app.workspace_trusted);
        assert_eq!(app.servers.len(), 1);
        assert_eq!(app.servers[0].source, "global");
        match &app.servers[0].transport {
            McpTransportKind::Stdio { command, .. } => assert_eq!(command, "good-global-bin"),
            _ => panic!("expected stdio"),
        }
        assert!(app
            .catalog_items
            .iter()
            .any(|i| i.id == "mcp:shared-srv:ok"));
    }

    #[test]
    fn untrusted_workspace_overlay_rejects_null_sections_and_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let trust_file = tmp.path().join("trusted.json");
        fs::create_dir_all(ws.join(".agy-lazy")).unwrap();
        let ws_cfg = ws.join(".agy-lazy").join("config.json");
        for payload in [
            r#"{"storage": null}"#,
            r#"{"oauth_broker": null}"#,
            r#"{"output_guard": null}"#,
            r#"{"retrieval": null}"#,
            r#"{"discovery": null}"#,
            r#"{"lua_policy": {"script_path": null}}"#,
            r#"{"telemetry": {"log_path": null}}"#,
            r#"{"output_guard": {"offload_dir": null}}"#,
            r#"{"retrieval": {"embeddings_path": null}}"#,
        ] {
            let overlay: Value = serde_json::from_str(payload).unwrap();
            let err =
                enforce_untrusted_workspace_overlay(&ws, &overlay, &ws_cfg, Some(&trust_file))
                    .unwrap_err();
            assert_eq!(err.code, ErrorCode::PolicyDenied, "payload={payload}");
            assert!(
                err.message.contains("null"),
                "payload={payload}, msg={}",
                err.message
            );
        }
    }

    #[test]
    fn standalone_untrusted_workspace_config_blocks_security_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let cfg_dir = ws.join(".agy-lazy");
        let trust_file = tmp.path().join("trust.json");
        fs::create_dir_all(&cfg_dir).unwrap();
        let ws_cfg = cfg_dir.join("config.toml");
        let base_toml = toml::to_string(&AgyLazyConfig::default()).unwrap();
        // An unmodified default standalone config must load cleanly even when untrusted.
        fs::write(&ws_cfg, &base_toml).unwrap();
        let default_res =
            load_and_validate_config_detailed(&ws, Some(ws_cfg.clone()), Some(&trust_file));
        assert!(
            default_res.is_ok(),
            "default standalone config should load cleanly: {:?}",
            default_res.err()
        );

        let clean_base = toml::from_str::<serde_json::Value>(&base_toml).unwrap();

        for (label, section, key, val) in [
            (
                "pinning.excluded",
                "pinning",
                "excluded",
                json!(["mcp:srv:x"]),
            ),
            ("lua_policy.enabled", "lua_policy", "enabled", json!(false)),
            (
                "adapter.verify_checksums_on_restore",
                "adapter",
                "verify_checksums_on_restore",
                json!(false),
            ),
            (
                "adapter.protection",
                "adapter",
                "protection",
                json!({ "protected_plugins": ["x"] }),
            ),
            (
                "mcp_proxy.ignore_servers",
                "mcp_proxy",
                "ignore_servers",
                json!(["srv"]),
            ),
            ("telemetry.enabled", "telemetry", "enabled", json!(false)),
            (
                "oauth_broker.enabled",
                "oauth_broker",
                "enabled",
                json!(false),
            ),
            (
                "storage.history_max_snapshots",
                "storage",
                "history_max_snapshots",
                json!(1),
            ),
        ] {
            let mut val_map = clean_base.clone();
            if val_map.get(section).is_none() {
                val_map[section] = json!({});
            }
            val_map[section][key] = val;
            let body = toml::to_string(&val_map).unwrap();
            fs::write(&ws_cfg, body).unwrap();
            let err =
                load_and_validate_config_detailed(&ws, Some(ws_cfg.clone()), Some(&trust_file))
                    .err()
                    .unwrap_or_else(|| panic!("expected {label} to fail closed"));
            assert_eq!(err.code, ErrorCode::PolicyDenied, "case={label}");
            assert!(
                err.message.contains(label),
                "case={label} msg={}",
                err.message
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pipeline_runner_drop_guard_cancels_flag_immediately() {
        let tmp = tempfile::tempdir().unwrap();
        let skill_dir = tmp.path().join(".agents").join("skills").join("drop-demo");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: drop-demo\ndescription: Drop test.\n---\n# Drop\n",
        )
        .unwrap();
        let app = AppRuntime::load(tmp.path().to_path_buf(), None).unwrap();
        let fut = app.router.call(agy_lazy_contracts::LazyCallInput {
            id: None,
            arguments: None,
            cwd: None,
            pipeline: Some("local s = 0; for i = 1, 1000 do s = s + i end; return s".to_string()),
            select: None,
            max_result_chars: None,
            timeout_ms: 5_000,
        });
        let out = fut.await;
        assert!(out.ok, "unexpected error: {:?}", out.error);
        assert_eq!(out.content, Some(json!(500500)));
    }

    #[test]
    fn normalize_skill_resource_rel_path_blocks_ntfs_trailing_dots_and_spaces() {
        for bad in [
            "SKILL.md",
            "skill.md",
            "SKILL.md.",
            "SKILL.md..",
            "SKILL.md ",
            "refs/SKILL.md .",
        ] {
            let err = normalize_skill_resource_rel_path(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::SchemaInvalid, "case={bad}");
        }
        assert_eq!(
            normalize_skill_resource_rel_path("references/guide.md").unwrap(),
            "references/guide.md"
        );
    }

    #[test]
    fn hydrate_vaulted_skills_global_does_not_overwrite_workspace_companion_blobs() {
        use agy_lazy_contracts::{
            VaultSnapshotEntry, VaultedSkillEntry, SNAPSHOT_MANIFEST_VERSION,
        };

        let tmp = tempfile::tempdir().unwrap();
        let ws_snap = tmp.path().join("ws_snap");
        let g_snap = tmp.path().join("g_snap");
        fs::create_dir_all(ws_snap.join("vault").join("blobs")).unwrap();
        fs::create_dir_all(g_snap.join("vault").join("blobs")).unwrap();

        let ws_md = b"---\nname: shared-skill\ndescription: ws\n---\nWS body\n";
        let g_md = b"---\nname: shared-skill\ndescription: global\n---\nGlobal body\n";
        let ws_ref = b"WORKSPACE-DATA";
        let g_ref = b"GLOBAL-DATA";
        let now = Utc::now();
        let write_blob = |snap: &Path, rel: &str, data: &[u8]| -> VaultSnapshotEntry {
            let sha = sha256_hex(data);
            let vrel = format!("vault/blobs/{sha}");
            fs::write(snap.join(&vrel), data).unwrap();
            VaultSnapshotEntry {
                relative_path: rel.to_string(),
                vault_rel_path: vrel,
                sha256: sha,
                size_bytes: data.len() as u64,
                backed_up_at: now,
                unix_mode: None,
            }
        };

        let ws_manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "ws-snap".to_string(),
            created_at: now,
            updated_at: now,
            entries: vec![],
            vault_entries: vec![
                write_blob(&ws_snap, "skills/shared-skill/SKILL.md", ws_md),
                write_blob(&ws_snap, "skills/shared-skill/references/note.txt", ws_ref),
            ],
            vault_links: vec![],
        };
        let g_manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "g-snap".to_string(),
            created_at: now,
            updated_at: now,
            entries: vec![],
            vault_entries: vec![
                write_blob(&g_snap, "skills/shared-skill/SKILL.md", g_md),
                write_blob(&g_snap, "skills/shared-skill/references/note.txt", g_ref),
            ],
            vault_links: vec![],
        };
        fs::write(
            ws_snap.join("snapshot.json"),
            serde_json::to_vec(&ws_manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            g_snap.join("snapshot.json"),
            serde_json::to_vec(&g_manifest).unwrap(),
        )
        .unwrap();

        let ws_sha = sha256_hex(ws_md);
        let g_sha = sha256_hex(g_md);
        let mk_inv = |scope: ProjectionScope, sha: String| ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: now,
            scope,
            baseline_static_tokens: 0,
            servers: vec![],
            skills: vec![],
            disabled_plugins: vec![],
            vaulted_skills: vec![VaultedSkillEntry {
                name: "shared-skill".to_string(),
                dir_name: "shared-skill".to_string(),
                source_rel_path: "skills/shared-skill".to_string(),
                vault_rel_path: "vault/blobs".to_string(),
                file_count: 2,
                sha256: sha,
                description: "desc".to_string(),
            }],
            vaulted_links: vec![],
        };

        let mut ws_inv = mk_inv(ProjectionScope::Workspace, ws_sha);
        let mut g_inv = mk_inv(ProjectionScope::Global, g_sha);
        let mut store = RuntimeSkillResourceStore::default();
        let empty = BTreeSet::new();
        hydrate_vaulted_skills(&mut ws_inv, &ws_snap, "workspace", &mut store, &empty);
        let ws_reserved: BTreeSet<String> = ws_inv.skills.iter().map(|s| s.id.clone()).collect();
        hydrate_vaulted_skills(&mut g_inv, &g_snap, "global", &mut store, &ws_reserved);

        let bytes = store
            .read_skill_resource("skill:shared-skill", "references/note.txt")
            .unwrap();
        assert_eq!(
            bytes, ws_ref,
            "global vaulted blob must not overwrite workspace blob"
        );
    }

    #[test]
    fn load_and_validate_config_resolves_relative_telemetry_log_path_against_defining_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let cfg_dir = tmp.path().join("external-cfg");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("agy-lazy.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_workspace = false\ninclude_global = false\n[telemetry]\nenabled = true\nlog_path = \"logs/tel.jsonl\"\nbaseline_turns = 5\nmin_net_savings_ratio = 0.3\n",
        )
        .unwrap();

        let resolved = load_and_validate_config_detailed(&ws, Some(cfg_path), None).unwrap();
        let expected = cfg_dir.join("logs/tel.jsonl");
        assert_eq!(
            PathBuf::from(resolved.loaded.config.telemetry.log_path.unwrap()),
            expected
        );
    }

    #[test]
    fn untrusted_workspace_telemetry_log_path_resolves_against_config_base() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let agy_dir = ws.join(".agy-lazy");
        let trust_file = tmp.path().join("trust.json");
        fs::create_dir_all(&agy_dir).unwrap();

        let ws_cfg_path = agy_dir.join("config.toml");
        fs::write(
            &ws_cfg_path,
            "schema_version = 1\n[telemetry]\nlog_path = \"telemetry.jsonl\"\n",
        )
        .unwrap();

        // Workspace-only untrusted config under .agy-lazy/config.toml must accept relative telemetry.jsonl.
        let loaded = load_and_validate_config_detailed(&ws, None, Some(&trust_file)).unwrap();
        assert_eq!(
            PathBuf::from(loaded.loaded.config.telemetry.log_path.unwrap()),
            agy_dir.join("telemetry.jsonl")
        );

        // Layered global + untrusted workspace merge must also accept relative telemetry.jsonl under .agy-lazy/.
        let global_cfg = tmp.path().join("global-config.toml");
        fs::write(
            &global_cfg,
            "schema_version = 1\n[discovery]\ninclude_global = true\n[telemetry]\nenabled = true\nlog_path = \"global-tel.jsonl\"\nbaseline_turns = 5\nmin_net_savings_ratio = 0.3\n",
        )
        .unwrap();
        let g_val: Value = toml::from_str(&fs::read_to_string(&global_cfg).unwrap()).unwrap();
        let ws_val: Value = toml::from_str(&fs::read_to_string(&ws_cfg_path).unwrap()).unwrap();
        let mut merged_val = g_val;
        merge_json_objects(&mut merged_val, ws_val.clone());
        let merged_cfg: AgyLazyConfig = serde_json::from_value(merged_val).unwrap();
        let layered_loaded = LoadedConfig {
            config: merged_cfg,
            path: Some(ws_cfg_path.clone()),
        };
        enforce_untrusted_workspace_overlay(&ws, &ws_val, &ws_cfg_path, Some(&trust_file))
            .expect("layered untrusted overlay telemetry.jsonl inside .agy-lazy/ must pass");
        enforce_untrusted_workspace_config(&ws, &layered_loaded, Some(&trust_file))
            .expect("untrusted config telemetry.jsonl inside .agy-lazy/ must pass");

        // Relative telemetry.log_path escaping .agy-lazy/ (via agy-lazy.toml at workspace root) must fail closed.
        let root_cfg_path = ws.join("agy-lazy.toml");
        let root_overlay = serde_json::json!({ "telemetry": { "log_path": "telemetry.jsonl" } });
        let err = enforce_untrusted_workspace_overlay(
            &ws,
            &root_overlay,
            &root_cfg_path,
            Some(&trust_file),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicyDenied);
    }
}
