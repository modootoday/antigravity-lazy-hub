#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Composition root and `agy-lazy` CLI binary.
//!
//! `stdout` carries strictly MCP JSON-RPC 2.0 frames during `serve` and requested
//! JSON outputs during CLI query commands. All logs and diagnostics go to `stderr`.

mod commands;
mod mcp_server;
mod plugin_cmd;
mod runtime;
mod trust;
mod upgrade;

use agy_lazy_contracts::{
    AgyLazyError, ErrorCode, LazyFindKind, ProjectionScope, DEFAULT_CALL_TIMEOUT_MS,
    DEFAULT_FIND_LIMIT, DEFAULT_INSPECT_MAX_CHARS,
};
use clap::{Parser, Subcommand, ValueEnum};
use std::borrow::Cow;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "agy-lazy",
    version,
    about = "Hybrid lazy-loading hub for Google Antigravity skills and MCP tools"
)]
struct Cli {
    /// Optional path to agy-lazy config file (TOML or JSON).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Workspace directory root (defaults to current working directory).
    #[arg(long, global = true)]
    workspace: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FindKindArg {
    All,
    Skill,
    McpTool,
}

impl From<FindKindArg> for LazyFindKind {
    fn from(value: FindKindArg) -> Self {
        match value {
            FindKindArg::All => Self::All,
            FindKindArg::Skill => Self::Skill,
            FindKindArg::McpTool => Self::McpTool,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum ScopeArg {
    #[default]
    Workspace,
    Global,
}

impl From<ScopeArg> for ProjectionScope {
    fn from(value: ScopeArg) -> Self {
        match value {
            ScopeArg::Workspace => Self::Workspace,
            ScopeArg::Global => Self::Global,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the unified MCP JSON-RPC 2.0 server over stdin/stdout.
    Serve,

    /// Probe downstream MCP servers via live `tools/list` and refresh the schema cache.
    Index {
        /// Probe only the named downstream MCP server.
        #[arg(long)]
        server: Option<String>,
        /// Re-probe servers even when a fresh cache entry exists.
        #[arg(long)]
        force: bool,
    },

    /// Snapshot and project slimmed Antigravity configs (`mcp_config.json`, `skills.json`, `plugins.json`, and global `config.json`).
    Sync {
        /// Target projection scope (`workspace` or `global`).
        #[arg(long, value_enum, default_value = "workspace")]
        scope: ScopeArg,
        /// Target Antigravity config directory (defaults to `<workspace>/.agents` or `~/.gemini/config`).
        #[arg(long)]
        config_root: Option<PathBuf>,
        /// Run live MCP `tools/list` indexing before classifying and projecting.
        #[arg(long)]
        index: bool,
        /// Preview protection, plugin disables, server whitelisting, skill vaulting, and token savings without mutating any files.
        #[arg(long)]
        dry_run: bool,
    },

    /// Verify SHA-256 checksums and restore original Antigravity configs from snapshot.
    Restore {
        /// Target projection scope (`workspace` or `global`).
        #[arg(long, value_enum, default_value = "workspace")]
        scope: ScopeArg,
        /// Target Antigravity config directory (defaults to `<workspace>/.agents` or `~/.gemini/config`).
        #[arg(long)]
        config_root: Option<PathBuf>,
        /// List immutable timestamped snapshots recorded in `<snapshot_dir>/history/`.
        #[arg(long, conflicts_with = "snapshot")]
        list: bool,
        /// Restore a specific archived snapshot ID (`YYYYMMDDTHHMMSSmmmZ[-NN]`).
        #[arg(long, conflicts_with = "list")]
        snapshot: Option<String>,
    },

    /// Search skills and MCP tools via `lazy_find`.
    Find {
        query: String,
        #[arg(long, value_enum, default_value = "all")]
        kind: FindKindArg,
        #[arg(long)]
        source: Option<String>,
        #[arg(long, default_value_t = DEFAULT_FIND_LIMIT)]
        limit: u32,
        #[arg(long)]
        cursor: Option<String>,
        /// Include bounded `input_schema` preview on MCP tool results.
        #[arg(long)]
        include_schema: bool,
    },

    /// Inspect a skill body or MCP tool schema via `lazy_inspect`.
    Inspect {
        id: String,
        #[arg(long)]
        include_examples: bool,
        #[arg(long, default_value_t = DEFAULT_INSPECT_MAX_CHARS)]
        max_chars: usize,
        /// Optional relative companion resource path inside the skill directory (e.g. `references/checklist.md`).
        #[arg(long)]
        resource: Option<String>,
    },

    /// Execute a skill, MCP tool, or sandboxed Lua pipeline via `lazy_call`.
    Call {
        /// Catalog item id (omit when passing `--pipeline`).
        id: Option<String>,
        /// JSON object string of arguments passed to the skill or MCP tool.
        #[arg(long, default_value = "{}")]
        args: String,
        /// Optional working directory for workspace-scoped stdio MCP servers.
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Sandboxed Lua 5.4 pipeline script (mutually exclusive with `id`).
        #[arg(long, conflicts_with = "id")]
        pipeline: Option<String>,
        /// Dot-path result projection(s) applied by OutputGuard (repeatable or comma-separated).
        #[arg(long, value_delimiter = ',')]
        select: Vec<String>,
        /// Maximum serialized result characters before truncation/offloading.
        #[arg(long)]
        max_result_chars: Option<usize>,
        #[arg(long, default_value_t = DEFAULT_CALL_TIMEOUT_MS)]
        timeout_ms: u64,
    },

    /// Print telemetry JSON report conforming to `schemas/telemetry-report.schema.json`.
    Report {
        /// Target telemetry scope (`global` or `workspace`).
        #[arg(long, value_enum, default_value = "global")]
        scope: ScopeArg,
        /// Override turn count used for static vs hybrid baseline accounting.
        #[arg(long)]
        turns: Option<u64>,
    },

    /// Audit real per-turn Antigravity prompt tokens, rules/, KV-Cache costs, and server health.
    Audit {
        /// Target projection scope (`workspace` or `global`).
        #[arg(long, value_enum, default_value = "global")]
        scope: ScopeArg,
        /// Target Antigravity config directory (defaults to `<workspace>/.agents` or `~/.gemini/config`).
        #[arg(long)]
        config_root: Option<PathBuf>,
        /// Override turn count used for KV-Cache effective token analysis.
        #[arg(long)]
        turns: Option<u64>,
    },

    /// Compute or apply session-boundary Exponential-Decay LFU pinning optimizations.
    Optimize {
        /// Target telemetry and config scope (`global` or `workspace`).
        #[arg(long, value_enum, default_value = "global")]
        scope: ScopeArg,
        /// Preview the JSON optimization plan without mutating config (default).
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Atomically apply recommendations to config for the next session boundary.
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        /// Override exponential decay half-life in days.
        #[arg(long)]
        half_life_days: Option<f64>,
        /// Allow demoting IDs that are explicitly listed in `pinning.pinned`.
        #[arg(long)]
        demote_explicit: bool,
    },

    /// Reclaim expired snapshots, orphaned backups/blobs, stale cache/health entries, offloads, and oversized telemetry.
    Gc {
        /// Target projection scope (`global` or `workspace`).
        #[arg(long, value_enum, default_value = "global")]
        scope: ScopeArg,
        /// Target Antigravity config directory (defaults to `<workspace>/.agents` or `~/.gemini/config`).
        #[arg(long)]
        config_root: Option<PathBuf>,
        /// Preview GC reclamation counts without deleting or modifying any files.
        #[arg(long)]
        dry_run: bool,
    },

    /// Inspect detected workspace markers or configure the active domain profile.
    Profile {
        /// Print detected workspace markers and resolved profile JSON (default).
        #[arg(long, conflicts_with = "set")]
        detect: bool,
        /// Persist `workspace_profile.active_profile` in the workspace config file.
        #[arg(long, conflicts_with = "detect")]
        set: Option<String>,
    },

    /// Manage pure-Rust OAuth 2.1 + PKCE tokens for remote Streamable HTTP MCP servers.
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },

    /// Validate config, Lua sandbox, discovery roots, snapshot integrity, and meta-tool budget.
    Doctor {
        /// Target projection scope (`workspace` or `global`).
        #[arg(long, value_enum, default_value = "workspace")]
        scope: ScopeArg,
        /// Target Antigravity config directory to inspect (defaults to `<workspace>/.agents` or `~/.gemini/config`).
        #[arg(long)]
        config_root: Option<PathBuf>,
    },

    /// Symmetric Antigravity plugin management with automatic `agy-lazy` absorption and read-only drift status.
    Plugin {
        #[command(subcommand)]
        action: PluginCommand,
    },

    /// Manage trusted workspaces for automatic workspace-local MCP, extra discovery, and Lua policy loading.
    Trust {
        /// Revoke trust for the target workspace.
        #[arg(long, conflicts_with = "list")]
        revoke: bool,
        /// List all currently trusted workspaces.
        #[arg(long, conflicts_with = "revoke")]
        list: bool,
    },

    /// Check for updates or upgrade the `agy-lazy` CLI binary and Antigravity plugin in-place.
    Upgrade {
        /// Target SemVer version (`X.Y.Z` or `X.Y.Z-rc.N`). Fetches latest release when omitted.
        #[arg(long)]
        version: Option<String>,
        /// Check for updates and plugin version skew without mutating any files.
        #[arg(long)]
        check: bool,
        /// Skip updating the in-place Antigravity plugin bundle.
        #[arg(long)]
        no_plugin_update: bool,
        /// Override release download base URL (must use `https://`).
        #[arg(long)]
        base_url: Option<String>,
        /// Override CLI binary installation directory.
        #[arg(long)]
        install_dir: Option<PathBuf>,
        /// Override Antigravity plugin directory.
        #[arg(long)]
        plugin_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum PluginCommand {
    /// Install a plugin via `agy plugin install` and immediately absorb it via `index` + `sync`.
    Install {
        target: String,
        #[arg(long, value_enum, default_value = "global")]
        scope: ScopeArg,
        #[arg(long)]
        config_root: Option<PathBuf>,
        /// Skip automatic `index` + `sync` after installing.
        #[arg(long)]
        no_sync: bool,
        /// Skip live MCP `tools/list` indexing during post-install sync.
        #[arg(long)]
        no_index: bool,
    },
    /// Uninstall a plugin via `agy plugin uninstall` (with self-plugin snapshot guard) and clean up stale entries.
    Uninstall {
        target: String,
        #[arg(long, value_enum, default_value = "global")]
        scope: ScopeArg,
        #[arg(long)]
        config_root: Option<PathBuf>,
        /// Skip automatic `sync` cleanup after uninstalling.
        #[arg(long)]
        no_sync: bool,
        /// Override active-snapshot guard when uninstalling `agy-lazy`.
        #[arg(long)]
        force: bool,
    },
    /// List installed plugins enriched with `agy-lazy` absorption state and drift summary.
    List {
        /// Accepted for 1:1 CLI symmetry with `agy plugin list --json` (output is always JSON).
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum, default_value = "global")]
        scope: ScopeArg,
        #[arg(long)]
        config_root: Option<PathBuf>,
    },
    /// Enable a plugin via `agy plugin enable` and warn if it is currently managed in `disabled_plugins`.
    Enable {
        target: String,
        #[arg(long, value_enum, default_value = "global")]
        scope: ScopeArg,
        #[arg(long)]
        config_root: Option<PathBuf>,
        #[arg(long)]
        no_sync: bool,
    },
    /// Disable a plugin via `agy plugin disable` (refuses to disable self-plugin `agy-lazy`).
    Disable { target: String },
    /// Import plugins from `gemini` or `claude` via `agy plugin import` and absorb them via `index` + `sync`.
    Import {
        source: Option<String>,
        #[arg(long, value_enum, default_value = "global")]
        scope: ScopeArg,
        #[arg(long)]
        config_root: Option<PathBuf>,
        #[arg(long)]
        no_sync: bool,
        #[arg(long)]
        no_index: bool,
    },
    /// Validate a plugin manifest and files via `agy plugin validate`.
    Validate {
        target: Option<String>,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
    /// Zero-mutation, zero-spawn drift check reporting unabsorbed external plugins/skills/MCP servers.
    Status {
        #[arg(long, value_enum, default_value = "global")]
        scope: ScopeArg,
        #[arg(long)]
        config_root: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Start pure-Rust OAuth 2.1 + PKCE authorization (prints URL cleanly without spawning a browser).
    Login {
        server: String,
        /// Explicit Streamable HTTP MCP resource URL (defaults to discovered server URL).
        #[arg(long)]
        resource_url: Option<String>,
        /// Optional pre-registered OAuth client_id (defaults to RFC 7591 dynamic registration).
        #[arg(long)]
        client_id: Option<String>,
        /// Optional OAuth scope(s) (repeatable or comma-separated).
        #[arg(long, value_delimiter = ',')]
        scope: Vec<String>,
    },
    /// Print secret-free `AuthServerStatus[]` JSON for one or all stored servers.
    Status { server: Option<String> },
    /// Remove the stored OAuth token file for a server.
    Logout { server: String },
}

fn init_tracing() {
    let filter = EnvFilter::try_from_env("AGY_LAZY_LOG")
        .or_else(|_| EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .try_init();
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let envelope = err.into_envelope();
            let serialized = serde_json::to_string(&envelope).unwrap_or_else(|_| {
                format!(
                    r#"{{"code":"{}","message":"serialization error","retryable":false}}"#,
                    ErrorCode::SchemaInvalid.as_str()
                )
            });
            let _ = writeln!(std::io::stderr(), "{serialized}");
            ExitCode::FAILURE
        }
    }
}

fn is_inside_self_plugin_dir_impl(dir: &Path, case_insensitive: bool) -> bool {
    let names: Vec<Cow<'_, str>> = dir
        .components()
        .filter_map(|component| match component {
            Component::Normal(segment) => segment.to_str().map(|s| {
                if case_insensitive {
                    Cow::Owned(s.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(s)
                }
            }),
            _ => None,
        })
        .collect();
    names
        .windows(2)
        .any(|window| window[0] == "plugins" && window[1] == "agy-lazy")
}

fn is_inside_self_plugin_dir(dir: &Path) -> bool {
    is_inside_self_plugin_dir_impl(dir, cfg!(any(windows, target_os = "macos")))
}

fn absolutize_config_against(config: Option<PathBuf>, base_cwd: &Path) -> Option<PathBuf> {
    config.map(|p| if p.is_relative() { base_cwd.join(p) } else { p })
}

async fn run(cli: Cli) -> Result<(), AgyLazyError> {
    let mut config = cli.config;
    let workspace = match cli.workspace {
        Some(path) => path,
        None => {
            let cwd = std::env::current_dir().map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to determine current working directory: {err}"),
                )
            })?;
            if matches!(cli.command, Command::Serve) && is_inside_self_plugin_dir(&cwd) {
                config = absolutize_config_against(config, &cwd);
                if let Some(home) = agy_lazy_discovery::resolve_home_dir() {
                    let _ = std::env::set_current_dir(&home);
                    home
                } else {
                    cwd
                }
            } else {
                cwd
            }
        }
    };

    match cli.command {
        Command::Serve => mcp_server::serve_stdio(workspace, config).await,
        Command::Index { server, force } => {
            let app = runtime::AppRuntime::load(workspace, config)?;
            let summary = commands::run_index(&app, server, force, None, None).await?;
            commands::write_json_stdout(&summary)
        }
        Command::Sync {
            scope,
            config_root,
            index,
            dry_run,
        } => {
            let load_opts = runtime::AppRuntimeLoadOptions::for_scope(
                config.clone(),
                scope.into(),
                config_root.clone(),
            );
            if dry_run {
                if index {
                    tracing::warn!(
                        "--index is skipped during --dry-run to guarantee zero mutation and zero downstream MCP spawns"
                    );
                }
                let app = runtime::AppRuntime::load_with_options(workspace, load_opts)?;
                let report = commands::run_sync_dry_run(&app, scope.into(), config_root)?;
                return commands::write_json_stdout(&report);
            }
            let mut app = runtime::AppRuntime::load_with_options(workspace.clone(), load_opts)?;
            commands::ensure_workspace_trusted_for_sync(&app, scope.into())?;
            if index {
                let allowed = commands::compute_sync_index_allowed_servers(
                    &app,
                    scope.into(),
                    config_root.clone(),
                )?;
                let summary =
                    commands::run_index(&app, None, false, Some(&allowed), config_root.as_deref())
                        .await?;
                tracing::info!(
                    probed_servers = summary.probed_servers,
                    skipped_fresh = summary.skipped_fresh,
                    skipped_ignored = summary.skipped_ignored,
                    skipped_circuit_open = summary.skipped_circuit_open,
                    discovered_tools = summary.discovered_tools,
                    failed_servers = summary.failed_servers.len(),
                    "pre-sync live MCP indexing complete"
                );
                app = runtime::AppRuntime::load_with_options(
                    workspace,
                    runtime::AppRuntimeLoadOptions::for_scope(
                        config,
                        scope.into(),
                        config_root.clone(),
                    ),
                )?;
            }
            let manifest = commands::run_sync(&app, scope.into(), config_root)?;
            commands::write_json_stdout(&manifest)
        }
        Command::Restore {
            scope,
            config_root,
            list,
            snapshot,
        } => {
            let app = runtime::AppRuntime::load(workspace, config)?;
            if list {
                let summaries = commands::run_list_snapshots(&app, scope.into(), config_root)?;
                commands::write_json_stdout(&summaries)
            } else if let Some(snapshot_id) = snapshot {
                let manifest =
                    commands::run_restore_snapshot(&app, scope.into(), config_root, &snapshot_id)?;
                commands::write_json_stdout(&manifest)
            } else {
                let manifest = commands::run_restore(&app, scope.into(), config_root)?;
                commands::write_json_stdout(&manifest)
            }
        }
        Command::Find {
            query,
            kind,
            source,
            limit,
            cursor,
            include_schema,
        } => {
            let app = runtime::AppRuntime::load(workspace, config)?;
            let output = commands::run_find(
                &app,
                query,
                kind.into(),
                source,
                limit,
                cursor,
                include_schema,
            )?;
            commands::write_json_stdout(&output)
        }
        Command::Inspect {
            id,
            include_examples,
            max_chars,
            resource,
        } => {
            let app = runtime::AppRuntime::load(workspace, config)?;
            let output = commands::run_inspect(&app, id, include_examples, max_chars, resource)?;
            commands::write_json_stdout(&output)
        }
        Command::Call {
            id,
            args,
            cwd,
            pipeline,
            select,
            max_result_chars,
            timeout_ms,
        } => {
            let app = runtime::AppRuntime::load(workspace, config)?;
            let select_opt = if select.is_empty() {
                None
            } else {
                Some(select)
            };
            let output = commands::run_call(
                &app,
                id,
                &args,
                cwd.map(|p| p.display().to_string()),
                pipeline,
                select_opt,
                max_result_chars,
                timeout_ms,
            )
            .await?;
            app.shutdown_transport().await;
            commands::write_json_stdout(&output)
        }
        Command::Report { scope, turns } => {
            let app = runtime::AppRuntime::load(workspace, config)?;
            let report = commands::run_report(&app, turns, scope.into())?;
            commands::write_json_stdout(&report)
        }
        Command::Audit {
            scope,
            config_root,
            turns,
        } => {
            let app = runtime::AppRuntime::load_with_options(
                workspace,
                runtime::AppRuntimeLoadOptions::for_scope(
                    config,
                    scope.into(),
                    config_root.clone(),
                ),
            )?;
            let report = commands::run_audit(&app, scope.into(), config_root, turns)?;
            commands::write_json_stdout(&report)
        }
        Command::Optimize {
            scope,
            dry_run: _,
            apply,
            half_life_days,
            demote_explicit,
        } => {
            let app = runtime::AppRuntime::load(workspace, config.clone())?;
            let plan = commands::run_optimize(
                &app,
                config,
                apply,
                half_life_days,
                scope.into(),
                demote_explicit,
            )?;
            commands::write_json_stdout(&plan)
        }
        Command::Gc {
            scope,
            config_root,
            dry_run,
        } => {
            let app = runtime::AppRuntime::load_with_options(
                workspace,
                runtime::AppRuntimeLoadOptions::for_scope(
                    config,
                    scope.into(),
                    config_root.clone(),
                ),
            )?;
            let report = commands::run_gc(&app, scope.into(), config_root, dry_run)?;
            commands::write_json_stdout(&report)
        }
        Command::Profile { detect: _, set } => match set {
            Some(name) => {
                let output = commands::run_profile_set(&workspace, config, &name)?;
                commands::write_json_stdout(&output)
            }
            None => {
                let app = runtime::AppRuntime::load(workspace, config)?;
                let output = commands::run_profile_detect(&app);
                commands::write_json_stdout(&output)
            }
        },
        Command::Auth { action } => {
            let app = runtime::AppRuntime::load(workspace, config)?;
            match action {
                AuthCommand::Login {
                    server,
                    resource_url,
                    client_id,
                    scope,
                } => {
                    let status =
                        commands::run_auth_login(&app, &server, resource_url, client_id, scope)
                            .await?;
                    commands::write_json_stdout(&status)
                }
                AuthCommand::Status { server } => {
                    let statuses = commands::run_auth_status(&app, server)?;
                    commands::write_json_stdout(&statuses)
                }
                AuthCommand::Logout { server } => {
                    let result = commands::run_auth_logout(&app, &server)?;
                    commands::write_json_stdout(&result)
                }
            }
        }
        Command::Doctor { scope, config_root } => {
            let report = commands::run_doctor(workspace, config, scope.into(), config_root);
            commands::write_json_stdout(&report)?;
            if report.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                Ok(())
            } else {
                Err(AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    "doctor reported one or more failed checks",
                ))
            }
        }
        Command::Trust { revoke, list } => {
            let trust_file = trust::resolve_trust_file_path(&workspace);
            let report = if list {
                let trusted_workspaces = trust::list_trusted_workspaces(&trust_file)?;
                trust::TrustCommandReport {
                    action: "list".to_string(),
                    trust_file: trust_file.display().to_string(),
                    workspace: None,
                    trusted_workspaces,
                }
            } else if revoke {
                let trusted_workspaces = trust::revoke_workspace(&workspace, &trust_file)?;
                trust::TrustCommandReport {
                    action: "revoke".to_string(),
                    trust_file: trust_file.display().to_string(),
                    workspace: Some(trust::canonical_trust_key(&workspace)),
                    trusted_workspaces,
                }
            } else {
                let trusted_workspaces = trust::trust_workspace(&workspace, &trust_file)?;
                trust::TrustCommandReport {
                    action: "trust".to_string(),
                    trust_file: trust_file.display().to_string(),
                    workspace: Some(trust::canonical_trust_key(&workspace)),
                    trusted_workspaces,
                }
            };
            commands::write_json_stdout(&report)
        }
        Command::Upgrade {
            version,
            check,
            no_plugin_update,
            base_url,
            install_dir,
            plugin_dir,
        } => {
            let opts = upgrade::UpgradeOptions {
                version,
                no_plugin_update,
                base_url,
                install_dir,
                plugin_dir,
            };
            if check {
                let report = upgrade::run_upgrade_check(&opts).await?;
                commands::write_json_stdout(&report)
            } else {
                let report = upgrade::run_upgrade(&opts).await?;
                commands::write_json_stdout(&report)
            }
        }
        Command::Plugin { action } => match action {
            PluginCommand::Install {
                target,
                scope,
                config_root,
                no_sync,
                no_index,
            } => {
                let output = plugin_cmd::run_plugin_install(
                    workspace,
                    config,
                    target,
                    scope.into(),
                    config_root,
                    no_sync,
                    no_index,
                )
                .await?;
                commands::write_json_stdout(&output)
            }
            PluginCommand::Uninstall {
                target,
                scope,
                config_root,
                no_sync,
                force,
            } => {
                let output = plugin_cmd::run_plugin_uninstall(
                    workspace,
                    config,
                    target,
                    scope.into(),
                    config_root,
                    no_sync,
                    force,
                )?;
                commands::write_json_stdout(&output)
            }
            PluginCommand::List {
                json: _,
                scope,
                config_root,
            } => {
                let output =
                    plugin_cmd::run_plugin_list(workspace, config, scope.into(), config_root)?;
                commands::write_json_stdout(&output)
            }
            PluginCommand::Enable {
                target,
                scope,
                config_root,
                no_sync,
            } => {
                let output = plugin_cmd::run_plugin_enable(
                    workspace,
                    config,
                    target,
                    scope.into(),
                    config_root,
                    no_sync,
                )?;
                commands::write_json_stdout(&output)
            }
            PluginCommand::Disable { target } => {
                let output = plugin_cmd::run_plugin_disable(target)?;
                commands::write_json_stdout(&output)
            }
            PluginCommand::Import {
                source,
                scope,
                config_root,
                no_sync,
                no_index,
            } => {
                let output = plugin_cmd::run_plugin_import(
                    workspace,
                    config,
                    source,
                    scope.into(),
                    config_root,
                    no_sync,
                    no_index,
                )
                .await?;
                commands::write_json_stdout(&output)
            }
            PluginCommand::Validate {
                target,
                strict,
                json,
            } => {
                let output = plugin_cmd::run_plugin_validate(target, strict, json)?;
                let mut stdout = std::io::stdout().lock();
                if !output.is_empty() {
                    writeln!(stdout, "{output}").map_err(|err| {
                        AgyLazyError::new(
                            ErrorCode::RouterTransportError,
                            format!("failed writing validate output to stdout: {err}"),
                        )
                    })?;
                    stdout.flush().map_err(|err| {
                        AgyLazyError::new(
                            ErrorCode::RouterTransportError,
                            format!("failed flushing stdout: {err}"),
                        )
                    })?;
                }
                Ok(())
            }
            PluginCommand::Status { scope, config_root } => {
                let report = plugin_cmd::run_plugin_status_fast(
                    &workspace,
                    config,
                    scope.into(),
                    config_root,
                )?;
                commands::write_json_stdout(&report)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{is_inside_self_plugin_dir, is_inside_self_plugin_dir_impl};
    use std::path::Path;

    #[test]
    fn detects_exact_and_nested_self_plugin_dir() {
        assert!(is_inside_self_plugin_dir(Path::new(
            "/home/user/.gemini/config/plugins/agy-lazy"
        )));
        assert!(is_inside_self_plugin_dir(Path::new(
            "/home/user/.gemini/config/plugins/agy-lazy/scripts"
        )));
    }

    #[test]
    fn ignores_unrelated_workspace_and_sibling_plugins() {
        assert!(!is_inside_self_plugin_dir(Path::new(
            "/workspace/my-project"
        )));
        assert!(!is_inside_self_plugin_dir(Path::new(
            "/home/user/.gemini/config/plugins/other-plugin"
        )));
        assert!(!is_inside_self_plugin_dir(Path::new("/home/user/agy-lazy")));
    }

    #[test]
    fn handles_windows_case_variation() {
        assert!(is_inside_self_plugin_dir_impl(
            Path::new("C:/Users/dev/.gemini/config/Plugins/AGY-LAZY"),
            true
        ));
        assert!(is_inside_self_plugin_dir_impl(
            Path::new("C:/Users/dev/.gemini/config/PLUGINS/Agy-Lazy/scripts"),
            true
        ));
        assert!(!is_inside_self_plugin_dir_impl(
            Path::new("C:/Users/dev/.gemini/config/Plugins/AGY-LAZY"),
            false
        ));
    }

    #[test]
    fn absolutizes_relative_config_against_original_cwd() {
        use super::absolutize_config_against;
        use std::path::PathBuf;

        let base = Path::new("/orig/cwd");
        assert_eq!(
            absolutize_config_against(Some(PathBuf::from("conf/agy.toml")), base),
            Some(base.join("conf/agy.toml"))
        );
        let abs = PathBuf::from("/abs/agy.toml");
        assert_eq!(
            absolutize_config_against(Some(abs.clone()), base),
            Some(abs)
        );
        assert_eq!(absolutize_config_against(None, base), None);
    }
}
