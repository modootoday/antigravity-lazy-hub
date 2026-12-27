#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Composition root and `agy-lazy` CLI binary.
//!
//! `stdout` carries strictly MCP JSON-RPC 2.0 frames during `serve` and requested
//! JSON outputs during CLI query commands. All logs and diagnostics go to `stderr`.

mod commands;
mod mcp_server;
mod runtime;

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

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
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
    },

    /// Inspect a skill body or MCP tool schema via `lazy_inspect`.
    Inspect {
        id: String,
        #[arg(long)]
        include_examples: bool,
        #[arg(long, default_value_t = DEFAULT_INSPECT_MAX_CHARS)]
        max_chars: usize,
    },

    /// Execute a skill or MCP tool via `lazy_call`.
    Call {
        id: String,
        /// JSON object string of arguments passed to the skill or MCP tool.
        #[arg(long, default_value = "{}")]
        args: String,
        #[arg(long, default_value_t = DEFAULT_CALL_TIMEOUT_MS)]
        timeout_ms: u64,
    },

    /// Print telemetry JSON report conforming to `schemas/telemetry-report.schema.json`.
    Report {
        /// Override turn count used for static vs hybrid baseline accounting.
        #[arg(long)]
        turns: Option<u64>,
    },

    /// Validate config, Lua sandbox, discovery roots, meta-tool budget, and version SSOT.
    Doctor {
        /// Target Antigravity config directory to inspect (defaults to `<workspace>/.agents`).
        #[arg(long)]
        config_root: Option<PathBuf>,
    },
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
    is_inside_self_plugin_dir_impl(dir, cfg!(windows))
}

fn resolve_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let keys = ["USERPROFILE", "HOME"];
    #[cfg(not(windows))]
    let keys = ["HOME", "USERPROFILE"];

    keys.iter()
        .filter_map(std::env::var_os)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .next()
}

async fn run(cli: Cli) -> Result<(), AgyLazyError> {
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
                if let Some(home) = resolve_home_dir() {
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
        Command::Serve => {
            let app = runtime::AppRuntime::load(workspace, cli.config)?;
            mcp_server::serve_stdio(app).await
        }
        Command::Index { server, force } => {
            let app = runtime::AppRuntime::load(workspace, cli.config)?;
            let summary = commands::run_index(&app, server, force, None).await?;
            commands::write_json_stdout(&summary)
        }
        Command::Sync {
            scope,
            config_root,
            index,
            dry_run,
        } => {
            if dry_run {
                if index {
                    tracing::warn!(
                        "--index is skipped during --dry-run to guarantee zero mutation and zero downstream MCP spawns"
                    );
                }
                let app = runtime::AppRuntime::load(workspace, cli.config)?;
                let report = commands::run_sync_dry_run(&app, scope.into(), config_root)?;
                return commands::write_json_stdout(&report);
            }
            let mut app = runtime::AppRuntime::load(workspace.clone(), cli.config.clone())?;
            if index {
                let proxy_names =
                    commands::compute_proxy_server_names(&app, scope.into(), config_root.clone())?;
                let summary = commands::run_index(&app, None, false, Some(&proxy_names)).await?;
                tracing::info!(
                    probed_servers = summary.probed_servers,
                    skipped_fresh = summary.skipped_fresh,
                    discovered_tools = summary.discovered_tools,
                    failed_servers = summary.failed_servers.len(),
                    "pre-sync live MCP indexing complete"
                );
                app = runtime::AppRuntime::load(workspace, cli.config)?;
            }
            let manifest = commands::run_sync(&app, scope.into(), config_root)?;
            commands::write_json_stdout(&manifest)
        }
        Command::Restore { scope, config_root } => {
            let app = runtime::AppRuntime::load(workspace, cli.config)?;
            let manifest = commands::run_restore(&app, scope.into(), config_root)?;
            commands::write_json_stdout(&manifest)
        }
        Command::Find {
            query,
            kind,
            source,
            limit,
            cursor,
        } => {
            let app = runtime::AppRuntime::load(workspace, cli.config)?;
            let output = commands::run_find(&app, query, kind.into(), source, limit, cursor)?;
            commands::write_json_stdout(&output)
        }
        Command::Inspect {
            id,
            include_examples,
            max_chars,
        } => {
            let app = runtime::AppRuntime::load(workspace, cli.config)?;
            let output = commands::run_inspect(&app, id, include_examples, max_chars)?;
            commands::write_json_stdout(&output)
        }
        Command::Call {
            id,
            args,
            timeout_ms,
        } => {
            let app = runtime::AppRuntime::load(workspace, cli.config)?;
            let output = commands::run_call(&app, id, &args, timeout_ms).await?;
            app.shutdown_transport().await;
            commands::write_json_stdout(&output)
        }
        Command::Report { turns } => {
            let app = runtime::AppRuntime::load(workspace, cli.config)?;
            let report = commands::run_report(&app, turns)?;
            commands::write_json_stdout(&report)
        }
        Command::Doctor { config_root } => {
            let report = commands::run_doctor(workspace, cli.config, config_root);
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
}
