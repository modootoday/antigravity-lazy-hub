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
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::process::Stdio;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{watch, Mutex};

const PREFERRED_MCP_PROTOCOL_VERSION: &str = "2025-11-25";
const FALLBACK_MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
const MCP_PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
const MCP_SESSION_HEADER: &str = "mcp-session-id";
const CLIENT_NAME: &str = "agy-lazy";
const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_LIST_TOOLS_PAGES: usize = 32;
const MAX_TOOL_TTL_MS: u64 = 86_400_000;
const LIST_CHANGED_METHOD: &str = "notifications/tools/list_changed";
const MAX_SSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_ERROR_BODY_BYTES: usize = 4096;
const MAX_JSONRPC_LINE_BYTES: usize = 16 * 1024 * 1024;
const STDERR_RING_CAPACITY: usize = 4096;
const STDERR_EXCERPT_MAX_CHARS: usize = 512;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Callback invoked when a downstream MCP server emits `notifications/tools/list_changed`.
pub type ListChangedCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Concrete lazy MCP transport pool supporting Stdio and Streamable HTTP (MCP 2025-03-26).
pub struct LazyMcpTransport {
    config: McpProxyConfig,
    http_client: reqwest::Client,
    pool: Mutex<HashMap<String, PoolEntry>>,
    draining: Mutex<Vec<PoolEntry>>,
    eviction_epochs: std::sync::Mutex<HashMap<String, u64>>,
    spawn_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    pending_spawns: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    oauth_broker: Option<Arc<OAuthBroker>>,
    list_changed_cb: Option<ListChangedCallback>,
    default_cwd: std::sync::RwLock<Option<std::path::PathBuf>>,
}

struct PoolEntry {
    session: Arc<ServerSession>,
    last_used: Instant,
    in_flight: Arc<AtomicUsize>,
    tainted: bool,
}

struct PendingSpawnGuard(Arc<AtomicUsize>);

impl Drop for PendingSpawnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct InFlightGuard(Arc<AtomicUsize>);

impl InFlightGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

enum ServerSession {
    Stdio(Box<StdioSession>),
    StreamableHttp(HttpSession),
}

impl ServerSession {
    fn is_dead(&self) -> bool {
        match self {
            Self::Stdio(session) => session.is_dead(),
            Self::StreamableHttp(_) => false,
        }
    }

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

type StderrRing = Arc<std::sync::Mutex<VecDeque<u8>>>;

struct StdioIo {
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    child: Child,
    #[cfg_attr(not(unix), allow(dead_code))]
    pgid: Option<u32>,
    leader_reaped: bool,
    next_id: u64,
    framing_dirty: bool,
}

struct StdioSession {
    server_name: String,
    io: Mutex<StdioIo>,
    poisoned: AtomicBool,
    stderr_ring: StderrRing,
    stderr_done: watch::Receiver<bool>,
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

fn is_workspace_source(source: &str) -> bool {
    source
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("workspace"))
}

fn is_valid_env_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Replaces `${VAR_NAME}` (`[A-Za-z_][A-Za-z0-9_]*`) from `std::env::var(name)` when
/// present, leaving unknown `${...}` tokens and internal `AGY_LAZY_*` variables untouched
/// and performing a single pass.
pub(crate) fn interpolate_env_vars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find("${") {
        out.push_str(&rest[..pos]);
        let after_prefix = &rest[pos + 2..];
        if let Some(close_rel) = after_prefix.find('}') {
            let candidate = &after_prefix[..close_rel];
            if is_valid_env_var_name(candidate) && !is_internal_agy_lazy_env_key(candidate) {
                if let Ok(val) = std::env::var(candidate) {
                    out.push_str(&val);
                } else {
                    out.push_str(&rest[pos..pos + 2 + close_rel + 1]);
                }
                rest = &after_prefix[close_rel + 1..];
                continue;
            }
        }
        out.push_str("${");
        rest = after_prefix;
    }
    out.push_str(rest);
    out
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
        cmd.envs(explicit_env);
    } else {
        for (k, _) in std::env::vars_os() {
            if k.to_str().is_some_and(is_internal_agy_lazy_env_key) {
                cmd.env_remove(&k);
            }
        }
        for (k, v) in explicit_env {
            cmd.env(k, interpolate_env_vars(v));
        }
    }
}

fn is_secret_boundary_char(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '&' | ';' | ',' | ')' | ']' | '}' | '>' | '\r' | '\n'
        )
}

fn is_word_prefix_char(prev: Option<char>) -> bool {
    prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn match_json_secret_key(rest: &str) -> Option<usize> {
    const JSON_SECRET_KEYS: &[&str] = &[
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "api-key",
        "client_secret",
        "password",
        "secret",
        "token",
        "authorization",
    ];
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let after_open = &rest[quote.len_utf8()..];
    for key in JSON_SECRET_KEYS {
        if let Some(head) = after_open.get(..key.len()) {
            if head.eq_ignore_ascii_case(key) {
                let mut pos = quote.len_utf8() + key.len();
                let after_key = &rest[pos..];
                let Some(close) = after_key.chars().next() else {
                    continue;
                };
                if close != quote {
                    continue;
                }
                pos += close.len_utf8();
                while let Some(ch) = rest[pos..].chars().next() {
                    if ch == ' ' || ch == '\t' {
                        pos += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if !rest[pos..].starts_with(':') {
                    continue;
                }
                pos += 1;
                while let Some(ch) = rest[pos..].chars().next() {
                    if ch == ' ' || ch == '\t' {
                        pos += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                return Some(pos);
            }
        }
    }
    None
}

fn consume_redacted_value(raw: &str, mut idx: usize, out: &mut String, json_value: bool) -> usize {
    let len = raw.len();
    if let Some(quote @ ('"' | '\'')) = raw[idx..].chars().next() {
        out.push(quote);
        idx += quote.len_utf8();
        let val_start = idx;
        let mut escaped = false;
        let mut closed = false;
        while idx < len {
            let Some(ch) = raw[idx..].chars().next() else {
                break;
            };
            idx += ch.len_utf8();
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == quote {
                closed = true;
                break;
            }
        }
        let content_end = if closed { idx - quote.len_utf8() } else { idx };
        if content_end > val_start {
            out.push_str("[REDACTED]");
        }
        if closed {
            out.push(quote);
        }
    } else {
        let val_start = idx;
        while idx < len {
            let Some(ch) = raw[idx..].chars().next() else {
                break;
            };
            if is_secret_boundary_char(ch) || (json_value && matches!(ch, ',' | '}' | ']')) {
                break;
            }
            idx += ch.len_utf8();
        }
        if idx > val_start {
            out.push_str("[REDACTED]");
        }
    }
    idx
}

/// Redacts common credential/token patterns from downstream MCP stderr output.
pub(crate) fn redact_stderr_secrets(raw: &str) -> String {
    const KV_PATTERNS: &[&str] = &["bearer ", "token=", "api_key=", "password=", "secret="];
    const TOKEN_PREFIXES: &[(&str, bool)] = &[
        ("github_pat_", false),
        ("sk-", true),
        ("ghp_", false),
        ("eyJ", true),
    ];

    let mut out = String::with_capacity(raw.len());
    let mut idx = 0usize;
    let len = raw.len();

    while idx < len {
        let rest = &raw[idx..];
        let prev_char = raw[..idx].chars().next_back();

        // JSON-quoted secret keys: keep `"key": `, redact the value.
        if let Some(prefix_len) = match_json_secret_key(rest) {
            out.push_str(&rest[..prefix_len]);
            idx = consume_redacted_value(raw, idx + prefix_len, &mut out, true);
            continue;
        }

        // Case-insensitive prefix matches: keep the prefix label, redact its value.
        let mut matched_kv = None;
        for pat in KV_PATTERNS {
            if let Some(head) = rest.get(..pat.len()) {
                if head.eq_ignore_ascii_case(pat) {
                    matched_kv = Some(head);
                    break;
                }
            }
        }
        if let Some(head) = matched_kv {
            out.push_str(head);
            idx += head.len();
            // Skip any extra spaces after `Bearer ` if present.
            if head.eq_ignore_ascii_case("bearer ") {
                while idx < len {
                    let Some(ch) = raw[idx..].chars().next() else {
                        break;
                    };
                    if ch == ' ' || ch == '\t' {
                        out.push(ch);
                        idx += ch.len_utf8();
                    } else {
                        break;
                    }
                }
            }
            idx = consume_redacted_value(raw, idx, &mut out, false);
            continue;
        }

        // Case-sensitive token prefixes: redact the entire token.
        let mut matched_tok = false;
        for &(prefix, require_boundary) in TOKEN_PREFIXES {
            if require_boundary && is_word_prefix_char(prev_char) {
                continue;
            }
            if rest.starts_with(prefix) {
                idx += prefix.len();
                while idx < len {
                    let Some(ch) = raw[idx..].chars().next() else {
                        break;
                    };
                    if is_secret_boundary_char(ch) {
                        break;
                    }
                    idx += ch.len_utf8();
                }
                out.push_str("[REDACTED]");
                matched_tok = true;
                break;
            }
        }
        if matched_tok {
            continue;
        }

        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        idx += ch.len_utf8();
    }

    out
}

/// Appends `slice` into a bounded stderr ring buffer, draining on UTF-8 character boundaries.
fn push_stderr_ring_bytes(guard: &mut VecDeque<u8>, slice: &[u8]) {
    let overflow = guard
        .len()
        .saturating_add(slice.len())
        .saturating_sub(STDERR_RING_CAPACITY);
    if overflow > 0 {
        let drain_len = overflow.min(guard.len());
        guard.drain(..drain_len);
        while guard.front().is_some_and(|b| (b & 0xC0) == 0x80) {
            guard.pop_front();
        }
    }
    let mut take_from = slice.len().saturating_sub(STDERR_RING_CAPACITY);
    while take_from < slice.len() && (slice[take_from] & 0xC0) == 0x80 {
        take_from += 1;
    }
    guard.extend(&slice[take_from..]);
}

fn sanitize_stderr_excerpt(raw: &str, max_chars: usize) -> Option<String> {
    let redacted = redact_stderr_secrets(raw);
    let sanitized: String = redacted
        .chars()
        .map(|ch| {
            if ch == '\n' || ch == '\t' || !ch.is_control() {
                ch
            } else {
                ' '
            }
        })
        .collect();
    let trimmed = sanitized.trim();
    if trimmed.is_empty() {
        return None;
    }
    let total_chars = trimmed.chars().count();
    if total_chars <= max_chars {
        return Some(trimmed.to_string());
    }
    let skip = total_chars.saturating_sub(max_chars.saturating_sub(1));
    let tail: String = trimmed.chars().skip(skip).collect();
    Some(format!("…{tail}"))
}

fn read_stderr_excerpt(ring: &StderrRing) -> Option<String> {
    let bytes: Vec<u8> = ring
        .lock()
        .ok()
        .map(|guard| guard.iter().copied().collect())
        .unwrap_or_default();
    if bytes.is_empty() {
        return None;
    }
    let raw = String::from_utf8_lossy(&bytes);
    sanitize_stderr_excerpt(&raw, STDERR_EXCERPT_MAX_CHARS)
}

async fn process_stderr_stream<R, F>(mut reader: R, mut on_line: F)
where
    R: tokio::io::AsyncRead + Unpin,
    F: FnMut(&str),
{
    let mut flush = |pending: &mut Vec<u8>| {
        if !pending.is_empty() {
            let lossy = String::from_utf8_lossy(pending);
            let redacted = redact_stderr_secrets(&lossy);
            on_line(&redacted);
            pending.clear();
        }
    };

    let mut buf = [0u8; 1024];
    let mut pending: Vec<u8> = Vec::new();
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut slice = &buf[..n];
                while !slice.is_empty() {
                    let room = STDERR_RING_CAPACITY.saturating_sub(pending.len());
                    if room == 0 {
                        flush(&mut pending);
                        continue;
                    }
                    let (take, should_flush) = match slice.iter().position(|&b| b == b'\n') {
                        Some(nl_pos) if nl_pos < room => (nl_pos + 1, true),
                        _ if slice.len() >= room => (room, true),
                        _ => (slice.len(), false),
                    };
                    pending.extend_from_slice(&slice[..take]);
                    slice = &slice[take..];
                    if should_flush {
                        flush(&mut pending);
                    }
                }
            }
        }
    }
    flush(&mut pending);
}

async fn enrich_stdio_error(
    mut err: AgyLazyError,
    child: &mut Child,
    leader_reaped: &mut bool,
    stderr_ring: &StderrRing,
    stderr_done: &watch::Receiver<bool>,
) -> AgyLazyError {
    let is_jsonrpc_err = err
        .details
        .as_ref()
        .and_then(|d| d.get("jsonrpc_error"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if is_jsonrpc_err {
        return err;
    }

    if !*leader_reaped && err.code == ErrorCode::RouterTransportError {
        match child.try_wait() {
            Ok(Some(_)) => {
                *leader_reaped = true;
            }
            Ok(None) => {
                if matches!(
                    tokio::time::timeout(Duration::from_millis(50), child.wait()).await,
                    Ok(Ok(_))
                ) {
                    *leader_reaped = true;
                }
            }
            Err(_) => {}
        }
    }

    let exit_status = if *leader_reaped {
        Some("reaped".to_string())
    } else {
        match child.try_wait() {
            Ok(Some(status)) => {
                *leader_reaped = true;
                Some(status.to_string())
            }
            Ok(None) => None,
            Err(wait_err) => Some(format!("wait-error: {wait_err}")),
        }
    };
    if (exit_status.is_some() || err.code == ErrorCode::RouterTransportError)
        && !*stderr_done.borrow()
    {
        let mut rx = stderr_done.clone();
        let _ = tokio::time::timeout(Duration::from_millis(50), rx.wait_for(|done| *done)).await;
    }
    let stderr_tail = read_stderr_excerpt(stderr_ring);

    if exit_status.is_none() && stderr_tail.is_none() {
        return err;
    }

    let mut details = err.details.take().unwrap_or_default();
    if let Some(ref status) = exit_status {
        err.message.push_str(&format!("; exit_status={status}"));
        details.insert("exit_status".to_string(), Value::String(status.clone()));
    }
    if let Some(ref tail) = stderr_tail {
        err.message.push_str(&format!("; stderr={tail}"));
        details.insert("stderr_tail".to_string(), Value::String(tail.clone()));
    }
    err.details = Some(details);
    err
}

#[cfg(any(unix, test))]
fn pgid_to_signal(
    leader_reaped: bool,
    live_pid: Option<u32>,
    saved_pgid: Option<u32>,
) -> Option<u32> {
    if leader_reaped {
        None
    } else {
        live_pid.or(saved_pgid)
    }
}

#[cfg(windows)]
async fn kill_process_tree(child: &mut Child, _pgid: Option<u32>, leader_reaped: &mut bool) {
    if *leader_reaped {
        return;
    }
    if matches!(child.try_wait(), Ok(Some(_))) {
        *leader_reaped = true;
        return;
    }
    if let Some(pid) = child.id() {
        let mut tk = Command::new("taskkill");
        tk.args(["/T", "/F", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let _ = tokio::time::timeout(Duration::from_secs(2), tk.status()).await;
    }
    let _ = child.kill().await;
    if matches!(
        tokio::time::timeout(Duration::from_millis(250), child.wait()).await,
        Ok(Ok(_))
    ) {
        *leader_reaped = true;
    }
}

#[cfg(unix)]
async fn kill_process_tree(child: &mut Child, saved_pgid: Option<u32>, leader_reaped: &mut bool) {
    // While the leader is unreaped (even as a zombie), the kernel prevents PID/PGID reuse.
    // Never signal `-pgid` after `try_wait()`/`wait()` has reaped the leader.
    let Some(pid) = pgid_to_signal(*leader_reaped, child.id(), saved_pgid) else {
        return;
    };
    let pgid = format!("-{pid}");
    let _ = tokio::time::timeout(
        Duration::from_millis(500),
        Command::new("kill")
            .args(["-TERM", &pgid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    )
    .await;
    match tokio::time::timeout(Duration::from_millis(250), child.wait()).await {
        Ok(Ok(_)) => {
            *leader_reaped = true;
            return;
        }
        Ok(Err(_)) => {
            return;
        }
        Err(_) => {
            // Leader is still unreaped; safe to escalate to SIGKILL on the process group.
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                Command::new("kill")
                    .args(["-KILL", &pgid])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            )
            .await;
        }
    }
    let _ = child.kill().await;
    if matches!(
        tokio::time::timeout(Duration::from_millis(250), child.wait()).await,
        Ok(Ok(_))
    ) {
        *leader_reaped = true;
    }
}

#[cfg(not(any(windows, unix)))]
async fn kill_process_tree(child: &mut Child, _pgid: Option<u32>, leader_reaped: &mut bool) {
    if *leader_reaped {
        return;
    }
    let _ = child.kill().await;
    if matches!(
        tokio::time::timeout(Duration::from_millis(250), child.wait()).await,
        Ok(Ok(_))
    ) {
        *leader_reaped = true;
    }
}

impl StdioSession {
    fn is_dead(&self) -> bool {
        if self.poisoned.load(Ordering::Acquire) {
            return true;
        }
        match self.io.try_lock() {
            Ok(mut io) => {
                if io.framing_dirty || io.leader_reaped {
                    return true;
                }
                match io.child.try_wait() {
                    Ok(None) => false,
                    Ok(Some(_)) => {
                        io.leader_reaped = true;
                        true
                    }
                    Err(_) => true,
                }
            }
            Err(_) => self.poisoned.load(Ordering::Acquire),
        }
    }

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
        let effective_args: Vec<String> = if is_workspace {
            args.to_vec()
        } else {
            args.iter().map(|a| interpolate_env_vars(a)).collect()
        };
        let mut cmd = Command::new(&resolved_command);
        cmd.args(&effective_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            CommandExt::process_group(cmd.as_std_mut(), 0);
        }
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

        let pgid = child.id();
        let stdin = match child.stdin.take() {
            Some(stdin) => stdin,
            None => {
                let mut leader_reaped = false;
                kill_process_tree(&mut child, pgid, &mut leader_reaped).await;
                return Err(AgyLazyError::new(
                    ErrorCode::RouterSpawnFailed,
                    format!("missing stdin pipe for MCP server '{server_name}'"),
                ));
            }
        };
        let stdout = match child.stdout.take() {
            Some(stdout) => stdout,
            None => {
                let mut leader_reaped = false;
                kill_process_tree(&mut child, pgid, &mut leader_reaped).await;
                return Err(AgyLazyError::new(
                    ErrorCode::RouterSpawnFailed,
                    format!("missing stdout pipe for MCP server '{server_name}'"),
                ));
            }
        };

        let stderr_ring: StderrRing = Arc::new(std::sync::Mutex::new(VecDeque::with_capacity(
            STDERR_RING_CAPACITY,
        )));
        let (stderr_done_tx, stderr_done_rx) = watch::channel(false);
        if let Some(stderr) = child.stderr.take() {
            let name = server_name.to_string();
            let ring = Arc::clone(&stderr_ring);
            tokio::spawn(async move {
                process_stderr_stream(stderr, |redacted| {
                    if let Ok(mut guard) = ring.lock() {
                        push_stderr_ring_bytes(&mut guard, redacted.as_bytes());
                    }
                    tracing::debug!(
                        target: "agy_lazy_downstream_stderr",
                        server = %name,
                        "{redacted}"
                    );
                })
                .await;
                let _ = stderr_done_tx.send(true);
            });
        } else {
            let _ = stderr_done_tx.send(true);
        }

        let mut io = StdioIo {
            stdin,
            stdout: BufReader::new(stdout),
            child,
            pgid,
            leader_reaped: false,
            next_id: 1,
            framing_dirty: false,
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
                poisoned: AtomicBool::new(false),
                stderr_ring,
                stderr_done: stderr_done_rx,
                list_changed_cb,
            }),
            Ok(Err(err)) => {
                let pgid = io.pgid;
                let enriched = enrich_stdio_error(
                    err,
                    &mut io.child,
                    &mut io.leader_reaped,
                    &stderr_ring,
                    &stderr_done_rx,
                )
                .await;
                kill_process_tree(&mut io.child, pgid, &mut io.leader_reaped).await;
                Err(enriched)
            }
            Err(_) => {
                let pgid = io.pgid;
                let timeout_err = AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!("MCP server '{server_name}' handshake timed out"),
                );
                let enriched = enrich_stdio_error(
                    timeout_err,
                    &mut io.child,
                    &mut io.leader_reaped,
                    &stderr_ring,
                    &stderr_done_rx,
                )
                .await;
                kill_process_tree(&mut io.child, pgid, &mut io.leader_reaped).await;
                Err(enriched)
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

            let (req_id, result, mut io) = {
                let mut io = self.io.lock().await;
                if io.framing_dirty {
                    return Err(AgyLazyError::new(
                        ErrorCode::RouterTransportError,
                        format!(
                            "stdio session for server '{}' has dirty framing after prior cancel/timeout",
                            self.server_name
                        ),
                    ));
                }
                let req_id = io.next_id;
                io.next_id += 1;
                let request = build_tools_list_request(req_id, cursor.as_deref());
                let res = {
                    let io_ref = &mut *io;
                    tokio::time::timeout(
                        remaining,
                        send_stdio_request_tracked(
                            &mut io_ref.stdin,
                            &mut io_ref.stdout,
                            req_id,
                            &request,
                            &self.server_name,
                            self.list_changed_cb.as_ref(),
                            &mut io_ref.framing_dirty,
                        ),
                    )
                    .await
                };
                (req_id, res, io)
            };

            let payload = match result {
                Ok(Ok(val)) => val,
                Ok(Err(err)) => {
                    if io.framing_dirty {
                        self.poisoned.store(true, Ordering::Release);
                    }
                    let io_ref = &mut *io;
                    return Err(enrich_stdio_error(
                        err,
                        &mut io_ref.child,
                        &mut io_ref.leader_reaped,
                        &self.stderr_ring,
                        &self.stderr_done,
                    )
                    .await);
                }
                Err(_) => {
                    self.poisoned.store(true, Ordering::Release);
                    emit_best_effort_cancelled(&mut io.stdin, req_id, "timeout").await;
                    tracing::warn!(
                        server = %self.server_name,
                        page,
                        "stdio tools/list timed out"
                    );
                    let timeout_err = AgyLazyError::new(
                        ErrorCode::RouterTimeout,
                        format!(
                            "tools/list on server '{}' timed out after {}ms",
                            self.server_name,
                            timeout.as_millis()
                        ),
                    );
                    let io_ref = &mut *io;
                    return Err(enrich_stdio_error(
                        timeout_err,
                        &mut io_ref.child,
                        &mut io_ref.leader_reaped,
                        &self.stderr_ring,
                        &self.stderr_done,
                    )
                    .await);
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
        if io.framing_dirty {
            self.poisoned.store(true, Ordering::Release);
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!(
                    "stdio session for server '{}' has dirty framing after prior cancel/timeout",
                    self.server_name
                ),
            ));
        }
        let req_id = io.next_id;
        io.next_id += 1;
        let request = build_tool_call_request(req_id, tool_name, arguments);

        let result = {
            let io_ref = &mut *io;
            tokio::time::timeout(
                timeout,
                send_stdio_request_tracked(
                    &mut io_ref.stdin,
                    &mut io_ref.stdout,
                    req_id,
                    &request,
                    &self.server_name,
                    self.list_changed_cb.as_ref(),
                    &mut io_ref.framing_dirty,
                ),
            )
            .await
        };

        match result {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => {
                if io.framing_dirty {
                    self.poisoned.store(true, Ordering::Release);
                }
                let io_ref = &mut *io;
                Err(enrich_stdio_error(
                    err,
                    &mut io_ref.child,
                    &mut io_ref.leader_reaped,
                    &self.stderr_ring,
                    &self.stderr_done,
                )
                .await)
            }
            Err(_) => {
                self.poisoned.store(true, Ordering::Release);
                emit_best_effort_cancelled(&mut io.stdin, req_id, "timeout").await;
                tracing::warn!(
                    server = %self.server_name,
                    tool = %tool_name,
                    "stdio tool call timed out"
                );
                let timeout_err = AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!(
                        "call to '{tool_name}' on server '{}' timed out after {}ms",
                        self.server_name,
                        timeout.as_millis()
                    ),
                );
                let io_ref = &mut *io;
                Err(enrich_stdio_error(
                    timeout_err,
                    &mut io_ref.child,
                    &mut io_ref.leader_reaped,
                    &self.stderr_ring,
                    &self.stderr_done,
                )
                .await)
            }
        }
    }

    async fn shutdown(&self) {
        self.poisoned.store(true, Ordering::Release);
        let mut io = self.io.lock().await;
        let _ = io.stdin.shutdown().await;
        if !io.leader_reaped {
            match tokio::time::timeout(Duration::from_millis(150), io.child.wait()).await {
                Ok(Ok(_)) => {
                    io.leader_reaped = true;
                }
                Ok(Err(_)) => {}
                Err(_) => {
                    let pgid = io.pgid;
                    let io_ref = &mut *io;
                    kill_process_tree(&mut io_ref.child, pgid, &mut io_ref.leader_reaped).await;
                }
            }
        }
    }
}

fn has_bearer_oauth_challenge(headers: &HeaderMap) -> bool {
    headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|raw| parse_www_authenticate(raw).is_some())
}

fn negotiate_protocol_version(init_result: &Value) -> String {
    match init_result.get("protocolVersion").and_then(Value::as_str) {
        Some(ver) if SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(&ver) => ver.to_string(),
        _ => FALLBACK_MCP_PROTOCOL_VERSION.to_string(),
    }
}

struct HttpSession {
    server_name: String,
    url: String,
    headers: BTreeMap<String, String>,
    is_workspace: bool,
    protocol_version: String,
    client: reqwest::Client,
    session_id: Mutex<Option<String>>,
    next_id: AtomicU64,
    oauth_broker: Option<Arc<OAuthBroker>>,
    list_changed_cb: Option<ListChangedCallback>,
}

impl HttpSession {
    #[allow(clippy::too_many_arguments)]
    async fn connect(
        server_name: &str,
        url: &str,
        headers: &BTreeMap<String, String>,
        is_workspace: bool,
        client: reqwest::Client,
        timeout: Duration,
        oauth_broker: Option<Arc<OAuthBroker>>,
        list_changed_cb: Option<ListChangedCallback>,
    ) -> Result<Self, AgyLazyError> {
        let mut session = Self {
            server_name: server_name.to_string(),
            url: url.to_string(),
            headers: headers.clone(),
            is_workspace,
            protocol_version: String::new(),
            client,
            session_id: Mutex::new(None),
            next_id: AtomicU64::new(1),
            oauth_broker,
            list_changed_cb,
        };

        let init_id = session.next_id.fetch_add(1, Ordering::SeqCst);
        let init_req = build_initialize_request(init_id);
        let init_resp = session
            .post_jsonrpc(&init_req, Some(init_id), timeout)
            .await?;
        let init_result = extract_jsonrpc_result(&init_resp, &session.server_name)?;
        session.protocol_version = negotiate_protocol_version(&init_result);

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
        let deadline = Instant::now() + timeout;
        let has_explicit_auth = self
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("authorization"));

        let mut response_opt = None;
        for attempt in 0..2 {
            let (header_map, used_access_token) = self.build_request_headers(deadline).await?;
            let remaining_send = deadline.saturating_duration_since(Instant::now());
            if remaining_send.is_zero() {
                return Err(AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!(
                        "Streamable HTTP request to '{}' timed out after {}ms",
                        self.server_name,
                        timeout.as_millis()
                    ),
                ));
            }
            let send_fut = self
                .client
                .post(&self.url)
                .headers(header_map)
                .json(body)
                .send();

            let response = tokio::time::timeout(remaining_send, send_fut)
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

            if response.status() == reqwest::StatusCode::UNAUTHORIZED
                && attempt == 0
                && !has_explicit_auth
            {
                if let Some(ref broker) = self.oauth_broker {
                    let has_bearer_challenge = has_bearer_oauth_challenge(response.headers());
                    match broker.load_token(&self.server_name) {
                        Ok(Some(_)) => {
                            let rem_refresh = deadline.saturating_duration_since(Instant::now());
                            if rem_refresh.is_zero() {
                                let mut details = serde_json::Map::new();
                                details.insert("http_status".to_string(), Value::from(401u16));
                                details.insert(
                                    "oauth_challenge".to_string(),
                                    Value::Bool(has_bearer_challenge),
                                );
                                return Err(AgyLazyError::new(
                                    ErrorCode::RouterTimeout,
                                    format!(
                                        "OAuth token refresh for '{}' timed out after {}ms",
                                        self.server_name,
                                        timeout.as_millis()
                                    ),
                                )
                                .with_details(details));
                            }
                            let refresh_res = tokio::time::timeout(
                                rem_refresh,
                                broker.force_refresh_token(
                                    &self.server_name,
                                    used_access_token.as_deref(),
                                ),
                            )
                            .await;
                            match refresh_res {
                                Ok(Ok(_)) => continue,
                                Ok(Err(mut err)) => {
                                    let mut details = err.details.take().unwrap_or_default();
                                    details.insert("http_status".to_string(), Value::from(401u16));
                                    details.insert(
                                        "oauth_challenge".to_string(),
                                        Value::Bool(has_bearer_challenge),
                                    );
                                    err.details = Some(details);
                                    return Err(err);
                                }
                                Err(_) => {
                                    let mut details = serde_json::Map::new();
                                    details.insert("http_status".to_string(), Value::from(401u16));
                                    details.insert(
                                        "oauth_challenge".to_string(),
                                        Value::Bool(has_bearer_challenge),
                                    );
                                    return Err(AgyLazyError::new(
                                        ErrorCode::RouterTimeout,
                                        format!(
                                            "OAuth token refresh for '{}' timed out after {}ms",
                                            self.server_name,
                                            timeout.as_millis()
                                        ),
                                    )
                                    .with_details(details));
                                }
                            }
                        }
                        Ok(None) => {
                            // No stored token available to refresh; fall through to emit 401 diagnostics.
                        }
                        Err(mut err) => {
                            let mut details = err.details.take().unwrap_or_default();
                            details.insert("http_status".to_string(), Value::from(401u16));
                            details.insert(
                                "oauth_challenge".to_string(),
                                Value::Bool(has_bearer_challenge),
                            );
                            err.details = Some(details);
                            return Err(err);
                        }
                    }
                }
            }

            response_opt = Some(response);
            break;
        }

        let mut response = response_opt.ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!(
                    "Streamable HTTP request to '{}' failed without response",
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
                let has_bearer_challenge = has_bearer_oauth_challenge(response.headers());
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
                read_http_error_body_prefix(response, MAX_HTTP_ERROR_BODY_BYTES, deadline).await;
            let err_body = format_http_error_body(&raw_err_bytes);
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

    async fn build_base_headers(&self) -> Result<(HeaderMap, bool), AgyLazyError> {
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
            let resolved_value = if self.is_workspace {
                std::borrow::Cow::Borrowed(value.as_str())
            } else {
                std::borrow::Cow::Owned(interpolate_env_vars(value))
            };
            let name = HeaderName::from_str(key).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "invalid header name '{key}' for '{}': {err}",
                        self.server_name
                    ),
                )
            })?;
            let val = HeaderValue::from_str(&resolved_value).map_err(|err| {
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
        if !self.protocol_version.is_empty() {
            let ver_val = HeaderValue::from_str(&self.protocol_version).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!(
                        "invalid negotiated protocol version for '{}': {err}",
                        self.server_name
                    ),
                )
            })?;
            map.insert(
                HeaderName::from_static(MCP_PROTOCOL_VERSION_HEADER),
                ver_val,
            );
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
        Ok((map, has_explicit_auth))
    }

    async fn build_request_headers(
        &self,
        deadline: Instant,
    ) -> Result<(HeaderMap, Option<String>), AgyLazyError> {
        let (mut map, has_explicit_auth) = self.build_base_headers().await?;
        let mut used_access_token = None;
        if !has_explicit_auth {
            if let Some(ref broker) = self.oauth_broker {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(AgyLazyError::new(
                        ErrorCode::RouterTimeout,
                        format!(
                            "OAuth token lookup for '{}' timed out before sending request",
                            self.server_name
                        ),
                    ));
                }
                let maybe_token = tokio::time::timeout(
                    remaining,
                    broker.get_valid_access_token(&self.server_name),
                )
                .await
                .map_err(|_| {
                    AgyLazyError::new(
                        ErrorCode::RouterTimeout,
                        format!("OAuth token lookup for '{}' timed out", self.server_name),
                    )
                })??;
                if let Some(token) = maybe_token {
                    let auth_val =
                        HeaderValue::from_str(&format!("Bearer {token}")).map_err(|err| {
                            AgyLazyError::new(
                                ErrorCode::RouterTransportError,
                                format!(
                                    "invalid OAuth access token header for '{}': {err}",
                                    self.server_name
                                ),
                            )
                        })?;
                    map.insert(AUTHORIZATION, auth_val);
                    used_access_token = Some(token);
                }
            }
        }
        Ok((map, used_access_token))
    }

    async fn build_shutdown_headers(&self) -> Result<HeaderMap, AgyLazyError> {
        let (mut map, has_explicit_auth) = self.build_base_headers().await?;
        // Never refresh OAuth tokens during shutdown(); reuse an already-valid disk token only.
        if !has_explicit_auth {
            if let Some(ref broker) = self.oauth_broker {
                if let Ok(Some(stored)) = broker.load_token(&self.server_name) {
                    if !stored.is_expiring_within(0) {
                        if let Ok(auth_val) =
                            HeaderValue::from_str(&format!("Bearer {}", stored.access_token))
                        {
                            map.insert(AUTHORIZATION, auth_val);
                        }
                    }
                }
            }
        }
        Ok(map)
    }

    async fn shutdown(&self) {
        let sid = self.session_id.lock().await.clone();
        if let Some(sid) = sid {
            let mut req = self.client.delete(&self.url);
            if let Ok(headers) = self.build_shutdown_headers().await {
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
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!("failed to initialize Streamable HTTP client: {err}"),
                )
            })?;
        Ok(Self {
            config,
            http_client,
            pool: Mutex::new(HashMap::new()),
            draining: Mutex::new(Vec::new()),
            eviction_epochs: std::sync::Mutex::new(HashMap::new()),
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

    /// Returns the number of currently warm or draining downstream server sessions.
    pub async fn active_count(&self) -> usize {
        let pool = self.pool.lock().await;
        let draining = self.draining.lock().await;
        pool.len().saturating_add(draining.len())
    }

    /// Marks all pooled sessions tainted, moves them to draining so new lookups stop seeing
    /// them, shuts down idle sessions immediately, waits up to `grace` for in-flight calls to
    /// finish, and then forcefully shuts down any remaining sessions.
    pub async fn shutdown_graceful(&self, grace: Duration) {
        let idle_now: Vec<Arc<ServerSession>> = {
            let mut pool = self.pool.lock().await;
            let mut draining = self.draining.lock().await;
            for (_, mut entry) in pool.drain() {
                entry.tainted = true;
                draining.push(entry);
            }
            let mut ready = Vec::new();
            let mut idx = 0;
            while idx < draining.len() {
                if draining[idx].in_flight.load(Ordering::Acquire) == 0 {
                    ready.push(draining.swap_remove(idx).session);
                } else {
                    idx += 1;
                }
            }
            ready
        };
        for session in idle_now {
            session.shutdown().await;
        }

        let deadline = Instant::now() + grace;
        loop {
            let (ready, remaining_busy) = {
                let mut draining = self.draining.lock().await;
                let mut ready = Vec::new();
                let mut idx = 0;
                while idx < draining.len() {
                    if draining[idx].in_flight.load(Ordering::Acquire) == 0 {
                        ready.push(draining.swap_remove(idx).session);
                    } else {
                        idx += 1;
                    }
                }
                (ready, draining.len())
            };
            for session in ready {
                session.shutdown().await;
            }
            if remaining_busy == 0 {
                break;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            tokio::time::sleep(rem.min(Duration::from_millis(20))).await;
        }

        let forced: Vec<Arc<ServerSession>> = {
            let mut draining = self.draining.lock().await;
            draining.drain(..).map(|entry| entry.session).collect()
        };
        for session in forced {
            session.shutdown().await;
        }
        self.prune_spawn_locks().await;
    }

    async fn prune_spawn_locks(&self) {
        let mut locks = self.spawn_locks.lock().await;
        locks.retain(|_, lock| Arc::strong_count(lock) > 1);
    }

    async fn spawn_lock_for(&self, server_name: &str) -> Arc<Mutex<()>> {
        let mut locks = self.spawn_locks.lock().await;
        locks.retain(|key, lock| key == server_name || Arc::strong_count(lock) > 1);
        locks
            .entry(server_name.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn acquire_spawn_slot(
        &self,
        server_name: &str,
    ) -> Result<PendingSpawnGuard, AgyLazyError> {
        let max_servers = self.config.max_concurrent_servers as usize;
        let (active, pending) = {
            let pool = self.pool.lock().await;
            let draining = self.draining.lock().await;
            let pending = self.pending_spawns.load(Ordering::Acquire);
            (pool.len().saturating_add(draining.len()), pending)
        };
        if active.saturating_add(pending) >= max_servers {
            let _ = self.shutdown_idle().await;
        }
        let pool = self.pool.lock().await;
        let draining = self.draining.lock().await;
        let pending_now = self.pending_spawns.load(Ordering::Acquire);
        if pool
            .len()
            .saturating_add(draining.len())
            .saturating_add(pending_now)
            >= max_servers
        {
            return Err(AgyLazyError::new(
                ErrorCode::RouterConcurrencyLimit,
                format!(
                    "max_concurrent_servers ({max_servers}) reached; cannot spawn '{server_name}'"
                ),
            ));
        }
        self.pending_spawns.fetch_add(1, Ordering::AcqRel);
        Ok(PendingSpawnGuard(Arc::clone(&self.pending_spawns)))
    }

    fn current_eviction_epoch(&self, server_name: &str) -> u64 {
        self.eviction_epochs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(server_name)
            .copied()
            .unwrap_or(0)
    }

    fn bump_eviction_epoch(&self, server_name: &str) {
        let mut epochs = self
            .eviction_epochs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = epochs.entry(server_name.to_string()).or_insert(0);
        *entry = entry.wrapping_add(1);
    }

    async fn get_or_spawn(
        &self,
        server: &McpServerConfig,
        timeout: Duration,
        effective_cwd: Option<&std::path::Path>,
    ) -> Result<(Arc<ServerSession>, bool, String, InFlightGuard), AgyLazyError> {
        let pool_key = Self::pool_key_for(server, effective_cwd);
        if let Some((session, in_flight)) = self.lookup_and_touch(&pool_key).await {
            return Ok((session, false, pool_key, in_flight));
        }

        let spawn_epoch = self.current_eviction_epoch(&server.name);
        let lock = self.spawn_lock_for(&pool_key).await;
        let _guard = lock.lock().await;

        if let Some((session, in_flight)) = self.lookup_and_touch(&pool_key).await {
            return Ok((session, false, pool_key, in_flight));
        }

        let _pending_guard = self.acquire_spawn_slot(&server.name).await?;

        let is_workspace = is_workspace_source(&server.source);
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
                        is_workspace,
                        self.http_client.clone(),
                        timeout,
                        self.oauth_broker.clone(),
                        self.list_changed_cb.clone(),
                    )
                    .await?,
                ))
            }
        };

        let in_flight_counter = Arc::new(AtomicUsize::new(0));
        let in_flight_guard = InFlightGuard::acquire(&in_flight_counter);
        let displaced_to_shutdown = {
            let mut pool = self.pool.lock().await;
            if self.current_eviction_epoch(&server.name) != spawn_epoch {
                drop(_pending_guard);
                drop(pool);
                session.shutdown().await;
                return Err(AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!(
                        "session spawn for server '{}' was discarded due to concurrent eviction",
                        server.name
                    ),
                )
                .with_retryable(true));
            }
            let displaced = pool.insert(
                pool_key.clone(),
                PoolEntry {
                    session: session.clone(),
                    last_used: Instant::now(),
                    in_flight: in_flight_counter,
                    tainted: false,
                },
            );
            drop(_pending_guard);
            if let Some(mut old) = displaced {
                old.tainted = true;
                if old.in_flight.load(Ordering::Acquire) == 0 {
                    Some(old.session)
                } else {
                    self.draining.lock().await.push(old);
                    None
                }
            } else {
                None
            }
        };
        if let Some(old_session) = displaced_to_shutdown {
            old_session.shutdown().await;
        }
        Ok((session, true, pool_key, in_flight_guard))
    }

    async fn lookup_and_touch(
        &self,
        server_name: &str,
    ) -> Option<(Arc<ServerSession>, InFlightGuard)> {
        let candidate = {
            let pool = self.pool.lock().await;
            pool.get(server_name)
                .map(|entry| (Arc::clone(&entry.session), entry.tainted))
        }?;

        if candidate.1 || candidate.0.is_dead() {
            let removed = {
                let mut pool = self.pool.lock().await;
                match pool.get_mut(server_name) {
                    Some(entry) if Arc::ptr_eq(&entry.session, &candidate.0) => {
                        if entry.in_flight.load(Ordering::Acquire) == 0 {
                            pool.remove(server_name)
                        } else {
                            entry.tainted = true;
                            if let Some(moved) = pool.remove(server_name) {
                                self.draining.lock().await.push(moved);
                            }
                            None
                        }
                    }
                    _ => None,
                }
            };
            if let Some(entry) = removed {
                entry.session.shutdown().await;
                self.prune_spawn_locks().await;
            }
            return None;
        }

        let mut pool = self.pool.lock().await;
        let entry = pool.get_mut(server_name)?;
        if entry.tainted || !Arc::ptr_eq(&entry.session, &candidate.0) {
            return None;
        }
        entry.last_used = Instant::now();
        let guard = InFlightGuard::acquire(&entry.in_flight);
        Some((Arc::clone(&entry.session), guard))
    }

    async fn touch_last_used(&self, pool_key: &str) {
        let mut pool = self.pool.lock().await;
        if let Some(entry) = pool.get_mut(pool_key) {
            entry.last_used = Instant::now();
        }
    }

    async fn evict_pool_key(&self, pool_key: &str, failed_session: &Arc<ServerSession>) {
        let removed: Vec<Arc<ServerSession>> = {
            let mut out = Vec::new();
            let mut pool = self.pool.lock().await;
            let mut draining = self.draining.lock().await;
            if let Some(entry) = pool.get_mut(pool_key) {
                if Arc::ptr_eq(&entry.session, failed_session) {
                    if entry.in_flight.load(Ordering::Acquire) == 0 {
                        if let Some(evicted) = pool.remove(pool_key) {
                            out.push(evicted.session);
                        }
                    } else {
                        // Other callers are still using this session; taint it and move it to
                        // `draining` so no new callers acquire it and its shutdown cannot be
                        // skipped even if `pool` inserts a replacement session for `pool_key`.
                        entry.tainted = true;
                        if let Some(moved) = pool.remove(pool_key) {
                            draining.push(moved);
                        }
                    }
                }
            }
            let mut idx = 0;
            while idx < draining.len() {
                if draining[idx].in_flight.load(Ordering::Acquire) == 0 {
                    out.push(draining.swap_remove(idx).session);
                } else {
                    idx += 1;
                }
            }
            out
        };
        let had_removed = !removed.is_empty();
        for sess in removed {
            sess.shutdown().await;
        }
        if had_removed {
            self.prune_spawn_locks().await;
        }
    }

    async fn reap_if_tainted_idle(&self, pool_key: &str, session: &Arc<ServerSession>) {
        let removed: Vec<Arc<ServerSession>> = {
            let mut out = Vec::new();
            let mut pool = self.pool.lock().await;
            let remove_pool = matches!(
                pool.get(pool_key),
                Some(entry)
                    if entry.tainted
                        && Arc::ptr_eq(&entry.session, session)
                        && entry.in_flight.load(Ordering::Acquire) == 0
            );
            if remove_pool {
                if let Some(entry) = pool.remove(pool_key) {
                    out.push(entry.session);
                }
            }
            let mut draining = self.draining.lock().await;
            let mut idx = 0;
            while idx < draining.len() {
                if draining[idx].in_flight.load(Ordering::Acquire) == 0 {
                    out.push(draining.swap_remove(idx).session);
                } else {
                    idx += 1;
                }
            }
            out
        };
        let had_removed = !removed.is_empty();
        for sess in removed {
            sess.shutdown().await;
        }
        if had_removed {
            self.prune_spawn_locks().await;
        }
    }

    /// Evicts and shuts down all warm sessions belonging to `server_name`
    /// (both direct keys and cwd-scoped stdio keys), preserving unaffected servers.
    /// Sessions with in-flight calls are tainted and moved to `draining` so they are
    /// never shut down mid-flight or dropped from `active_count()`.
    pub async fn evict_server(&self, server_name: &str) {
        let removed: Vec<Arc<ServerSession>> = {
            let mut out = Vec::new();
            let mut pool = self.pool.lock().await;
            self.bump_eviction_epoch(server_name);
            let mut draining = self.draining.lock().await;
            let keys: Vec<String> = pool
                .keys()
                .filter(|key| {
                    key.as_str() == server_name
                        || key
                            .strip_prefix(server_name)
                            .is_some_and(|rest| rest.starts_with('\0'))
                })
                .cloned()
                .collect();
            for key in keys {
                if let Some(mut entry) = pool.remove(&key) {
                    if entry.in_flight.load(Ordering::Acquire) == 0 {
                        out.push(entry.session);
                    } else {
                        entry.tainted = true;
                        draining.push(entry);
                    }
                }
            }
            let mut idx = 0;
            while idx < draining.len() {
                if draining[idx].in_flight.load(Ordering::Acquire) == 0 {
                    out.push(draining.swap_remove(idx).session);
                } else {
                    idx += 1;
                }
            }
            out
        };
        for session in removed {
            session.shutdown().await;
        }
        self.prune_spawn_locks().await;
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
        let is_workspace = is_workspace_source(&server.source);
        let _pending_guard = self.acquire_spawn_slot(&server.name).await?;

        match &server.transport {
            McpTransportKind::Stdio { command, args, env } => {
                let default_cwd = self.resolve_effective_cwd(None).ok().flatten();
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
                    is_workspace,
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

        let (session, spawned_cold, pool_key, in_flight_guard) = self
            .get_or_spawn(server, timeout, effective_cwd.as_deref())
            .await?;
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            drop(in_flight_guard);
            self.reap_if_tainted_idle(&pool_key, &session).await;
            return Err(AgyLazyError::new(
                ErrorCode::RouterTimeout,
                format!("call to '{tool_name}' on '{}' timed out", server.name),
            ));
        }

        match session.call_tool(tool_name, arguments, remaining).await {
            Ok(content) => {
                drop(in_flight_guard);
                self.touch_last_used(&pool_key).await;
                self.reap_if_tainted_idle(&pool_key, &session).await;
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
                drop(in_flight_guard);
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
                    self.evict_pool_key(&pool_key, &session).await;
                } else {
                    self.reap_if_tainted_idle(&pool_key, &session).await;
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
                .filter(|(_, entry)| {
                    entry.in_flight.load(Ordering::Acquire) == 0
                        && (entry.tainted || entry.last_used.elapsed() >= idle_limit)
                })
                .map(|(name, _)| name.clone())
                .collect();
            let mut out: Vec<Arc<ServerSession>> = expired
                .into_iter()
                .filter_map(|name| pool.remove(&name).map(|e| e.session))
                .collect();
            let mut draining = self.draining.lock().await;
            let mut idx = 0;
            while idx < draining.len() {
                if draining[idx].in_flight.load(Ordering::Acquire) == 0 {
                    out.push(draining.swap_remove(idx).session);
                } else {
                    idx += 1;
                }
            }
            out
        };

        let count = to_shutdown.len();
        for session in to_shutdown {
            session.shutdown().await;
        }
        self.prune_spawn_locks().await;
        count
    }

    async fn shutdown_all(&self) {
        let sessions: Vec<Arc<ServerSession>> = {
            let mut pool = self.pool.lock().await;
            let mut draining = self.draining.lock().await;
            pool.drain()
                .map(|(_, entry)| entry.session)
                .chain(draining.drain(..).map(|entry| entry.session))
                .collect()
        };
        for session in sessions {
            session.shutdown().await;
        }
        self.prune_spawn_locks().await;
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
    let has_sep =
        cmd_path.components().count() > 1 || command.contains('/') || command.contains('\\');
    if has_sep {
        return OsString::from(command);
    }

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

    let has_ext = cmd_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|cmd_ext| {
            extensions
                .iter()
                .any(|ext| ext.trim_start_matches('.').eq_ignore_ascii_case(cmd_ext))
        });
    if has_ext && cmd_path.is_file() {
        return OsString::from(command);
    }

    let Some(path_val) = path_var else {
        return OsString::from(command);
    };

    let dirs: Vec<std::path::PathBuf> = std::env::split_paths(path_val)
        .filter(|dir| !dir.as_os_str().is_empty())
        .collect();

    // Pass 1: prefer PATHEXT matches across ALL PATH directories before any direct match.
    if !has_ext {
        for dir in &dirs {
            for ext in &extensions {
                let candidate = dir.join(format!("{command}{ext}"));
                if candidate.is_file() {
                    return candidate.into_os_string();
                }
            }
        }
    }

    // Pass 2: fall back to direct matches only if no PATHEXT match existed in any PATH dir.
    for dir in &dirs {
        let direct = dir.join(command);
        if direct.is_file() {
            return direct.into_os_string();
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
            "protocolVersion": PREFERRED_MCP_PROTOCOL_VERSION,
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
    let raw_scope = obj.get("cacheScope").filter(|v| !v.is_null()).or_else(|| {
        meta.and_then(|m| m.get("cacheScope"))
            .filter(|v| !v.is_null())
    });
    // Fail closed: present-but-unknown cacheScope values become CacheScope::None
    // instead of falling back to page_cache_scope.
    let cache_scope = raw_scope.map(|val| {
        val.as_str()
            .and_then(parse_cache_scope)
            .unwrap_or(CacheScope::None)
    });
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

async fn read_http_error_body_prefix(
    mut response: reqwest::Response,
    max_bytes: usize,
    deadline: Instant,
) -> Vec<u8> {
    let mut buf = Vec::new();
    while buf.len() < max_bytes {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let Ok(Ok(Some(chunk))) = tokio::time::timeout(rem, response.chunk()).await else {
            break;
        };
        let remaining_cap = max_bytes - buf.len();
        let take_len = chunk.len().min(remaining_cap);
        buf.extend_from_slice(&chunk[..take_len]);
        if chunk.len() >= remaining_cap {
            break;
        }
    }
    buf
}

fn format_http_error_body(raw_err_bytes: &[u8]) -> String {
    let raw_err_body = String::from_utf8_lossy(raw_err_bytes);
    let redacted = redact_stderr_secrets(&raw_err_body);
    redacted.chars().take(240).collect()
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

async fn emit_best_effort_cancelled<W: AsyncWrite + Unpin>(
    writer: &mut W,
    request_id: u64,
    reason: &str,
) {
    let cancel_note = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {
            "requestId": request_id,
            "reason": reason
        }
    });
    let _ = tokio::time::timeout(
        Duration::from_millis(50),
        write_json_line(writer, &cancel_note),
    )
    .await;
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
    let mut dirty = false;
    send_stdio_request_tracked(
        writer,
        reader,
        expected_id,
        request,
        server_name,
        list_changed_cb,
        &mut dirty,
    )
    .await
}

async fn send_stdio_request_tracked<W, R>(
    writer: &mut W,
    reader: &mut R,
    expected_id: u64,
    request: &Value,
    server_name: &str,
    list_changed_cb: Option<&ListChangedCallback>,
    framing_dirty: &mut bool,
) -> Result<Value, AgyLazyError>
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    *framing_dirty = true;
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
            *framing_dirty = false;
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
    if let Some(err_obj) = response.get("error").filter(|v| !v.is_null()) {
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

    const MCP_PROTOCOL_VERSION: &str = PREFERRED_MCP_PROTOCOL_VERSION;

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
                    "description": "Uses _meta override and fails closed on unknown scope.",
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
        assert_eq!(tools[2].cache_scope, Some(CacheScope::None));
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

    #[tokio::test]
    async fn http_negotiates_protocol_version_and_emits_header_post_initialize() {
        async fn run_case(server_version: &'static str, expected_header: &'static str) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let seen_headers = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
            let seen_clone = seen_headers.clone();

            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let seen = seen_clone.clone();
                    tokio::spawn(async move {
                        let (read_half, mut write_half) = stream.into_split();
                        let mut reader = BufReader::new(read_half);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let http_method = req_line.split_whitespace().next().unwrap_or("");
                        let mut content_length = 0usize;
                        let mut proto_hdr = None;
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
                                } else if k.eq_ignore_ascii_case("mcp-protocol-version") {
                                    proto_hdr = Some(v.trim().to_string());
                                }
                            }
                        }

                        if http_method == "DELETE" {
                            seen.lock().await.push(("DELETE".to_string(), proto_hdr));
                            let _ = write_half
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            return;
                        }

                        let mut body = vec![0u8; content_length];
                        if content_length > 0 {
                            let _ = reader.read_exact(&mut body).await;
                        }
                        let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        let rpc_method = req["method"].as_str().unwrap_or("").to_string();
                        seen.lock().await.push((rpc_method.clone(), proto_hdr));

                        if rpc_method == "notifications/initialized" {
                            let _ = write_half
                                .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            return;
                        }

                        let rpc = json!({
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": if rpc_method == "initialize" {
                                json!({"protocolVersion": server_version})
                            } else {
                                json!({"ok": true})
                            }
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-proto\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rpc}",
                            rpc.len()
                        );
                        let _ = write_half.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();
            let server = McpServerConfig {
                name: format!("proto-{server_version}"),
                transport: McpTransportKind::StreamableHttp {
                    url: format!("http://{addr}/mcp"),
                    headers: BTreeMap::new(),
                },
                source: "global".to_string(),
            };
            let out = transport
                .call_tool(&server, "ping", json!({}), 5_000, None)
                .await
                .expect("call ok");
            assert_eq!(out.content["ok"], true);
            transport.shutdown_all().await;

            let recorded = seen_headers.lock().await.clone();
            assert_eq!(recorded[0], ("initialize".to_string(), None));
            assert_eq!(
                recorded[1],
                (
                    "notifications/initialized".to_string(),
                    Some(expected_header.to_string())
                )
            );
            assert_eq!(
                recorded[2],
                ("tools/call".to_string(), Some(expected_header.to_string()))
            );
            assert_eq!(
                recorded[3],
                ("DELETE".to_string(), Some(expected_header.to_string()))
            );
        }

        run_case("2025-11-25", "2025-11-25").await;
        run_case("2025-06-18", "2025-06-18").await;
        run_case("2025-03-26", "2025-03-26").await;
        run_case("2099-01-01", "2025-03-26").await;
    }

    #[tokio::test]
    async fn env_var_interpolation_applies_to_trusted_servers_and_never_leaks_on_workspace() {
        std::env::set_var("AGY_ROUTER_TEST_TOKEN_W2T3", "secret-val-42");
        assert_eq!(
            interpolate_env_vars(
                "Bearer ${AGY_ROUTER_TEST_TOKEN_W2T3} ${UNKNOWN_W2T3_XYZ} ${1BAD}"
            ),
            "Bearer secret-val-42 ${UNKNOWN_W2T3_XYZ} ${1BAD}"
        );

        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("interp-server.mjs");
        std::fs::write(
            &script,
            r#"
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-11-25" } }) + "\n");
  } else if (msg.method === "tools/call") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        arg2: process.argv[2] ?? null,
        envVal: process.env.INTERP_KEY ?? null
      }
    }) + "\n");
  }
});
"#,
        )
        .unwrap();

        let mut explicit_env = BTreeMap::new();
        explicit_env.insert(
            "INTERP_KEY".to_string(),
            "prefix-${AGY_ROUTER_TEST_TOKEN_W2T3}".to_string(),
        );
        let stdio_args = vec![
            script.to_string_lossy().into_owned(),
            "--token=${AGY_ROUTER_TEST_TOKEN_W2T3}".to_string(),
        ];

        let global_stdio = McpServerConfig {
            name: "global-interp-stdio".to_string(),
            transport: McpTransportKind::Stdio {
                command: "node".to_string(),
                args: stdio_args.clone(),
                env: explicit_env.clone(),
            },
            source: "global".to_string(),
        };
        let ws_stdio = McpServerConfig {
            name: "ws-interp-stdio".to_string(),
            transport: McpTransportKind::Stdio {
                command: "node".to_string(),
                args: stdio_args,
                env: explicit_env,
            },
            source: "workspace".to_string(),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_api_keys = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let seen_clone = seen_api_keys.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let seen = seen_clone.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let method = req_line.split_whitespace().next().unwrap_or("");
                    let mut content_length = 0usize;
                    let mut api_key = None;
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
                            } else if k.eq_ignore_ascii_case("x-api-key") {
                                api_key = Some(v.trim().to_string());
                            }
                        }
                    }
                    if method == "DELETE" {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let mut body = vec![0u8; content_length];
                    if content_length > 0 {
                        let _ = reader.read_exact(&mut body).await;
                    }
                    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let rpc_method = req["method"].as_str().unwrap_or("");
                    if rpc_method == "notifications/initialized" {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    if rpc_method == "tools/call" {
                        seen.lock().await.push(api_key);
                    }
                    let rpc = json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": if rpc_method == "initialize" {
                            json!({"protocolVersion": "2025-11-25"})
                        } else {
                            json!({"ok": true})
                        }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-interp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rpc}",
                        rpc.len()
                    );
                    let _ = write_half.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut http_headers = BTreeMap::new();
        http_headers.insert(
            "X-Api-Key".to_string(),
            "Bearer ${AGY_ROUTER_TEST_TOKEN_W2T3}".to_string(),
        );
        let global_http = McpServerConfig {
            name: "global-interp-http".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{addr}/mcp"),
                headers: http_headers.clone(),
            },
            source: "global".to_string(),
        };
        let ws_http = McpServerConfig {
            name: "ws-interp-http".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{addr}/mcp"),
                headers: http_headers,
            },
            source: "workspace".to_string(),
        };

        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();

        let g_stdio_out = transport
            .call_tool(&global_stdio, "check", json!({}), 10_000, None)
            .await
            .expect("global stdio ok");
        assert_eq!(g_stdio_out.content["arg2"], "--token=secret-val-42");
        assert_eq!(g_stdio_out.content["envVal"], "prefix-secret-val-42");

        let w_stdio_out = transport
            .call_tool(&ws_stdio, "check", json!({}), 10_000, None)
            .await
            .expect("workspace stdio ok");
        assert_eq!(
            w_stdio_out.content["arg2"],
            "--token=${AGY_ROUTER_TEST_TOKEN_W2T3}"
        );
        assert_eq!(
            w_stdio_out.content["envVal"],
            "prefix-${AGY_ROUTER_TEST_TOKEN_W2T3}"
        );

        transport
            .call_tool(&global_http, "check", json!({}), 5_000, None)
            .await
            .expect("global http ok");
        transport
            .call_tool(&ws_http, "check", json!({}), 5_000, None)
            .await
            .expect("ws http ok");

        transport.shutdown_all().await;
        std::env::remove_var("AGY_ROUTER_TEST_TOKEN_W2T3");

        let keys = seen_api_keys.lock().await.clone();
        assert_eq!(
            keys,
            vec![
                Some("Bearer secret-val-42".to_string()),
                Some("Bearer ${AGY_ROUTER_TEST_TOKEN_W2T3}".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn oauth_fails_closed_on_refresh_error_and_retries_once_on_401() {
        use crate::oauth::{OAuthBroker, StoredToken, OAUTH_TOKEN_SCHEMA_VERSION};
        use agy_lazy_contracts::OAuthBrokerConfig;
        use chrono::Utc;

        let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_addr = token_listener.local_addr().unwrap();
        let token_mode = Arc::new(AtomicU64::new(0)); // 0 = fail 400 invalid_grant, 1 = succeed with new-token
        let token_calls = Arc::new(AtomicU64::new(0));
        let token_mode_c = token_mode.clone();
        let token_calls_c = token_calls.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = token_listener.accept().await {
                let mode = token_mode_c.clone();
                let calls = token_calls_c.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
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
                        let _ = reader.read_exact(&mut body).await;
                    }
                    calls.fetch_add(1, Ordering::SeqCst);
                    if mode.load(Ordering::SeqCst) == 0 {
                        let err = r#"{"error":"invalid_grant"}"#;
                        let resp = format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                            err.len()
                        );
                        let _ = write_half.write_all(resp.as_bytes()).await;
                    } else {
                        let ok = r#"{"access_token":"new-token","token_type":"Bearer","expires_in":3600,"refresh_token":"rt-2"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok}",
                            ok.len()
                        );
                        let _ = write_half.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();
        let mcp_seen_auth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let mcp_reject_all = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mcp_seen_c = mcp_seen_auth.clone();
        let mcp_reject_c = mcp_reject_all.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = mcp_listener.accept().await {
                let seen = mcp_seen_c.clone();
                let reject_all = mcp_reject_c.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let method = req_line.split_whitespace().next().unwrap_or("");
                    let mut content_length = 0usize;
                    let mut auth = None;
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
                            } else if k.eq_ignore_ascii_case("authorization") {
                                auth = Some(v.trim().to_string());
                            }
                        }
                    }
                    if method == "DELETE" {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let mut body = vec![0u8; content_length];
                    if content_length > 0 {
                        let _ = reader.read_exact(&mut body).await;
                    }
                    seen.lock().await.push(auth.clone());

                    if reject_all.load(Ordering::SeqCst)
                        || auth.as_deref() != Some("Bearer new-token")
                    {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }

                    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let rpc_method = req["method"].as_str().unwrap_or("");
                    if rpc_method == "notifications/initialized" {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let rpc = json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": if rpc_method == "initialize" {
                            json!({"protocolVersion": "2025-11-25"})
                        } else {
                            json!({"authed": true})
                        }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-oauth\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rpc}",
                        rpc.len()
                    );
                    let _ = write_half.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let broker = Arc::new(
            OAuthBroker::new(dir.path().to_path_buf(), OAuthBrokerConfig::default()).unwrap(),
        );
        let server_name = "oauth-srv";

        // 1. Fail-closed: expired token + failing refresh must NOT send any unauthenticated MCP request.
        broker
            .save_token(&StoredToken {
                schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
                server_name: server_name.to_string(),
                issuer: "http://127.0.0.1".to_string(),
                resource: format!("http://{mcp_addr}/mcp"),
                token_endpoint: format!("http://{token_addr}/token"),
                client_id: "client-1".to_string(),
                access_token: "expired-token".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: Some("rt-1".to_string()),
                scope: None,
                expires_at: Some(Utc::now() - chrono::Duration::seconds(60)),
            })
            .unwrap();

        let transport = LazyMcpTransport::new(McpProxyConfig::default())
            .unwrap()
            .with_oauth_broker(broker.clone());
        let server = McpServerConfig {
            name: server_name.to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{mcp_addr}/mcp"),
                headers: BTreeMap::new(),
            },
            source: "global".to_string(),
        };

        let err = transport
            .call_tool(&server, "ping", json!({}), 5_000, None)
            .await
            .expect_err("failed OAuth refresh must fail closed");
        assert!(err.message.contains("invalid_grant"));
        assert!(
            mcp_seen_auth.lock().await.is_empty(),
            "must NOT send unauthenticated request when OAuth refresh fails"
        );

        // 2. Reactive 401 refresh-retry: valid unexpired old-token rejected with 401 triggers 1 refresh + 1 retry.
        token_mode.store(1, Ordering::SeqCst);
        token_calls.store(0, Ordering::SeqCst);
        broker
            .save_token(&StoredToken {
                schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
                server_name: server_name.to_string(),
                issuer: "http://127.0.0.1".to_string(),
                resource: format!("http://{mcp_addr}/mcp"),
                token_endpoint: format!("http://{token_addr}/token"),
                client_id: "client-1".to_string(),
                access_token: "old-token".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: Some("rt-1".to_string()),
                scope: None,
                expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            })
            .unwrap();

        let out = transport
            .call_tool(&server, "ping", json!({}), 5_000, None)
            .await
            .expect("single 401 refresh-and-retry should succeed");
        assert_eq!(out.content["authed"], true);
        assert_eq!(token_calls.load(Ordering::SeqCst), 1);
        let auths = mcp_seen_auth.lock().await.clone();
        assert_eq!(auths[0].as_deref(), Some("Bearer old-token"));
        assert_eq!(auths[1].as_deref(), Some("Bearer new-token"));

        // 3. Double 401 must NOT retry more than once.
        transport.shutdown_all().await;
        mcp_seen_auth.lock().await.clear();
        token_calls.store(0, Ordering::SeqCst);
        mcp_reject_all.store(true, Ordering::SeqCst);
        let double_401 = transport
            .call_tool(&server, "ping", json!({}), 5_000, None)
            .await
            .expect_err("persistent 401 must fail after single retry");
        assert!(double_401.message.contains("401"));
        assert_eq!(token_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mcp_seen_auth.lock().await.len(), 2);
    }

    #[tokio::test]
    async fn stdio_stderr_ring_buffer_bounded_on_eof_and_dead_session_evicted() {
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("crash-server.mjs");
        std::fs::write(
            &script,
            r#"
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-11-25" } }) + "\n");
  } else if (msg.method === "tools/call") {
    if (msg.params?.name === "ok_then_exit") {
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { ok: true } }) + "\n");
      setTimeout(() => process.exit(0), 20);
    } else {
      process.stderr.write("UNIQUE_HEAD_SENTINEL\n");
      process.stderr.write("MID_FILLER_".repeat(500));
      process.stderr.write("\nFATAL_TAIL_MARKER_42\n");
      process.exit(42);
    }
  }
});
"#,
        )
        .unwrap();

        let server = McpServerConfig {
            name: "crash-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "node".to_string(),
                args: vec![script.to_string_lossy().into_owned()],
                env: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();

        // 1. Unexpected EOF attaches bounded trailing stderr (<= 512 chars) + exit status.
        let err = transport
            .call_tool(&server, "crash", json!({}), 10_000, None)
            .await
            .expect_err("crash must return transport error");
        assert_eq!(err.code, ErrorCode::RouterTransportError);
        assert!(err.message.contains("FATAL_TAIL_MARKER_42"));
        assert!(!err.message.contains("UNIQUE_HEAD_SENTINEL"));
        let details = err.details.expect("error details");
        let stderr_tail = details["stderr_tail"].as_str().unwrap();
        assert!(stderr_tail.chars().count() <= STDERR_EXCERPT_MAX_CHARS);
        assert!(details["exit_status"].as_str().is_some());
        assert_eq!(transport.active_count().await, 0);

        // 2. Warm session that later exits is detected via try_wait() in lookup_and_touch and cold-respawned.
        let first = transport
            .call_tool(&server, "ok_then_exit", json!({}), 10_000, None)
            .await
            .expect("first call ok");
        assert!(first.spawned_cold);
        tokio::time::sleep(Duration::from_millis(120)).await;
        let second = transport
            .call_tool(&server, "ok_then_exit", json!({}), 10_000, None)
            .await
            .expect("dead warm session should be evicted and respawned");
        assert!(second.spawned_cold);

        transport.shutdown_all().await;
    }

    #[tokio::test]
    async fn in_flight_guard_blocks_idle_eviction_and_spawn_locks_prune_and_evict_server_preserves_peers(
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let call_started = Arc::new(tokio::sync::Notify::new());
        let release_call = Arc::new(tokio::sync::Notify::new());
        let delete_count = Arc::new(AtomicU64::new(0));

        let call_started_c = call_started.clone();
        let release_call_c = release_call.clone();
        let delete_count_c = delete_count.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let started = call_started_c.clone();
                let release = release_call_c.clone();
                let deletes = delete_count_c.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let method = req_line.split_whitespace().next().unwrap_or("");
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
                    if method == "DELETE" {
                        deletes.fetch_add(1, Ordering::SeqCst);
                        let _ = write_half
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let mut body = vec![0u8; content_length];
                    if content_length > 0 {
                        let _ = reader.read_exact(&mut body).await;
                    }
                    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let rpc_method = req["method"].as_str().unwrap_or("");
                    if rpc_method == "notifications/initialized" {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    if rpc_method == "tools/call" && req["params"]["name"] == "slow" {
                        started.notify_one();
                        release.notified().await;
                    }
                    let rpc = json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": if rpc_method == "initialize" {
                            json!({"protocolVersion": "2025-11-25"})
                        } else {
                            json!({"done": true})
                        }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-inflight\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rpc}",
                        rpc.len()
                    );
                    let _ = write_half.write_all(resp.as_bytes()).await;
                });
            }
        });

        let transport = Arc::new(
            LazyMcpTransport::new(McpProxyConfig {
                idle_timeout_sec: 0,
                call_timeout_ms: 5_000,
                max_concurrent_servers: 4,
                ..McpProxyConfig::default()
            })
            .unwrap(),
        );

        let srv_a = McpServerConfig {
            name: "srv-a".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{addr}/mcp"),
                headers: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        let srv_b = McpServerConfig {
            name: "srv-b".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{addr}/mcp"),
                headers: BTreeMap::new(),
            },
            source: "global".to_string(),
        };

        let t_clone = transport.clone();
        let srv_a_clone = srv_a.clone();
        let handle = tokio::spawn(async move {
            t_clone
                .call_tool(&srv_a_clone, "slow", json!({}), 5_000, None)
                .await
        });

        call_started.notified().await;
        // While call_tool is active, shutdown_idle() MUST NOT evict srv-a or send DELETE!
        assert_eq!(transport.shutdown_idle().await, 0);
        assert_eq!(delete_count.load(Ordering::SeqCst), 0);
        assert_eq!(transport.active_count().await, 1);

        release_call.notify_one();
        let out = handle.await.unwrap().expect("in-flight call ok");
        assert_eq!(out.content["done"], true);

        // Spawn srv-b, then verify evict_server("srv-a") preserves srv-b and prunes spawn_locks.
        transport
            .call_tool(&srv_b, "fast", json!({}), 5_000, None)
            .await
            .expect("srv-b call ok");
        release_call.notify_one();
        assert_eq!(transport.active_count().await, 2);

        transport.evict_server("srv-a").await;
        assert_eq!(transport.active_count().await, 1);
        assert_eq!(delete_count.load(Ordering::SeqCst), 1);
        assert_eq!(transport.spawn_locks.lock().await.len(), 0);

        // Once idle, shutdown_idle() reaps srv-b and prunes spawn_locks.
        assert_eq!(transport.shutdown_idle().await, 1);
        assert_eq!(transport.active_count().await, 0);
        assert_eq!(delete_count.load(Ordering::SeqCst), 2);
        assert_eq!(transport.spawn_locks.lock().await.len(), 0);
    }

    #[test]
    fn extract_jsonrpc_result_ignores_null_error_field() {
        let resp = json!({"jsonrpc": "2.0", "id": 1, "error": null, "result": {"ok": 42}});
        let res = extract_jsonrpc_result(&resp, "srv").expect("null error must not fail");
        assert_eq!(res["ok"], 42);

        let err_resp =
            json!({"jsonrpc": "2.0", "id": 2, "error": {"code": -32000, "message": "boom"}});
        let err = extract_jsonrpc_result(&err_resp, "srv").expect_err("non-null error must fail");
        assert!(err.message.contains("boom"));
    }

    #[test]
    fn extract_cache_hints_fails_closed_on_unknown_cache_scope() {
        let server = McpServerConfig {
            name: "s".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: "https://example.com/mcp".to_string(),
                headers: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        let page = json!({
            "cacheScope": "public",
            "tools": [
                {
                    "name": "t_unknown",
                    "description": "unknown scope",
                    "cacheScope": "future_scope"
                },
                {
                    "name": "t_non_string",
                    "description": "non-string scope",
                    "cacheScope": 123
                },
                {
                    "name": "t_inherit",
                    "description": "no scope"
                }
            ]
        });
        let (tools, _) = parse_tools_list_page(&page, &server).expect("parsed");
        assert_eq!(tools[0].cache_scope, Some(CacheScope::None));
        assert_eq!(tools[1].cache_scope, Some(CacheScope::None));
        assert_eq!(tools[2].cache_scope, Some(CacheScope::Public));
    }

    #[test]
    fn interpolate_env_vars_denies_agy_lazy_and_workspace_check_is_case_insensitive() {
        std::env::set_var("AGY_LAZY_TEST_SECRET_VAR", "should-not-leak");
        std::env::set_var("SAFE_TEST_INTERP_VAR", "visible-val");
        let rendered = interpolate_env_vars("${AGY_LAZY_TEST_SECRET_VAR}:${SAFE_TEST_INTERP_VAR}");
        std::env::remove_var("AGY_LAZY_TEST_SECRET_VAR");
        std::env::remove_var("SAFE_TEST_INTERP_VAR");
        assert!(rendered.contains("${AGY_LAZY_TEST_SECRET_VAR}"));
        assert!(!rendered.contains("should-not-leak"));
        assert!(rendered.ends_with(":visible-val"));

        assert!(is_workspace_source("workspace"));
        assert!(is_workspace_source("Workspace:plugin:demo"));
        assert!(is_workspace_source("WORKSPACE"));
        assert!(!is_workspace_source("global"));
        assert!(!is_workspace_source("é"));
    }

    #[test]
    fn stderr_ring_drains_on_utf8_char_boundary_and_redacts_secrets() {
        let mut ring = VecDeque::new();
        let prefix = "a".repeat(STDERR_RING_CAPACITY - 2);
        // 3-byte UTF-8 char straddling the ring capacity boundary.
        let input = format!("{prefix}한글끝");
        push_stderr_ring_bytes(&mut ring, input.as_bytes());
        let bytes: Vec<u8> = ring.iter().copied().collect();
        let decoded = std::str::from_utf8(&bytes).expect("ring must stay valid UTF-8");
        assert!(decoded.ends_with("한글끝"));

        let raw = "auth Bearer secret123 token=tok_abc api_key=key_xyz password=pw1 secret=s1 github_pat_12345 sk-proj-999 ghp_zzz eyJhbGciOi.payload task-runner";
        let redacted = redact_stderr_secrets(raw);
        for leaked in [
            "secret123",
            "tok_abc",
            "key_xyz",
            "pw1",
            "github_pat_12345",
            "sk-proj-999",
            "ghp_zzz",
            "eyJhbGciOi",
        ] {
            assert!(!redacted.contains(leaked), "secret leaked in: {redacted}");
        }
        assert!(redacted.contains("task-runner"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn evict_pool_key_checks_ptr_eq_and_taints_in_flight() {
        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();
        let make_http_session = |name: &str| {
            Arc::new(ServerSession::StreamableHttp(HttpSession {
                server_name: name.to_string(),
                url: "http://127.0.0.1:9/mcp".to_string(),
                headers: BTreeMap::new(),
                is_workspace: false,
                protocol_version: MCP_PROTOCOL_VERSION.to_string(),
                client: transport.http_client.clone(),
                session_id: Mutex::new(None),
                next_id: AtomicU64::new(1),
                oauth_broker: None,
                list_changed_cb: None,
            }))
        };

        let stale = make_http_session("s");
        let fresh = make_http_session("s");
        let in_flight = Arc::new(AtomicUsize::new(0));
        transport.pool.lock().await.insert(
            "s".to_string(),
            PoolEntry {
                session: Arc::clone(&fresh),
                last_used: Instant::now(),
                in_flight: Arc::clone(&in_flight),
                tainted: false,
            },
        );

        // Evicting a stale Arc MUST NOT remove the fresh session.
        transport.evict_pool_key("s", &stale).await;
        assert_eq!(transport.active_count().await, 1);

        // While in_flight > 0, evicting marks tainted instead of removing immediately.
        let guard = InFlightGuard::acquire(&in_flight);
        transport.evict_pool_key("s", &fresh).await;
        assert_eq!(transport.active_count().await, 1);
        assert!(transport.lookup_and_touch("s").await.is_none());

        // Once guard drops and in_flight == 0, reap removes the tainted session.
        drop(guard);
        transport.reap_if_tainted_idle("s", &fresh).await;
        assert_eq!(transport.active_count().await, 0);
    }

    #[tokio::test]
    async fn send_stdio_request_tracked_keeps_framing_dirty_on_error_and_emits_cancel() {
        let (client_io, server_io) = duplex(4096);
        let (client_read, mut client_write) = tokio::io::split(client_io);
        let (server_read, _server_write) = tokio::io::split(server_io);
        let mut client_buf = BufReader::new(client_read);
        let mut server_buf = BufReader::new(server_read);

        let mut dirty = false;
        let req = build_tool_call_request(9, "hang", json!({}));
        let res = tokio::time::timeout(
            Duration::from_millis(50),
            send_stdio_request_tracked(
                &mut client_write,
                &mut client_buf,
                9,
                &req,
                "mock",
                None,
                &mut dirty,
            ),
        )
        .await;
        assert!(res.is_err());
        assert!(
            dirty,
            "framing_dirty must stay true when cancelled/timed out"
        );

        emit_best_effort_cancelled(&mut client_write, 9, "timeout").await;
        let mut line = String::new();
        server_buf.read_line(&mut line).await.unwrap();
        line.clear();
        server_buf.read_line(&mut line).await.unwrap();
        let cancel: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(cancel["method"], "notifications/cancelled");
        assert_eq!(cancel["params"]["requestId"], 9);
    }

    #[tokio::test]
    async fn list_tools_enforces_max_concurrent_servers_admission() {
        let transport = LazyMcpTransport::new(McpProxyConfig {
            max_concurrent_servers: 1,
            ..McpProxyConfig::default()
        })
        .unwrap();
        let s = Arc::new(ServerSession::StreamableHttp(HttpSession {
            server_name: "busy".to_string(),
            url: "http://127.0.0.1:9/mcp".to_string(),
            headers: BTreeMap::new(),
            is_workspace: false,
            protocol_version: MCP_PROTOCOL_VERSION.to_string(),
            client: transport.http_client.clone(),
            session_id: Mutex::new(None),
            next_id: AtomicU64::new(1),
            oauth_broker: None,
            list_changed_cb: None,
        }));
        transport.pool.lock().await.insert(
            "busy".to_string(),
            PoolEntry {
                session: s,
                last_used: Instant::now(),
                in_flight: Arc::new(AtomicUsize::new(1)),
                tainted: false,
            },
        );
        let probe = McpServerConfig {
            name: "other".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: "http://127.0.0.1:9/mcp".to_string(),
                headers: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        let err = transport
            .list_tools(&probe, 500)
            .await
            .expect_err("must enforce max_concurrent_servers");
        assert_eq!(err.code, ErrorCode::RouterConcurrencyLimit);
    }

    #[tokio::test]
    async fn http_session_preserves_oauth_challenge_on_refresh_failure_and_skips_refresh_in_shutdown(
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let refresh_calls_srv = Arc::clone(&refresh_calls);
        let base_url = format!("http://{addr}");

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let rc = Arc::clone(&refresh_calls_srv);
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");
                    let method = req_line.split_whitespace().next().unwrap_or("");
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr.trim().is_empty()
                        {
                            break;
                        }
                    }
                    let resp = if path == "/token" {
                        rc.fetch_add(1, Ordering::SeqCst);
                        let body = r#"{"error":"invalid_grant"}"#;
                        format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else if method == "DELETE" {
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        let body = r#"{"error":"unauthorized"}"#;
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"mcp\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = write_half.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let broker = Arc::new(
            OAuthBroker::new(
                dir.path().to_path_buf(),
                agy_lazy_contracts::OAuthBrokerConfig {
                    enabled: true,
                    callback_timeout_sec: 5,
                    refresh_skew_sec: 60,
                },
            )
            .unwrap(),
        );
        broker
            .save_token(&crate::oauth::StoredToken {
                schema_version: crate::oauth::OAUTH_TOKEN_SCHEMA_VERSION,
                server_name: "oauth-fail".to_string(),
                issuer: base_url.clone(),
                resource: format!("{base_url}/mcp"),
                token_endpoint: format!("{base_url}/token"),
                client_id: "cid".to_string(),
                access_token: "still-not-expired".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: Some("ref".to_string()),
                scope: None,
                expires_at: Some(chrono::Utc::now() + chrono::Duration::seconds(3600)),
            })
            .unwrap();

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let session = HttpSession {
            server_name: "oauth-fail".to_string(),
            url: format!("{base_url}/mcp"),
            headers: BTreeMap::new(),
            is_workspace: false,
            protocol_version: MCP_PROTOCOL_VERSION.to_string(),
            client,
            session_id: Mutex::new(Some("sid-1".to_string())),
            next_id: AtomicU64::new(1),
            oauth_broker: Some(broker.clone()),
            list_changed_cb: None,
        };

        let err = session
            .post_jsonrpc(
                &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
                Some(1),
                Duration::from_secs(3),
            )
            .await
            .expect_err("refresh failure must propagate");
        let details = err.details.expect("details preserved");
        assert_eq!(details.get("oauth_challenge"), Some(&Value::Bool(true)));
        assert_eq!(details.get("http_status"), Some(&Value::from(401u16)));

        // Save an expired token and verify shutdown() does NOT trigger /token refresh.
        let before = refresh_calls.load(Ordering::SeqCst);
        broker
            .save_token(&crate::oauth::StoredToken {
                schema_version: crate::oauth::OAUTH_TOKEN_SCHEMA_VERSION,
                server_name: "oauth-fail".to_string(),
                issuer: base_url.clone(),
                resource: format!("{base_url}/mcp"),
                token_endpoint: format!("{base_url}/token"),
                client_id: "cid".to_string(),
                access_token: "expired".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: Some("ref".to_string()),
                scope: None,
                expires_at: Some(chrono::Utc::now() - chrono::Duration::seconds(60)),
            })
            .unwrap();
        session.shutdown().await;
        assert_eq!(refresh_calls.load(Ordering::SeqCst), before);
    }

    #[test]
    fn pgid_to_signal_skips_reaped_leader() {
        assert_eq!(pgid_to_signal(false, Some(42), Some(99)), Some(42));
        assert_eq!(pgid_to_signal(false, None, Some(99)), Some(99));
        assert_eq!(pgid_to_signal(true, Some(42), Some(99)), None);
        assert_eq!(pgid_to_signal(true, None, Some(99)), None);
    }

    #[tokio::test]
    async fn redact_stderr_secrets_handles_quoted_values_and_chunk_boundary_splits() {
        let quoted = r#"token="my secret tok" api_key='single quoted' password="escaped \"quote\" val" secret="slash\\" Bearer "hdr tok" bearer 's\'tok' token="" token="unterm_secret"#;
        let redacted = redact_stderr_secrets(quoted);
        for leaked in [
            "my secret tok",
            "single quoted",
            "escaped",
            "quote",
            "slash",
            "hdr tok",
            "s\\'tok",
            "unterm_secret",
        ] {
            assert!(!redacted.contains(leaked), "secret leaked in: {redacted}");
        }
        assert!(redacted.contains(r#"token="[REDACTED]""#), "{redacted}");
        assert!(redacted.contains(r#"api_key='[REDACTED]'"#), "{redacted}");
        assert!(redacted.contains(r#"password="[REDACTED]""#), "{redacted}");
        assert!(redacted.contains(r#"secret="[REDACTED]""#), "{redacted}");
        assert!(redacted.contains(r#"Bearer "[REDACTED]""#), "{redacted}");
        assert!(redacted.contains(r#"bearer '[REDACTED]'"#), "{redacted}");
        assert!(redacted.contains(r#"token="""#), "{redacted}");

        // Split a secret right across the 1024-byte read chunk boundary.
        let (writer, reader) = duplex(4096);
        let prefix = "x".repeat(1020);
        let secret_line = format!("{prefix}token=split_across_chunk_999\n");
        let writer_task = tokio::spawn(async move {
            let mut w = writer;
            w.write_all(&secret_line.as_bytes()[..1024]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            w.write_all(&secret_line.as_bytes()[1024..]).await.unwrap();
            w.shutdown().await.unwrap();
        });

        let mut captured = String::new();
        process_stderr_stream(reader, |line| captured.push_str(line)).await;
        writer_task.await.unwrap();

        assert!(
            !captured.contains("split_across_chunk_999"),
            "chunk-split secret leaked: {captured}"
        );
        assert!(
            !captured.contains("chunk_999"),
            "chunk-split secret tail leaked: {captured}"
        );
        assert!(
            captured.contains("token=[REDACTED]"),
            "expected redacted token in: {captured}"
        );
    }

    #[test]
    fn has_bearer_oauth_challenge_checks_all_www_authenticate_headers() {
        let mut headers = HeaderMap::new();
        headers.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Basic realm="internal""#),
        );
        assert!(!has_bearer_oauth_challenge(&headers));

        headers.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource""#),
        );
        assert!(has_bearer_oauth_challenge(&headers));
    }

    #[tokio::test]
    async fn displaced_tainted_entry_is_shut_down_when_in_flight_drops() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let deleted_sessions = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let deleted_clone = Arc::clone(&deleted_sessions);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let deleted = Arc::clone(&deleted_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("DELETE ") {
                        for line in req.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case(MCP_SESSION_HEADER) {
                                    deleted.lock().unwrap().push(v.trim().to_string());
                                }
                            }
                        }
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let transport = LazyMcpTransport::new(McpProxyConfig {
            max_concurrent_servers: 2,
            ..McpProxyConfig::default()
        })
        .unwrap();
        let make_http_session = |sid: &str| {
            Arc::new(ServerSession::StreamableHttp(HttpSession {
                server_name: "svc".to_string(),
                url: format!("{base_url}/mcp"),
                headers: BTreeMap::new(),
                is_workspace: false,
                protocol_version: MCP_PROTOCOL_VERSION.to_string(),
                client: transport.http_client.clone(),
                session_id: Mutex::new(Some(sid.to_string())),
                next_id: AtomicU64::new(1),
                oauth_broker: None,
                list_changed_cb: None,
            }))
        };

        let sess1 = make_http_session("sid-1");
        let sess2 = make_http_session("sid-2");
        let in_flight_1 = Arc::new(AtomicUsize::new(0));
        let in_flight_2 = Arc::new(AtomicUsize::new(0));

        transport.pool.lock().await.insert(
            "svc".to_string(),
            PoolEntry {
                session: Arc::clone(&sess1),
                last_used: Instant::now(),
                in_flight: Arc::clone(&in_flight_1),
                tainted: false,
            },
        );

        let guard1 = InFlightGuard::acquire(&in_flight_1);
        transport.evict_pool_key("svc", &sess1).await;
        // Replace key in `pool` with `sess2` while `sess1` is still in-flight in `draining`.
        transport.pool.lock().await.insert(
            "svc".to_string(),
            PoolEntry {
                session: Arc::clone(&sess2),
                last_used: Instant::now(),
                in_flight: Arc::clone(&in_flight_2),
                tainted: false,
            },
        );
        assert_eq!(transport.active_count().await, 2);
        assert!(deleted_sessions.lock().unwrap().is_empty());

        // Dropping last guard and reaping MUST shut down displaced `sess1` while keeping `sess2`.
        drop(guard1);
        transport.reap_if_tainted_idle("svc", &sess1).await;
        assert_eq!(transport.active_count().await, 1);
        assert_eq!(*deleted_sessions.lock().unwrap(), vec!["sid-1".to_string()]);

        transport.shutdown_all().await;
        assert_eq!(transport.active_count().await, 0);
        server_task.abort();
    }

    #[tokio::test]
    async fn shutdown_graceful_waits_for_in_flight_before_shutting_down() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let deleted_sessions = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let deleted_clone = Arc::clone(&deleted_sessions);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let deleted = Arc::clone(&deleted_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("DELETE ") {
                        for line in req.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case(MCP_SESSION_HEADER) {
                                    deleted.lock().unwrap().push(v.trim().to_string());
                                }
                            }
                        }
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let transport = Arc::new(LazyMcpTransport::new(McpProxyConfig::default()).unwrap());
        let make_http_session = |name: &str, sid: &str| {
            Arc::new(ServerSession::StreamableHttp(HttpSession {
                server_name: name.to_string(),
                url: format!("{base_url}/mcp"),
                headers: BTreeMap::new(),
                is_workspace: false,
                protocol_version: MCP_PROTOCOL_VERSION.to_string(),
                client: transport.http_client.clone(),
                session_id: Mutex::new(Some(sid.to_string())),
                next_id: AtomicU64::new(1),
                oauth_broker: None,
                list_changed_cb: None,
            }))
        };

        let busy_in_flight = Arc::new(AtomicUsize::new(0));
        let busy_guard = InFlightGuard::acquire(&busy_in_flight);
        {
            let mut pool = transport.pool.lock().await;
            pool.insert(
                "busy".to_string(),
                PoolEntry {
                    session: make_http_session("busy", "sid-busy"),
                    last_used: Instant::now(),
                    in_flight: Arc::clone(&busy_in_flight),
                    tainted: false,
                },
            );
            pool.insert(
                "idle".to_string(),
                PoolEntry {
                    session: make_http_session("idle", "sid-idle"),
                    last_used: Instant::now(),
                    in_flight: Arc::new(AtomicUsize::new(0)),
                    tainted: false,
                },
            );
        }

        let transport_bg = Arc::clone(&transport);
        let shutdown_task = tokio::spawn(async move {
            transport_bg
                .shutdown_graceful(Duration::from_millis(500))
                .await;
        });

        // Give shutdown_graceful a moment to drain pool and shut down `idle`.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(transport.lookup_and_touch("busy").await.is_none());
        assert!(
            !shutdown_task.is_finished(),
            "shutdown_graceful must wait while `busy` is still in-flight"
        );
        {
            let deleted = deleted_sessions.lock().unwrap();
            assert!(deleted.contains(&"sid-idle".to_string()));
            assert!(!deleted.contains(&"sid-busy".to_string()));
        }

        // Release in-flight guard; shutdown_graceful must shut down `busy` and finish promptly.
        drop(busy_guard);
        tokio::time::timeout(Duration::from_millis(500), shutdown_task)
            .await
            .expect("shutdown_graceful must complete after guard drops")
            .unwrap();
        assert_eq!(transport.active_count().await, 0);
        assert!(deleted_sessions
            .lock()
            .unwrap()
            .contains(&"sid-busy".to_string()));
        server_task.abort();
    }

    #[test]
    fn resolve_command_with_env_prefers_pathext_over_extensionless_file() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let bare = dir1.path().join("npx");
        let cmd = dir2.path().join("npx.cmd");
        let dotted_cmd = dir1.path().join("my.cli.cmd");
        std::fs::write(&bare, b"#!/bin/sh\necho bare\n").unwrap();
        std::fs::write(&cmd, b"@echo off\r\necho cmd\r\n").unwrap();
        std::fs::write(&dotted_cmd, b"@echo off\r\necho dotted\r\n").unwrap();

        let path_var = std::env::join_paths([dir1.path(), dir2.path()]).unwrap();
        let pathext_var = std::ffi::OsStr::new(".com;.exe;.bat;.cmd");
        let resolved =
            resolve_command_with_env("npx", Some(path_var.as_os_str()), Some(pathext_var));
        assert_eq!(resolved, cmd.as_os_str());

        let resolved_dotted =
            resolve_command_with_env("my.cli", Some(path_var.as_os_str()), Some(pathext_var));
        assert_eq!(resolved_dotted, dotted_cmd.as_os_str());

        std::fs::remove_file(&cmd).unwrap();
        let fallback =
            resolve_command_with_env("npx", Some(path_var.as_os_str()), Some(pathext_var));
        assert_eq!(fallback, bare.as_os_str());
    }

    #[tokio::test]
    async fn evict_server_moves_in_flight_session_to_draining() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let deleted_sessions = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let deleted_clone = Arc::clone(&deleted_sessions);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let deleted = Arc::clone(&deleted_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("DELETE ") {
                        for line in req.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case(MCP_SESSION_HEADER) {
                                    deleted.lock().unwrap().push(v.trim().to_string());
                                }
                            }
                        }
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let transport = LazyMcpTransport::new(McpProxyConfig::default()).unwrap();
        let make_http_session = |name: &str, sid: &str| {
            Arc::new(ServerSession::StreamableHttp(HttpSession {
                server_name: name.to_string(),
                url: format!("{base_url}/mcp"),
                headers: BTreeMap::new(),
                is_workspace: false,
                protocol_version: MCP_PROTOCOL_VERSION.to_string(),
                client: transport.http_client.clone(),
                session_id: Mutex::new(Some(sid.to_string())),
                next_id: AtomicU64::new(1),
                oauth_broker: None,
                list_changed_cb: None,
            }))
        };

        let busy_in_flight = Arc::new(AtomicUsize::new(0));
        let busy_guard = InFlightGuard::acquire(&busy_in_flight);
        let busy_sess = make_http_session("svc", "sid-busy");
        {
            let mut pool = transport.pool.lock().await;
            pool.insert(
                "svc".to_string(),
                PoolEntry {
                    session: Arc::clone(&busy_sess),
                    last_used: Instant::now(),
                    in_flight: Arc::clone(&busy_in_flight),
                    tainted: false,
                },
            );
            pool.insert(
                "svc\0/tmp/ws".to_string(),
                PoolEntry {
                    session: make_http_session("svc", "sid-idle-ws"),
                    last_used: Instant::now(),
                    in_flight: Arc::new(AtomicUsize::new(0)),
                    tainted: false,
                },
            );
            pool.insert(
                "other".to_string(),
                PoolEntry {
                    session: make_http_session("other", "sid-other"),
                    last_used: Instant::now(),
                    in_flight: Arc::new(AtomicUsize::new(0)),
                    tainted: false,
                },
            );
        }

        transport.evict_server("svc").await;
        assert_eq!(transport.active_count().await, 2);
        assert!(transport.lookup_and_touch("svc").await.is_none());
        {
            let deleted = deleted_sessions.lock().unwrap();
            assert_eq!(*deleted, vec!["sid-idle-ws".to_string()]);
        }

        drop(busy_guard);
        transport.reap_if_tainted_idle("svc", &busy_sess).await;
        assert_eq!(transport.active_count().await, 1);
        assert!(deleted_sessions
            .lock()
            .unwrap()
            .contains(&"sid-busy".to_string()));
        assert!(!deleted_sessions
            .lock()
            .unwrap()
            .contains(&"sid-other".to_string()));

        transport.shutdown_all().await;
        server_task.abort();
    }

    #[tokio::test]
    async fn http_error_body_caps_read_and_redacts_secrets_before_truncation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = sock.read(&mut req_buf).await;
            let secret = "super_secret_token_value_123456";
            let padding = "x".repeat(8192);
            let body = format!("error: Authorization: Bearer {secret} {padding}");
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let client = reqwest::Client::new();
        let session = HttpSession {
            server_name: "err-svc".to_string(),
            url: format!("http://{addr}/mcp"),
            headers: BTreeMap::new(),
            is_workspace: false,
            protocol_version: MCP_PROTOCOL_VERSION.to_string(),
            client,
            session_id: Mutex::new(None),
            next_id: AtomicU64::new(1),
            oauth_broker: None,
            list_changed_cb: None,
        };
        let err = session
            .post_jsonrpc(
                &json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
                Some(1),
                Duration::from_secs(2),
            )
            .await
            .expect_err("500 response must fail");
        assert!(!err.message.contains("super_secret_token_value_123456"));
        assert!(err.message.contains("[REDACTED]"));
        let prefix = "Streamable HTTP server 'err-svc' returned HTTP 500 Internal Server Error: ";
        let snippet = err.message.strip_prefix(prefix).unwrap_or(&err.message);
        assert!(snippet.chars().count() <= 240);
        server_task.abort();
    }

    #[test]
    fn format_http_error_body_redacts_json_quoted_secrets_before_truncation() {
        let raw = format!(
            r#"{{"access_token":"tok_json_secret_987","api_key": "key_json_secret_654","refresh_token":"rt_secret_321","note":"{}"}}"#,
            "z".repeat(500)
        );
        let formatted = format_http_error_body(raw.as_bytes());
        assert!(!formatted.contains("tok_json_secret_987"), "{formatted}");
        assert!(!formatted.contains("key_json_secret_654"), "{formatted}");
        assert!(!formatted.contains("rt_secret_321"), "{formatted}");
        assert!(
            formatted.contains(r#""access_token":"[REDACTED]""#),
            "{formatted}"
        );
        assert!(
            formatted.contains(r#""api_key": "[REDACTED]""#),
            "{formatted}"
        );
        assert!(
            formatted.contains(r#""refresh_token":"[REDACTED]""#),
            "{formatted}"
        );
        assert!(formatted.chars().count() <= 240);
    }

    #[tokio::test]
    async fn get_or_spawn_discards_stale_session_when_evicted_mid_spawn() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let deleted = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let deleted_clone = Arc::clone(&deleted);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let entered_tx = Arc::clone(&entered_tx);
                let release_rx = Arc::clone(&release_rx);
                let deleted_clone = Arc::clone(&deleted_clone);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if req.starts_with("DELETE ") {
                        deleted_clone.lock().unwrap().push(req);
                        let resp =
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if req.contains("\"method\":\"initialize\"") {
                        if let Some(tx) = entered_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release_rx.lock().await.take() {
                            let _ = rx.await;
                        }
                        let body = format!(
                            r#"{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"{MCP_PROTOCOL_VERSION}","capabilities":{{}}}}}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sid-stale\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    let resp =
                        "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let transport = Arc::new(LazyMcpTransport::new(McpProxyConfig::default()).unwrap());
        let server = McpServerConfig {
            name: "race-svc".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: format!("http://{addr}/mcp"),
                headers: BTreeMap::new(),
            },
            source: "test".to_string(),
        };

        let t_spawn = Arc::clone(&transport);
        let s_spawn = server.clone();
        let spawn_task = tokio::spawn(async move {
            t_spawn
                .get_or_spawn(&s_spawn, Duration::from_secs(5), None)
                .await
        });

        entered_rx.await.unwrap();
        transport.evict_server("race-svc").await;
        let _ = release_tx.send(());

        let result = spawn_task.await.unwrap();
        let err = match result {
            Ok(_) => panic!("stale session spawned across eviction must be discarded"),
            Err(err) => err,
        };
        assert_eq!(err.code, ErrorCode::RouterTransportError);
        assert!(err.retryable);
        assert!(
            err.message.contains("concurrent eviction"),
            "{}",
            err.message
        );
        assert_eq!(transport.active_count().await, 0);
        assert!(deleted
            .lock()
            .unwrap()
            .iter()
            .any(|req| req.contains("sid-stale")));

        server_task.abort();
    }
}
