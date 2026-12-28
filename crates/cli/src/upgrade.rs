use crate::trust::is_symlink_or_reparse;
use agy_lazy_contracts::{AgyLazyError, ErrorCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use url::Url;

pub const REPO_SLUG: &str = "modootoday/antigravity-lazy-hub";
pub const LATEST_RELEASE_API_URL: &str =
    "https://api.github.com/repos/modootoday/antigravity-lazy-hub/releases/latest";

const MAX_REDIRECTS: usize = 10;
const API_TIMEOUT_SECS: u64 = 30;
const DOWNLOAD_TIMEOUT_SECS: u64 = 120;
const MAX_API_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SUMS_BYTES: u64 = 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// Runtime plugin files updated in-place; `.antigravity-plugin/plugin.json` MUST stay last
/// so Layer 2/3 HMR reloads cleanly once companion files are in place.
pub const PLUGIN_RUNTIME_FILES: [&str; 8] = [
    "assets/logo.svg",
    "rules/AGENTS.md",
    "mcp_config.json",
    "hooks.json",
    "scripts/agy-lazy-mcp.mjs",
    "scripts/agy-lazy-hmr.mjs",
    "scripts/agy-lazy-session-hook.mjs",
    ".antigravity-plugin/plugin.json",
];

#[derive(Debug, Clone)]
pub struct UpgradeOptions {
    pub version: Option<String>,
    pub no_plugin_update: bool,
    pub base_url: Option<String>,
    pub install_dir: Option<PathBuf>,
    pub plugin_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeCheckReport {
    pub current_version: String,
    pub target_version: String,
    pub plugin_version: Option<String>,
    pub update_available: bool,
    pub version_skew: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeReport {
    pub current_version: String,
    pub target_version: String,
    pub target_triple: String,
    pub binary_path: String,
    pub plugin_dir: String,
    pub plugin_updated: bool,
    pub plugin_files_updated: usize,
    pub plugin_version_before: Option<String>,
    pub plugin_version_after: Option<String>,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_binary_note: Option<String>,
}

/// Validates an override release download base URL: strictly `https://`, no control
/// chars, no embedded credentials, no query string, and no fragment. Returns the
/// normalized URL without trailing slashes.
pub fn validate_https_base_url(raw: &str) -> Result<String, AgyLazyError> {
    if raw.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            "base URL must not be empty",
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            "base URL must not contain control characters",
        ));
    }
    if let Some(rest) = raw.split_once("://").map(|(_, r)| r) {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                "base URL must not contain embedded credentials",
            ));
        }
    }
    let parsed = Url::parse(raw).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("invalid base URL '{raw}': {err}"),
        )
    })?;
    if parsed.scheme() != "https" {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "base URL must use https:// scheme (got '{}')",
                parsed.scheme()
            ),
        ));
    }
    if !parsed.has_host() {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            "base URL must include a host",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            "base URL must not contain embedded credentials",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            "base URL must not contain a fragment",
        ));
    }
    if parsed.query().is_some() {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            "base URL must not contain a query string",
        ));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Detects the current release target triple matching published release artifacts.
/// On Linux, honors `AGY_LAZY_LIBC` (`musl` or `gnu`; default `musl` for `x86_64`
/// and `gnu` for `aarch64`, matching `install.sh`).
pub fn detect_target_triple() -> Result<&'static str, AgyLazyError> {
    let libc_env = std::env::var("AGY_LAZY_LIBC").ok();
    let libc = libc_env
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    resolve_target_triple(std::env::consts::OS, std::env::consts::ARCH, libc)
}

fn resolve_target_triple(
    os: &str,
    arch: &str,
    libc_env: Option<&str>,
) -> Result<&'static str, AgyLazyError> {
    match (os, arch) {
        ("linux", "x86_64") => match libc_env.unwrap_or("musl") {
            "musl" => Ok("x86_64-unknown-linux-musl"),
            "gnu" => Ok("x86_64-unknown-linux-gnu"),
            other => Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("unsupported AGY_LAZY_LIBC '{other}' (expected 'musl' or 'gnu')"),
            )),
        },
        ("linux", "aarch64") => match libc_env.unwrap_or("gnu") {
            "gnu" => Ok("aarch64-unknown-linux-gnu"),
            "musl" => Ok("aarch64-unknown-linux-musl"),
            other => Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("unsupported AGY_LAZY_LIBC '{other}' (expected 'musl' or 'gnu')"),
            )),
        },
        ("windows", "x86_64") => Ok("x86_64-pc-windows-msvc"),
        ("windows", "aarch64") => Ok("aarch64-pc-windows-msvc"),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        _ => Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("unsupported platform '{os}/{arch}'"),
        )),
    }
}

/// Validates strict SemVer release format `X.Y.Z` or `X.Y.Z-rc.N`.
pub fn validate_semver(raw: &str) -> Result<String, AgyLazyError> {
    parse_semver_parts(raw)?;
    Ok(raw.to_string())
}

fn parse_semver_parts(raw: &str) -> Result<(u64, u64, u64, Option<u64>), AgyLazyError> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("invalid SemVer version '{raw}' (expected X.Y.Z or X.Y.Z-rc.N)"),
        ));
    }
    let (core, rc) = match raw.split_once('-') {
        None => (raw, None),
        Some((core_part, pre_part)) => {
            let Some(num_str) = pre_part.strip_prefix("rc.") else {
                return Err(AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("invalid SemVer prerelease '{raw}' (expected X.Y.Z or X.Y.Z-rc.N)"),
                ));
            };
            if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("invalid SemVer prerelease number in '{raw}'"),
                ));
            }
            let num = num_str.parse::<u64>().map_err(|_| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("SemVer prerelease number overflow in '{raw}'"),
                )
            })?;
            (core_part, Some(num))
        }
    };

    let mut parts = core.split('.');
    let major_s = parts.next().unwrap_or("");
    let minor_s = parts.next().unwrap_or("");
    let patch_s = parts.next().unwrap_or("");
    if parts.next().is_some()
        || [major_s, minor_s, patch_s]
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("invalid SemVer version '{raw}' (expected X.Y.Z or X.Y.Z-rc.N)"),
        ));
    }
    let parse_num = |s: &str| {
        s.parse::<u64>().map_err(|_| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("SemVer component overflow in '{raw}'"),
            )
        })
    };
    Ok((
        parse_num(major_s)?,
        parse_num(minor_s)?,
        parse_num(patch_s)?,
        rc,
    ))
}

/// Compares two `X.Y.Z` / `X.Y.Z-rc.N` versions using SemVer 2.0.0 ordering.
pub fn compare_semver(a: &str, b: &str) -> Result<Ordering, AgyLazyError> {
    let (maj_a, min_a, pat_a, rc_a) = parse_semver_parts(a)?;
    let (maj_b, min_b, pat_b, rc_b) = parse_semver_parts(b)?;
    let core_ord = (maj_a, min_a, pat_a).cmp(&(maj_b, min_b, pat_b));
    if core_ord != Ordering::Equal {
        return Ok(core_ord);
    }
    Ok(match (rc_a, rc_b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => x.cmp(&y),
    })
}

/// Strictly parses a `SHA256SUMS` manifest, rejecting malformed lines and conflicting
/// digests for `archive`, and returns the lowercase 64-hex digest.
pub fn parse_sha256_sums(raw: &str, archive: &str) -> Result<String, AgyLazyError> {
    let mut expected: Option<String> = None;
    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(digest_raw) = fields.next() else {
            continue;
        };
        let Some(name_raw) = fields.next() else {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterChecksumMismatch,
                format!("malformed SHA256SUMS entry: '{line}'"),
            ));
        };
        if fields.next().is_some()
            || digest_raw.len() != 64
            || !digest_raw.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterChecksumMismatch,
                format!("malformed SHA256SUMS entry: '{line}'"),
            ));
        }
        let file_name = name_raw.strip_prefix('*').unwrap_or(name_raw);
        if file_name.is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterChecksumMismatch,
                format!("malformed SHA256SUMS entry: '{line}'"),
            ));
        }
        if file_name == archive {
            let digest = digest_raw.to_ascii_lowercase();
            if let Some(ref prev) = expected {
                if prev != &digest {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterChecksumMismatch,
                        format!("conflicting SHA256SUMS entries for '{archive}'"),
                    ));
                }
            } else {
                expected = Some(digest);
            }
        }
    }
    expected.ok_or_else(|| {
        AgyLazyError::new(
            ErrorCode::AdapterChecksumMismatch,
            format!("SHA256SUMS does not contain an entry for '{archive}'"),
        )
    })
}

/// Reads the installed plugin version from `<plugin_dir>/.antigravity-plugin/plugin.json`.
/// Returns `Ok(None)` if the manifest is absent, `Ok(Some(version))` if valid, or
/// `Err(detail)` if present but unreadable/malformed/missing a valid `version` string.
pub fn read_installed_plugin_version(plugin_dir: &Path) -> Result<Option<String>, String> {
    let manifest_path = plugin_dir.join(".antigravity-plugin").join("plugin.json");
    let meta = match fs::symlink_metadata(&manifest_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed to stat '{}': {err}",
                manifest_path.display()
            ));
        }
    };
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(format!(
            "plugin manifest '{}' is not a regular file",
            manifest_path.display()
        ));
    }
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|err| format!("failed to read '{}': {err}", manifest_path.display()))?;
    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|err| format!("failed to parse '{}': {err}", manifest_path.display()))?;
    match value.get("version").and_then(serde_json::Value::as_str) {
        Some(v) if !v.trim().is_empty() => Ok(Some(v.trim().to_string())),
        _ => Err(format!(
            "plugin manifest '{}' is missing a non-empty string 'version'",
            manifest_path.display()
        )),
    }
}

/// Performs a zero-mutation update and plugin version-skew check.
pub async fn run_upgrade_check(opts: &UpgradeOptions) -> Result<UpgradeCheckReport, AgyLazyError> {
    if let Some(ref raw_base) = opts.base_url {
        let _ = validate_https_base_url(raw_base)?;
    }
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let target_version = resolve_target_version(opts.version.as_deref()).await?;
    let plugin_dir = resolve_plugin_dir(opts.plugin_dir.as_deref());
    let plugin_version = match plugin_dir {
        Some(ref dir) => read_installed_plugin_version(dir)
            .map_err(|msg| AgyLazyError::new(ErrorCode::AdapterIoError, msg))?,
        None => None,
    };
    let update_available = compare_semver(&target_version, &current_version)? == Ordering::Greater;
    let version_skew = plugin_version
        .as_deref()
        .is_some_and(|pv| pv != current_version);

    Ok(UpgradeCheckReport {
        current_version,
        target_version,
        plugin_version,
        update_available,
        version_skew,
    })
}

/// Downloads, verifies (constant-time SHA-256), unpacks safely, atomically swaps the
/// `agy-lazy` binary, and updates the 8 plugin runtime files in-place (`plugin.json` last).
pub async fn run_upgrade(opts: &UpgradeOptions) -> Result<UpgradeReport, AgyLazyError> {
    let custom_base = match opts.base_url.as_deref() {
        Some(raw) => Some(validate_https_base_url(raw)?),
        None => None,
    };
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let target_triple = detect_target_triple()?;
    let target_version = resolve_target_version(opts.version.as_deref()).await?;
    let install_dir = match opts.install_dir {
        Some(ref dir) => dir.clone(),
        None => default_install_dir()?,
    };
    let plugin_dir = resolve_plugin_dir(opts.plugin_dir.as_deref());
    let plugin_version_before = match plugin_dir {
        Some(ref dir) => read_installed_plugin_version(dir)
            .map_err(|msg| AgyLazyError::new(ErrorCode::AdapterIoError, msg))?,
        None => None,
    };

    let (dir_name, archive_name, bin_name) = archive_and_bin_names(&target_version, target_triple);
    let base_url = match custom_base {
        Some(root) => format!("{root}/v{target_version}"),
        None => format!("https://github.com/{REPO_SLUG}/releases/download/v{target_version}"),
    };
    let archive_url = format!("{base_url}/{archive_name}");
    let sums_url = format!("{base_url}/SHA256SUMS");

    let client = build_https_client(DOWNLOAD_TIMEOUT_SECS)?;
    let sums_bytes = fetch_bytes_bounded(&client, &sums_url, MAX_SUMS_BYTES, None).await?;
    let sums_raw = String::from_utf8(sums_bytes).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterChecksumMismatch,
            format!("SHA256SUMS is not valid UTF-8: {err}"),
        )
    })?;
    let expected_hex = parse_sha256_sums(&sums_raw, &archive_name)?;
    let mut expected_bytes = [0u8; 32];
    hex::decode_to_slice(&expected_hex, &mut expected_bytes).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterChecksumMismatch,
            format!("invalid expected SHA-256 hex digest: {err}"),
        )
    })?;

    let archive_bytes = fetch_bytes_bounded(&client, &archive_url, MAX_ARCHIVE_BYTES, None).await?;
    let actual_digest = Sha256::digest(&archive_bytes);
    let mut actual_bytes = [0u8; 32];
    actual_bytes.copy_from_slice(&actual_digest);
    if !constant_time_eq_32(&actual_bytes, &expected_bytes) {
        let actual_hex = hex::encode(actual_bytes);
        return Err(AgyLazyError::new(
            ErrorCode::AdapterChecksumMismatch,
            format!(
                "SHA-256 mismatch for '{archive_name}': expected {expected_hex}, got {actual_hex}"
            ),
        ));
    }

    let temp_dir = TempDirGuard::create("agy-lazy-upgrade")?;
    let archive_path = temp_dir.path().join(&archive_name);
    fs::write(&archive_path, &archive_bytes).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to write downloaded archive '{}': {err}",
                archive_path.display()
            ),
        )
    })?;

    let extract_dir = temp_dir.path().join("extract");
    fs::create_dir_all(&extract_dir).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to create extract directory '{}': {err}",
                extract_dir.display()
            ),
        )
    })?;

    list_and_extract_archive(&archive_path, &extract_dir)?;

    let bin_src = extract_dir.join(&dir_name).join(bin_name);
    ensure_regular_file(&bin_src, "release binary")?;
    let (binary_path, stale_binary_note) = atomic_swap_binary(&bin_src, &install_dir, bin_name)?;

    let mut plugin_updated = false;
    let mut plugin_files_updated = 0usize;
    let mut plugin_version_after = plugin_version_before.clone();
    let plugin_dir_display = plugin_dir
        .as_ref()
        .map(|d| d.display().to_string())
        .unwrap_or_default();

    if !opts.no_plugin_update {
        if let Some(ref target_plugin_dir) = plugin_dir {
            let plugin_src = extract_dir.join(&dir_name).join("plugin");
            if plugin_src.is_dir() {
                let (updated, count) = update_plugin_in_place(&plugin_src, target_plugin_dir)?;
                plugin_updated = updated;
                plugin_files_updated = count;
                if updated {
                    plugin_version_after = read_installed_plugin_version(target_plugin_dir)
                        .ok()
                        .flatten();
                }
            }
        }
    }

    Ok(UpgradeReport {
        current_version,
        target_version,
        target_triple: target_triple.to_string(),
        binary_path: binary_path.display().to_string(),
        plugin_dir: plugin_dir_display,
        plugin_updated,
        plugin_files_updated,
        plugin_version_before,
        plugin_version_after,
        sha256: expected_hex,
        stale_binary_note,
    })
}

async fn resolve_target_version(explicit: Option<&str>) -> Result<String, AgyLazyError> {
    match explicit {
        Some(raw) => validate_semver(raw),
        None => {
            let client = build_https_client(API_TIMEOUT_SECS)?;
            fetch_latest_version(&client).await
        }
    }
}

fn archive_and_bin_names(version: &str, target: &str) -> (String, String, &'static str) {
    let dir_name = format!("agy-lazy-v{version}-{target}");
    if target.contains("-windows-") {
        (dir_name.clone(), format!("{dir_name}.zip"), "agy-lazy.exe")
    } else {
        (dir_name.clone(), format!("{dir_name}.tar.gz"), "agy-lazy")
    }
}

fn build_https_client(timeout_secs: u64) -> Result<reqwest::Client, AgyLazyError> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many HTTPS redirects");
        }
        let next_url = attempt.url();
        if next_url.scheme() != "https" {
            return attempt.error("refusing non-HTTPS redirect");
        }
        if !next_url.username().is_empty() || next_url.password().is_some() {
            return attempt.error("refusing redirect URL with embedded credentials");
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .redirect(policy)
        .https_only(true)
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(format!("agy-lazy/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to initialize HTTPS client: {err}"),
            )
        })
}

async fn fetch_bytes_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: u64,
    accept: Option<&str>,
) -> Result<Vec<u8>, AgyLazyError> {
    let _ = validate_https_base_url(url)?;
    let mut req = client.get(url);
    if let Some(value) = accept {
        req = req.header(reqwest::header::ACCEPT, value);
    }
    let mut resp = req.send().await.map_err(|err| {
        AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("HTTPS request failed for '{url}': {err}"),
        )
    })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("HTTPS request to '{url}' returned HTTP {status}"),
        ));
    }
    if let Some(len) = resp.content_length() {
        if len > max_bytes {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("response from '{url}' exceeds maximum size ({max_bytes} bytes)"),
            ));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("failed reading response body from '{url}': {err}"),
        )
    })? {
        if (buf.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("response from '{url}' exceeds maximum size ({max_bytes} bytes)"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn fetch_latest_version(client: &reqwest::Client) -> Result<String, AgyLazyError> {
    let bytes = fetch_bytes_bounded(
        client,
        LATEST_RELEASE_API_URL,
        MAX_API_BYTES,
        Some("application/vnd.github+json"),
    )
    .await?;
    let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("invalid JSON from GitHub latest release API: {err}"),
        )
    })?;
    let tag_name = payload
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                "GitHub latest release API response missing string 'tag_name'",
            )
        })?;
    let stripped = tag_name.strip_prefix('v').unwrap_or(tag_name);
    validate_semver(stripped)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_hex(byte_len: usize) -> Result<String, AgyLazyError> {
    let mut buf = vec![0u8; byte_len];
    getrandom::fill(&mut buf).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to generate random suffix: {err}"),
        )
    })?;
    Ok(hex::encode(buf))
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, AgyLazyError> {
        let base = std::env::temp_dir();
        for _ in 0..8 {
            let suffix = random_hex(16)?;
            let candidate = base.join(format!("{prefix}-{suffix}"));
            let res = create_private_dir(&candidate);
            match res {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to create temp directory '{}': {err}",
                            candidate.display()
                        ),
                    ));
                }
            }
        }
        Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            "failed to allocate unique temp directory",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn validate_archive_entry_path(raw: &str) -> Result<(), AgyLazyError> {
    let trimmed = raw.trim_end_matches('\r');
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!("archive entry contains control characters: '{trimmed}'"),
        ));
    }
    let normalized = trimmed.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!("archive entry uses absolute path: '{trimmed}'"),
        ));
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!("archive entry uses drive-qualified path: '{trimmed}'"),
        ));
    }
    for segment in normalized.split('/') {
        if segment == ".." {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!("archive entry contains parent traversal '..': '{trimmed}'"),
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn resolve_powershell_bin() -> &'static str {
    if Command::new("pwsh")
        .args(["-NoProfile", "-NonInteractive", "-Command", "$true"])
        .output()
        .is_ok_and(|out| out.status.success())
    {
        "pwsh"
    } else {
        "powershell.exe"
    }
}

#[cfg(windows)]
fn list_and_extract_archive(archive_path: &Path, extract_dir: &Path) -> Result<(), AgyLazyError> {
    let ps_bin = resolve_powershell_bin();
    let list_script = "Add-Type -AssemblyName System.IO.Compression.FileSystem; \
        $zip = [System.IO.Compression.ZipFile]::OpenRead($env:AGY_LAZY_ZIP_PATH); \
        try { foreach ($entry in $zip.Entries) { Write-Output $entry.FullName } } \
        finally { $zip.Dispose() }";
    let list_out = Command::new(ps_bin)
        .args(["-NoProfile", "-NonInteractive", "-Command", list_script])
        .env("AGY_LAZY_ZIP_PATH", archive_path)
        .output()
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to invoke {ps_bin} to inspect archive: {err}"),
            )
        })?;
    if !list_out.status.success() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to inspect zip archive: {}",
                String::from_utf8_lossy(&list_out.stderr).trim()
            ),
        ));
    }
    let listing = String::from_utf8_lossy(&list_out.stdout);
    for entry in listing.lines() {
        validate_archive_entry_path(entry)?;
    }

    let extract_script = "Expand-Archive -LiteralPath $env:AGY_LAZY_ZIP_PATH -DestinationPath $env:AGY_LAZY_DEST_DIR -Force";
    let extract_out = Command::new(ps_bin)
        .args(["-NoProfile", "-NonInteractive", "-Command", extract_script])
        .env("AGY_LAZY_ZIP_PATH", archive_path)
        .env("AGY_LAZY_DEST_DIR", extract_dir)
        .output()
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to invoke {ps_bin} Expand-Archive: {err}"),
            )
        })?;
    if !extract_out.status.success() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "Expand-Archive failed: {}",
                String::from_utf8_lossy(&extract_out.stderr).trim()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn list_and_extract_archive(archive_path: &Path, extract_dir: &Path) -> Result<(), AgyLazyError> {
    let verbose_out = Command::new("tar")
        .arg("-tvzf")
        .arg(archive_path)
        .output()
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to invoke tar to inspect archive types: {err}"),
            )
        })?;
    if !verbose_out.status.success() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to inspect tar archive entries: {}",
                String::from_utf8_lossy(&verbose_out.stderr).trim()
            ),
        ));
    }
    for line in String::from_utf8_lossy(&verbose_out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kind = trimmed.as_bytes()[0];
        if !matches!(kind, b'-' | b'd') {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "tar archive contains forbidden non-regular/non-directory entry type '{}': {trimmed}",
                    kind as char
                ),
            ));
        }
    }

    let list_out = Command::new("tar")
        .arg("-tzf")
        .arg(archive_path)
        .output()
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to invoke tar to inspect archive: {err}"),
            )
        })?;
    if !list_out.status.success() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to inspect tar archive: {}",
                String::from_utf8_lossy(&list_out.stderr).trim()
            ),
        ));
    }
    let listing = String::from_utf8_lossy(&list_out.stdout);
    for entry in listing.lines() {
        validate_archive_entry_path(entry)?;
    }

    let extract_out = Command::new("tar")
        .arg("--no-same-owner")
        .arg("--no-same-permissions")
        .arg("-xzf")
        .arg(archive_path)
        .arg("-C")
        .arg(extract_dir)
        .output()
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to invoke tar to extract archive: {err}"),
            )
        })?;
    if !extract_out.status.success() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "tar extraction failed: {}",
                String::from_utf8_lossy(&extract_out.stderr).trim()
            ),
        ));
    }
    Ok(())
}

fn verify_no_symlink_in_rel_ancestors(root: &Path, rel_path: &str) -> Result<(), AgyLazyError> {
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel_path).components() {
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to inspect extracted path '{}': {err}",
                        cur.display()
                    ),
                )
            })?;
            if is_symlink_or_reparse(&meta) {
                return Err(AgyLazyError::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "extracted path '{}' is a symlink or reparse point",
                        cur.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn ensure_regular_file(path: &Path, label: &str) -> Result<(), AgyLazyError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("missing {label} '{}': {err}", path.display()),
        )
    })?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!("{label} '{}' is not a regular file", path.display()),
        ));
    }
    Ok(())
}

fn write_staged_file(src: &Path, dst_tmp: &Path, executable: bool) -> Result<(), AgyLazyError> {
    let bytes = fs::read(src).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed reading staged source '{}': {err}", src.display()),
        )
    })?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if executable { 0o755 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = executable;

    let mut file = opts.open(dst_tmp).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed creating temp file '{}': {err}", dst_tmp.display()),
        )
    })?;
    if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(dst_tmp);
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed writing temp file '{}': {err}", dst_tmp.display()),
        ));
    }
    Ok(())
}

fn rename_replace_with_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut last_err = None;
        for attempt in 0..5 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err)
                    if attempt < 4
                        && (err.kind() == std::io::ErrorKind::PermissionDenied
                            || matches!(err.raw_os_error(), Some(5 | 32))) =>
                {
                    last_err = Some(err);
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "rename failed")
        }))
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

#[cfg(windows)]
fn atomic_swap_binary(
    bin_src: &Path,
    install_dir: &Path,
    bin_name: &str,
) -> Result<(PathBuf, Option<String>), AgyLazyError> {
    fs::create_dir_all(install_dir).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to create install directory '{}': {err}",
                install_dir.display()
            ),
        )
    })?;

    // Sweep stale `.old-*` / `.new-*` artifacts from previous upgrades.
    if let Ok(entries) = fs::read_dir(install_dir) {
        let old_prefix = format!("{bin_name}.old-");
        let new_prefix = format!("{bin_name}.new-");
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if name_s.starts_with(&old_prefix) || name_s.starts_with(&new_prefix) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    let bin_dest = install_dir.join(bin_name);
    let staged_path = install_dir.join(format!("{bin_name}.new-{}", random_hex(16)?));
    write_staged_file(bin_src, &staged_path, true)?;

    let mut old_path: Option<PathBuf> = None;
    let swap_res: Result<(), AgyLazyError> = (|| {
        if bin_dest.exists() {
            let aside = install_dir.join(format!("{bin_name}.old-{}", random_hex(16)?));
            rename_replace_with_retry(&bin_dest, &aside).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to move existing binary '{}' aside: {err}",
                        bin_dest.display()
                    ),
                )
            })?;
            old_path = Some(aside);
        }
        rename_replace_with_retry(&staged_path, &bin_dest).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to move staged binary into '{}': {err}",
                    bin_dest.display()
                ),
            )
        })
    })();

    if let Err(err) = swap_res {
        if let Some(ref aside) = old_path {
            if aside.exists() && !bin_dest.exists() {
                let _ = rename_replace_with_retry(aside, &bin_dest);
            }
        }
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }

    let stale_note = match old_path {
        Some(aside) if aside.exists() => {
            if fs::remove_file(&aside).is_err() && aside.exists() {
                Some(
                    "previous binary is held by a running process and will be cleaned up on the next upgrade"
                        .to_string(),
                )
            } else {
                None
            }
        }
        _ => None,
    };

    Ok((bin_dest, stale_note))
}

#[cfg(not(windows))]
fn atomic_swap_binary(
    bin_src: &Path,
    install_dir: &Path,
    bin_name: &str,
) -> Result<(PathBuf, Option<String>), AgyLazyError> {
    fs::create_dir_all(install_dir).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to create install directory '{}': {err}",
                install_dir.display()
            ),
        )
    })?;

    let bin_dest = install_dir.join(bin_name);
    let staged_path = install_dir.join(format!(".{bin_name}.new-{}", random_hex(16)?));
    write_staged_file(bin_src, &staged_path, true)?;

    if let Err(err) = fs::rename(&staged_path, &bin_dest) {
        let _ = fs::remove_file(&staged_path);
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to atomically replace binary '{}': {err}",
                bin_dest.display()
            ),
        ));
    }

    Ok((bin_dest, None))
}

/// Updates the 8 runtime plugin files in-place without renaming `plugin_dir`,
/// writing `.antigravity-plugin/plugin.json` strictly LAST for HMR safety.
fn update_plugin_in_place(
    plugin_src: &Path,
    plugin_dir: &Path,
) -> Result<(bool, usize), AgyLazyError> {
    let installed_manifest = plugin_dir.join(".antigravity-plugin").join("plugin.json");
    let manifest_meta = match fs::symlink_metadata(&installed_manifest) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((false, 0)),
        Err(err) => {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed inspecting plugin manifest '{}': {err}",
                    installed_manifest.display()
                ),
            ));
        }
    };
    if is_symlink_or_reparse(&manifest_meta) || !manifest_meta.file_type().is_file() {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "plugin manifest '{}' is not a regular file",
                installed_manifest.display()
            ),
        ));
    }

    let mut updated_count = 0usize;
    for rel_file in PLUGIN_RUNTIME_FILES {
        let src_file = plugin_src.join(rel_file);
        if !src_file.exists() {
            continue;
        }
        verify_no_symlink_in_rel_ancestors(plugin_src, rel_file)?;
        ensure_regular_file(&src_file, "plugin runtime file")?;
        let dst_file = plugin_dir.join(rel_file);
        let dst_parent = dst_file.parent().unwrap_or(plugin_dir);
        if let Some(parent_rel) = Path::new(rel_file).parent() {
            let mut cur = plugin_dir.to_path_buf();
            for comp in parent_rel.components() {
                if let std::path::Component::Normal(seg) = comp {
                    cur.push(seg);
                    if let Ok(meta) = fs::symlink_metadata(&cur) {
                        if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                            return Err(AgyLazyError::new(
                                ErrorCode::PolicyDenied,
                                format!(
                                    "plugin directory '{}' is a symlink, reparse point, or non-directory",
                                    cur.display()
                                ),
                            ));
                        }
                    }
                }
            }
        }
        fs::create_dir_all(dst_parent).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to create plugin directory '{}': {err}",
                    dst_parent.display()
                ),
            )
        })?;
        let tmp_plugin = dst_parent.join(format!(".agy-lazy-upd-{}", random_hex(16)?));
        let executable = rel_file.starts_with("scripts/") && rel_file.ends_with(".mjs");
        write_staged_file(&src_file, &tmp_plugin, executable)?;
        if let Err(err) = rename_replace_with_retry(&tmp_plugin, &dst_file) {
            let _ = fs::remove_file(&tmp_plugin);
            return Err(AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to update plugin file '{}': {err}",
                    dst_file.display()
                ),
            ));
        }
        updated_count += 1;
    }

    Ok((updated_count > 0, updated_count))
}

fn default_install_dir() -> Result<PathBuf, AgyLazyError> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent().filter(|p| !p.as_os_str().is_empty()) {
            return Ok(parent.to_path_buf());
        }
    }
    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local_app_data)
                .join("Programs")
                .join("agy-lazy")
                .join("bin"));
        }
    }
    if let Some(home) = agy_lazy_discovery::resolve_home_dir() {
        return Ok(home.join(".local").join("bin"));
    }
    Err(AgyLazyError::new(
        ErrorCode::ConfigInvalid,
        "could not determine installation directory; pass --install-dir",
    ))
}

fn resolve_plugin_dir(override_dir: Option<&Path>) -> Option<PathBuf> {
    override_dir.map(Path::to_path_buf).or_else(|| {
        crate::runtime::default_global_config_dir().map(|dir| dir.join("plugins").join("agy-lazy"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_https_base_url_enforces_strict_https_hygiene() {
        assert_eq!(
            validate_https_base_url("https://example.com/releases/v0.3.0/").unwrap(),
            "https://example.com/releases/v0.3.0"
        );
        for bad in [
            "",
            "http://example.com/releases",
            "ftp://example.com/releases",
            "file:///tmp/releases",
            "https://user:pass@example.com/releases",
            "https://user@example.com/releases",
            "https://@example.com/releases",
            "https://example.com/releases#frag",
            "https://example.com/releases?token=1",
            "https://example.com/rel\neases",
            "https://example.com/rel\teases",
            "https://example.com/\0bad",
        ] {
            let err = validate_https_base_url(bad).expect_err(bad);
            assert_eq!(err.code, ErrorCode::ConfigInvalid, "input={bad:?}");
        }
    }

    #[test]
    fn resolve_target_triple_supports_all_8_targets_and_defaults() {
        assert_eq!(
            resolve_target_triple("linux", "x86_64", None).unwrap(),
            "x86_64-unknown-linux-musl"
        );
        assert_eq!(
            resolve_target_triple("linux", "x86_64", Some("musl")).unwrap(),
            "x86_64-unknown-linux-musl"
        );
        assert_eq!(
            resolve_target_triple("linux", "x86_64", Some("gnu")).unwrap(),
            "x86_64-unknown-linux-gnu"
        );
        assert_eq!(
            resolve_target_triple("linux", "aarch64", None).unwrap(),
            "aarch64-unknown-linux-gnu"
        );
        assert_eq!(
            resolve_target_triple("linux", "aarch64", Some("gnu")).unwrap(),
            "aarch64-unknown-linux-gnu"
        );
        assert_eq!(
            resolve_target_triple("linux", "aarch64", Some("musl")).unwrap(),
            "aarch64-unknown-linux-musl"
        );
        assert_eq!(
            resolve_target_triple("windows", "x86_64", None).unwrap(),
            "x86_64-pc-windows-msvc"
        );
        assert_eq!(
            resolve_target_triple("windows", "aarch64", None).unwrap(),
            "aarch64-pc-windows-msvc"
        );
        assert_eq!(
            resolve_target_triple("macos", "aarch64", None).unwrap(),
            "aarch64-apple-darwin"
        );
        assert_eq!(
            resolve_target_triple("macos", "x86_64", None).unwrap(),
            "x86_64-apple-darwin"
        );
        assert_eq!(
            resolve_target_triple("linux", "x86_64", Some("uclibc"))
                .unwrap_err()
                .code,
            ErrorCode::ConfigInvalid
        );
        assert_eq!(
            resolve_target_triple("freebsd", "x86_64", None)
                .unwrap_err()
                .code,
            ErrorCode::ConfigInvalid
        );
    }

    #[test]
    fn parse_sha256_sums_validates_format_duplicates_and_conflicts() {
        let h1 = "A".repeat(64);
        let h1_lower = "a".repeat(64);
        let h2 = "b".repeat(64);
        let raw = format!(
            "# header comment\r\n\r\n{h1} *agy-lazy-v0.3.0.zip\r\n{h2}  other.tar.gz\n{h1_lower}  agy-lazy-v0.3.0.zip\n"
        );
        assert_eq!(
            parse_sha256_sums(&raw, "agy-lazy-v0.3.0.zip").unwrap(),
            h1_lower
        );
        assert_eq!(
            parse_sha256_sums(&raw, "missing.zip").unwrap_err().code,
            ErrorCode::AdapterChecksumMismatch
        );

        let conflict = format!("{h1_lower}  a.zip\n{h2}  a.zip\n");
        assert_eq!(
            parse_sha256_sums(&conflict, "a.zip").unwrap_err().code,
            ErrorCode::AdapterChecksumMismatch
        );

        for bad in [
            "not-a-hash  a.zip\n",
            &format!("{h1_lower}  a.zip  extra\n"),
            &format!("{h1_lower}  *\n"),
        ] {
            assert_eq!(
                parse_sha256_sums(bad, "a.zip").unwrap_err().code,
                ErrorCode::AdapterChecksumMismatch,
                "bad={bad:?}"
            );
        }
    }

    #[test]
    fn compare_semver_orders_stable_and_rc_versions() {
        assert_eq!(compare_semver("0.3.0", "0.3.0").unwrap(), Ordering::Equal);
        assert_eq!(compare_semver("0.3.1", "0.3.0").unwrap(), Ordering::Greater);
        assert_eq!(compare_semver("0.3.0", "0.4.0").unwrap(), Ordering::Less);
        assert_eq!(
            compare_semver("0.3.0", "0.3.0-rc.10").unwrap(),
            Ordering::Greater
        );
        assert_eq!(
            compare_semver("0.3.0-rc.2", "0.3.0-rc.10").unwrap(),
            Ordering::Less
        );
        assert_eq!(
            compare_semver("0.3.0-rc.2", "0.3.0-rc.2").unwrap(),
            Ordering::Equal
        );
        for bad in ["v0.3.0", "0.3", "0.3.0-beta.1", "0.3.0-rc.", "0.3.0+meta"] {
            assert_eq!(
                validate_semver(bad).unwrap_err().code,
                ErrorCode::ConfigInvalid,
                "bad={bad:?}"
            );
        }
    }

    #[test]
    fn validate_archive_entry_path_rejects_traversal_and_absolute_paths() {
        assert!(validate_archive_entry_path("agy-lazy-v0.3.0/agy-lazy").is_ok());
        assert!(validate_archive_entry_path("agy-lazy-v0.3.0/plugin/hooks.json").is_ok());
        for bad in [
            "../evil",
            "agy-lazy/../../evil",
            r"agy-lazy\..\evil",
            "/etc/passwd",
            r"\windows\system32\evil.dll",
            "C:/evil.exe",
            "agy-lazy/\0bad",
        ] {
            assert_eq!(
                validate_archive_entry_path(bad).unwrap_err().code,
                ErrorCode::PolicyDenied,
                "bad={bad:?}"
            );
        }
    }

    #[test]
    fn constant_time_eq_32_checks_exact_equality() {
        let a = [0x42u8; 32];
        let mut b = a;
        assert!(constant_time_eq_32(&a, &b));
        b[31] ^= 1;
        assert!(!constant_time_eq_32(&a, &b));
    }

    #[test]
    fn check_report_serializes_expected_json_shape() {
        let report = UpgradeCheckReport {
            current_version: "0.3.0".to_string(),
            target_version: "0.3.1".to_string(),
            plugin_version: Some("0.2.0".to_string()),
            update_available: true,
            version_skew: true,
        };
        let value = serde_json::to_value(&report).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(obj.len(), 5);
        assert_eq!(obj["current_version"], "0.3.0");
        assert_eq!(obj["target_version"], "0.3.1");
        assert_eq!(obj["plugin_version"], "0.2.0");
        assert_eq!(obj["update_available"], true);
        assert_eq!(obj["version_skew"], true);
    }

    #[test]
    fn read_installed_plugin_version_handles_missing_valid_and_invalid() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(read_installed_plugin_version(tmp.path()).unwrap(), None);

        let manifest_dir = tmp.path().join(".antigravity-plugin");
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::write(manifest_dir.join("plugin.json"), r#"{"version":"0.2.5"}"#).unwrap();
        assert_eq!(
            read_installed_plugin_version(tmp.path()).unwrap(),
            Some("0.2.5".to_string())
        );

        fs::write(manifest_dir.join("plugin.json"), r#"{"name":"agy-lazy"}"#).unwrap();
        assert!(read_installed_plugin_version(tmp.path()).is_err());

        fs::write(manifest_dir.join("plugin.json"), b"{bad").unwrap();
        assert!(read_installed_plugin_version(tmp.path()).is_err());
    }

    #[test]
    fn atomic_swap_and_plugin_update_replace_cleanly_with_plugin_json_last() {
        assert_eq!(
            PLUGIN_RUNTIME_FILES.last().copied(),
            Some(".antigravity-plugin/plugin.json")
        );

        let tmp = tempfile::tempdir().unwrap();
        let install_dir = tmp.path().join("bin");
        fs::create_dir_all(&install_dir).unwrap();
        let bin_name = if cfg!(windows) {
            "agy-lazy.exe"
        } else {
            "agy-lazy"
        };
        let old_bin = install_dir.join(bin_name);
        fs::write(&old_bin, b"old-binary").unwrap();
        let src_bin = tmp.path().join("new-bin");
        fs::write(&src_bin, b"new-binary").unwrap();

        let (swapped_path, _) = atomic_swap_binary(&src_bin, &install_dir, bin_name).unwrap();
        assert_eq!(swapped_path, old_bin);
        assert_eq!(fs::read(&old_bin).unwrap(), b"new-binary");

        // Plugin absent -> no-op.
        let plugin_src = tmp.path().join("plugin-src");
        let plugin_dst = tmp.path().join("plugin-dst");
        for rel in PLUGIN_RUNTIME_FILES {
            let p = plugin_src.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            let content = if rel.ends_with("plugin.json") {
                r#"{"version":"0.3.1"}"#
            } else {
                "updated"
            };
            fs::write(p, content).unwrap();
        }
        assert_eq!(
            update_plugin_in_place(&plugin_src, &plugin_dst).unwrap(),
            (false, 0)
        );

        // Plugin installed -> updates all 8 runtime files in-place.
        let dst_manifest = plugin_dst.join(".antigravity-plugin").join("plugin.json");
        fs::create_dir_all(dst_manifest.parent().unwrap()).unwrap();
        fs::write(&dst_manifest, r#"{"version":"0.3.0"}"#).unwrap();
        assert_eq!(
            update_plugin_in_place(&plugin_src, &plugin_dst).unwrap(),
            (true, 8)
        );
        assert_eq!(
            read_installed_plugin_version(&plugin_dst).unwrap(),
            Some("0.3.1".to_string())
        );
    }
}
