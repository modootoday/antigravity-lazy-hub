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

fn is_strict_semver_num(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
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
            if !is_strict_semver_num(num_str) {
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
            .any(|p| !is_strict_semver_num(p))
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeAction {
    FullUpgrade,
    PluginOnly,
    NoOp,
}

fn classify_upgrade_action(
    explicit_version: bool,
    current_version: &str,
    target_version: &str,
    plugin_skew: bool,
) -> Result<UpgradeAction, AgyLazyError> {
    if explicit_version {
        return Ok(UpgradeAction::FullUpgrade);
    }
    match compare_semver(target_version, current_version)? {
        Ordering::Greater => Ok(UpgradeAction::FullUpgrade),
        Ordering::Equal => {
            if plugin_skew {
                Ok(UpgradeAction::PluginOnly)
            } else {
                Ok(UpgradeAction::NoOp)
            }
        }
        Ordering::Less => Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "refusing to downgrade from v{current_version} to v{target_version}; pass --version {target_version} to roll back intentionally"
            ),
        )),
    }
}

/// Performs a zero-mutation update and plugin version-skew check.
pub async fn run_upgrade_check(opts: &UpgradeOptions) -> Result<UpgradeCheckReport, AgyLazyError> {
    if let Some(ref raw_base) = opts.base_url {
        let _ = validate_https_base_url(raw_base)?;
        if opts.version.is_none() {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                "--base-url requires explicit --version",
            ));
        }
    }
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let target_version = resolve_target_version(opts.version.as_deref()).await?;
    let plugin_dir = resolve_plugin_dir(opts.plugin_dir.as_deref());
    let (plugin_version, plugin_manifest_corrupt) =
        resolve_plugin_version_before_upgrade(plugin_dir.as_deref(), opts.no_plugin_update)?;
    let update_available = compare_semver(&target_version, &current_version)? == Ordering::Greater;
    let version_skew = !opts.no_plugin_update
        && (plugin_manifest_corrupt
            || plugin_version
                .as_deref()
                .is_some_and(|pv| pv != current_version));

    Ok(UpgradeCheckReport {
        current_version,
        target_version,
        plugin_version,
        update_available,
        version_skew,
    })
}

fn is_corrupt_regular_plugin_manifest(plugin_dir: &Path) -> bool {
    let Ok(dir_meta) = fs::symlink_metadata(plugin_dir) else {
        return false;
    };
    if is_symlink_or_reparse(&dir_meta) || !dir_meta.file_type().is_dir() {
        return false;
    }
    let meta_dir = plugin_dir.join(".antigravity-plugin");
    let Ok(meta_dir_meta) = fs::symlink_metadata(&meta_dir) else {
        return false;
    };
    if is_symlink_or_reparse(&meta_dir_meta) || !meta_dir_meta.file_type().is_dir() {
        return false;
    }
    let manifest_path = meta_dir.join("plugin.json");
    fs::symlink_metadata(&manifest_path)
        .map(|meta| !is_symlink_or_reparse(&meta) && meta.file_type().is_file())
        .unwrap_or(false)
}

fn resolve_plugin_version_before_upgrade(
    plugin_dir: Option<&Path>,
    no_plugin_update: bool,
) -> Result<(Option<String>, bool), AgyLazyError> {
    if no_plugin_update {
        return Ok((
            plugin_dir.and_then(|dir| read_installed_plugin_version(dir).ok().flatten()),
            false,
        ));
    }
    match plugin_dir {
        Some(dir) => match read_installed_plugin_version(dir) {
            Ok(ver) => Ok((ver, false)),
            Err(msg) if is_corrupt_regular_plugin_manifest(dir) => {
                tracing::warn!(
                    plugin_dir = %dir.display(),
                    error = %msg,
                    "installed plugin.json is corrupt or malformed; treating as version skew for repair"
                );
                Ok((None, true))
            }
            Err(msg) => Err(AgyLazyError::new(ErrorCode::AdapterIoError, msg)),
        },
        None => Ok((None, false)),
    }
}

/// Downloads, verifies (constant-time SHA-256), unpacks safely, atomically swaps the
/// `agy-lazy` binary, and updates the 8 plugin runtime files in-place (`plugin.json` last).
pub async fn run_upgrade(opts: &UpgradeOptions) -> Result<UpgradeReport, AgyLazyError> {
    let custom_base = match opts.base_url.as_deref() {
        Some(raw) => {
            if opts.version.is_none() {
                return Err(AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    "--base-url requires explicit --version",
                ));
            }
            Some(validate_https_base_url(raw)?)
        }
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
    let (plugin_version_before, plugin_manifest_corrupt) =
        resolve_plugin_version_before_upgrade(plugin_dir.as_deref(), opts.no_plugin_update)?;

    let plugin_skew = !opts.no_plugin_update
        && (plugin_manifest_corrupt
            || plugin_version_before
                .as_deref()
                .is_some_and(|pv| pv != target_version));
    let action = classify_upgrade_action(
        opts.version.is_some(),
        &current_version,
        &target_version,
        plugin_skew,
    )?;
    let (_, archive_name_unused, bin_name_check) =
        archive_and_bin_names(&target_version, target_triple);
    let _ = archive_name_unused;
    if action == UpgradeAction::NoOp {
        return Ok(UpgradeReport {
            current_version,
            target_version,
            target_triple: target_triple.to_string(),
            binary_path: install_dir.join(bin_name_check).display().to_string(),
            plugin_dir: plugin_dir
                .as_ref()
                .map(|d| d.display().to_string())
                .unwrap_or_default(),
            plugin_updated: false,
            plugin_files_updated: 0,
            plugin_version_before: plugin_version_before.clone(),
            plugin_version_after: plugin_version_before,
            sha256: String::new(),
            stale_binary_note: None,
        });
    }

    let (dir_name, archive_name, bin_name) = archive_and_bin_names(&target_version, target_triple);
    let base_url = match custom_base {
        Some(root) => format!("{root}/v{target_version}"),
        None => format!("https://github.com/{REPO_SLUG}/releases/download/v{target_version}"),
    };
    let archive_url = format!("{base_url}/{archive_name}");
    let sums_url = format!("{base_url}/SHA256SUMS");

    let client = build_https_client(DOWNLOAD_TIMEOUT_SECS)?;
    let sums_bytes = fetch_bytes_bounded(&client, &sums_url, MAX_SUMS_BYTES, None, None).await?;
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

    let archive_bytes =
        fetch_bytes_bounded(&client, &archive_url, MAX_ARCHIVE_BYTES, None, None).await?;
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

    let (binary_path, stale_binary_note, binary_rollback) = if action == UpgradeAction::FullUpgrade
    {
        let bin_src = extract_dir.join(&dir_name).join(bin_name);
        ensure_regular_file(&bin_src, "release binary")?;
        let dest = install_dir.join(bin_name);
        let rollback_state = prepare_binary_rollback(&dest, temp_dir.path())?;
        let (path, note) = atomic_swap_binary(&bin_src, &install_dir, bin_name)?;
        (path, note, Some((dest, rollback_state)))
    } else {
        (install_dir.join(bin_name), None, None)
    };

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
            if let Ok(src_meta) = fs::symlink_metadata(&plugin_src) {
                if is_symlink_or_reparse(&src_meta) || !src_meta.file_type().is_dir() {
                    let mut err = AgyLazyError::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "extracted plugin directory '{}' is a symlink, reparse point, or non-directory",
                            plugin_src.display()
                        ),
                    );
                    if let Some((ref bin_dest, ref rb_state)) = binary_rollback {
                        let rb_failures = rollback_binary_swap(bin_dest, rb_state);
                        err = append_rollback_failures(err, "binary", &rb_failures);
                    }
                    return Err(err);
                }
                let plugin_backup_dir = temp_dir.path().join("plugin-backup");
                match update_plugin_in_place(&plugin_src, target_plugin_dir, &plugin_backup_dir) {
                    Ok((updated, count)) => {
                        plugin_updated = updated;
                        plugin_files_updated = count;
                        if updated {
                            plugin_version_after = read_installed_plugin_version(target_plugin_dir)
                                .ok()
                                .flatten();
                        }
                    }
                    Err(mut err) => {
                        if let Some((ref bin_dest, ref rb_state)) = binary_rollback {
                            let rb_failures = rollback_binary_swap(bin_dest, rb_state);
                            err = append_rollback_failures(err, "binary", &rb_failures);
                        }
                        return Err(err);
                    }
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

fn resolve_github_token() -> Option<String> {
    for var in ["GITHUB_TOKEN", "GH_TOKEN"] {
        if let Some(val) = std::env::var_os(var) {
            let trimmed = val.to_string_lossy().trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn is_api_github_url(url_str: &str) -> bool {
    Url::parse(url_str).ok().is_some_and(|u| {
        u.scheme() == "https"
            && u.host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case("api.github.com"))
    })
}

fn parse_latest_tag_from_location(location: &str) -> Result<String, AgyLazyError> {
    let parsed = Url::parse(location).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("invalid GitHub redirect Location '{location}': {err}"),
        )
    })?;
    if parsed.scheme() != "https" {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!("refusing non-HTTPS GitHub redirect Location '{location}'"),
        ));
    }
    let path = parsed.path();
    let tag = path.rsplit("/releases/tag/").next().unwrap_or("");
    if tag.is_empty() || tag == path {
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("GitHub redirect Location '{location}' does not point to a release tag"),
        ));
    }
    let stripped = tag.strip_prefix('v').unwrap_or(tag);
    validate_semver(stripped)
}

async fn fetch_bytes_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: u64,
    accept: Option<&str>,
    github_token: Option<&str>,
) -> Result<Vec<u8>, AgyLazyError> {
    let _ = validate_https_base_url(url)?;
    let mut req = client.get(url);
    if let Some(value) = accept {
        req = req.header(reqwest::header::ACCEPT, value);
    }
    if let Some(token) = github_token {
        if is_api_github_url(url) {
            req = req.bearer_auth(token);
        }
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

async fn fetch_latest_version_via_head_redirect() -> Result<String, AgyLazyError> {
    let no_redirect_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(Duration::from_secs(API_TIMEOUT_SECS))
        .user_agent(format!("agy-lazy/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to initialize HTTPS client for redirect fallback: {err}"),
            )
        })?;
    let url = format!("https://github.com/{REPO_SLUG}/releases/latest");
    let resp = no_redirect_client.head(&url).send().await.map_err(|err| {
        AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("GitHub releases redirect HEAD probe failed: {err}"),
        )
    })?;
    let status = resp.status();
    if !status.is_redirection() {
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("expected redirect from '{url}', got HTTP {status}"),
        ));
    }
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("redirect from '{url}' missing Location header"),
            )
        })?;
    parse_latest_tag_from_location(location)
}

async fn fetch_latest_version(client: &reqwest::Client) -> Result<String, AgyLazyError> {
    let token = resolve_github_token();
    let api_result = fetch_bytes_bounded(
        client,
        LATEST_RELEASE_API_URL,
        MAX_API_BYTES,
        Some("application/vnd.github+json"),
        token.as_deref(),
    )
    .await;
    let bytes = match api_result {
        Ok(b) => b,
        Err(err) if err.message.contains("HTTP 403") || err.message.contains("HTTP 429") => {
            match fetch_latest_version_via_head_redirect().await {
                Ok(tag) => return Ok(tag),
                Err(fallback_err) => {
                    return Err(AgyLazyError::new(
                        ErrorCode::RouterTransportError,
                        format!(
                            "GitHub latest release API rate-limited ({}); HEAD redirect fallback failed ({}); set GITHUB_TOKEN/GH_TOKEN or pass --version",
                            err.message, fallback_err.message
                        ),
                    ));
                }
            }
        }
        Err(err) => return Err(err),
    };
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
    if normalized.contains(':') {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!("archive entry contains forbidden ':' (NTFS ADS): '{trimmed}'"),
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
fn to_absolute_path(path: &Path) -> Result<PathBuf, AgyLazyError> {
    std::path::absolute(path).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to resolve absolute path for '{}': {err}",
                path.display()
            ),
        )
    })
}

#[cfg(windows)]
fn extract_zip_with_powershell(
    ps_bin: &str,
    archive_path: &Path,
    extract_dir: &Path,
) -> Result<(), AgyLazyError> {
    let abs_archive = to_absolute_path(archive_path)?;
    let abs_extract = to_absolute_path(extract_dir)?;
    let extract_script = "$ErrorActionPreference = 'Stop'; \
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
        Add-Type -AssemblyName System.IO.Compression.FileSystem; \
        [System.IO.Compression.ZipFile]::ExtractToDirectory($env:AGY_LAZY_ZIP_PATH, $env:AGY_LAZY_DEST_DIR)";
    let extract_out = Command::new(ps_bin)
        .args(["-NoProfile", "-NonInteractive", "-Command", extract_script])
        .env("AGY_LAZY_ZIP_PATH", &abs_archive)
        .env("AGY_LAZY_DEST_DIR", &abs_extract)
        .output()
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to invoke {ps_bin} ZipFile::ExtractToDirectory: {err}"),
            )
        })?;
    if !extract_out.status.success() {
        let stderr = String::from_utf8_lossy(&extract_out.stderr);
        let stdout = String::from_utf8_lossy(&extract_out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            format!("exit status {}", extract_out.status)
        };
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("zip extraction failed: {detail}"),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn list_and_extract_archive(archive_path: &Path, extract_dir: &Path) -> Result<(), AgyLazyError> {
    let abs_archive = to_absolute_path(archive_path)?;
    let abs_extract = to_absolute_path(extract_dir)?;
    let ps_bin = resolve_powershell_bin();
    let list_script = "$ErrorActionPreference = 'Stop'; \
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
        Add-Type -AssemblyName System.IO.Compression.FileSystem; \
        $zip = [System.IO.Compression.ZipFile]::OpenRead($env:AGY_LAZY_ZIP_PATH); \
        try { \
            foreach ($entry in $zip.Entries) { \
                $name = $entry.FullName; \
                if ($name -match '[\\x00-\\x1f\\x7f-\\x9f]') { throw 'AGY_LAZY_POLICY_DENIED: archive entry contains control characters' }; \
                if ((($entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) { throw \"AGY_LAZY_POLICY_DENIED: archive entry is a symlink: $name\" }; \
                if (($entry.ExternalAttributes -band 0x400) -ne 0) { throw \"AGY_LAZY_POLICY_DENIED: archive entry is a reparse point: $name\" }; \
                Write-Output $name \
            } \
        } finally { $zip.Dispose() }";
    let list_out = Command::new(ps_bin)
        .args(["-NoProfile", "-NonInteractive", "-Command", list_script])
        .env("AGY_LAZY_ZIP_PATH", &abs_archive)
        .output()
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to invoke {ps_bin} to inspect archive: {err}"),
            )
        })?;
    if !list_out.status.success() {
        let stderr = String::from_utf8_lossy(&list_out.stderr);
        let stdout = String::from_utf8_lossy(&list_out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            format!("exit status {}", list_out.status)
        };
        let code = if detail.contains("AGY_LAZY_POLICY_DENIED:") {
            ErrorCode::PolicyDenied
        } else {
            ErrorCode::AdapterIoError
        };
        return Err(AgyLazyError::new(
            code,
            format!("failed to inspect zip archive: {detail}"),
        ));
    }
    let listing = String::from_utf8_lossy(&list_out.stdout);
    for entry in listing.lines() {
        validate_archive_entry_path(entry)?;
    }

    extract_zip_with_powershell(ps_bin, &abs_archive, &abs_extract)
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

pub(crate) fn rename_replace_with_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        const BACKOFF_MS: &[u64] = &[20, 40, 60, 80, 100, 100, 120];
        let mut last_err = None;
        for (attempt, &delay_ms) in BACKOFF_MS.iter().enumerate() {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err)
                    if attempt + 1 < BACKOFF_MS.len()
                        && (err.kind() == std::io::ErrorKind::PermissionDenied
                            || matches!(err.raw_os_error(), Some(5 | 32))) =>
                {
                    last_err = Some(err);
                    std::thread::sleep(Duration::from_millis(delay_ms));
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum BinaryRollbackState {
    RestoreFile(PathBuf),
    RemoveNewlyCreated,
}

fn append_rollback_failures(
    mut err: AgyLazyError,
    label: &str,
    failures: &[String],
) -> AgyLazyError {
    if !failures.is_empty() {
        err.message = format!(
            "{}; {label} rollback incomplete: {}",
            err.message,
            failures.join("; ")
        );
    }
    err
}

fn prepare_binary_rollback(
    dest: &Path,
    temp_dir: &Path,
) -> Result<BinaryRollbackState, AgyLazyError> {
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(AgyLazyError::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "existing binary destination '{}' is a symlink, reparse point, or non-regular file",
                        dest.display()
                    ),
                ));
            }
            let bak = temp_dir.join("prev-binary.bak");
            fs::copy(dest, &bak).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to back up existing binary '{}' before upgrade: {err}",
                        dest.display()
                    ),
                )
            })?;
            Ok(BinaryRollbackState::RestoreFile(bak))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Ok(BinaryRollbackState::RemoveNewlyCreated)
        }
        Err(err) => Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to inspect existing binary destination '{}': {err}",
                dest.display()
            ),
        )),
    }
}

fn rollback_binary_swap(bin_dest: &Path, state: &BinaryRollbackState) -> Vec<String> {
    let mut failures = Vec::new();
    match state {
        BinaryRollbackState::RestoreFile(bak) => {
            if !bak.is_file() {
                let msg = format!(
                    "binary backup '{}' is missing or not a regular file; could not restore '{}'",
                    bak.display(),
                    bin_dest.display()
                );
                tracing::warn!("{msg}");
                failures.push(msg);
                return failures;
            }
            let Some(parent) = bin_dest.parent().filter(|p| !p.as_os_str().is_empty()) else {
                let msg = format!(
                    "binary destination '{}' has no parent directory; could not restore",
                    bin_dest.display()
                );
                tracing::warn!("{msg}");
                failures.push(msg);
                return failures;
            };
            let suffix = match random_hex(8) {
                Ok(s) => s,
                Err(err) => {
                    let msg = format!(
                        "failed to generate rollback temp suffix for '{}': {}",
                        bin_dest.display(),
                        err.message
                    );
                    tracing::warn!("{msg}");
                    failures.push(msg);
                    return failures;
                }
            };
            let tmp = parent.join(format!(".agy-lazy-rollback-{suffix}"));
            if let Err(err) = write_staged_file(bak, &tmp, true) {
                let msg = format!(
                    "failed to stage rollback binary for '{}': {}",
                    bin_dest.display(),
                    err.message
                );
                tracing::warn!("{msg}");
                failures.push(msg);
                return failures;
            }
            if let Err(err) = rename_replace_with_retry(&tmp, bin_dest) {
                let _ = fs::remove_file(&tmp);
                let msg = format!(
                    "failed to restore previous binary '{}': {err}",
                    bin_dest.display()
                );
                tracing::warn!("{msg}");
                failures.push(msg);
            }
        }
        BinaryRollbackState::RemoveNewlyCreated => match fs::symlink_metadata(bin_dest) {
            Ok(meta) if !is_symlink_or_reparse(&meta) && meta.file_type().is_file() => {
                if let Err(err) = fs::remove_file(bin_dest) {
                    let msg = format!(
                        "failed to remove newly created binary '{}' during rollback: {err}",
                        bin_dest.display()
                    );
                    tracing::warn!("{msg}");
                    failures.push(msg);
                }
            }
            Ok(_) => {
                let msg = format!(
                    "skipped removing '{}' during rollback because it is now a symlink, reparse point, or non-regular file",
                    bin_dest.display()
                );
                tracing::warn!("{msg}");
                failures.push(msg);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                let msg = format!(
                    "failed to inspect '{}' during rollback: {err}",
                    bin_dest.display()
                );
                tracing::warn!("{msg}");
                failures.push(msg);
            }
        },
    }
    failures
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
/// Backs up overwritten files under `backup_root` and rolls back all changes on any error.
fn update_plugin_in_place(
    plugin_src: &Path,
    plugin_dir: &Path,
    backup_root: &Path,
) -> Result<(bool, usize), AgyLazyError> {
    let src_dir_meta = fs::symlink_metadata(plugin_src).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed inspecting plugin source directory '{}': {err}",
                plugin_src.display()
            ),
        )
    })?;
    if is_symlink_or_reparse(&src_dir_meta) || !src_dir_meta.file_type().is_dir() {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "plugin source directory '{}' is a symlink, reparse point, or non-directory",
                plugin_src.display()
            ),
        ));
    }

    let plugin_dir_meta = match fs::symlink_metadata(plugin_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((false, 0)),
        Err(err) => {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed inspecting plugin directory '{}': {err}",
                    plugin_dir.display()
                ),
            ));
        }
    };
    if is_symlink_or_reparse(&plugin_dir_meta) || !plugin_dir_meta.file_type().is_dir() {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "plugin directory '{}' is a symlink, reparse point, or non-directory",
                plugin_dir.display()
            ),
        ));
    }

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

    let rollback_plugin_files = |applied: &[(&str, bool)], err: AgyLazyError| -> AgyLazyError {
        let mut failures = Vec::new();
        for &(rel_file, existed_before) in applied.iter().rev() {
            let dst_file = plugin_dir.join(rel_file);
            if existed_before {
                let bak_file = backup_root.join(rel_file);
                let Some(dst_parent) = dst_file.parent() else {
                    let msg = format!(
                        "plugin file '{}' has no parent directory",
                        dst_file.display()
                    );
                    tracing::warn!("{msg}");
                    failures.push(msg);
                    continue;
                };
                let suffix = match random_hex(8) {
                    Ok(s) => s,
                    Err(rand_err) => {
                        let msg = format!(
                            "failed to generate rollback suffix for '{}': {}",
                            dst_file.display(),
                            rand_err.message
                        );
                        tracing::warn!("{msg}");
                        failures.push(msg);
                        continue;
                    }
                };
                let tmp = dst_parent.join(format!(".agy-lazy-rb-{suffix}"));
                let executable = rel_file.starts_with("scripts/") && rel_file.ends_with(".mjs");
                if let Err(stage_err) = write_staged_file(&bak_file, &tmp, executable) {
                    let msg = format!(
                        "failed to stage rollback for plugin file '{}': {}",
                        dst_file.display(),
                        stage_err.message
                    );
                    tracing::warn!("{msg}");
                    failures.push(msg);
                    continue;
                }
                if let Err(rename_err) = rename_replace_with_retry(&tmp, &dst_file) {
                    let _ = fs::remove_file(&tmp);
                    let msg = format!(
                        "failed to restore plugin file '{}': {rename_err}",
                        dst_file.display()
                    );
                    tracing::warn!("{msg}");
                    failures.push(msg);
                }
            } else if let Err(rm_err) = fs::remove_file(&dst_file) {
                if rm_err.kind() != std::io::ErrorKind::NotFound {
                    let msg = format!(
                        "failed to remove newly created plugin file '{}': {rm_err}",
                        dst_file.display()
                    );
                    tracing::warn!("{msg}");
                    failures.push(msg);
                }
            }
        }
        append_rollback_failures(err, "plugin", &failures)
    };

    let mut applied: Vec<(&str, bool)> = Vec::new();
    for rel_file in PLUGIN_RUNTIME_FILES {
        let src_file = plugin_src.join(rel_file);
        match fs::symlink_metadata(&src_file) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                    return Err(rollback_plugin_files(
                        &applied,
                        AgyLazyError::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "plugin runtime file '{}' is a symlink, reparse point, or non-file",
                                src_file.display()
                            ),
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(rollback_plugin_files(
                    &applied,
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed inspecting plugin runtime file '{}': {err}",
                            src_file.display()
                        ),
                    ),
                ));
            }
        }
        if let Err(err) = verify_no_symlink_in_rel_ancestors(plugin_src, rel_file) {
            return Err(rollback_plugin_files(&applied, err));
        }
        if let Err(err) = ensure_regular_file(&src_file, "plugin runtime file") {
            return Err(rollback_plugin_files(&applied, err));
        }
        let dst_file = plugin_dir.join(rel_file);
        let dst_parent = dst_file.parent().unwrap_or(plugin_dir);
        if let Some(parent_rel) = Path::new(rel_file).parent() {
            let mut cur = plugin_dir.to_path_buf();
            for comp in parent_rel.components() {
                if let std::path::Component::Normal(seg) = comp {
                    cur.push(seg);
                    if let Ok(meta) = fs::symlink_metadata(&cur) {
                        if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                            return Err(rollback_plugin_files(
                                &applied,
                                AgyLazyError::new(
                                    ErrorCode::PolicyDenied,
                                    format!(
                                        "plugin directory '{}' is a symlink, reparse point, or non-directory",
                                        cur.display()
                                    ),
                                ),
                            ));
                        }
                    }
                }
            }
        }
        let existed_before = match fs::symlink_metadata(&dst_file) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                    return Err(rollback_plugin_files(
                        &applied,
                        AgyLazyError::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "destination plugin file '{}' is a symlink, reparse point, or non-file",
                                dst_file.display()
                            ),
                        ),
                    ));
                }
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(rollback_plugin_files(
                    &applied,
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed inspecting destination plugin file '{}': {err}",
                            dst_file.display()
                        ),
                    ),
                ));
            }
        };
        if existed_before {
            let bak_file = backup_root.join(rel_file);
            if let Some(bak_parent) = bak_file.parent() {
                if let Err(err) = fs::create_dir_all(bak_parent) {
                    return Err(rollback_plugin_files(
                        &applied,
                        AgyLazyError::new(
                            ErrorCode::AdapterIoError,
                            format!(
                                "failed creating plugin backup directory '{}': {err}",
                                bak_parent.display()
                            ),
                        ),
                    ));
                }
            }
            if let Err(err) = fs::copy(&dst_file, &bak_file) {
                return Err(rollback_plugin_files(
                    &applied,
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed backing up plugin file '{}': {err}",
                            dst_file.display()
                        ),
                    ),
                ));
            }
        }
        if let Err(err) = fs::create_dir_all(dst_parent) {
            return Err(rollback_plugin_files(
                &applied,
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to create plugin directory '{}': {err}",
                        dst_parent.display()
                    ),
                ),
            ));
        }
        let suffix = match random_hex(16) {
            Ok(s) => s,
            Err(err) => {
                return Err(rollback_plugin_files(&applied, err));
            }
        };
        let tmp_plugin = dst_parent.join(format!(".agy-lazy-upd-{suffix}"));
        let executable = rel_file.starts_with("scripts/") && rel_file.ends_with(".mjs");
        if let Err(err) = write_staged_file(&src_file, &tmp_plugin, executable) {
            return Err(rollback_plugin_files(&applied, err));
        }
        if let Err(err) = rename_replace_with_retry(&tmp_plugin, &dst_file) {
            let _ = fs::remove_file(&tmp_plugin);
            return Err(rollback_plugin_files(
                &applied,
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to update plugin file '{}': {err}",
                        dst_file.display()
                    ),
                ),
            ));
        }
        applied.push((rel_file, existed_before));
    }

    Ok((!applied.is_empty(), applied.len()))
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
        for bad in [
            "v0.3.0",
            "0.3",
            "0.3.0-beta.1",
            "0.3.0-rc.",
            "0.3.0+meta",
            "01.0.0",
            "1.02.0",
            "1.0.03",
            "1.0.0-rc.02",
        ] {
            assert_eq!(
                validate_semver(bad).unwrap_err().code,
                ErrorCode::ConfigInvalid,
                "bad={bad:?}"
            );
        }
        assert!(validate_semver("0.0.0-rc.0").is_ok());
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
            "agy-lazy/file.txt:Zone.Identifier",
            "agy-lazy/sub:stream/file",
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
        let backup_root = tmp.path().join("plugin-bak");
        assert_eq!(
            update_plugin_in_place(&plugin_src, &plugin_dst, &backup_root).unwrap(),
            (false, 0)
        );

        // Plugin installed -> updates all 8 runtime files in-place.
        let dst_manifest = plugin_dst.join(".antigravity-plugin").join("plugin.json");
        fs::create_dir_all(dst_manifest.parent().unwrap()).unwrap();
        fs::write(&dst_manifest, r#"{"version":"0.3.0"}"#).unwrap();
        assert_eq!(
            update_plugin_in_place(&plugin_src, &plugin_dst, &backup_root).unwrap(),
            (true, 8)
        );
        assert_eq!(
            read_installed_plugin_version(&plugin_dst).unwrap(),
            Some("0.3.1".to_string())
        );
    }

    #[test]
    fn upgrade_action_blocks_silent_downgrade_and_short_circuits_equal() {
        assert_eq!(
            classify_upgrade_action(false, "1.1.0-rc.1", "1.0.0", false)
                .unwrap_err()
                .code,
            ErrorCode::PolicyDenied
        );
        assert_eq!(
            classify_upgrade_action(true, "1.1.0-rc.1", "1.0.0", false).unwrap(),
            UpgradeAction::FullUpgrade
        );
        assert_eq!(
            classify_upgrade_action(false, "1.0.0", "1.0.0", false).unwrap(),
            UpgradeAction::NoOp
        );
        assert_eq!(
            classify_upgrade_action(false, "1.0.0", "1.0.0", true).unwrap(),
            UpgradeAction::PluginOnly
        );
        assert_eq!(
            classify_upgrade_action(false, "1.0.0", "1.0.1", false).unwrap(),
            UpgradeAction::FullUpgrade
        );
    }

    #[test]
    fn github_token_scoping_and_redirect_tag_parsing() {
        assert!(is_api_github_url(LATEST_RELEASE_API_URL));
        assert!(!is_api_github_url("https://example.com/repos/a/b"));
        assert!(!is_api_github_url("http://api.github.com/repos/a/b"));
        assert_eq!(
            parse_latest_tag_from_location(
                "https://github.com/modootoday/antigravity-lazy-hub/releases/tag/v1.0.1"
            )
            .unwrap(),
            "1.0.1"
        );
        assert!(parse_latest_tag_from_location(
            "http://github.com/modootoday/antigravity-lazy-hub/releases/tag/v1.0.1"
        )
        .is_err());
        assert!(parse_latest_tag_from_location(
            "https://github.com/modootoday/antigravity-lazy-hub/releases"
        )
        .is_err());
    }

    #[tokio::test]
    async fn base_url_without_version_fails_closed() {
        let opts = UpgradeOptions {
            version: None,
            no_plugin_update: true,
            base_url: Some("https://mirror.example.com/releases".to_string()),
            install_dir: None,
            plugin_dir: None,
        };
        assert_eq!(
            run_upgrade_check(&opts).await.unwrap_err().code,
            ErrorCode::ConfigInvalid
        );
        assert_eq!(
            run_upgrade(&opts).await.unwrap_err().code,
            ErrorCode::ConfigInvalid
        );
    }

    #[test]
    fn update_plugin_in_place_rolls_back_on_midway_error_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_src = tmp.path().join("plugin-src");
        let plugin_dst = tmp.path().join("plugin-dst");
        let backup_root = tmp.path().join("bak");
        for rel in PLUGIN_RUNTIME_FILES {
            let src = plugin_src.join(rel);
            let dst = plugin_dst.join(rel);
            fs::create_dir_all(src.parent().unwrap()).unwrap();
            fs::create_dir_all(dst.parent().unwrap()).unwrap();
            fs::write(
                &src,
                if rel.ends_with("plugin.json") {
                    r#"{"version":"1.0.1"}"#
                } else {
                    "NEW"
                },
            )
            .unwrap();
            fs::write(
                &dst,
                if rel.ends_with("plugin.json") {
                    r#"{"version":"1.0.0"}"#
                } else {
                    "OLD"
                },
            )
            .unwrap();
        }
        // Replace a mid-sequence destination parent with a regular file to trigger rollback.
        let hooks_dst = plugin_dst.join("hooks.json");
        fs::remove_file(&hooks_dst).unwrap();
        fs::create_dir(&hooks_dst).unwrap();
        let err = update_plugin_in_place(&plugin_src, &plugin_dst, &backup_root).unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicyDenied);
        // Previously overwritten files must be restored to OLD.
        assert_eq!(
            fs::read_to_string(plugin_dst.join("rules/AGENTS.md")).unwrap(),
            "OLD"
        );
        assert_eq!(
            fs::read_to_string(plugin_dst.join("assets/logo.svg")).unwrap(),
            "OLD"
        );
        assert_eq!(
            read_installed_plugin_version(&plugin_dst).unwrap(),
            Some("1.0.0".to_string())
        );
    }

    #[test]
    fn rollback_binary_swap_restores_previous_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dest = tmp.path().join("agy-lazy.bin");
        let bak = tmp.path().join("prev.bak");
        fs::write(&bin_dest, b"new-broken").unwrap();
        fs::write(&bak, b"old-good").unwrap();
        let failures = rollback_binary_swap(&bin_dest, &BinaryRollbackState::RestoreFile(bak));
        assert!(failures.is_empty(), "unexpected failures: {failures:?}");
        assert_eq!(fs::read(&bin_dest).unwrap(), b"old-good");
    }

    #[test]
    fn rollback_binary_swap_surfaces_missing_backup_and_preserves_non_regular() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dest = tmp.path().join("agy-lazy.bin");
        fs::write(&bin_dest, b"keep-me").unwrap();
        let missing_bak = tmp.path().join("does-not-exist.bak");
        let failures =
            rollback_binary_swap(&bin_dest, &BinaryRollbackState::RestoreFile(missing_bak));
        assert_eq!(failures.len(), 1);
        assert_eq!(fs::read(&bin_dest).unwrap(), b"keep-me");

        // RemoveNewlyCreated refuses to delete a directory / non-regular entry.
        let dir_dest = tmp.path().join("dir-bin");
        fs::create_dir(&dir_dest).unwrap();
        let rm_failures = rollback_binary_swap(&dir_dest, &BinaryRollbackState::RemoveNewlyCreated);
        assert_eq!(rm_failures.len(), 1);
        assert!(dir_dest.is_dir());

        // prepare_binary_rollback reports RemoveNewlyCreated when destination does not exist.
        let absent = tmp.path().join("absent-bin");
        assert_eq!(
            prepare_binary_rollback(&absent, tmp.path()).unwrap(),
            BinaryRollbackState::RemoveNewlyCreated
        );
    }

    #[test]
    fn prepare_binary_rollback_rejects_symlink_and_non_regular_bin_dest() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_dest = tmp.path().join("agy-lazy-dir");
        fs::create_dir(&dir_dest).unwrap();
        let dir_err = prepare_binary_rollback(&dir_dest, tmp.path()).unwrap_err();
        assert_eq!(dir_err.code, ErrorCode::PolicyDenied);
        assert!(dir_dest.is_dir());

        let target = tmp.path().join("real-target.bin");
        let link = tmp.path().join("link-dest.bin");
        fs::write(&target, b"real-bytes").unwrap();
        #[cfg(unix)]
        let symlink_res = std::os::unix::fs::symlink(&target, &link);
        #[cfg(windows)]
        let symlink_res = std::os::windows::fs::symlink_file(&target, &link);
        if symlink_res.is_ok() {
            let err = prepare_binary_rollback(&link, tmp.path()).unwrap_err();
            assert_eq!(err.code, ErrorCode::PolicyDenied);
            assert!(fs::symlink_metadata(&link).is_ok());
            assert_eq!(fs::read(&target).unwrap(), b"real-bytes");

            // RemoveNewlyCreated must also refuse to delete a symlink destination.
            let rb_failures = rollback_binary_swap(&link, &BinaryRollbackState::RemoveNewlyCreated);
            assert_eq!(rb_failures.len(), 1);
            assert!(fs::symlink_metadata(&link).is_ok());
            assert_eq!(fs::read(&target).unwrap(), b"real-bytes");
        }
    }

    #[cfg(windows)]
    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    #[cfg(windows)]
    fn build_test_zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data, external_attr) in entries {
            let name_bytes = name.as_bytes();
            let crc = crc32_ieee(data);
            let len = data.len() as u32;
            let name_len = name_bytes.len() as u16;
            let local_offset = out.len() as u32;

            // Local file header (stored method 0, UTF-8 flag 0x0800)
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory header (version made by Unix 3.x + 2.0)
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0x0800u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&name_len.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&external_attr.to_le_bytes());
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        let count = entries.len() as u16;
        out.extend_from_slice(&central);

        // End of central directory record
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[cfg(windows)]
    #[test]
    fn windows_list_and_extract_archive_extracts_valid_multi_entry_zip() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("valid.zip");
        let extract_dir = tmp.path().join("extract");
        fs::create_dir_all(&extract_dir).unwrap();
        let bytes = build_test_zip(&[
            ("pkg/bin/agy-lazy.exe", b"stub-exe", 0x81ED_0000),
            ("pkg/nested/deep.txt", b"hello-zip", 0x81A4_0000),
        ]);
        fs::write(&zip_path, bytes).unwrap();

        list_and_extract_archive(&zip_path, &extract_dir).unwrap();
        assert_eq!(
            fs::read(extract_dir.join("pkg/bin/agy-lazy.exe")).unwrap(),
            b"stub-exe"
        );
        assert_eq!(
            fs::read(extract_dir.join("pkg/nested/deep.txt")).unwrap(),
            b"hello-zip"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_extract_zip_with_powershell_works_on_ps51_and_pwsh() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("shells.zip");
        let bytes = build_test_zip(&[("sub/ok.txt", b"extracted", 0x81A4_0000)]);
        fs::write(&zip_path, bytes).unwrap();

        let ps51_out = tmp.path().join("out_ps51");
        fs::create_dir_all(&ps51_out).unwrap();
        extract_zip_with_powershell("powershell.exe", &zip_path, &ps51_out).unwrap();
        assert_eq!(fs::read(ps51_out.join("sub/ok.txt")).unwrap(), b"extracted");

        if Command::new("pwsh")
            .args(["-NoProfile", "-NonInteractive", "-Command", "$true"])
            .output()
            .is_ok_and(|out| out.status.success())
        {
            let pwsh_out = tmp.path().join("out_pwsh");
            fs::create_dir_all(&pwsh_out).unwrap();
            extract_zip_with_powershell("pwsh", &zip_path, &pwsh_out).unwrap();
            assert_eq!(fs::read(pwsh_out.join("sub/ok.txt")).unwrap(), b"extracted");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_list_and_extract_archive_rejects_malicious_entries() {
        let cases: &[(&str, &str, u32)] = &[
            ("zip_slip", "../escape.txt", 0x81A4_0000),
            ("drive_qualified", "C:foo.txt", 0x81A4_0000),
            ("ntfs_ads", "foo.txt:stream", 0x81A4_0000),
            ("control_char", "bad\x07.txt", 0x81A4_0000),
            ("unix_symlink", "pkg/link", 0xA1FF_0000),
            ("windows_reparse_point", "pkg/junction", 0x0000_0400),
        ];

        for &(label, entry_name, external_attr) in cases {
            let tmp = tempfile::tempdir().unwrap();
            let zip_path = tmp.path().join(format!("{label}.zip"));
            let extract_dir = tmp.path().join("extract");
            fs::create_dir_all(&extract_dir).unwrap();
            let bytes = build_test_zip(&[(entry_name, b"evil", external_attr)]);
            fs::write(&zip_path, bytes).unwrap();

            let err = list_and_extract_archive(&zip_path, &extract_dir)
                .expect_err(&format!("case '{label}' must fail closed"));
            assert_eq!(
                err.code,
                ErrorCode::PolicyDenied,
                "case '{label}' returned wrong code: {err:?}"
            );
            assert_eq!(
                fs::read_dir(&extract_dir).unwrap().count(),
                0,
                "case '{label}' extracted unexpected files"
            );
        }
    }

    #[test]
    fn resolve_plugin_version_before_upgrade_repairs_corrupt_manifest_and_rejects_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest_dir = tmp.path().join(".antigravity-plugin");
        fs::create_dir_all(&manifest_dir).unwrap();
        let manifest = manifest_dir.join("plugin.json");
        fs::write(&manifest, "{corrupt json").unwrap();

        let (ver, corrupt) =
            resolve_plugin_version_before_upgrade(Some(tmp.path()), false).unwrap();
        assert_eq!(ver, None);
        assert!(
            corrupt,
            "corrupt regular plugin.json must trigger repair skew"
        );

        let (ver_skip, corrupt_skip) =
            resolve_plugin_version_before_upgrade(Some(tmp.path()), true).unwrap();
        assert_eq!(ver_skip, None);
        assert!(!corrupt_skip);

        // Symlink manifest must still fail closed.
        let link_root = tempfile::tempdir().unwrap();
        let link_dir = link_root.path().join(".antigravity-plugin");
        fs::create_dir_all(&link_dir).unwrap();
        let link_path = link_dir.join("plugin.json");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&manifest, &link_path).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&manifest, &link_path).is_ok();
        if linked {
            let err =
                resolve_plugin_version_before_upgrade(Some(link_root.path()), false).unwrap_err();
            assert_eq!(err.code, ErrorCode::AdapterIoError);
        }

        // Symlinked .antigravity-plugin directory must not be treated as a corrupt regular manifest.
        let link_meta_root = tempfile::tempdir().unwrap();
        let link_meta_dir = link_meta_root.path().join(".antigravity-plugin");
        #[cfg(unix)]
        let linked_dir = std::os::unix::fs::symlink(&manifest_dir, &link_meta_dir).is_ok();
        #[cfg(windows)]
        let linked_dir = std::os::windows::fs::symlink_dir(&manifest_dir, &link_meta_dir).is_ok();
        if linked_dir {
            assert!(!is_corrupt_regular_plugin_manifest(link_meta_root.path()));
            let err = resolve_plugin_version_before_upgrade(Some(link_meta_root.path()), false)
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::AdapterIoError);
        }
    }
}
