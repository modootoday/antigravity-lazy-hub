use crate::integrity::{
    atomic_write_bytes, atomic_write_bytes_with_mode, capture_unix_mode,
    reject_normalized_device_prefix, resolve_contained_path, sha256_hex,
    verify_no_symlink_ancestors, SNAPSHOT_HISTORY_DIR,
};
use crate::protection::{extract_source_plugin, plugin_name_key};
use agy_lazy_contracts::{
    AgyLazyError, CatalogItem, CatalogItemKind, ErrorCode, PinTier, PluginSkillVaultTarget,
    ProjectionPlan, SnapshotManifest, VaultLinkEntry, VaultLinkKind, VaultSnapshotEntry,
    VaultedSkillEntry,
};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;

#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// Validated, pre-read plan for vaulting a single direct `skills/<dir_name>/` directory.
pub(crate) struct PreparedVaultSkill {
    pub(crate) source_dir: PathBuf,
    pub(crate) files: Vec<PreparedVaultFile>,
    pub(crate) skill_entry: VaultedSkillEntry,
    pub(crate) snapshot_entries: Vec<VaultSnapshotEntry>,
}

pub(crate) struct PreparedVaultFile {
    pub(crate) vault_path: PathBuf,
    pub(crate) bytes: Vec<u8>,
    pub(crate) sha256: String,
}

/// Validated plan for safely unlinking a direct `skills/<dir_name>` junction or symlink.
pub(crate) struct PreparedVaultLink {
    pub(crate) link_path: PathBuf,
    pub(crate) entry: VaultLinkEntry,
}

/// Error returned by [`remove_vaulted_originals`] preserving whether rollback itself hit errors.
pub(crate) struct VaultRemovalError {
    pub(crate) error: AgyLazyError,
    pub(crate) rollback_had_errors: bool,
}

/// Verified restore action for a vaulted junction or symlink.
pub(crate) struct PreparedVaultLinkRestore {
    pub(crate) link_path: PathBuf,
    pub(crate) entry: VaultLinkEntry,
    pub(crate) skip_existing: bool,
}

fn parent_relative_path(relative_path: &str) -> Option<String> {
    let norm = relative_path.replace('\\', "/");
    norm.rsplit_once('/')
        .map(|(parent, _)| parent.to_string())
        .filter(|p| !p.is_empty())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn resolve_link_probe_path(link_path: &Path, raw_target: &Path) -> PathBuf {
    if raw_target.is_relative() {
        link_path
            .parent()
            .map(|p| p.join(raw_target))
            .unwrap_or_else(|| raw_target.to_path_buf())
    } else {
        raw_target.to_path_buf()
    }
}

/// Returns `true` when `meta` (from `fs::symlink_metadata`) represents a symlink or, on
/// Windows, any NTFS reparse point (including junctions).
pub(crate) fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Returns `true` when `meta` (from `fs::symlink_metadata`) is a directory link on Windows
/// (junction or directory symlink). On Unix, `fs::remove_file` unlinks all symlinks.
#[cfg(windows)]
fn is_windows_dir_link(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0
}

/// Parses the locale-independent hexadecimal reparse tag (`0xa0000003` Junction or
/// `0xa000000c` Symlink) from `fsutil reparsepoint query` stdout case-insensitively.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn parse_windows_reparse_tag(stdout: &str) -> Option<u32> {
    for line in stdout.lines() {
        for token in line.split(|c: char| c.is_whitespace() || c == ':') {
            if token.eq_ignore_ascii_case("0xa0000003") {
                return Some(IO_REPARSE_TAG_MOUNT_POINT);
            }
            if token.eq_ignore_ascii_case("0xa000000c") {
                return Some(IO_REPARSE_TAG_SYMLINK);
            }
        }
    }
    None
}

pub(crate) fn detect_link_kind(path: &Path, meta: &fs::Metadata) -> VaultLinkKind {
    #[cfg(windows)]
    {
        let query_tag = Command::new("fsutil")
            .args(["reparsepoint", "query"])
            .arg(path)
            .output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| {
                let stdout = String::from_utf8_lossy(&output.stdout);
                parse_windows_reparse_tag(&stdout)
            });
        match query_tag {
            Some(IO_REPARSE_TAG_MOUNT_POINT) => VaultLinkKind::Junction,
            Some(IO_REPARSE_TAG_SYMLINK) => VaultLinkKind::Symlink,
            _ => {
                if is_windows_dir_link(meta) {
                    VaultLinkKind::Junction
                } else {
                    VaultLinkKind::Symlink
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (path, meta);
        VaultLinkKind::Symlink
    }
}

/// Strips Windows verbatim/NT object prefixes (`\??\`, `\\?\`, and `UNC\` variants) returned
/// by `fs::read_link` for NTFS junctions.
pub(crate) fn strip_windows_verbatim_prefix(raw: &str) -> String {
    if let Some(rest) = raw
        .strip_prefix(r"\??\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\UNC\"))
    {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = raw
        .strip_prefix(r"\??\")
        .or_else(|| raw.strip_prefix(r"\\?\"))
    {
        return rest.to_string();
    }
    raw.to_string()
}

/// Rejects control characters and `cmd.exe` metacharacters from a path before invoking `mklink`.
#[cfg_attr(not(windows), allow(dead_code))]
fn validate_cmd_safe_path(path: &Path, field: &str) -> Result<(), AgyLazyError> {
    let raw = path.to_str().ok_or_else(|| {
        AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} is not valid UTF-8: '{}'", path.display()),
        )
    })?;
    for ch in raw.chars() {
        if ch == '\0' || ch.is_control() {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("{field} contains forbidden control character"),
            ));
        }
        if matches!(ch, '&' | '|' | '<' | '>' | '^' | '%' | '!' | '"') {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("{field} contains forbidden shell metacharacter '{ch}': '{raw}'"),
            ));
        }
    }
    Ok(())
}

fn read_normalized_link_target(link_path: &Path) -> Result<String, AgyLazyError> {
    let raw_target = fs::read_link(link_path).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!(
                "failed to read link target for '{}': {err}",
                link_path.display()
            ),
        )
    })?;
    let target_str = raw_target.to_str().ok_or_else(|| {
        AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!(
                "link target for '{}' is not valid UTF-8: '{}'",
                link_path.display(),
                raw_target.display()
            ),
        )
    })?;
    Ok(strip_windows_verbatim_prefix(target_str))
}

fn normalize_target_for_compare(raw: &str) -> String {
    let stripped = strip_windows_verbatim_prefix(raw);
    let unified = if cfg!(windows) {
        stripped.replace('/', "\\")
    } else {
        stripped
    };
    let trimmed = if unified.len() > 1 {
        let bytes = unified.as_bytes();
        let is_drive_root = cfg!(windows)
            && bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\';
        if is_drive_root {
            unified.as_str()
        } else {
            unified.trim_end_matches(['/', '\\'])
        }
    } else {
        unified.as_str()
    };
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

fn link_targets_match(existing: &str, expected: &str) -> bool {
    normalize_target_for_compare(existing) == normalize_target_for_compare(expected)
}

/// Strictly validates a plain direct skill directory name, rejecting traversal, path
/// separators, drive/ADS colons, NUL bytes, `.`, and `..`.
pub(crate) fn validate_plain_dir_name(name: &str) -> Result<(), AgyLazyError> {
    if name.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            "vault skill directory name must not be empty",
        ));
    }
    if name.contains('\0') || name.contains(':') {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("vault skill directory name contains forbidden character: '{name}'"),
        ));
    }
    if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("vault skill directory name must be a plain name: '{name}'"),
        ));
    }
    Ok(())
}

/// Read-only preview check for `dry_run_sync`: validates all requested vault directory names
/// (failing closed on traversal/invalid names) and returns sorted existing directories containing
/// `SKILL.md` plus warnings for missing directories.
pub(crate) fn preview_vault_skill_dirs(
    config_root: &Path,
    dir_names: &[String],
) -> Result<(Vec<String>, Vec<String>), AgyLazyError> {
    let mut unique = BTreeSet::new();
    for name in dir_names {
        validate_plain_dir_name(name)?;
        unique.insert(name.clone());
    }

    let mut valid = Vec::new();
    let mut warnings = Vec::new();
    for dir_name in unique {
        let source_dir = config_root.join("skills").join(&dir_name);
        let meta = match fs::symlink_metadata(&source_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                warnings.push(format!(
                    "vault skill directory 'skills/{dir_name}' does not exist; skipping"
                ));
                continue;
            }
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to inspect '{}': {err}", source_dir.display()),
                ));
            }
        };
        if is_reparse_or_symlink(&meta) || !meta.file_type().is_dir() {
            warnings.push(format!(
                "vault skill path 'skills/{dir_name}' is not a regular directory; skipping"
            ));
            continue;
        }
        let skill_md = source_dir.join("SKILL.md");
        if !skill_md.is_file() {
            warnings.push(format!(
                "vault skill directory 'skills/{dir_name}' is missing SKILL.md; skipping"
            ));
            continue;
        }
        valid.push(dir_name);
    }

    Ok((valid, warnings))
}

/// Phase 1 of vaulting (read-only): validates all directory names, rejects symlinks, reads
/// every file in each existing `skills/<dir_name>/`, and computes per-file and aggregate SHA-256.
pub(crate) fn prepare_vault_plans(
    config_root: &Path,
    snapshot_dir: &Path,
    dir_names: &[String],
    backed_up_at: DateTime<Utc>,
) -> Result<(Vec<PreparedVaultSkill>, Vec<String>), AgyLazyError> {
    let mut unique = BTreeSet::new();
    for name in dir_names {
        validate_plain_dir_name(name)?;
        unique.insert(name.clone());
    }

    let mut plans = Vec::new();
    let mut warnings = Vec::new();

    if !unique.is_empty() {
        verify_no_symlink_ancestors(config_root, "skills")?;
    }

    for dir_name in unique {
        let source_dir = resolve_contained_path(config_root, &format!("skills/{dir_name}"))?;
        let dir_meta = match fs::symlink_metadata(&source_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                warnings.push(format!(
                    "vault skill directory 'skills/{dir_name}' does not exist; skipping"
                ));
                continue;
            }
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to stat '{}': {err}", source_dir.display()),
                ));
            }
        };
        if is_reparse_or_symlink(&dir_meta) {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("refusing to vault symlink or reparse-point directory 'skills/{dir_name}'"),
            ));
        }
        if !dir_meta.file_type().is_dir() {
            warnings.push(format!(
                "vault skill path 'skills/{dir_name}' is not a directory; skipping"
            ));
            continue;
        }
        let skill_md_path = source_dir.join("SKILL.md");
        if !skill_md_path.is_file() {
            warnings.push(format!(
                "vault skill directory 'skills/{dir_name}' is missing SKILL.md; skipping"
            ));
            continue;
        }

        let mut rel_files = Vec::new();
        collect_regular_files_no_symlinks(&source_dir, &source_dir, &mut rel_files)?;
        rel_files.sort();

        let mut files = Vec::with_capacity(rel_files.len());
        let mut snapshot_entries = Vec::with_capacity(rel_files.len());
        let mut aggregate_buf = String::new();
        let mut skill_md_text = String::new();

        for rel_file in &rel_files {
            let abs_src = resolve_contained_path(&source_dir, rel_file)?;
            let src_meta = fs::symlink_metadata(&abs_src).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to stat '{}': {err}", abs_src.display()),
                )
            })?;
            if is_reparse_or_symlink(&src_meta) || !src_meta.file_type().is_file() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "refusing to vault symlink, reparse point, or non-regular file '{}'",
                        abs_src.display()
                    ),
                ));
            }
            let unix_mode = capture_unix_mode(&src_meta);
            let bytes = fs::read(&abs_src).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to read '{}': {err}", abs_src.display()),
                )
            })?;
            let sha = sha256_hex(&bytes);
            if rel_file == "SKILL.md" {
                skill_md_text = String::from_utf8_lossy(&bytes).into_owned();
            }

            let relative_path = format!("skills/{dir_name}/{rel_file}");
            let vault_rel_path = format!("vault/blobs/{sha}");
            let vault_path = resolve_contained_path(snapshot_dir, &vault_rel_path)?;

            aggregate_buf.push_str(rel_file);
            aggregate_buf.push('\t');
            aggregate_buf.push_str(&sha);
            aggregate_buf.push('\n');

            snapshot_entries.push(VaultSnapshotEntry {
                relative_path,
                vault_rel_path,
                sha256: sha.clone(),
                size_bytes: bytes.len() as u64,
                backed_up_at,
                unix_mode,
            });
            files.push(PreparedVaultFile {
                vault_path,
                bytes,
                sha256: sha,
            });
        }

        let (parsed_name, parsed_desc) = extract_frontmatter_summary(&skill_md_text);
        let name = parsed_name.unwrap_or_else(|| dir_name.clone());
        let aggregate_sha = sha256_hex(aggregate_buf.as_bytes());
        let skill_entry = VaultedSkillEntry {
            dir_name: dir_name.clone(),
            name,
            description: parsed_desc,
            source_rel_path: format!("skills/{dir_name}"),
            vault_rel_path: "vault/blobs".to_string(),
            file_count: snapshot_entries.len() as u64,
            sha256: aggregate_sha,
        };

        plans.push(PreparedVaultSkill {
            source_dir,
            files,
            skill_entry,
            snapshot_entries,
        });
    }

    Ok((plans, warnings))
}

/// Checks whether a plugin-skill vault target corresponds to any `PinTier::Pinned` skill,
/// matching either directory name or parsed YAML frontmatter `name`.
fn is_plugin_skill_pinned(
    target: &PluginSkillVaultTarget,
    pinned_items: &[CatalogItem],
    frontmatter_name: Option<&str>,
) -> bool {
    let target_key = plugin_name_key(&target.plugin_name);
    let matches_plugin_source = |source: &str| {
        extract_source_plugin(source).is_some_and(|p| plugin_name_key(p) == target_key)
    };
    let matches_plugin_item_id = |id: &str, name: &str| {
        id.strip_prefix("skill:")
            .and_then(|rest| rest.split_once(':'))
            .is_some_and(|(p, rest_name)| {
                plugin_name_key(p) == target_key
                    && (rest_name == name || frontmatter_name.is_some_and(|fm| rest_name == fm))
            })
    };
    match target.skill_dir.as_deref() {
        None => pinned_items.iter().any(|item| {
            item.tier == PinTier::Pinned
                && item.kind == CatalogItemKind::Skill
                && (matches_plugin_source(&item.source)
                    || frontmatter_name.is_some_and(|n| {
                        matches_plugin_item_id(&item.id, n)
                            || (item.name == n && matches_plugin_source(&item.source))
                    }))
        }),
        Some(skill_dir) => pinned_items.iter().any(|item| {
            item.tier == PinTier::Pinned
                && item.kind == CatalogItemKind::Skill
                && (matches_plugin_item_id(&item.id, skill_dir)
                    || (matches_plugin_source(&item.source)
                        && (item.name == skill_dir
                            || frontmatter_name.is_some_and(|n| item.name == n))))
        }),
    }
}

fn read_skill_frontmatter_name(skill_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(skill_dir.join("SKILL.md")).ok()?;
    extract_frontmatter_summary(&text).0
}

/// Read-only preview check for `dry_run_sync`: validates every `PluginSkillVaultTarget`,
/// skips `"agy-lazy"`, already-disabled plugins, symlinks/junctions (including parents),
/// and pinned skills, and returns sorted `"<plugin>/<skill_dir>"` (or `"<plugin>/*"`) labels
/// plus warnings.
pub(crate) fn preview_plugin_skill_targets(
    config_root: &Path,
    targets: &[PluginSkillVaultTarget],
    disabled_plugins: &[String],
    pinned_items: &[CatalogItem],
) -> Result<(Vec<String>, Vec<String>), AgyLazyError> {
    let disabled: BTreeSet<String> = disabled_plugins
        .iter()
        .map(|s| plugin_name_key(s))
        .collect();
    let mut seen = BTreeSet::new();
    let mut preview = Vec::new();
    let mut warnings = Vec::new();

    for target in targets {
        validate_plain_dir_name(&target.plugin_name)?;
        if let Some(ref sd) = target.skill_dir {
            validate_plain_dir_name(sd)?;
        }
        if !seen.insert(target) {
            continue;
        }
        if target.plugin_name.eq_ignore_ascii_case("agy-lazy") {
            warnings.push("refusing to vault skills from self-plugin 'agy-lazy'".to_string());
            continue;
        }
        if disabled.contains(&plugin_name_key(&target.plugin_name)) {
            continue;
        }
        let plugin_dir =
            resolve_contained_path(config_root, &format!("plugins/{}", target.plugin_name))?;
        let Ok(plugin_meta) = fs::symlink_metadata(&plugin_dir) else {
            continue;
        };
        if is_reparse_or_symlink(&plugin_meta) || !plugin_meta.file_type().is_dir() {
            warnings.push(format!(
                "skipped junction/symlink plugin '{}' skills to protect external repo",
                target.plugin_name
            ));
            continue;
        }
        let skills_root = resolve_contained_path(
            config_root,
            &format!("plugins/{}/skills", target.plugin_name),
        )?;
        let Ok(skills_meta) = fs::symlink_metadata(&skills_root) else {
            continue;
        };
        if is_reparse_or_symlink(&skills_meta) || !skills_meta.file_type().is_dir() {
            warnings.push(format!(
                "skipped junction/symlink 'plugins/{}/skills' to protect external repo",
                target.plugin_name
            ));
            continue;
        }
        let rel = match target.skill_dir.as_deref() {
            Some(sd) => format!("plugins/{}/skills/{sd}", target.plugin_name),
            None => format!("plugins/{}/skills", target.plugin_name),
        };
        let source_dir = resolve_contained_path(config_root, &rel)?;
        let meta = match fs::symlink_metadata(&source_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to inspect '{}': {err}", source_dir.display()),
                ));
            }
        };
        if is_reparse_or_symlink(&meta) || !meta.file_type().is_dir() {
            continue;
        }
        let skill_md_path = source_dir.join("SKILL.md");
        if fs::symlink_metadata(&skill_md_path).map_or(true, |m| {
            is_reparse_or_symlink(&m) || !m.file_type().is_file()
        }) {
            continue;
        }
        let fm_name = read_skill_frontmatter_name(&source_dir);
        if is_plugin_skill_pinned(target, pinned_items, fm_name.as_deref()) {
            continue;
        }
        let label = match target.skill_dir.as_deref() {
            Some(sd) => format!("{}/{sd}", target.plugin_name),
            None => format!("{}/*", target.plugin_name),
        };
        preview.push(label);
    }

    preview.sort();
    Ok((preview, warnings))
}

/// Phase 1 of surgical sub-plugin skill vaulting (read-only): validates plugin/skill names,
/// skips `"agy-lazy"`, already-disabled plugins, pinned skills, and symlink/reparse paths,
/// reads all regular files under each target, and computes per-file & aggregate SHA-256.
pub(crate) fn prepare_plugin_skill_vault_plans(
    config_root: &Path,
    snapshot_dir: &Path,
    targets: &[PluginSkillVaultTarget],
    disabled_plugins: &[String],
    pinned_items: &[CatalogItem],
    backed_up_at: DateTime<Utc>,
) -> Result<(Vec<PreparedVaultSkill>, Vec<String>), AgyLazyError> {
    let disabled: BTreeSet<String> = disabled_plugins
        .iter()
        .map(|s| plugin_name_key(s))
        .collect();
    let mut seen = BTreeSet::new();
    let mut plans = Vec::new();
    let mut warnings = Vec::new();

    for target in targets {
        validate_plain_dir_name(&target.plugin_name)?;
        if let Some(ref sd) = target.skill_dir {
            validate_plain_dir_name(sd)?;
        }
        if !seen.insert(target) {
            continue;
        }
        if target.plugin_name.eq_ignore_ascii_case("agy-lazy") {
            warnings.push("refusing to vault skills from self-plugin 'agy-lazy'".to_string());
            continue;
        }
        if disabled.contains(&plugin_name_key(&target.plugin_name)) {
            continue;
        }

        // Refuse symlink/reparse at plugin or skills root.
        let plugin_dir =
            resolve_contained_path(config_root, &format!("plugins/{}", target.plugin_name))?;
        let Ok(plugin_meta) = fs::symlink_metadata(&plugin_dir) else {
            continue;
        };
        if is_reparse_or_symlink(&plugin_meta) || !plugin_meta.file_type().is_dir() {
            warnings.push(format!(
                "plugin directory 'plugins/{}' is not a regular directory; skipping skill vault",
                target.plugin_name
            ));
            continue;
        }
        let skills_root = resolve_contained_path(
            config_root,
            &format!("plugins/{}/skills", target.plugin_name),
        )?;
        let Ok(skills_meta) = fs::symlink_metadata(&skills_root) else {
            continue;
        };
        if is_reparse_or_symlink(&skills_meta) || !skills_meta.file_type().is_dir() {
            warnings.push(format!(
                "plugin skills directory 'plugins/{}/skills' is not a regular directory; skipping",
                target.plugin_name
            ));
            continue;
        }

        let (source_rel_path, dir_name, fallback_name) = match target.skill_dir.as_deref() {
            Some(sd) => (
                format!("plugins/{}/skills/{sd}", target.plugin_name),
                format!("plugin__{}__{sd}", target.plugin_name),
                sd.to_string(),
            ),
            None => (
                format!("plugins/{}/skills", target.plugin_name),
                format!("plugin__{}", target.plugin_name),
                target.plugin_name.clone(),
            ),
        };
        let source_dir = resolve_contained_path(config_root, &source_rel_path)?;
        let dir_meta = match fs::symlink_metadata(&source_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to stat '{}': {err}", source_dir.display()),
                ));
            }
        };
        if is_reparse_or_symlink(&dir_meta) || !dir_meta.file_type().is_dir() {
            warnings.push(format!(
                "plugin skill path '{source_rel_path}' is not a regular directory; skipping"
            ));
            continue;
        }
        let skill_md_path = source_dir.join("SKILL.md");
        if fs::symlink_metadata(&skill_md_path).map_or(true, |m| {
            is_reparse_or_symlink(&m) || !m.file_type().is_file()
        }) {
            warnings.push(format!(
                "plugin skill directory '{source_rel_path}' is missing regular SKILL.md; skipping"
            ));
            continue;
        }
        let fm_name = read_skill_frontmatter_name(&source_dir);
        if is_plugin_skill_pinned(target, pinned_items, fm_name.as_deref()) {
            continue;
        }

        let mut rel_files = Vec::new();
        collect_regular_files_no_symlinks(&source_dir, &source_dir, &mut rel_files)?;
        rel_files.sort();

        let vault_base_rel = "vault/blobs".to_string();
        let mut files = Vec::with_capacity(rel_files.len());
        let mut snapshot_entries = Vec::with_capacity(rel_files.len());
        let mut aggregate_buf = String::new();
        let mut skill_md_text = String::new();

        for rel_file in &rel_files {
            let abs_src = resolve_contained_path(&source_dir, rel_file)?;
            let src_meta = fs::symlink_metadata(&abs_src).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to stat '{}': {err}", abs_src.display()),
                )
            })?;
            if is_reparse_or_symlink(&src_meta) || !src_meta.file_type().is_file() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "refusing to vault symlink, reparse point, or non-regular file '{}'",
                        abs_src.display()
                    ),
                ));
            }
            let unix_mode = capture_unix_mode(&src_meta);
            let bytes = fs::read(&abs_src).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to read '{}': {err}", abs_src.display()),
                )
            })?;
            let sha = sha256_hex(&bytes);
            if rel_file == "SKILL.md" {
                skill_md_text = String::from_utf8_lossy(&bytes).into_owned();
            }

            let relative_path = format!("{source_rel_path}/{rel_file}");
            let vault_rel_path = format!("vault/blobs/{sha}");
            let vault_path = resolve_contained_path(snapshot_dir, &vault_rel_path)?;

            aggregate_buf.push_str(rel_file);
            aggregate_buf.push('\t');
            aggregate_buf.push_str(&sha);
            aggregate_buf.push('\n');

            snapshot_entries.push(VaultSnapshotEntry {
                relative_path,
                vault_rel_path,
                sha256: sha.clone(),
                size_bytes: bytes.len() as u64,
                backed_up_at,
                unix_mode,
            });
            files.push(PreparedVaultFile {
                vault_path,
                bytes,
                sha256: sha,
            });
        }

        let (parsed_name, parsed_desc) = extract_frontmatter_summary(&skill_md_text);
        let name = parsed_name.unwrap_or(fallback_name);
        let aggregate_sha = sha256_hex(aggregate_buf.as_bytes());
        let skill_entry = VaultedSkillEntry {
            dir_name: dir_name.clone(),
            name,
            description: parsed_desc,
            source_rel_path,
            vault_rel_path: vault_base_rel,
            file_count: snapshot_entries.len() as u64,
            sha256: aggregate_sha,
        };

        plans.push(PreparedVaultSkill {
            source_dir,
            files,
            skill_entry,
            snapshot_entries,
        });
    }

    Ok((plans, warnings))
}

/// Phase 2 of vaulting: atomically copies every prepared file into `<snapshot_dir>/vault/`
/// and verifies the vaulted copy's SHA-256 matches the original before returning.
pub(crate) fn write_and_verify_vault(plans: &[PreparedVaultSkill]) -> Result<(), AgyLazyError> {
    for plan in plans {
        for file in &plan.files {
            atomic_write_bytes(&file.vault_path, &file.bytes)?;
            let written = fs::read(&file.vault_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to verify vaulted file '{}': {err}",
                        file.vault_path.display()
                    ),
                )
            })?;
            let actual_sha = sha256_hex(&written);
            if actual_sha != file.sha256 {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterChecksumMismatch,
                    format!(
                        "vault copy SHA-256 mismatch for '{}': expected {}, got {actual_sha}",
                        file.vault_path.display(),
                        file.sha256
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Phase 3 of vaulting: removes original skill directories ONLY after all vaulted copies
/// and manifests have been verified and committed. Re-checks symlink/reparse status on
/// ancestors and leaf immediately before removing (TOCTOU guard), and performs best-effort
/// rollback of previously removed directories if a later removal fails.
pub(crate) fn remove_vaulted_originals(
    config_root: &Path,
    plans: &[PreparedVaultSkill],
) -> Result<(), VaultRemovalError> {
    let mut removed: Vec<&PreparedVaultSkill> = Vec::new();
    for plan in plans {
        let src_rel = &plan.skill_entry.source_rel_path;
        if let Err(mut err) = verify_no_symlink_ancestors(config_root, src_rel) {
            let rb_errors = rollback_removed_originals(config_root, &removed);
            err.message = format_rollback_failure(err.message, &rb_errors);
            return Err(VaultRemovalError {
                error: err,
                rollback_had_errors: !rb_errors.is_empty(),
            });
        }
        let meta = match fs::symlink_metadata(&plan.source_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                let rb_errors = rollback_removed_originals(config_root, &removed);
                let msg = format_rollback_failure(
                    format!("failed to re-stat vaulted skill directory '{src_rel}': {err}"),
                    &rb_errors,
                );
                return Err(VaultRemovalError {
                    error: AgyLazyError::new(ErrorCode::AdapterIoError, msg),
                    rollback_had_errors: !rb_errors.is_empty(),
                });
            }
        };
        if is_reparse_or_symlink(&meta) || !meta.file_type().is_dir() {
            let rb_errors = rollback_removed_originals(config_root, &removed);
            let msg = format_rollback_failure(
                format!(
                    "refusing to remove '{src_rel}': path changed to symlink, reparse point, or non-directory"
                ),
                &rb_errors,
            );
            return Err(VaultRemovalError {
                error: AgyLazyError::new(ErrorCode::AdapterSnapshotInvalid, msg),
                rollback_had_errors: !rb_errors.is_empty(),
            });
        }
        if let Err(err) = fs::remove_dir_all(&plan.source_dir) {
            // `remove_dir_all` may have partially deleted `plan.source_dir`, so include `plan`
            // in the rollback set to restore its already-verified vaulted copies as well.
            removed.push(plan);
            let rb_errors = rollback_removed_originals(config_root, &removed);
            let msg = format_rollback_failure(
                format!("failed to remove vaulted skill directory '{src_rel}': {err}"),
                &rb_errors,
            );
            return Err(VaultRemovalError {
                error: AgyLazyError::new(ErrorCode::AdapterIoError, msg),
                rollback_had_errors: !rb_errors.is_empty(),
            });
        }
        removed.push(plan);
    }
    Ok(())
}

pub(crate) fn restore_vault_plans_best_effort(
    config_root: &Path,
    plans: &[PreparedVaultSkill],
) -> Vec<String> {
    let refs: Vec<&PreparedVaultSkill> = plans.iter().collect();
    rollback_removed_originals(config_root, &refs)
}

fn rollback_removed_originals(config_root: &Path, removed: &[&PreparedVaultSkill]) -> Vec<String> {
    let mut errors = Vec::new();
    for plan in removed {
        for (entry, file) in plan.snapshot_entries.iter().zip(plan.files.iter()) {
            if let Err(err) = verify_no_symlink_ancestors(config_root, &entry.relative_path) {
                tracing::error!(
                    path = %entry.relative_path,
                    error = %err,
                    "refusing to roll back vaulted skill file under symlink ancestor"
                );
                errors.push(format!("{}: {err}", entry.relative_path));
                continue;
            }
            match resolve_contained_path(config_root, &entry.relative_path) {
                Ok(target_path) => {
                    if let Err(err) =
                        atomic_write_bytes_with_mode(&target_path, &file.bytes, entry.unix_mode)
                    {
                        tracing::error!(
                            path = %entry.relative_path,
                            error = %err,
                            "failed to roll back vaulted skill file"
                        );
                        errors.push(format!("{}: {err}", entry.relative_path));
                    }
                }
                Err(err) => {
                    tracing::error!(
                        path = %entry.relative_path,
                        error = %err,
                        "failed to resolve rollback path for vaulted skill file"
                    );
                    errors.push(format!("{}: {err}", entry.relative_path));
                }
            }
        }
    }
    errors
}

fn format_rollback_failure(base_msg: String, rollback_errors: &[String]) -> String {
    if rollback_errors.is_empty() {
        base_msg
    } else {
        format!(
            "{base_msg}; rollback encountered {} error(s): {}",
            rollback_errors.len(),
            rollback_errors.join("; ")
        )
    }
}

pub(crate) type VerifiedVaultRestoreEntry = (String, PathBuf, Vec<u8>, String, Option<u32>);

/// Phase 1 of restore (fail-closed): verifies EVERY vaulted file exists in `snapshot_dir`,
/// is not a symlink (nor under a symlink ancestor), and matches its recorded SHA-256 digest
/// before touching disk.
pub(crate) fn verify_vault_for_restore(
    config_root: &Path,
    snapshot_dir: &Path,
    vault_entries: &[VaultSnapshotEntry],
    verify_checksums: bool,
) -> Result<Vec<VerifiedVaultRestoreEntry>, AgyLazyError> {
    let mut plan = Vec::with_capacity(vault_entries.len());
    for entry in vault_entries {
        verify_no_symlink_ancestors(config_root, &entry.relative_path)?;
        verify_no_symlink_ancestors(snapshot_dir, &entry.vault_rel_path)?;
        let target_path = resolve_contained_path(config_root, &entry.relative_path)?;
        let vault_path = resolve_contained_path(snapshot_dir, &entry.vault_rel_path)?;

        let meta = fs::symlink_metadata(&vault_path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "missing or unreadable vaulted file '{}': {err}",
                    vault_path.display()
                ),
            )
        })?;
        if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "vaulted path '{}' must be a regular non-symlink file",
                    vault_path.display()
                ),
            ));
        }

        let bytes = fs::read(&vault_path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "failed to read vaulted file '{}': {err}",
                    vault_path.display()
                ),
            )
        })?;

        if verify_checksums {
            let actual_sha = sha256_hex(&bytes);
            if actual_sha != entry.sha256 {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterChecksumMismatch,
                    format!(
                        "SHA-256 mismatch for vaulted '{}' ('{}'): expected {}, got {actual_sha}",
                        entry.relative_path, entry.vault_rel_path, entry.sha256
                    ),
                ));
            }
        }

        plan.push((
            entry.relative_path.clone(),
            target_path,
            bytes,
            entry.sha256.clone(),
            entry.unix_mode,
        ));
    }
    Ok(plan)
}

/// Phase 2 of restore: restores all verified vaulted files and checks restored SHA-256.
/// Re-verifies symlink ancestors immediately before each mutation (TOCTOU guard).
/// Never deletes `vault/` unconditionally; caller runs refcounted blob GC after active
/// manifests are removed.
pub(crate) fn apply_vault_restore(
    config_root: &Path,
    restore_plan: &[VerifiedVaultRestoreEntry],
    verify_checksums: bool,
) -> Result<(), AgyLazyError> {
    if restore_plan.is_empty() {
        return Ok(());
    }
    for (rel_path, target_path, bytes, expected_sha, unix_mode) in restore_plan {
        verify_no_symlink_ancestors(config_root, rel_path)?;
        atomic_write_bytes_with_mode(target_path, bytes, *unix_mode)?;
        if verify_checksums {
            let restored = fs::read(target_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to verify restored vaulted file '{}': {err}",
                        target_path.display()
                    ),
                )
            })?;
            let actual_sha = sha256_hex(&restored);
            if actual_sha != *expected_sha {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterChecksumMismatch,
                    format!(
                        "restored file SHA-256 mismatch for '{}': expected {expected_sha}, got {actual_sha}",
                        target_path.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Refcounted blob GC: scans `history/*.snapshot.json` (and active `snapshot.json` if present)
/// for referenced `vault_entries[].sha256` digests and deletes only unreferenced files inside
/// `vault/blobs/`. Returns the number of deleted blob files.
pub(crate) fn gc_unreferenced_blobs(snapshot_dir: &Path) -> Result<usize, AgyLazyError> {
    if !snapshot_dir.join("vault").join("blobs").exists() {
        return Ok(0);
    }

    let mut referenced_shas: HashSet<String> = HashSet::new();
    let collect_manifest_refs =
        |manifest_path: &Path, refs: &mut HashSet<String>| -> Result<(), AgyLazyError> {
            let bytes = fs::read(manifest_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "failed to read snapshot manifest '{}' during blob GC: {err}",
                        manifest_path.display()
                    ),
                )
            })?;
            let manifest: SnapshotManifest = serde_json::from_slice(&bytes).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "malformed snapshot manifest '{}' during blob GC: {err}",
                        manifest_path.display()
                    ),
                )
            })?;
            for entry in &manifest.vault_entries {
                refs.insert(entry.sha256.to_ascii_lowercase());
                if let Some(blob_name) = entry
                    .vault_rel_path
                    .replace('\\', "/")
                    .strip_prefix("vault/blobs/")
                {
                    if !blob_name.is_empty() && !blob_name.contains('/') {
                        refs.insert(blob_name.to_ascii_lowercase());
                    }
                }
            }
            Ok(())
        };

    let active_manifest = snapshot_dir.join("snapshot.json");
    if active_manifest.exists() {
        verify_no_symlink_ancestors(snapshot_dir, "snapshot.json")?;
        collect_manifest_refs(&active_manifest, &mut referenced_shas)?;
    }

    let history_dir = snapshot_dir.join(SNAPSHOT_HISTORY_DIR);
    if history_dir.is_dir() {
        verify_no_symlink_ancestors(snapshot_dir, SNAPSHOT_HISTORY_DIR)?;
        let entries = fs::read_dir(&history_dir).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to read snapshot history directory '{}': {err}",
                    history_dir.display()
                ),
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to iterate snapshot history: {err}"),
                )
            })?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".snapshot.json") {
                continue;
            }
            let rel = format!("{SNAPSHOT_HISTORY_DIR}/{name}");
            verify_no_symlink_ancestors(snapshot_dir, &rel)?;
            collect_manifest_refs(&entry.path(), &mut referenced_shas)?;
        }
    }

    sweep_unreferenced_blobs(snapshot_dir, &referenced_shas, false)
}

/// Counts or deletes files inside `<snapshot_dir>/vault/blobs/` whose lowercased filename
/// is not present in `referenced_shas`.
pub(crate) fn sweep_unreferenced_blobs(
    snapshot_dir: &Path,
    referenced_shas: &HashSet<String>,
    dry_run: bool,
) -> Result<usize, AgyLazyError> {
    let blobs_dir = snapshot_dir.join("vault").join("blobs");
    if !blobs_dir.exists() {
        return Ok(0);
    }
    verify_no_symlink_ancestors(snapshot_dir, "vault/blobs")?;
    let blobs_meta = fs::symlink_metadata(&blobs_dir).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to stat '{}': {err}", blobs_dir.display()),
        )
    })?;
    if is_reparse_or_symlink(&blobs_meta) || !blobs_meta.file_type().is_dir() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!(
                "refusing to GC non-directory or symlink '{}'",
                blobs_dir.display()
            ),
        ));
    }

    let mut count = 0usize;
    let blob_entries = fs::read_dir(&blobs_dir).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to read vault blobs directory '{}': {err}",
                blobs_dir.display()
            ),
        )
    })?;
    for entry_res in blob_entries {
        let entry = entry_res.map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to iterate vault blobs: {err}"),
            )
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to stat blob '{}': {err}", path.display()),
            )
        })?;
        if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !referenced_shas.contains(&name) {
            if !dry_run {
                fs::remove_file(&path).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to delete unreferenced blob '{}': {err}",
                            path.display()
                        ),
                    )
                })?;
            }
            count += 1;
        }
    }

    Ok(count)
}

fn collect_regular_files_no_symlinks(
    current: &Path,
    root: &Path,
    out: &mut Vec<String>,
) -> Result<(), AgyLazyError> {
    let entries = fs::read_dir(current).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to read directory '{}': {err}", current.display()),
        )
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to iterate '{}': {err}", current.display()),
            )
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to stat '{}': {err}", path.display()),
            )
        })?;
        if is_reparse_or_symlink(&meta) {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "refusing to vault symlink or reparse point inside skill directory: '{}'",
                    path.display()
                ),
            ));
        }
        if meta.file_type().is_dir() {
            collect_regular_files_no_symlinks(&path, root, out)?;
        } else if meta.file_type().is_file() {
            let rel = path.strip_prefix(root).map_err(|_| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("vault path escaped root directory: '{}'", path.display()),
                )
            })?;
            let normalized = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push(normalized);
        }
    }
    Ok(())
}

/// Minimal dependency-free YAML frontmatter extractor for `name` and `description`.
fn extract_frontmatter_summary(raw: &str) -> (Option<String>, String) {
    let normalized = raw.replace("\r\n", "\n");
    let Some(rest) = normalized.strip_prefix("---\n") else {
        return (None, String::new());
    };
    let mut name: Option<String> = None;
    let mut description = String::new();
    let lines: Vec<&str> = rest.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            break;
        }
        if line.starts_with([' ', '\t']) || trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "name" => {
                    let scalar = unquote_scalar(val);
                    if !scalar.is_empty() {
                        name = Some(scalar);
                    }
                }
                "description" => {
                    if matches!(val, ">" | ">-" | ">+" | "|" | "|-" | "|+") {
                        let mut parts = Vec::new();
                        idx += 1;
                        while idx < lines.len() {
                            let next = lines[idx];
                            if next.trim() == "---" || next.trim() == "..." {
                                break;
                            }
                            if next.starts_with([' ', '\t']) || next.trim().is_empty() {
                                let t = next.trim();
                                if !t.is_empty() {
                                    parts.push(t);
                                }
                                idx += 1;
                            } else {
                                break;
                            }
                        }
                        description = parts.join(" ");
                        continue;
                    } else {
                        description = unquote_scalar(val);
                    }
                }
                _ => {}
            }
        }
        idx += 1;
    }
    (name, description)
}

fn unquote_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.replace("\\\"", "\"").replace("\\\\", "\\");
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return inner.replace("''", "'");
    }
    // Strip unquoted YAML inline comments (` # ...`).
    if let Some(idx) = trimmed.find(" #") {
        return trimmed[..idx].trim_end().to_string();
    }
    trimmed.to_string()
}

/// Read-only preview check for `dry_run_sync`: validates all requested link directory names,
/// inspects each link (including dangling junctions/symlinks), validates its `VaultLinkEntry`,
/// and returns sorted preview entries plus warnings for missing or non-link paths.
pub(crate) fn preview_vault_link_dirs(
    config_root: &Path,
    dir_names: &[String],
) -> Result<(Vec<VaultLinkEntry>, Vec<String>), AgyLazyError> {
    let (plans, warnings) = prepare_vault_link_plans(config_root, dir_names, None)?;
    let entries = plans.into_iter().map(|p| p.entry).collect();
    Ok((entries, warnings))
}

/// Phase 1 of link vaulting (read-only): validates all link names, reads targets via
/// `fs::read_link` (allowing dangling targets), strips Windows verbatim prefixes, and
/// validates every `VaultLinkEntry`.
pub(crate) fn prepare_vault_link_plans(
    config_root: &Path,
    dir_names: &[String],
    backed_up_at: Option<DateTime<Utc>>,
) -> Result<(Vec<PreparedVaultLink>, Vec<String>), AgyLazyError> {
    let mut unique = BTreeSet::new();
    for name in dir_names {
        validate_plain_dir_name(name)?;
        unique.insert(name.clone());
    }

    let mut plans = Vec::new();
    let mut warnings = Vec::new();
    if !unique.is_empty() {
        verify_no_symlink_ancestors(config_root, "skills")?;
    }
    for dir_name in unique {
        let rel_path = format!("skills/{dir_name}");
        let link_path = resolve_contained_path(config_root, &rel_path)?;
        let meta = match fs::symlink_metadata(&link_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                warnings.push(format!(
                    "vault link path '{rel_path}' does not exist; skipping"
                ));
                continue;
            }
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to inspect '{}': {err}", link_path.display()),
                ));
            }
        };
        if !is_reparse_or_symlink(&meta) {
            warnings.push(format!(
                "vault link path '{rel_path}' is not a symlink or junction; skipping"
            ));
            continue;
        }

        let target_path = read_normalized_link_target(&link_path)?;
        reject_normalized_device_prefix(&target_path, "vault_links.target_path")?;
        let link_type = detect_link_kind(&link_path, &meta);
        let target_is_dir = fs::metadata(&link_path).map(|m| m.is_dir()).ok();
        let entry = VaultLinkEntry {
            link_type,
            relative_path: rel_path,
            target_path,
            target_is_dir,
            backed_up_at,
        };
        entry.validate()?;
        #[cfg(windows)]
        if entry.link_type == VaultLinkKind::Junction {
            validate_cmd_safe_path(&link_path, "vault_links.link_path")?;
        }

        plans.push(PreparedVaultLink { link_path, entry });
    }

    Ok((plans, warnings))
}

/// Phase 3 of link vaulting: unlinks recorded junctions/symlinks ONLY after `snapshot.json`
/// and `inventory.json` are committed. Re-verifies `is_reparse_or_symlink` immediately before
/// unlinking (TOCTOU guard), NEVER calls `remove_dir_all`, and rolls back already-unlinked
/// links on failure.
pub(crate) fn unlink_vaulted_links(
    config_root: &Path,
    plans: &[PreparedVaultLink],
) -> Result<(), VaultRemovalError> {
    let mut unlinked: Vec<&PreparedVaultLink> = Vec::new();
    for plan in plans {
        if let Some(parent_rel) = parent_relative_path(&plan.entry.relative_path) {
            if let Err(mut err) = verify_no_symlink_ancestors(config_root, &parent_rel) {
                let rb_errors = restore_unlinked_links_refs(config_root, &unlinked);
                err.message = format_rollback_failure(err.message, &rb_errors);
                return Err(VaultRemovalError {
                    error: err,
                    rollback_had_errors: !rb_errors.is_empty(),
                });
            }
        }
        let meta = match fs::symlink_metadata(&plan.link_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                let rb_errors = restore_unlinked_links_refs(config_root, &unlinked);
                let msg = format_rollback_failure(
                    format!(
                        "failed to re-stat link '{}' before unlinking: {err}",
                        plan.entry.relative_path
                    ),
                    &rb_errors,
                );
                return Err(VaultRemovalError {
                    error: AgyLazyError::new(ErrorCode::AdapterIoError, msg),
                    rollback_had_errors: !rb_errors.is_empty(),
                });
            }
        };
        if !is_reparse_or_symlink(&meta) {
            let rb_errors = restore_unlinked_links_refs(config_root, &unlinked);
            let msg = format_rollback_failure(
                format!(
                    "refusing to unlink '{}': path is no longer a symlink or reparse point",
                    plan.entry.relative_path
                ),
                &rb_errors,
            );
            return Err(VaultRemovalError {
                error: AgyLazyError::new(ErrorCode::AdapterSnapshotInvalid, msg),
                rollback_had_errors: !rb_errors.is_empty(),
            });
        }

        #[cfg(windows)]
        let unlink_res = if is_windows_dir_link(&meta) {
            fs::remove_dir(&plan.link_path)
        } else {
            fs::remove_file(&plan.link_path)
        };
        #[cfg(not(windows))]
        let unlink_res = fs::remove_file(&plan.link_path);

        if let Err(err) = unlink_res {
            let rb_errors = restore_unlinked_links_refs(config_root, &unlinked);
            let msg = format_rollback_failure(
                format!("failed to unlink '{}': {err}", plan.entry.relative_path),
                &rb_errors,
            );
            return Err(VaultRemovalError {
                error: AgyLazyError::new(ErrorCode::AdapterIoError, msg),
                rollback_had_errors: !rb_errors.is_empty(),
            });
        }
        unlinked.push(plan);
    }
    Ok(())
}

pub(crate) fn restore_unlinked_links_best_effort(
    config_root: &Path,
    plans: &[PreparedVaultLink],
) -> Vec<String> {
    let refs: Vec<&PreparedVaultLink> = plans.iter().collect();
    restore_unlinked_links_refs(config_root, &refs)
}

fn restore_unlinked_links_refs(config_root: &Path, unlinked: &[&PreparedVaultLink]) -> Vec<String> {
    let mut errors = Vec::new();
    for plan in unlinked {
        let parent_rel = parent_relative_path(&plan.entry.relative_path);
        if let Some(ref rel) = parent_rel {
            if let Err(err) = verify_no_symlink_ancestors(config_root, rel) {
                tracing::error!(
                    path = %plan.entry.relative_path,
                    error = %err,
                    "refusing to roll back unlinked vault link under symlink ancestor"
                );
                errors.push(format!("{}: {err}", plan.entry.relative_path));
                continue;
            }
        }
        if fs::symlink_metadata(&plan.link_path).is_ok() {
            continue;
        }
        if let Some(parent) = plan.link_path.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                errors.push(format!("{}: {err}", plan.entry.relative_path));
                continue;
            }
        }
        if let Some(ref rel) = parent_rel {
            if let Err(err) = verify_no_symlink_ancestors(config_root, rel) {
                tracing::error!(
                    path = %plan.entry.relative_path,
                    error = %err,
                    "refusing to create restored vault link under symlink ancestor"
                );
                errors.push(format!("{}: {err}", plan.entry.relative_path));
                continue;
            }
        }
        if let Err(err) = create_restored_link(&plan.link_path, &plan.entry) {
            tracing::error!(
                path = %plan.entry.relative_path,
                error = %err,
                "failed to roll back unlinked vault link"
            );
            errors.push(format!("{}: {}", plan.entry.relative_path, err.message));
        }
    }
    errors
}

/// Phase 1 of link restore (fail-closed): validates every `VaultLinkEntry`, checks target
/// slot safety (skips if identical link already exists; rejects regular directories or
/// conflicting links), and validates `cmd.exe` path safety on Windows before mutating disk.
pub(crate) fn verify_vault_links_for_restore(
    config_root: &Path,
    vault_links: &[VaultLinkEntry],
) -> Result<Vec<PreparedVaultLinkRestore>, AgyLazyError> {
    let mut plans = Vec::with_capacity(vault_links.len());
    for entry in vault_links {
        entry.validate()?;
        reject_normalized_device_prefix(&entry.relative_path, "vault_links.relative_path")?;
        reject_normalized_device_prefix(&entry.target_path, "vault_links.target_path")?;
        if let Some(parent_rel) = parent_relative_path(&entry.relative_path) {
            verify_no_symlink_ancestors(config_root, &parent_rel)?;
        }
        let link_path = resolve_contained_path(config_root, &entry.relative_path)?;

        let skip_existing = match fs::symlink_metadata(&link_path) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    let existing_target = read_normalized_link_target(&link_path)?;
                    if link_targets_match(&existing_target, &entry.target_path) {
                        true
                    } else {
                        return Err(AgyLazyError::new(
                            ErrorCode::AdapterSnapshotInvalid,
                            format!(
                                "cannot restore link '{}': existing link points to '{existing_target}', expected '{}'",
                                entry.relative_path, entry.target_path
                            ),
                        ));
                    }
                } else {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "cannot restore link '{}': non-link path already exists",
                            entry.relative_path
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => false,
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to inspect restore slot for '{}': {err}",
                        entry.relative_path
                    ),
                ));
            }
        };

        #[cfg(windows)]
        if !skip_existing && entry.link_type == VaultLinkKind::Junction {
            validate_cmd_safe_path(&link_path, "vault_links.link_path")?;
            validate_cmd_safe_path(Path::new(&entry.target_path), "vault_links.target_path")?;
        }

        plans.push(PreparedVaultLinkRestore {
            link_path,
            entry: entry.clone(),
            skip_existing,
        });
    }
    Ok(plans)
}

/// Phase 2 of link restore: recreates each verified junction/symlink (skipping identical
/// existing links) and verifies the restored link target matches the manifest.
pub(crate) fn apply_vault_links_restore(
    config_root: &Path,
    plans: &[PreparedVaultLinkRestore],
) -> Result<(), AgyLazyError> {
    for plan in plans {
        if plan.skip_existing {
            continue;
        }
        plan.entry.validate()?;
        if let Some(parent_rel) = parent_relative_path(&plan.entry.relative_path) {
            verify_no_symlink_ancestors(config_root, &parent_rel)?;
        }
        if let Some(parent) = plan.link_path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to create parent directory '{}' for link restore: {err}",
                        parent.display()
                    ),
                )
            })?;
        }

        create_restored_link(&plan.link_path, &plan.entry)?;

        let meta = fs::symlink_metadata(&plan.link_path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to verify restored link '{}': {err}",
                    plan.entry.relative_path
                ),
            )
        })?;
        if !is_reparse_or_symlink(&meta) {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "restored path '{}' is not a symlink or reparse point",
                    plan.entry.relative_path
                ),
            ));
        }
        let actual_target = read_normalized_link_target(&plan.link_path)?;
        if !link_targets_match(&actual_target, &plan.entry.target_path) {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "restored link '{}' target mismatch: expected '{}', got '{actual_target}'",
                    plan.entry.relative_path, plan.entry.target_path
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn create_restored_link(link_path: &Path, entry: &VaultLinkEntry) -> Result<(), AgyLazyError> {
    match entry.link_type {
        VaultLinkKind::Junction => {
            entry.validate()?;
            reject_normalized_device_prefix(&entry.relative_path, "vault_links.relative_path")?;
            reject_normalized_device_prefix(&entry.target_path, "vault_links.target_path")?;
            validate_cmd_safe_path(link_path, "vault_links.link_path")?;
            validate_cmd_safe_path(Path::new(&entry.target_path), "vault_links.target_path")?;
            // Normalize `/` to `\` because `cmd.exe`'s `mklink /J` treats `/` as a switch delimiter.
            let win_link = link_path.to_string_lossy().replace('/', "\\");
            let win_target = entry.target_path.replace('/', "\\");
            reject_normalized_device_prefix(&win_target, "vault_links.target_path")?;
            validate_cmd_safe_path(Path::new(&win_target), "vault_links.target_path")?;
            let output = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&win_link)
                .arg(&win_target)
                .output()
                .map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to invoke mklink /J for '{}': {err}",
                            entry.relative_path
                        ),
                    )
                })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "mklink /J failed for '{}' -> '{}': {} {}",
                        entry.relative_path,
                        entry.target_path,
                        stderr.trim(),
                        stdout.trim()
                    ),
                ));
            }
            Ok(())
        }
        VaultLinkKind::Symlink => {
            let target = Path::new(&entry.target_path);
            let probe_target = resolve_link_probe_path(link_path, target);
            let is_dir = match fs::metadata(&probe_target) {
                Ok(meta) => meta.is_dir(),
                Err(_) => entry.target_is_dir.unwrap_or(true),
            };
            let res = if is_dir {
                std::os::windows::fs::symlink_dir(target, link_path)
            } else {
                std::os::windows::fs::symlink_file(target, link_path)
            };
            res.map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to restore Windows symlink '{}' -> '{}': {err}",
                        entry.relative_path, entry.target_path
                    ),
                )
            })
        }
    }
}

#[cfg(unix)]
fn create_restored_link(link_path: &Path, entry: &VaultLinkEntry) -> Result<(), AgyLazyError> {
    std::os::unix::fs::symlink(&entry.target_path, link_path).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to restore Unix symlink '{}' -> '{}': {err}",
                entry.relative_path, entry.target_path
            ),
        )
    })
}

/// Read-only duplicate detection: emits warnings when a direct skill directory or link in
/// `skills/` duplicates an active plugin skill by target path (under `plugins/<p>/skills/...`)
/// or by skill name (directory name or `SKILL.md` frontmatter `name`).
pub(crate) fn detect_duplicate_direct_skill_warnings(
    config_root: &Path,
    plan: &ProjectionPlan,
    disabled_plugins: &[String],
) -> Vec<String> {
    let disabled_set: BTreeSet<String> = disabled_plugins
        .iter()
        .map(|s| plugin_name_key(s))
        .collect();

    // Active plugin skill lookup by lowercased skill name -> (plugin_name, skill_name).
    let mut active_plugin_skills: BTreeMap<String, (String, String)> = BTreeMap::new();
    for skill in &plan.inventory.skills {
        if let Some(plugin) = extract_source_plugin(&skill.source) {
            if !disabled_set.contains(&plugin_name_key(plugin)) {
                active_plugin_skills
                    .entry(skill.name.trim().to_ascii_lowercase())
                    .or_insert_with(|| (plugin.to_string(), skill.name.clone()));
            }
        }
    }

    // Active plugin skill target directory lookup by normalized path -> (plugin_name, skill_dir).
    let mut active_plugin_skill_paths: BTreeMap<String, (String, String)> = BTreeMap::new();
    let plugins_dir = config_root.join("plugins");
    if let Ok(plugin_entries) = fs::read_dir(&plugins_dir) {
        for p_entry in plugin_entries.flatten() {
            let p_name = p_entry.file_name().to_string_lossy().into_owned();
            if disabled_set.contains(&plugin_name_key(&p_name)) {
                continue;
            }
            let p_skills_dir = p_entry.path().join("skills");
            if let Ok(s_entries) = fs::read_dir(&p_skills_dir) {
                for s_entry in s_entries.flatten() {
                    let s_path = s_entry.path();
                    let s_dir = s_entry.file_name().to_string_lossy().into_owned();
                    if let Some(raw) = s_path.to_str() {
                        active_plugin_skill_paths.insert(
                            normalize_target_for_compare(raw),
                            (p_name.clone(), s_dir.clone()),
                        );
                    }
                    if let Ok(canon) = fs::canonicalize(&s_path) {
                        if let Some(raw) = canon.to_str() {
                            active_plugin_skill_paths.insert(
                                normalize_target_for_compare(raw),
                                (p_name.clone(), s_dir.clone()),
                            );
                        }
                    }
                    if s_path.join("SKILL.md").is_file() {
                        if let Ok(text) = fs::read_to_string(s_path.join("SKILL.md")) {
                            let (fm_name, _) = extract_frontmatter_summary(&text);
                            let effective = fm_name.unwrap_or_else(|| s_dir.clone());
                            active_plugin_skills
                                .entry(effective.trim().to_ascii_lowercase())
                                .or_insert_with(|| (p_name.clone(), effective));
                        }
                    }
                }
            }
        }
    }

    let mut candidates: BTreeMap<String, bool> = BTreeMap::new(); // dir_name -> is_link_list
    if plan.protection.vault_direct_skills {
        for name in &plan.vault_skill_dirs {
            if validate_plain_dir_name(name).is_ok() {
                candidates.insert(name.clone(), false);
            }
        }
    }
    if plan.protection.vault_links {
        for name in &plan.vault_link_dirs {
            if validate_plain_dir_name(name).is_ok() {
                candidates.insert(name.clone(), true);
            }
        }
    }

    let mut warnings = Vec::new();
    for (dir_name, from_link_list) in candidates {
        let entry_path = config_root.join("skills").join(&dir_name);
        let Ok(meta) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        let is_link = is_reparse_or_symlink(&meta);

        // 1. Target-path match (highest confidence) for links.
        if is_link {
            if let Ok(target) = read_normalized_link_target(&entry_path) {
                let norm_target = normalize_target_for_compare(&target);
                let canon_match = fs::canonicalize(&entry_path)
                    .ok()
                    .and_then(|p| p.to_str().map(normalize_target_for_compare))
                    .and_then(|norm| active_plugin_skill_paths.get(&norm));
                let matched = active_plugin_skill_paths.get(&norm_target).or(canon_match);
                if let Some((plugin, skill_dir)) = matched {
                    warnings.push(format!(
                        "direct skill 'skills/{dir_name}' duplicates plugin '{plugin}' skill 'plugins/{plugin}/skills/{skill_dir}' target; vaulting link only"
                    ));
                    continue;
                }
            }
        }

        // 2. Skill name match (dir name or SKILL.md frontmatter name).
        let mut names_to_check = vec![dir_name.to_ascii_lowercase()];
        if !is_link && entry_path.join("SKILL.md").is_file() {
            if let Ok(text) = fs::read_to_string(entry_path.join("SKILL.md")) {
                if let (Some(fm_name), _) = extract_frontmatter_summary(&text) {
                    let norm_fm = fm_name.trim().to_ascii_lowercase();
                    if !norm_fm.is_empty() && !names_to_check.contains(&norm_fm) {
                        names_to_check.push(norm_fm);
                    }
                }
            }
        }

        for key in names_to_check {
            if let Some((plugin, skill_name)) = active_plugin_skills.get(&key) {
                let action = if is_link || from_link_list {
                    "vaulting link only"
                } else {
                    "vaulting directory copy"
                };
                warnings.push(format!(
                    "direct skill 'skills/{dir_name}' duplicates active plugin '{plugin}' skill '{skill_name}'; {action}"
                ));
                break;
            }
        }
    }

    warnings
}

#[cfg(test)]
mod tests {
    use super::parse_windows_reparse_tag;

    #[test]
    fn parse_windows_reparse_tag_handles_case_whitespace_and_invalid_inputs() {
        let junction_lower = "\
Reparse Tag Value : 0xa0000003
Tag value: Microsoft
Tag value: Name Surrogate
Tag value: Mount Point
";
        assert_eq!(parse_windows_reparse_tag(junction_lower), Some(0xA000_0003));

        let junction_upper = "  reparse tag value:   0XA0000003  \r\n";
        assert_eq!(parse_windows_reparse_tag(junction_upper), Some(0xA000_0003));

        let symlink_upper = "Reparse Tag Value : 0xA000000C\nTag value: Symbolic Link\n";
        assert_eq!(parse_windows_reparse_tag(symlink_upper), Some(0xA000_000C));

        let symlink_lower = "Reparse Tag Value: 0xa000000c\n";
        assert_eq!(parse_windows_reparse_tag(symlink_lower), Some(0xA000_000C));

        assert_eq!(parse_windows_reparse_tag(""), None);
        assert_eq!(parse_windows_reparse_tag("Not a reparse point"), None);
        assert_eq!(parse_windows_reparse_tag("Reparse Tag Value : 0x"), None);
        assert_eq!(
            parse_windows_reparse_tag("Reparse Tag Value : a0000003"),
            None
        );
        assert_eq!(
            parse_windows_reparse_tag("Reparse Tag Value : 0xZZZZ"),
            None
        );
        assert_eq!(
            parse_windows_reparse_tag("재분석 태그 값 : 0xa0000003\n태그 값: Microsoft\n"),
            Some(0xA000_0003)
        );
        assert_eq!(
            parse_windows_reparse_tag("Analysepunkttypwert : 0xA000000C\n"),
            Some(0xA000_000C)
        );
        assert_eq!(
            parse_windows_reparse_tag("Reparse Tag Value : 0x100000000\n"),
            None
        );
    }

    #[test]
    fn resolve_link_probe_path_resolves_relative_target_against_link_parent() {
        use std::path::{Path, PathBuf};
        #[cfg(windows)]
        let (link_str, abs_str) = ("C:/cfg/skills/my-skill", "D:/external/my-skill");
        #[cfg(not(windows))]
        let (link_str, abs_str) = ("/cfg/skills/my-skill", "/external/my-skill");
        let link = Path::new(link_str);
        let resolved = super::resolve_link_probe_path(link, Path::new("../shared/my-skill"));
        assert_eq!(resolved, link.parent().unwrap().join("../shared/my-skill"));

        let abs_target = Path::new(abs_str);
        assert_eq!(
            super::resolve_link_probe_path(link, abs_target),
            PathBuf::from(abs_str)
        );
    }

    #[test]
    fn rollback_functions_reject_symlink_ancestor_mutations() {
        use super::{
            restore_unlinked_links_refs, rollback_removed_originals, PreparedVaultFile,
            PreparedVaultLink, PreparedVaultSkill,
        };
        use agy_lazy_contracts::{
            VaultLinkEntry, VaultLinkKind, VaultSnapshotEntry, VaultedSkillEntry,
        };
        use chrono::Utc;
        use std::fs;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let cfg = tmp.path().join("cfg");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let link_ancestor = cfg.join("skills");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, &link_ancestor).is_ok();
        #[cfg(windows)]
        let linked = {
            if std::os::windows::fs::symlink_dir(&outside, &link_ancestor).is_ok() {
                true
            } else {
                std::process::Command::new("cmd")
                    .args([
                        "/C",
                        "mklink",
                        "/J",
                        &link_ancestor.to_string_lossy(),
                        &outside.to_string_lossy(),
                    ])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            }
        };
        if !linked {
            return;
        }

        let skill_plan = PreparedVaultSkill {
            source_dir: link_ancestor.join("demo"),
            files: vec![PreparedVaultFile {
                vault_path: tmp.path().join("blob"),
                bytes: b"secret".to_vec(),
                sha256: "0".repeat(64),
            }],
            skill_entry: VaultedSkillEntry {
                dir_name: "demo".to_string(),
                name: "demo".to_string(),
                description: String::new(),
                source_rel_path: "skills/demo".to_string(),
                vault_rel_path: "vault/demo".to_string(),
                file_count: 1,
                sha256: "0".repeat(64),
            },
            snapshot_entries: vec![VaultSnapshotEntry {
                relative_path: "skills/demo/SKILL.md".to_string(),
                vault_rel_path: "vault/blobs/abc".to_string(),
                sha256: "0".repeat(64),
                size_bytes: 6,
                backed_up_at: Utc::now(),
                unix_mode: None,
            }],
        };

        let file_errors = rollback_removed_originals(&cfg, &[&skill_plan]);
        assert!(
            !file_errors.is_empty(),
            "file rollback must reject symlink/junction ancestor"
        );
        assert!(!outside.join("demo").join("SKILL.md").exists());

        let link_plan = PreparedVaultLink {
            link_path: link_ancestor.join("ext-skill"),
            entry: VaultLinkEntry {
                link_type: VaultLinkKind::Junction,
                relative_path: "skills/ext-skill".to_string(),
                target_path: outside.to_string_lossy().replace('\\', "/"),
                target_is_dir: Some(true),
                backed_up_at: Some(Utc::now()),
            },
        };
        let link_errors = restore_unlinked_links_refs(&cfg, &[&link_plan]);
        assert!(
            !link_errors.is_empty(),
            "link rollback must reject symlink/junction ancestor"
        );
        assert!(!outside.join("ext-skill").exists());
    }

    #[cfg(windows)]
    #[test]
    fn prepare_vault_link_plans_rejects_cmd_metacharacter_in_junction_link_path() {
        use super::prepare_vault_link_plans;
        use agy_lazy_contracts::ErrorCode;
        use chrono::Utc;
        use std::fs;

        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("cfg");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(cfg.join("skills")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let unsafe_name = "a&b";
        let link_path = cfg.join("skills").join(unsafe_name);
        let created = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_path.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !created {
            return;
        }

        let err = prepare_vault_link_plans(&cfg, &[unsafe_name.to_string()], Some(Utc::now()))
            .err()
            .expect("junction link_path with '&' must fail closed before committing manifests");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        assert!(err.message.contains("vault_links.link_path"));
    }
}
