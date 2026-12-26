use crate::integrity::{atomic_write_bytes, resolve_contained_path, sha256_hex};
use agy_lazy_contracts::{AgyLazyError, ErrorCode, VaultSnapshotEntry, VaultedSkillEntry};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Validated, pre-read plan for vaulting a single direct `skills/<dir_name>/` directory.
pub(crate) struct PreparedVaultSkill {
    pub(crate) dir_name: String,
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
        if !source_dir.exists() {
            warnings.push(format!(
                "vault skill directory 'skills/{dir_name}' does not exist; skipping"
            ));
            continue;
        }
        let meta = fs::symlink_metadata(&source_dir).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to inspect '{}': {err}", source_dir.display()),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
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
) -> Result<(Vec<PreparedVaultSkill>, Vec<String>), AgyLazyError> {
    let mut unique = BTreeSet::new();
    for name in dir_names {
        validate_plain_dir_name(name)?;
        unique.insert(name.clone());
    }

    let mut plans = Vec::new();
    let mut warnings = Vec::new();

    for dir_name in unique {
        let source_dir = resolve_contained_path(config_root, &format!("skills/{dir_name}"))?;
        if !source_dir.exists() {
            warnings.push(format!(
                "vault skill directory 'skills/{dir_name}' does not exist; skipping"
            ));
            continue;
        }
        let dir_meta = fs::symlink_metadata(&source_dir).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to stat '{}': {err}", source_dir.display()),
            )
        })?;
        if dir_meta.file_type().is_symlink() {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("refusing to vault symlink directory 'skills/{dir_name}'"),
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
            let vault_rel_path = format!("vault/skills/{dir_name}/{rel_file}");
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
            vault_rel_path: format!("vault/skills/{dir_name}"),
            file_count: snapshot_entries.len() as u64,
            sha256: aggregate_sha,
        };

        plans.push(PreparedVaultSkill {
            dir_name,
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

/// Phase 3 of vaulting: removes original `skills/<dir_name>/` directories ONLY after all
/// vaulted copies and manifests have been verified and committed.
pub(crate) fn remove_vaulted_originals(plans: &[PreparedVaultSkill]) -> Result<(), AgyLazyError> {
    for plan in plans {
        if plan.source_dir.exists() {
            fs::remove_dir_all(&plan.source_dir).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to remove vaulted skill directory 'skills/{}': {err}",
                        plan.dir_name
                    ),
                )
            })?;
        }
    }
    Ok(())
}

/// Phase 1 of restore (fail-closed): verifies EVERY vaulted file exists in `snapshot_dir`,
/// is not a symlink, and matches its recorded SHA-256 digest before touching disk.
pub(crate) fn verify_vault_for_restore(
    config_root: &Path,
    snapshot_dir: &Path,
    vault_entries: &[VaultSnapshotEntry],
    verify_checksums: bool,
) -> Result<Vec<(PathBuf, Vec<u8>, String)>, AgyLazyError> {
    let mut plan = Vec::with_capacity(vault_entries.len());
    for entry in vault_entries {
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
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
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

        plan.push((target_path, bytes, entry.sha256.clone()));
    }
    Ok(plan)
}

/// Phase 2 of restore: restores all verified vaulted files, checks restored SHA-256, and
/// removes `<snapshot_dir>/vault/` once cleanly restored.
pub(crate) fn apply_vault_restore(
    snapshot_dir: &Path,
    restore_plan: &[(PathBuf, Vec<u8>, String)],
    verify_checksums: bool,
) -> Result<(), AgyLazyError> {
    if restore_plan.is_empty() {
        return Ok(());
    }
    for (target_path, bytes, expected_sha) in restore_plan {
        atomic_write_bytes(target_path, bytes)?;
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

    let vault_root = snapshot_dir.join("vault");
    if vault_root.exists() {
        fs::remove_dir_all(&vault_root).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to remove vault directory '{}': {err}",
                    vault_root.display()
                ),
            )
        })?;
    }
    Ok(())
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
        if meta.file_type().is_symlink() {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "refusing to vault symlink inside skill directory: '{}'",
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
    trimmed.to_string()
}
