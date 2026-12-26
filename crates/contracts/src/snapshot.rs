use crate::error::{AgyLazyError, ErrorCode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const SNAPSHOT_MANIFEST_VERSION: u32 = 1;

/// Single target-file entry inside `snapshot.json` matching `schemas/snapshot.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotEntry {
    pub relative_path: String,
    pub original_exists: bool,
    pub sha256: Option<String>,
    pub backup_file: Option<String>,
}

/// Manifest written by `agy-lazy sync` and verified by `agy-lazy restore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub entries: Vec<SnapshotEntry>,
}

impl SnapshotManifest {
    /// Enforce structural, nullability, SHA-256 format, and path-traversal invariants.
    pub fn validate(&self) -> Result<(), AgyLazyError> {
        if self.version != SNAPSHOT_MANIFEST_VERSION {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "unsupported snapshot version {}; expected {}",
                    self.version, SNAPSHOT_MANIFEST_VERSION
                ),
            ));
        }

        for entry in &self.entries {
            validate_relative_path(&entry.relative_path, "relative_path")?;

            if entry.original_exists {
                let sha = entry.sha256.as_deref().ok_or_else(|| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has original_exists=true but missing sha256",
                            entry.relative_path
                        ),
                    )
                })?;
                if !is_valid_sha256_hex(sha) {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has invalid sha256 digest '{sha}'",
                            entry.relative_path
                        ),
                    ));
                }

                let backup = entry.backup_file.as_deref().ok_or_else(|| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has original_exists=true but missing backup_file",
                            entry.relative_path
                        ),
                    )
                })?;
                validate_backup_filename(backup)?;
            } else {
                if entry.sha256.is_some() {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has original_exists=false but non-null sha256",
                            entry.relative_path
                        ),
                    ));
                }
                if entry.backup_file.is_some() {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has original_exists=false but non-null backup_file",
                            entry.relative_path
                        ),
                    ));
                }
            }
        }

        Ok(())
    }
}

fn validate_relative_path(path: &str, field: &str) -> Result<(), AgyLazyError> {
    if path.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} must not be empty"),
        ));
    }
    if path.starts_with('/') || path.starts_with('\\') || has_windows_drive_prefix(path) {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} must be relative: '{path}'"),
        ));
    }
    if path
        .split(['/', '\\'])
        .any(|seg| seg.is_empty() || seg == "..")
    {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden path segment or traversal: '{path}'"),
        ));
    }
    Ok(())
}

fn validate_backup_filename(name: &str) -> Result<(), AgyLazyError> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == ".." || name == "." {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("backup_file must be a plain filename inside snapshot_dir: '{name}'"),
        ));
    }
    Ok(())
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
