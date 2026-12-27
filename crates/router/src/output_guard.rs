use agy_lazy_contracts::{
    AgyLazyError, ErrorCode, OutputGuardConfig, MAX_MAX_RESULT_CHARS, MAX_SELECT_PATHS,
    MIN_MAX_RESULT_CHARS,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_SELECT_DEPTH: usize = 16;
const MAX_SANITIZED_ID_LEN: usize = 64;
const MAX_SUMMARY_KEYS: usize = 16;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Result of applying [`OutputGuard`] to a tool or pipeline payload.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardedOutput {
    pub content: Value,
    pub truncated: bool,
    pub offloaded_path: Option<String>,
    pub original_chars: Option<u64>,
}

/// Three-stage response guard enforcing dot-path projection, character bounding,
/// and owner-only disk offloading for oversized tool/pipeline outputs.
#[derive(Debug, Clone)]
pub struct OutputGuard {
    default_max_result_chars: usize,
    offload_dir: Option<PathBuf>,
}

impl Default for OutputGuard {
    fn default() -> Self {
        Self::from_config(&OutputGuardConfig::default())
    }
}

impl OutputGuard {
    pub fn from_config(config: &OutputGuardConfig) -> Self {
        Self {
            default_max_result_chars: clamp_max_result_chars(config.default_max_result_chars),
            offload_dir: config
                .offload_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
        }
    }

    pub fn with_offload_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.offload_dir = Some(dir.into());
        self
    }

    pub fn with_default_max_result_chars(mut self, max_chars: usize) -> Self {
        self.default_max_result_chars = clamp_max_result_chars(max_chars);
        self
    }

    pub fn default_max_result_chars(&self) -> usize {
        self.default_max_result_chars
    }

    pub fn offload_dir(&self) -> Option<&Path> {
        self.offload_dir.as_deref()
    }

    /// Applies:
    /// 1. Optional dot-path `select` projection (`a.b.c`, `items.0.id`, `items[].id`).
    /// 2. `max_result_chars` bound clamped to `[256, 65536]`.
    /// 3. Disk offload + compact structural summary when exceeding limit, or `_truncated` fallback.
    pub fn apply(
        &self,
        id: &str,
        value: Value,
        select: Option<&[String]>,
        max_result_chars: Option<usize>,
    ) -> Result<GuardedOutput, AgyLazyError> {
        let projected = match select {
            Some(paths) if !paths.is_empty() => project_select(&value, paths)?,
            _ => value,
        };

        let effective_max =
            clamp_max_result_chars(max_result_chars.unwrap_or(self.default_max_result_chars));
        let serialized = serde_json::to_string(&projected).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("failed to serialize output for OutputGuard: {err}"),
            )
        })?;
        let original_chars = serialized.chars().count();

        if original_chars <= effective_max {
            return Ok(GuardedOutput {
                content: projected,
                truncated: false,
                offloaded_path: None,
                original_chars: None,
            });
        }

        let summary = build_structural_summary(&projected);

        if let Some(ref offload_dir) = self.offload_dir {
            match write_offload_file(offload_dir, id, &serialized) {
                Ok(path) => {
                    let path_str = path.to_string_lossy().to_string();
                    let envelope = build_offloaded_envelope(
                        &path_str,
                        serialized.len(),
                        original_chars,
                        summary,
                        &serialized,
                        effective_max,
                    );
                    return Ok(GuardedOutput {
                        content: envelope,
                        truncated: true,
                        offloaded_path: Some(path_str),
                        original_chars: Some(original_chars as u64),
                    });
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        offload_dir = %offload_dir.display(),
                        "OutputGuard offload failed; falling back to _truncated envelope"
                    );
                }
            }
        }

        let envelope = build_truncated_envelope(original_chars, &serialized, effective_max);
        Ok(GuardedOutput {
            content: envelope,
            truncated: true,
            offloaded_path: None,
            original_chars: Some(original_chars as u64),
        })
    }
}

pub(crate) fn clamp_max_result_chars(value: usize) -> usize {
    value.clamp(MIN_MAX_RESULT_CHARS, MAX_MAX_RESULT_CHARS)
}

pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> (String, bool) {
    let mut iter = text.char_indices();
    if let Some((byte_idx, _)) = iter.nth(max_chars) {
        (text[..byte_idx].to_string(), true)
    } else {
        (text.to_string(), false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSegment {
    Key(String),
    Index(usize),
    Wildcard,
}

fn parse_selector(raw: &str) -> Result<Vec<PathSegment>, AgyLazyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            "select path must not be empty",
        ));
    }

    let mut segments = Vec::new();
    for part in trimmed.split('.') {
        if part.is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("invalid empty segment in select path '{raw}'"),
            ));
        }

        if part == "[]" {
            segments.push(PathSegment::Wildcard);
        } else if let Some(prefix) = part.strip_suffix("[]") {
            if prefix.is_empty() || prefix.contains('[') || prefix.contains(']') {
                return Err(AgyLazyError::new(
                    ErrorCode::SchemaInvalid,
                    format!("invalid wildcard segment '{part}' in select path '{raw}'"),
                ));
            }
            segments.push(PathSegment::Key(prefix.to_string()));
            segments.push(PathSegment::Wildcard);
        } else if part.contains('[') || part.contains(']') {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("unsupported bracket syntax '{part}' in select path '{raw}'"),
            ));
        } else if let Ok(idx) = part.parse::<usize>() {
            segments.push(PathSegment::Index(idx));
        } else {
            segments.push(PathSegment::Key(part.to_string()));
        }

        if segments.len() > MAX_SELECT_DEPTH {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("select path '{raw}' exceeds max depth {MAX_SELECT_DEPTH}"),
            ));
        }
    }

    Ok(segments)
}

fn project_select(root: &Value, selectors: &[String]) -> Result<Value, AgyLazyError> {
    if selectors.len() > MAX_SELECT_PATHS {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!(
                "select supports at most {MAX_SELECT_PATHS} paths, got {}",
                selectors.len()
            ),
        ));
    }

    let mut parsed = Vec::with_capacity(selectors.len());
    for sel in selectors {
        parsed.push(parse_selector(sel)?);
    }

    let mut acc: Option<Value> = None;
    for segments in &parsed {
        if let Some(fragment) = extract_path(root, segments) {
            acc = Some(match acc {
                Some(existing) => merge_values(existing, fragment),
                None => fragment,
            });
        }
    }

    Ok(acc.unwrap_or_else(|| Value::Object(Map::new())))
}

fn extract_path(value: &Value, segments: &[PathSegment]) -> Option<Value> {
    let Some((first, rest)) = segments.split_first() else {
        return Some(value.clone());
    };

    match (first, value) {
        (PathSegment::Key(key), Value::Object(map)) => {
            let child = map.get(key)?;
            let extracted = extract_path(child, rest)?;
            let mut out = Map::new();
            out.insert(key.clone(), extracted);
            Some(Value::Object(out))
        }
        (PathSegment::Index(idx), Value::Array(items)) => {
            let child = items.get(*idx)?;
            let extracted = extract_path(child, rest)?;
            let mut out = vec![Value::Null; *idx];
            out.push(extracted);
            Some(Value::Array(out))
        }
        (PathSegment::Wildcard, Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                if let Some(extracted) = extract_path(item, rest) {
                    out.push(extracted);
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(Value::Array(out))
            }
        }
        _ => None,
    }
}

fn merge_values(base: Value, overlay: Value) -> Value {
    match (base, overlay) {
        (Value::Object(mut a), Value::Object(b)) => {
            for (k, v) in b {
                if let Some(existing) = a.remove(&k) {
                    a.insert(k, merge_values(existing, v));
                } else {
                    a.insert(k, v);
                }
            }
            Value::Object(a)
        }
        (Value::Array(mut a), Value::Array(b)) => {
            let mut out = Vec::with_capacity(a.len().max(b.len()));
            let mut iter_a = a.drain(..);
            let mut iter_b = b.into_iter();
            loop {
                match (iter_a.next(), iter_b.next()) {
                    (Some(va), Some(vb)) => out.push(merge_values(va, vb)),
                    (Some(va), None) => out.push(va),
                    (None, Some(vb)) => out.push(vb),
                    (None, None) => break,
                }
            }
            Value::Array(out)
        }
        (Value::Null, other) => other,
        (existing, Value::Null) => existing,
        (_, other) => other,
    }
}

fn build_structural_summary(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let keys: Vec<Value> = map
                .keys()
                .take(MAX_SUMMARY_KEYS)
                .map(|k| Value::String(k.clone()))
                .collect();
            json!({
                "type": "object",
                "keys": keys,
                "len": map.len()
            })
        }
        Value::Array(items) => {
            let item_keys: Vec<Value> = items
                .first()
                .and_then(Value::as_object)
                .map(|m| {
                    m.keys()
                        .take(MAX_SUMMARY_KEYS)
                        .map(|k| Value::String(k.clone()))
                        .collect()
                })
                .unwrap_or_default();
            json!({
                "type": "array",
                "len": items.len(),
                "item_keys": item_keys
            })
        }
        Value::String(_) => json!({"type": "string"}),
        Value::Number(_) => json!({"type": "number"}),
        Value::Bool(_) => json!({"type": "boolean"}),
        Value::Null => json!({"type": "null"}),
    }
}

fn build_offloaded_envelope(
    path: &str,
    bytes: usize,
    original_chars: usize,
    summary: Value,
    raw_serialized: &str,
    max_chars: usize,
) -> Value {
    let base = json!({
        "_offloaded": true,
        "path": path,
        "bytes": bytes,
        "chars": original_chars,
        "summary": summary,
        "preview": ""
    });
    let base_len = serde_json::to_string(&base)
        .map(|s| s.chars().count())
        .unwrap_or(max_chars);

    if base_len <= max_chars {
        let mut preview_budget = max_chars - base_len;
        loop {
            let (preview, _) = truncate_chars(raw_serialized, preview_budget);
            let candidate = json!({
                "_offloaded": true,
                "path": path,
                "bytes": bytes,
                "chars": original_chars,
                "summary": summary,
                "preview": preview
            });
            let len = serde_json::to_string(&candidate)
                .map(|s| s.chars().count())
                .unwrap_or(usize::MAX);
            if len <= max_chars || preview_budget == 0 {
                return candidate;
            }
            let overshoot = len - max_chars;
            preview_budget = preview_budget.saturating_sub(overshoot.max(1));
        }
    }

    // Tight limit: omit preview and summary if necessary so envelope stays bounded.
    let compact = json!({
        "_offloaded": true,
        "path": path,
        "bytes": bytes,
        "chars": original_chars
    });
    let compact_len = serde_json::to_string(&compact)
        .map(|s| s.chars().count())
        .unwrap_or(usize::MAX);
    if compact_len <= max_chars {
        compact
    } else {
        let minimal = json!({
            "_offloaded": true,
            "chars": original_chars
        });
        minimal
    }
}

fn build_truncated_envelope(
    original_chars: usize,
    raw_serialized: &str,
    max_chars: usize,
) -> Value {
    let base = json!({
        "_truncated": true,
        "chars": original_chars,
        "preview": ""
    });
    let base_len = serde_json::to_string(&base)
        .map(|s| s.chars().count())
        .unwrap_or(max_chars);
    let mut preview_budget = max_chars.saturating_sub(base_len);
    loop {
        let (preview, _) = truncate_chars(raw_serialized, preview_budget);
        let candidate = json!({
            "_truncated": true,
            "chars": original_chars,
            "preview": preview
        });
        let len = serde_json::to_string(&candidate)
            .map(|s| s.chars().count())
            .unwrap_or(usize::MAX);
        if len <= max_chars || preview_budget == 0 {
            return candidate;
        }
        let overshoot = len - max_chars;
        preview_budget = preview_budget.saturating_sub(overshoot.max(1));
    }
}

fn sanitize_filename_id(raw: &str) -> Result<String, AgyLazyError> {
    if raw.contains("..") {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            "offload id must not contain path traversal '..'",
        ));
    }
    let mut out = String::with_capacity(raw.len().min(MAX_SANITIZED_ID_LEN));
    for ch in raw.chars() {
        if out.len() >= MAX_SANITIZED_ID_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        Ok("payload".to_string())
    } else if trimmed.contains("..") {
        Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            "sanitized offload id must not contain path traversal '..'",
        ))
    } else {
        Ok(trimmed.to_string())
    }
}

fn validate_single_filename(name: &str) -> Result<(), AgyLazyError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains("..")
    {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            "unsafe offload filename rejected",
        ));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            "offload filename must be a single normal path component",
        )),
    }
}

fn write_offload_file(dir: &Path, id: &str, payload: &str) -> Result<PathBuf, AgyLazyError> {
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            "offload_dir must not contain '..' traversal segments",
        ));
    }

    let safe_id = sanitize_filename_id(id)?;
    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let sha8 = &digest[..8];
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let filename = format!("{unix_ms}-{safe_id}-{sha8}.json");
    validate_single_filename(&filename)?;

    create_owner_dir_all(dir)?;

    let target = dir.join(&filename);
    if target.parent() != Some(dir) {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            "offload target escaped configured offload_dir",
        ));
    }

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{filename}.{}-{seq}.tmp", std::process::id());
    validate_single_filename(&tmp_name)?;
    let tmp_path = dir.join(&tmp_name);

    let mut file = open_owner_file_create_new(&tmp_path)?;
    if let Err(err) = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to write offload file: {err}"),
        ));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to commit offload file: {err}"),
        ));
    }

    Ok(target)
}

fn create_owner_dir_all(dir: &Path) -> Result<(), AgyLazyError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to create offload_dir '{}': {err}", dir.display()),
        )
    })
}

fn open_owner_file_create_new(path: &Path) -> Result<fs::File, AgyLazyError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to create offload temp file '{}': {err}",
                path.display()
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn select_projection_supports_nested_index_wildcard_and_ignores_missing() {
        let guard = OutputGuard::default();
        let payload = json!({
            "meta": {"request_id": "req-1", "extra": "drop-me"},
            "items": [
                {"id": "a", "name": "alpha", "secret": "x"},
                {"id": "b", "name": "beta", "secret": "y"}
            ],
            "noise": 999
        });

        let out = guard
            .apply(
                "mcp:demo:list",
                payload,
                Some(&[
                    "meta.request_id".to_string(),
                    "items[].id".to_string(),
                    "items.1.name".to_string(),
                    "does.not.exist".to_string(),
                ]),
                None,
            )
            .expect("select ok");

        assert!(!out.truncated);
        assert_eq!(out.offloaded_path, None);
        assert_eq!(out.original_chars, None);
        assert_eq!(out.content["meta"]["request_id"], "req-1");
        assert!(out.content["meta"].get("extra").is_none());
        assert_eq!(out.content["items"][0]["id"], "a");
        assert!(out.content["items"][0].get("name").is_none());
        assert_eq!(out.content["items"][1]["id"], "b");
        assert_eq!(out.content["items"][1]["name"], "beta");
        assert!(out.content.get("noise").is_none());
    }

    #[test]
    fn select_index_alignment_merges_onto_target_index_regardless_of_order() {
        let guard = OutputGuard::default();
        let payload = json!({
            "items": [
                {"id": "a", "name": "alpha"},
                {"id": "b", "name": "beta"}
            ]
        });

        for selectors in [
            vec!["items[].id".to_string(), "items.1.name".to_string()],
            vec!["items.1.name".to_string(), "items[].id".to_string()],
        ] {
            let out = guard
                .apply("mcp:demo:list", payload.clone(), Some(&selectors), None)
                .expect("select ok");
            assert_eq!(out.content["items"][0]["id"], "a");
            assert!(out.content["items"][0].get("name").is_none());
            assert_eq!(out.content["items"][1]["id"], "b");
            assert_eq!(out.content["items"][1]["name"], "beta");
        }
    }

    #[test]
    fn select_enforces_max_selectors_and_depth_and_missing_returns_empty_object() {
        let guard = OutputGuard::default();
        let empty = guard
            .apply(
                "tool",
                json!({"a": 1}),
                Some(&["missing.key".to_string()]),
                None,
            )
            .expect("missing path ignored");
        assert_eq!(empty.content, json!({}));

        let too_many: Vec<String> = (0..=MAX_SELECT_PATHS).map(|i| format!("k{i}")).collect();
        let err = guard
            .apply("tool", json!({}), Some(&too_many), None)
            .expect_err("must reject > 32 selectors");
        assert_eq!(err.code, ErrorCode::SchemaInvalid);

        let too_deep = (0..=MAX_SELECT_DEPTH)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join(".");
        let err = guard
            .apply("tool", json!({}), Some(&[too_deep]), None)
            .expect_err("must reject depth > 16");
        assert_eq!(err.code, ErrorCode::SchemaInvalid);
    }

    #[test]
    fn oversized_payload_offloads_to_disk_with_structural_summary_and_bounds() {
        let dir = tempdir().unwrap();
        let guard = OutputGuard::default()
            .with_offload_dir(dir.path())
            .with_default_max_result_chars(512);

        let rows: Vec<Value> = (0..40)
            .map(|i| json!({"id": i, "title": format!("item number {i} with padding text")}))
            .collect();
        let payload = Value::Array(rows);
        let raw_len = serde_json::to_string(&payload).unwrap().chars().count();

        let out = guard
            .apply("mcp:demo:search", payload.clone(), None, Some(512))
            .expect("offload ok");
        assert!(out.truncated);
        assert_eq!(out.original_chars, Some(raw_len as u64));
        let offloaded_path = out.offloaded_path.clone().expect("offloaded path set");
        assert!(offloaded_path.ends_with(".json"));

        let envelope_str = serde_json::to_string(&out.content).unwrap();
        assert!(
            envelope_str.chars().count() <= 512,
            "envelope {} > 512: {envelope_str}",
            envelope_str.chars().count()
        );
        assert_eq!(out.content["_offloaded"], true);
        assert_eq!(out.content["summary"]["type"], "array");
        assert_eq!(out.content["summary"]["len"], 40);
        assert_eq!(out.content["summary"]["item_keys"], json!(["id", "title"]));

        let disk_raw = fs::read_to_string(&offloaded_path).unwrap();
        let disk_val: Value = serde_json::from_str(&disk_raw).unwrap();
        assert_eq!(disk_val, payload);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&offloaded_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn oversized_payload_without_offload_dir_falls_back_to_truncated_envelope() {
        let guard = OutputGuard::default();
        let payload = json!({"blob": "x".repeat(1200)});
        let out = guard
            .apply("mcp:demo:big", payload, None, Some(300))
            .expect("fallback ok");
        assert!(out.truncated);
        assert_eq!(out.offloaded_path, None);
        assert!(out.original_chars.unwrap() > 1200);
        assert_eq!(out.content["_truncated"], true);
        let s = serde_json::to_string(&out.content).unwrap();
        assert!(s.chars().count() <= 300);
    }

    #[test]
    fn traversal_id_falls_back_without_escaping_offload_dir() {
        let dir = tempdir().unwrap();
        let guard = OutputGuard::default().with_offload_dir(dir.path());
        let out = guard
            .apply(
                "../escape",
                json!({"data": "z".repeat(600)}),
                None,
                Some(256),
            )
            .expect("traversal rejected safely via fallback");
        assert!(out.truncated);
        assert_eq!(out.offloaded_path, None);
        assert_eq!(out.content["_truncated"], true);
    }

    #[test]
    fn max_result_chars_clamps_to_min_256() {
        let guard = OutputGuard::default();
        let payload = json!({"text": "a".repeat(500)});
        let out = guard
            .apply("tool", payload, None, Some(10))
            .expect("clamped ok");
        assert!(out.truncated);
        let s = serde_json::to_string(&out.content).unwrap();
        assert!(s.chars().count() <= MIN_MAX_RESULT_CHARS);
    }
}
