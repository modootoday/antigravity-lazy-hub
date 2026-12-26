use serde_json::Value;

/// Deterministic, platform-independent prompt token estimator.
///
/// Heuristic:
/// - Returns `0` for empty or whitespace-only text.
/// - Computes `byte_est = ceil(utf8_byte_len / 4)` (handles English prose, JSON schemas, and UTF-8/CJK conservatively).
/// - Computes `word_est = whitespace_delimited_word_count`.
/// - Returns `max(byte_est, word_est)`.
pub fn estimate_text_tokens(text: &str) -> u64 {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let byte_est = (trimmed.len() as u64).div_ceil(4);
    let word_est = trimmed.split_whitespace().count() as u64;
    byte_est.max(word_est)
}

/// Estimates prompt tokens for a serialized JSON value using [`estimate_text_tokens`].
pub fn estimate_json_tokens(value: &Value) -> u64 {
    serde_json::to_string(value)
        .map(|s| estimate_text_tokens(&s))
        .unwrap_or(0)
}
