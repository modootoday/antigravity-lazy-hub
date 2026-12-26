/// Truncate `text` to at most `max_chars` Unicode scalar values without splitting UTF-8 sequences.
///
/// When truncation occurs and `max_chars >= 4`, replaces the final character with `'…'` so the
/// resulting string strictly satisfies `result.chars().count() <= max_chars`.
/// Returns `(result, truncated)`.
pub fn truncate_utf8_chars(text: &str, max_chars: usize) -> (String, bool) {
    let total = text.chars().count();
    if total <= max_chars {
        return (text.to_string(), false);
    }
    if max_chars == 0 {
        return (String::new(), true);
    }
    if max_chars <= 3 {
        let out: String = text.chars().take(max_chars).collect();
        return (out, true);
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    (out, true)
}

/// Collapse runs of whitespace to single ASCII spaces, trim, and cap at `max_chars` characters.
pub fn compact_summary(raw: &str, max_chars: usize) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_utf8_chars(&collapsed, max_chars).0
}

/// Tokenize text into lowercase alphanumeric terms, splitting on punctuation, whitespace,
/// underscores, hyphens, and ASCII `camelCase` boundaries.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_is_lower_or_digit = false;

    for ch in text.chars() {
        if !ch.is_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev_is_lower_or_digit = false;
            continue;
        }

        if ch.is_ascii_uppercase() && prev_is_lower_or_digit && !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }

        prev_is_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        for lower in ch.to_lowercase() {
            current.push(lower);
        }
    }

    if !current.is_empty() {
        tokens.push(current);
    }

    tokens
}

/// Normalize a name/alias into lowercase space-separated segments for exact alias matching.
pub fn normalize_alias(text: &str) -> String {
    tokenize(text).join(" ")
}
