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
/// underscores, hyphens, ASCII `camelCase` boundaries, and acronym-to-word boundaries
/// (e.g. `parseJSONFile` -> `["parse", "json", "file"]`, `getHTTPUrl` -> `["get", "http", "url"]`).
/// Hangul, CJK, and other Unicode alphanumeric runs stay intact.
pub fn tokenize(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut current = String::new();

    for i in 0..chars.len() {
        let ch = chars[i];
        if !ch.is_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }

        if ch.is_ascii_uppercase() && !current.is_empty() && i > 0 {
            let prev = chars[i - 1];
            let prev_is_lower_or_digit = prev.is_ascii_lowercase() || prev.is_ascii_digit();
            let prev_is_upper_before_lower = prev.is_ascii_uppercase()
                && chars
                    .get(i + 1)
                    .is_some_and(|next| next.is_ascii_lowercase());
            if prev_is_lower_or_digit || prev_is_upper_before_lower {
                tokens.push(std::mem::take(&mut current));
            }
        }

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

/// Pack each sliding 3-Unicode-scalar trigram of `token` into a `u64`
/// (`(c0 << 42) | (c1 << 21) | c2`), sorted and deduplicated.
///
/// Unicode scalar values are at most `0x10_FFFF` (21 bits), so three fit losslessly in 63 bits.
pub fn trigrams_u64(token: &str) -> Vec<u64> {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() < 3 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(chars.len() - 2);
    for w in chars.windows(3) {
        let packed = ((w[0] as u64) << 42) | ((w[1] as u64) << 21) | (w[2] as u64);
        out.push(packed);
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Count elements shared between two sorted, deduplicated `u64` slices.
pub(crate) fn intersect_sorted_u64(a: &[u64], b: &[u64]) -> usize {
    let (mut i, mut j, mut shared) = (0, 0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                shared += 1;
                i += 1;
                j += 1;
            }
        }
    }
    shared
}

/// Return `true` when `ch` is a precomposed modern Hangul syllable (`U+AC00..=U+D7A3`).
pub(crate) const fn is_hangul_syllable(ch: char) -> bool {
    matches!(ch as u32, 0xAC00..=0xD7A3)
}

/// Return `true` when `ch` belongs to a Hangul, CJK Unified, Kana, or CJK Compatibility block.
pub(crate) const fn is_cjk_or_hangul(ch: char) -> bool {
    matches!(
        ch as u32,
        0x1100..=0x11FF
            | 0x3040..=0x30FF
            | 0x3130..=0x318F
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
    )
}
