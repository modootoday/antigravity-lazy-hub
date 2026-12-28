use agy_lazy_contracts::{AgyLazyError, ErrorCode};

/// Parsed YAML frontmatter and Markdown body from a `SKILL.md` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillFrontmatter {
    pub name: Option<String>,
    pub description: String,
    pub tags: Vec<String>,
    pub body: String,
}

/// Parse YAML frontmatter (`---` ... `---` / `...`) and body from a `SKILL.md` document.
///
/// Handles both LF (`\n`) and CRLF (`\r\n`) line endings, quoted scalars (`'...'`, `"..."`),
/// block scalars (`>`, `>-`, `>+`, `|`, `|-`, `|+`), and inline/block `tags` lists.
pub fn parse_skill_markdown(content: &str) -> Result<SkillFrontmatter, AgyLazyError> {
    let stripped = content.strip_prefix('\u{feff}').unwrap_or(content);
    let normalized = stripped.replace("\r\n", "\n");
    let rest = normalized
        .strip_prefix("---\n")
        .ok_or_else(|| parse_err("SKILL.md must begin with a YAML frontmatter '---' delimiter"))?;

    let mut yaml_lines: Vec<&str> = Vec::new();
    let mut body_start_offset: Option<usize> = None;
    let mut offset = 0usize;

    for segment in rest.split_inclusive('\n') {
        let line = segment.strip_suffix('\n').unwrap_or(segment);
        let trimmed = line.trim_end_matches([' ', '\t']);
        if trimmed == "---" || trimmed == "..." {
            body_start_offset = Some(offset + segment.len());
            break;
        }
        yaml_lines.push(line);
        offset += segment.len();
    }

    let body = match body_start_offset {
        Some(pos) => rest[pos..].trim_start_matches('\n').to_string(),
        None => {
            return Err(parse_err(
                "SKILL.md frontmatter is missing a closing '---' delimiter",
            ));
        }
    };

    let mut name: Option<String> = None;
    let mut description = String::new();
    let mut tags: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < yaml_lines.len() {
        let line = yaml_lines[idx];
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }

        // Ignore continuation lines belonging to unsupported top-level nested keys.
        if line.starts_with([' ', '\t']) {
            idx += 1;
            continue;
        }

        let Some((raw_key, raw_value)) = line.split_once(':') else {
            return Err(parse_err(format!(
                "invalid YAML frontmatter line {}: expected 'key: value'",
                idx + 1
            )));
        };

        let key = raw_key.trim();
        let value = raw_value.trim_start();
        idx += 1;

        match key {
            "name" => {
                let parsed = parse_scalar_or_block(value, &yaml_lines, &mut idx)?;
                if !parsed.is_empty() {
                    name = Some(parsed);
                }
            }
            "description" => {
                description = parse_scalar_or_block(value, &yaml_lines, &mut idx)?;
            }
            "tags" => {
                tags = parse_string_list(value, &yaml_lines, &mut idx)?;
            }
            _ => {
                // Consume indented block children for unrecognized frontmatter keys cleanly.
                while idx < yaml_lines.len() {
                    let next = yaml_lines[idx];
                    if next.trim().is_empty() || next.starts_with([' ', '\t']) {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
        }
    }

    Ok(SkillFrontmatter {
        name,
        description,
        tags,
        body,
    })
}

fn parse_scalar_or_block(
    value: &str,
    lines: &[&str],
    idx: &mut usize,
) -> Result<String, AgyLazyError> {
    let trimmed = value.trim();
    if let Some(block_spec) = parse_block_indicator(trimmed) {
        return Ok(collect_block_scalar(block_spec, lines, idx));
    }
    if trimmed.starts_with('\'') || trimmed.starts_with('"') {
        return parse_inline_scalar(trimmed);
    }
    let first = strip_inline_comment(trimmed).trim();
    let mut parts: Vec<String> = Vec::new();
    if !first.is_empty() {
        parts.push(first.to_string());
    }
    while *idx < lines.len() {
        let line = lines[*idx];
        let line_trimmed = line.trim();
        if line_trimmed.is_empty() {
            let has_more_indented = lines[*idx + 1..]
                .iter()
                .find(|l| !l.trim().is_empty())
                .is_some_and(|l| l.starts_with([' ', '\t']));
            if has_more_indented {
                *idx += 1;
                continue;
            }
            break;
        }
        if !line.starts_with([' ', '\t']) {
            break;
        }
        let cleaned = strip_inline_comment(line_trimmed).trim();
        if !cleaned.is_empty() {
            parts.push(cleaned.to_string());
        }
        *idx += 1;
    }
    Ok(parts.join(" "))
}

#[derive(Clone, Copy)]
enum BlockStyle {
    Folded,
    Literal,
}

#[derive(Clone, Copy)]
enum Chomp {
    Clip,
    Strip,
    Keep,
}

#[derive(Clone, Copy)]
struct BlockSpec {
    style: BlockStyle,
    chomp: Chomp,
}

fn parse_block_indicator(value: &str) -> Option<BlockSpec> {
    let mut chars = value.chars();
    let style = match chars.next()? {
        '>' => BlockStyle::Folded,
        '|' => BlockStyle::Literal,
        _ => return None,
    };

    let mut chomp = Chomp::Clip;
    for ch in chars {
        match ch {
            '-' => chomp = Chomp::Strip,
            '+' => chomp = Chomp::Keep,
            '0'..='9' => {}
            ' ' | '\t' => break,
            '#' => break,
            _ => return None,
        }
    }

    Some(BlockSpec { style, chomp })
}

fn collect_block_scalar(spec: BlockSpec, lines: &[&str], idx: &mut usize) -> String {
    let mut raw_block: Vec<&str> = Vec::new();
    let mut base_indent: Option<usize> = None;

    while *idx < lines.len() {
        let line = lines[*idx];
        if line.trim().is_empty() {
            raw_block.push("");
            *idx += 1;
            continue;
        }

        let indent = leading_spaces(line);
        if indent == 0 {
            break;
        }
        let target_indent = match base_indent {
            Some(existing) => existing,
            None => {
                base_indent = Some(indent);
                indent
            }
        };
        if indent < target_indent {
            break;
        }

        raw_block.push(&line[target_indent..]);
        *idx += 1;
    }

    let mut trailing_empty = 0usize;
    while matches!(raw_block.last(), Some(&"")) {
        raw_block.pop();
        trailing_empty += 1;
    }

    let mut out = match spec.style {
        BlockStyle::Literal => raw_block.join("\n"),
        BlockStyle::Folded => fold_lines(&raw_block),
    };

    match spec.chomp {
        Chomp::Strip => {}
        Chomp::Clip => {
            if !out.is_empty() {
                out.push('\n');
            }
        }
        Chomp::Keep => {
            if !out.is_empty() || trailing_empty > 0 {
                for _ in 0..=trailing_empty {
                    out.push('\n');
                }
            }
        }
    }

    match spec.chomp {
        Chomp::Strip => out.trim_end_matches('\n').to_string(),
        _ => out,
    }
}

fn fold_lines(lines: &[&str]) -> String {
    let mut out = String::new();
    let mut prev_empty = false;

    for (i, line) in lines.iter().enumerate() {
        if line.is_empty() {
            out.push('\n');
            prev_empty = true;
            continue;
        }
        if i > 0 && !prev_empty {
            out.push(' ');
        }
        out.push_str(line);
        prev_empty = false;
    }

    out
}

fn parse_inline_scalar(raw: &str) -> Result<String, AgyLazyError> {
    if let Some(rest) = raw.strip_prefix('\'') {
        return parse_single_quoted(rest);
    }
    if let Some(rest) = raw.strip_prefix('"') {
        return parse_double_quoted(rest);
    }
    Ok(strip_inline_comment(raw).trim().to_string())
}

fn parse_single_quoted(rest: &str) -> Result<String, AgyLazyError> {
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    let mut closed = false;

    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.peek() == Some(&'\'') {
                out.push('\'');
                chars.next();
            } else {
                closed = true;
                break;
            }
        } else {
            out.push(ch);
        }
    }

    if !closed {
        return Err(parse_err(
            "unterminated single-quoted scalar in SKILL.md frontmatter",
        ));
    }

    Ok(out)
}

fn parse_double_quoted(rest: &str) -> Result<String, AgyLazyError> {
    let mut out = String::new();
    let mut chars = rest.chars();
    let mut closed = false;

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                closed = true;
                break;
            }
            '\\' => {
                let escaped = chars
                    .next()
                    .ok_or_else(|| parse_err("dangling escape sequence in SKILL.md frontmatter"))?;
                match escaped {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '/' => out.push('/'),
                    '0' => out.push('\0'),
                    'b' => out.push('\x08'),
                    'f' => out.push('\x0c'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            let h = chars.next().ok_or_else(|| {
                                parse_err("truncated '\\uXXXX' escape in SKILL.md frontmatter")
                            })?;
                            hex.push(h);
                        }
                        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(parse_err(format!(
                                "invalid hex digits in '\\u{hex}' escape in SKILL.md frontmatter"
                            )));
                        }
                        let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                            parse_err(format!(
                                "invalid hex digits in '\\u{hex}' escape in SKILL.md frontmatter"
                            ))
                        })?;
                        let decoded = char::from_u32(code).ok_or_else(|| {
                            parse_err(format!(
                                "invalid Unicode scalar value '\\u{hex}' in SKILL.md frontmatter"
                            ))
                        })?;
                        out.push(decoded);
                    }
                    other => {
                        return Err(parse_err(format!(
                            "unsupported escape '\\{other}' in SKILL.md frontmatter"
                        )));
                    }
                }
            }
            other => out.push(other),
        }
    }

    if !closed {
        return Err(parse_err(
            "unterminated double-quoted scalar in SKILL.md frontmatter",
        ));
    }

    Ok(out)
}

fn parse_string_list(
    value: &str,
    lines: &[&str],
    idx: &mut usize,
) -> Result<Vec<String>, AgyLazyError> {
    let trimmed = strip_inline_comment(value).trim();
    if trimmed.starts_with('[') {
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| parse_err("unterminated flow list for 'tags' in SKILL.md"))?;
        if inner.trim().is_empty() {
            return Ok(Vec::new());
        }
        let mut items = Vec::new();
        for part in split_flow_items(inner) {
            let parsed = parse_inline_scalar(part.trim())?;
            if !parsed.is_empty() {
                items.push(parsed);
            }
        }
        return Ok(items);
    }

    if !trimmed.is_empty() {
        return Ok(vec![parse_inline_scalar(trimmed)?]);
    }

    let mut items = Vec::new();
    while *idx < lines.len() {
        let line = lines[*idx];
        let line_trimmed = line.trim();
        if line_trimmed.is_empty() || line_trimmed.starts_with('#') {
            *idx += 1;
            continue;
        }
        if !line.starts_with([' ', '\t']) && !line_trimmed.starts_with('-') {
            break;
        }
        if let Some(entry) = line_trimmed.strip_prefix('-') {
            let parsed = parse_inline_scalar(entry.trim())?;
            if !parsed.is_empty() {
                items.push(parsed);
            }
            *idx += 1;
        } else {
            break;
        }
    }

    Ok(items)
}

fn split_flow_items(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (byte_idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ',' if !in_single && !in_double => {
                parts.push(&inner[start..byte_idx]);
                start = byte_idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    parts
}

fn is_quote_start_boundary(bytes: &[u8], i: usize) -> bool {
    i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'[' | b',')
}

fn strip_inline_comment(input: &str) -> &str {
    let bytes = input.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => {
                if in_single {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                } else if is_quote_start_boundary(bytes, i) {
                    in_single = true;
                }
            }
            b'"' if !in_single => {
                if in_double {
                    in_double = false;
                } else if is_quote_start_boundary(bytes, i) {
                    in_double = true;
                }
            }
            b'#' if !in_single
                && !in_double
                && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') =>
            {
                return &input[..i];
            }
            _ => {}
        }
        i += 1;
    }
    input
}

fn leading_spaces(line: &str) -> usize {
    line.chars().take_while(|&c| c == ' ').count()
}

pub(crate) fn parse_err(message: impl Into<String>) -> AgyLazyError {
    AgyLazyError::new(ErrorCode::DiscoveryParseError, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bom_quoted_hash_in_flow_list_yaml_escapes_and_plain_continuation() {
        let raw = concat!(
            "\u{feff}---\n",
            "name: \"tool\\0\\b\\f\\u0041\"\n",
            "description:\n",
            "  first line\n",
            "  second line # trailing comment\n",
            "tags: [\"c # sharp\", 'note # two'] # list comment\n",
            "---\n",
            "Body text\n",
        );
        let fm = parse_skill_markdown(raw).unwrap();
        assert_eq!(fm.name.as_deref(), Some("tool\0\x08\x0cA"));
        assert_eq!(fm.description, "first line second line");
        assert_eq!(fm.tags, vec!["c # sharp", "note # two"]);
        assert_eq!(fm.body, "Body text\n");
    }

    #[test]
    fn rejects_invalid_unicode_escape() {
        let bad_hex = "---\nname: \"\\uZZZZ\"\n---\nbody\n";
        assert!(parse_skill_markdown(bad_hex).is_err());
        let signed_hex = "---\nname: \"\\u+123\"\n---\nbody\n";
        assert!(parse_skill_markdown(signed_hex).is_err());
        let surrogate = "---\nname: \"\\uD800\"\n---\nbody\n";
        assert!(parse_skill_markdown(surrogate).is_err());
    }

    #[test]
    fn strip_inline_comment_ignores_mid_token_quotes() {
        let raw = concat!(
            "---\n",
            "name: 5\" display # real comment\n",
            "description: Don't break this # real comment\n",
            "tags: ['it''s # fine', \"a # b\"] # list comment\n",
            "---\n",
            "body\n",
        );
        let fm = parse_skill_markdown(raw).unwrap();
        assert_eq!(fm.name.as_deref(), Some("5\" display"));
        assert_eq!(fm.description, "Don't break this");
        assert_eq!(fm.tags, vec!["it's # fine", "a # b"]);
    }
}
