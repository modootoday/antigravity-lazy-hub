use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub const META_TOOL_FIND: &str = "lazy_find";
pub const META_TOOL_INSPECT: &str = "lazy_inspect";
pub const META_TOOL_CALL: &str = "lazy_call";

/// Wire representation of a single MCP tool definition returned by `tools/list`.
///
/// Field declaration order is intentionally ASCII-sorted (`description`,
/// `inputSchema`, `name`) so serialized JSON is byte-canonical for stable
/// prompt-caching prefixes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpToolDefinition {
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    pub name: String,
}

/// Recursively sorts every JSON object's keys in ASCII order for byte-canonical serialization.
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&str, Value> = map
                .iter()
                .map(|(k, v)| (k.as_str(), canonicalize_json(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_string(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Returns the 3 canonical unified meta-tool definitions with ultra-concise
/// descriptions and byte-canonical schemas staying well under the 400-token budget.
pub fn meta_tool_definitions() -> Vec<McpToolDefinition> {
    vec![
        McpToolDefinition {
            description: "Search skills/tools.".to_string(),
            input_schema: canonicalize_json(&json!({
                "additionalProperties": false,
                "properties": {
                    "cursor": {"type": "string"},
                    "include_schema": {"type": "boolean"},
                    "kind": {"enum": ["all", "skill", "mcp_tool"]},
                    "limit": {"maximum": 20, "type": "integer"},
                    "query": {"type": "string"},
                    "source": {"type": "string"}
                },
                "required": ["query"],
                "type": "object"
            })),
            name: META_TOOL_FIND.to_string(),
        },
        McpToolDefinition {
            description: "Inspect skill/tool schema.".to_string(),
            input_schema: canonicalize_json(&json!({
                "additionalProperties": false,
                "properties": {
                    "id": {"type": "string"},
                    "include_examples": {"type": "boolean"},
                    "max_chars": {"maximum": 32768, "type": "integer"},
                    "resource": {"type": "string"}
                },
                "required": ["id"],
                "type": "object"
            })),
            name: META_TOOL_INSPECT.to_string(),
        },
        McpToolDefinition {
            description: "Run tool/skill or Lua pipeline.".to_string(),
            input_schema: canonicalize_json(&json!({
                "additionalProperties": false,
                "properties": {
                    "arguments": {"type": "object"},
                    "cwd": {"type": "string"},
                    "id": {"type": "string"},
                    "max_result_chars": {"maximum": 65536, "type": "integer"},
                    "pipeline": {"type": "string"},
                    "select": {"items": {"type": "string"}, "type": "array"},
                    "timeout_ms": {"maximum": 300000, "type": "integer"}
                },
                "type": "object"
            })),
            name: META_TOOL_CALL.to_string(),
        },
    ]
}

/// Conservative upper-bound token estimate: `ceil(bytes / 3.5)`.
pub fn estimate_tokens_conservative(text: &str) -> u64 {
    agy_lazy_contracts::estimate_tokens_conservative(text)
}

/// Whitespace/punctuation token estimate counting alphanumeric words and
/// individual non-whitespace punctuation runs/symbols.
pub fn estimate_tokens_punct_split(text: &str) -> u64 {
    let mut count: u64 = 0;
    let mut in_word = false;
    let mut in_punct = false;

    for ch in text.chars() {
        if ch.is_whitespace() {
            in_word = false;
            in_punct = false;
        } else if ch.is_alphanumeric() || ch == '_' {
            if !in_word {
                count += 1;
                in_word = true;
                in_punct = false;
            }
        } else if !in_punct {
            count += 1;
            in_punct = true;
            in_word = false;
        }
    }

    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::MAX_META_TOOL_TOKENS;

    #[test]
    fn meta_tool_definitions_have_exact_three_tools() {
        let defs = meta_tool_definitions();
        let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            vec![META_TOOL_FIND, META_TOOL_INSPECT, META_TOOL_CALL]
        );
    }

    #[test]
    fn meta_tool_definitions_are_byte_canonical_and_exact_v05_wire_shape() {
        let defs = meta_tool_definitions();
        let serialized = serde_json::to_string(&defs).expect("serialize definitions");
        let parsed: Value = serde_json::from_str(&serialized).expect("parse serialized json");
        let canonical = canonicalize_json(&parsed);
        let canonical_str = serde_json::to_string(&canonical).expect("serialize canonical");

        assert_eq!(
            serialized, canonical_str,
            "meta-tool definitions must serialize identically to recursively ASCII-sorted JSON"
        );

        let expected = r#"[{"description":"Search skills/tools.","inputSchema":{"additionalProperties":false,"properties":{"cursor":{"type":"string"},"include_schema":{"type":"boolean"},"kind":{"enum":["all","skill","mcp_tool"]},"limit":{"maximum":20,"type":"integer"},"query":{"type":"string"},"source":{"type":"string"}},"required":["query"],"type":"object"},"name":"lazy_find"},{"description":"Inspect skill/tool schema.","inputSchema":{"additionalProperties":false,"properties":{"id":{"type":"string"},"include_examples":{"type":"boolean"},"max_chars":{"maximum":32768,"type":"integer"},"resource":{"type":"string"}},"required":["id"],"type":"object"},"name":"lazy_inspect"},{"description":"Run tool/skill or Lua pipeline.","inputSchema":{"additionalProperties":false,"properties":{"arguments":{"type":"object"},"cwd":{"type":"string"},"id":{"type":"string"},"max_result_chars":{"maximum":65536,"type":"integer"},"pipeline":{"type":"string"},"select":{"items":{"type":"string"},"type":"array"},"timeout_ms":{"maximum":300000,"type":"integer"}},"type":"object"},"name":"lazy_call"}]"#;
        assert_eq!(serialized, expected);
        assert_eq!(serialized.len(), 1059);
        assert_eq!(estimate_tokens_conservative(&serialized), 303);
    }

    #[test]
    fn combined_meta_tool_definitions_stay_under_400_tokens() {
        let defs = meta_tool_definitions();
        let serialized = serde_json::to_string(&defs).expect("serialize definitions");
        let conservative = estimate_tokens_conservative(&serialized);
        let punct = estimate_tokens_punct_split(&serialized);
        let per_char_ceil = ((serialized.chars().count() as f64) / 3.5).ceil() as u64;

        assert!(
            conservative < MAX_META_TOOL_TOKENS,
            "conservative bytes/3.5 token count {conservative} >= {MAX_META_TOOL_TOKENS} (bytes={}): {serialized}",
            serialized.len()
        );
        assert!(
            per_char_ceil < MAX_META_TOOL_TOKENS,
            "chars/3.5 token count {per_char_ceil} >= {MAX_META_TOOL_TOKENS}"
        );
        assert!(
            punct < MAX_META_TOOL_TOKENS,
            "whitespace/punctuation token count {punct} >= {MAX_META_TOOL_TOKENS}"
        );
    }
}
