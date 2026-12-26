use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const META_TOOL_FIND: &str = "lazy_find";
pub const META_TOOL_INSPECT: &str = "lazy_inspect";
pub const META_TOOL_CALL: &str = "lazy_call";

/// Wire representation of a single MCP tool definition returned by `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpToolDefinition {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Returns the 3 canonical unified meta-tool definitions with ultra-concise
/// descriptions and schemas staying well under the 400-token budget.
pub fn meta_tool_definitions() -> Vec<McpToolDefinition> {
    vec![
        McpToolDefinition {
            name: META_TOOL_FIND.to_string(),
            description: "Search skills/tools.".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["query"],
                "additionalProperties": false,
                "properties": {
                    "query": {"type": "string"},
                    "kind": {"enum": ["all", "skill", "mcp_tool"]},
                    "source": {"type": "string"},
                    "limit": {"type": "integer", "maximum": 20},
                    "cursor": {"type": "string"}
                }
            }),
        },
        McpToolDefinition {
            name: META_TOOL_INSPECT.to_string(),
            description: "Inspect skill/tool schema.".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["id"],
                "additionalProperties": false,
                "properties": {
                    "id": {"type": "string"},
                    "include_examples": {"type": "boolean"},
                    "max_chars": {"type": "integer", "maximum": 32768}
                }
            }),
        },
        McpToolDefinition {
            name: META_TOOL_CALL.to_string(),
            description: "Run skill or MCP tool.".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["id", "arguments"],
                "additionalProperties": false,
                "properties": {
                    "id": {"type": "string"},
                    "arguments": {"type": "object"},
                    "timeout_ms": {"type": "integer", "maximum": 300000}
                }
            }),
        },
    ]
}

/// Conservative upper-bound token estimate: `ceil(bytes / 3.5)`.
pub fn estimate_tokens_conservative(text: &str) -> u64 {
    ((text.len() as f64) / 3.5).ceil() as u64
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
