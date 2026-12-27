use crate::cursor::{decode_cursor, encode_cursor, query_fingerprint};
use crate::search::rank_items;
use crate::text::{compact_summary, truncate_utf8_chars};
use agy_lazy_contracts::{
    CatalogIndexPort, CatalogItem, LazyFindInput, LazyFindOutput, LazyFindResultItem,
    LazyInspectInput, LazyInspectOutput, MAX_FIND_LIMIT, MAX_INSPECT_MAX_CHARS, MAX_SUMMARY_CHARS,
    MIN_INSPECT_MAX_CHARS,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Unified in-memory skill and MCP tool catalog supporting precedence-aware deduplication,
/// BM25 ranked search, deterministic cursor pagination, and bounded `inspect` lookups.
#[derive(Debug, Clone, Default)]
pub struct CatalogRegistry {
    items: BTreeMap<String, CatalogItem>,
}

impl CatalogRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Inspect an item by canonical `id`, enforcing `max_chars` and optional `include_examples`.
    pub fn inspect(&self, input: &LazyInspectInput) -> Option<LazyInspectOutput> {
        let item = self.items.get(&input.id)?;
        let budget = input
            .max_chars
            .clamp(MIN_INSPECT_MAX_CHARS, MAX_INSPECT_MAX_CHARS);

        let (description, desc_truncated) = truncate_utf8_chars(&item.description, budget);
        let remaining = budget.saturating_sub(description.chars().count());
        let mut truncated = desc_truncated;

        let (skill_body, references) = match &item.skill_body {
            Some(body) => {
                let (clipped_body, body_truncated) = truncate_utf8_chars(body, remaining);
                truncated |= body_truncated;
                (Some(clipped_body), Some(item.references.clone()))
            }
            None => (None, None),
        };

        let input_schema = match &item.input_schema {
            Some(schema_val) => {
                let (schema_map, schema_truncated) =
                    prepare_input_schema(schema_val, input.include_examples, remaining);
                truncated |= schema_truncated;
                Some(schema_map)
            }
            None => None,
        };

        let source = if item.source.is_empty() {
            None
        } else {
            Some(item.source.clone())
        };

        Some(LazyInspectOutput {
            id: item.id.clone(),
            kind: item.kind,
            name: item.name.clone(),
            source,
            description,
            input_schema,
            skill_body,
            references,
            truncated,
            estimated_tokens: Some(item.estimated_tokens),
        })
    }
}

impl CatalogIndexPort for CatalogRegistry {
    /// Insert or deduplicate an item by `id`.
    ///
    /// When an entry with the same `id` already exists, the higher-precedence source wins:
    /// `workspace` > `workspace:*` > `global` > `global:*` > `extra` > custom.
    /// Equal-precedence updates replace the previous item.
    fn upsert(&mut self, item: CatalogItem) {
        if let Some(existing) = self.items.get(&item.id) {
            if source_precedence(&existing.source) > source_precedence(&item.source) {
                return;
            }
        }
        self.items.insert(item.id.clone(), item);
    }

    fn get(&self, id: &str) -> Option<CatalogItem> {
        self.items.get(id).cloned()
    }

    fn search(&self, input: &LazyFindInput) -> LazyFindOutput {
        let limit = input.limit.clamp(1, MAX_FIND_LIMIT) as usize;
        let ranked = rank_items(
            &self.items,
            &input.query,
            input.kind,
            input.source.as_deref(),
        );
        let total = ranked.len();
        let fp = query_fingerprint(input);

        let offset = match input.cursor.as_deref() {
            None => 0,
            Some(cursor) => match decode_cursor(cursor, fp) {
                Some(pos) => pos,
                None => total,
            },
        };

        if offset >= total {
            return LazyFindOutput {
                items: Vec::new(),
                total,
                truncated: false,
                next_cursor: None,
            };
        }

        let end = (offset + limit).min(total);
        let page = ranked[offset..end]
            .iter()
            .map(|entry| {
                let raw_summary = if entry.item.summary.trim().is_empty() {
                    entry.item.description.as_str()
                } else {
                    entry.item.summary.as_str()
                };
                let summary = compact_summary(raw_summary, MAX_SUMMARY_CHARS);
                let source = if entry.item.source.is_empty() {
                    None
                } else {
                    Some(entry.item.source.clone())
                };
                LazyFindResultItem {
                    id: entry.item.id.clone(),
                    kind: entry.item.kind,
                    name: entry.item.name.clone(),
                    source,
                    summary,
                    tier: entry.item.tier,
                    score: entry.score,
                    estimated_tokens: Some(entry.item.estimated_tokens),
                    input_schema: None,
                }
            })
            .collect();

        let has_more = end < total;
        let next_cursor = if has_more {
            Some(encode_cursor(fp, end))
        } else {
            None
        };

        LazyFindOutput {
            items: page,
            total,
            truncated: has_more,
            next_cursor,
        }
    }

    fn all(&self) -> Vec<CatalogItem> {
        self.items.values().cloned().collect()
    }
}

fn source_precedence(source: &str) -> u8 {
    if source == "workspace" {
        40
    } else if source.starts_with("workspace:") {
        35
    } else if source == "global" {
        30
    } else if source.starts_with("global:") {
        25
    } else if source == "extra" || source.starts_with("extra:") {
        20
    } else {
        10
    }
}

fn prepare_input_schema(
    raw: &Value,
    include_examples: bool,
    max_chars: usize,
) -> (Map<String, Value>, bool) {
    let mut cleaned = raw.clone();
    if !include_examples {
        strip_examples(&mut cleaned);
    }

    let obj = match cleaned {
        Value::Object(map) => map,
        other => {
            let mut wrapper = Map::new();
            wrapper.insert("value".to_string(), other);
            wrapper
        }
    };

    let serialized_len = serde_json::to_string(&obj)
        .map(|s| s.chars().count())
        .unwrap_or(usize::MAX);
    if serialized_len <= max_chars {
        return (obj, false);
    }

    // Attempt 1: strip nested descriptions while preserving full property structure.
    let mut compact_val = Value::Object(obj.clone());
    strip_nested_descriptions(&mut compact_val);
    if let Value::Object(compact_map) = compact_val {
        let compact_len = serde_json::to_string(&compact_map)
            .map(|s| s.chars().count())
            .unwrap_or(usize::MAX);
        if compact_len <= max_chars {
            return (compact_map, true);
        }
    }

    // Attempt 2: return a bounded structural stub preserving type, required, and property names.
    let mut stub = Map::new();
    if let Some(t) = obj.get("type") {
        stub.insert("type".to_string(), t.clone());
    }
    if let Some(req) = obj.get("required") {
        stub.insert("required".to_string(), req.clone());
    }
    if let Some(Value::Object(props)) = obj.get("properties") {
        let keys: Vec<Value> = props.keys().map(|k| Value::String(k.clone())).collect();
        stub.insert("property_names".to_string(), Value::Array(keys));
    }
    stub.insert("_truncated".to_string(), Value::Bool(true));

    // Final safety bound in case `property_names` itself exceeds `max_chars`.
    let stub_len = serde_json::to_string(&stub)
        .map(|s| s.chars().count())
        .unwrap_or(usize::MAX);
    if stub_len > max_chars {
        stub.remove("property_names");
        stub.remove("required");
    }

    (stub, true)
}

fn strip_examples(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("examples");
            map.remove("example");
            for child in map.values_mut() {
                strip_examples(child);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                strip_examples(item);
            }
        }
        _ => {}
    }
}

fn strip_nested_descriptions(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if let Some(Value::Object(props)) = map.get_mut("properties") {
                for prop_val in props.values_mut() {
                    if let Value::Object(prop_obj) = prop_val {
                        prop_obj.remove("description");
                    }
                    strip_nested_descriptions(prop_val);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                strip_nested_descriptions(item);
            }
        }
        _ => {}
    }
}
