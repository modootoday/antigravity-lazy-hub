use crate::cursor::{decode_cursor, encode_cursor, query_fingerprint};
use crate::search::{rank_items, splitmix64, IndexStats, IndexedDoc, RankInput};
use crate::semantic::{DenseMatrix, EmbeddingsPack};
use crate::text::{compact_summary, truncate_utf8_chars};
use agy_lazy_contracts::{
    CatalogIndexPort, CatalogItem, LazyFindInput, LazyFindOutput, LazyFindResultItem,
    LazyInspectInput, LazyInspectOutput, RetrievalConfig, MAX_FIND_LIMIT, MAX_INSPECT_MAX_CHARS,
    MAX_SUMMARY_CHARS, MIN_INSPECT_MAX_CHARS,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// Unified in-memory skill and MCP tool catalog supporting precedence-aware deduplication,
/// pre-indexed `BM25F` + TDWA dense vector + `RRF` hybrid search, deterministic cursor
/// pagination (`CURSOR_VERSION = 2`), and bounded `inspect` lookups.
#[derive(Debug, Clone)]
pub struct CatalogRegistry {
    items: BTreeMap<String, IndexedDoc>,
    stats: IndexStats,
    matrix: DenseMatrix,
    retrieval: RetrievalConfig,
    embeddings_pack: Option<EmbeddingsPack>,
    embeddings_digest: u64,
    last_embeddings_warning: Option<String>,
    catalog_items_hash: u64,
}

impl Default for CatalogRegistry {
    fn default() -> Self {
        Self::with_retrieval_config(RetrievalConfig::default())
    }
}

impl CatalogRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a registry configured with custom [`RetrievalConfig`].
    ///
    /// If `retrieval.embeddings_path` is set, attempts to load and validate the external
    /// `embeddings.json` pack; on missing/invalid pack, falls back gracefully to built-in
    /// TDWA feature-hashed vectors and records the reason in [`Self::last_embeddings_warning`].
    pub fn with_retrieval_config(retrieval: RetrievalConfig) -> Self {
        let mut reg = Self {
            items: BTreeMap::new(),
            stats: IndexStats::default(),
            matrix: DenseMatrix::default(),
            retrieval,
            embeddings_pack: None,
            embeddings_digest: 0,
            last_embeddings_warning: None,
            catalog_items_hash: 0,
        };
        if let Some(path) = reg.retrieval.embeddings_path.clone() {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                if let Err(err) = reg.load_embeddings_pack(Path::new(trimmed)) {
                    reg.last_embeddings_warning = Some(err);
                }
            }
        }
        reg
    }

    /// Active retrieval configuration.
    pub fn retrieval_config(&self) -> &RetrievalConfig {
        &self.retrieval
    }

    /// Load and activate an external `embeddings.json` plug-in pack from `path`.
    ///
    /// On error, keeps the current/built-in TDWA vectors active and records the warning.
    pub fn load_embeddings_pack(&mut self, path: &Path) -> Result<(), String> {
        match EmbeddingsPack::from_file(path) {
            Ok(pack) => {
                self.embeddings_digest = pack.digest();
                self.embeddings_pack = Some(pack);
                self.last_embeddings_warning = None;
                Ok(())
            }
            Err(err) => {
                self.last_embeddings_warning = Some(err.clone());
                Err(err)
            }
        }
    }

    /// Install an already-validated external [`EmbeddingsPack`].
    pub fn set_embeddings_pack(&mut self, pack: EmbeddingsPack) {
        self.embeddings_digest = pack.digest();
        self.embeddings_pack = Some(pack);
        self.last_embeddings_warning = None;
    }

    /// Clear any external [`EmbeddingsPack`], reverting strictly to built-in TDWA vectors.
    pub fn clear_embeddings_pack(&mut self) {
        self.embeddings_pack = None;
        self.embeddings_digest = 0;
    }

    /// Last warning produced when loading an external `embeddings.json` pack, if any.
    pub fn last_embeddings_warning(&self) -> Option<&str> {
        self.last_embeddings_warning.as_deref()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Deterministic 64-bit generation epoch derived from all indexed items,
    /// active embeddings pack, and ranking config (order-independent across reloads;
    /// invalidates pagination cursors on any add, remove, update, pack, or retrieval change).
    pub fn catalog_epoch(&self) -> u64 {
        let mut h = self.catalog_items_hash ^ (self.items.len() as u64).rotate_left(17);
        h = splitmix64(h ^ self.embeddings_digest.rotate_left(31));
        let r = &self.retrieval;
        h = splitmix64(h ^ r.bm25f_weights.name.to_bits());
        h = splitmix64(h ^ r.bm25f_weights.tags.to_bits());
        h = splitmix64(h ^ r.bm25f_weights.summary.to_bits());
        h = splitmix64(h ^ r.bm25f_weights.args.to_bits());
        h = splitmix64(h ^ u64::from(r.rrf_k));
        let flags = u64::from(r.enable_synonyms) | (u64::from(r.enable_semantic_rrf) << 1);
        splitmix64(h ^ flags)
    }

    /// Inspect an item by canonical `id`, enforcing `max_chars` and optional `include_examples`.
    pub fn inspect(&self, input: &LazyInspectInput) -> Option<LazyInspectOutput> {
        let item = &self.items.get(&input.id)?.item;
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
    /// Insert or deduplicate an item by `id`, maintaining pre-indexed TF lists,
    /// incremental `IndexStats`, trigrams, and the contiguous TDWA dense matrix.
    ///
    /// When an entry with the same `id` already exists, the higher-precedence source wins:
    /// `workspace` > `workspace:*` > `global` > `global:*` > `extra` > custom.
    /// Equal-precedence updates replace the previous item.
    fn upsert(&mut self, item: CatalogItem) {
        let existing_row = if let Some(existing) = self.items.get(&item.id) {
            if source_precedence(&existing.item.source) > source_precedence(&item.source) {
                return;
            }
            Some(existing.tdwa_row)
        } else {
            None
        };

        let id = item.id.clone();
        let doc = match existing_row {
            Some(row) => {
                let (new_doc, vec) = IndexedDoc::build(item, &self.retrieval, row);
                self.matrix.set_row(row, &vec);
                new_doc
            }
            None => {
                let row = self.items.len();
                let (new_doc, vec) = IndexedDoc::build(item, &self.retrieval, row);
                let actual_row = self.matrix.push_row(&vec);
                debug_assert_eq!(actual_row, row);
                new_doc
            }
        };

        self.stats.add_doc(&doc);
        self.catalog_items_hash = self.catalog_items_hash.wrapping_add(doc.doc_hash);
        if let Some(old_doc) = self.items.insert(id, doc) {
            self.stats.remove_doc(&old_doc);
            self.catalog_items_hash = self.catalog_items_hash.wrapping_sub(old_doc.doc_hash);
        }
    }

    fn get(&self, id: &str) -> Option<CatalogItem> {
        self.items.get(id).map(|doc| doc.item.clone())
    }

    fn search(&self, input: &LazyFindInput) -> LazyFindOutput {
        let limit = input.limit.clamp(1, MAX_FIND_LIMIT) as usize;
        let ranked = rank_items(RankInput {
            catalog: &self.items,
            stats: &self.stats,
            matrix: &self.matrix,
            external_pack: self.embeddings_pack.as_ref(),
            config: &self.retrieval,
            query: &input.query,
            kind: input.kind,
            source_filter: input.source.as_deref(),
        });
        let total = ranked.len();
        let fp = query_fingerprint(input, self.catalog_epoch());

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
        self.items.values().map(|doc| doc.item.clone()).collect()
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
