use crate::semantic::{
    dot_product, encode_doc_tdwa, encode_query_tdwa, is_nonzero, DenseMatrix, EmbeddingsPack,
    DEFAULT_DIM, MIN_COSINE, SEMANTIC_ONLY_MIN_COSINE,
};
use crate::synonyms::{self, SYNONYM_WEIGHT};
use crate::text::{intersect_sorted_u64, normalize_alias, tokenize, trigrams_u64};
use agy_lazy_contracts::{CatalogItem, CatalogItemKind, LazyFindKind, PinTier, RetrievalConfig};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

const BM25F_K1: f64 = 1.2;
const BM25F_B: [f64; 4] = [0.75, 0.75, 0.75, 0.75];

const FIELD_NAME: usize = 0;
const FIELD_TAGS: usize = 1;
const FIELD_SUMMARY: usize = 2;
const FIELD_ARGS: usize = 3;

const RRF_W_BM25: f64 = 1.0;
const RRF_W_SEM: f64 = 1.0;
const RRF_W_TRI: f64 = 0.5;

const MIN_TRIGRAM_DICE: f64 = 0.40;
const TRIGRAM_SCORE_SCALE: f64 = 1.5;

const MAX_SCHEMA_DEPTH: usize = 8;
const MAX_SCHEMA_TOKENS: usize = 512;
const MAX_ENUM_ENTRIES_PER_NODE: usize = 32;

pub(crate) struct ScoredItem<'a> {
    pub item: &'a CatalogItem,
    pub score: f64,
}

/// Pre-indexed representation of a [`CatalogItem`] maintained on `upsert()`
/// so `search(&self)` performs zero per-document re-tokenization.
#[derive(Debug, Clone)]
pub(crate) struct IndexedDoc {
    pub item: CatalogItem,
    pub tf: [Vec<(String, u32)>; 4],
    pub field_len: [usize; 4],
    pub all_terms: Vec<String>,
    pub id_lower: String,
    pub name_lower: String,
    pub id_suffix_lower: String,
    pub name_alias: String,
    pub source_lower: String,
    pub all_trigrams: Vec<u64>,
    pub token_trigrams: Vec<Vec<u64>>,
    pub tdwa_row: usize,
    pub doc_hash: u64,
}

impl IndexedDoc {
    /// Build a pre-indexed doc and compute its TDWA dense feature-hashed vector.
    pub(crate) fn build(
        item: CatalogItem,
        config: &RetrievalConfig,
        tdwa_row: usize,
    ) -> (Self, [f32; DEFAULT_DIM]) {
        let id_lower = item.id.to_lowercase();
        let name_lower = item.name.to_lowercase();
        let id_suffix_lower = id_lower.rsplit(':').next().unwrap_or("").to_string();
        let name_alias = normalize_alias(&item.name);
        let source_lower = item.source.to_lowercase();

        // Field 0: name + server_name + id suffix after last ':'.
        let mut name_tokens = tokenize(&item.name);
        if let Some(ref server) = item.server_name {
            name_tokens.extend(tokenize(server));
        }
        if !id_suffix_lower.is_empty() && id_suffix_lower != name_lower {
            name_tokens.extend(tokenize(&id_suffix_lower));
        }

        // Field 1: tags.
        let mut tag_tokens = Vec::new();
        for tag in &item.tags {
            tag_tokens.extend(tokenize(tag));
        }

        // Field 2: summary + description.
        let mut summary_tokens = tokenize(&item.summary);
        if !item.description.is_empty() && item.description != item.summary {
            summary_tokens.extend(tokenize(&item.description));
        }

        // Field 3: bounded recursive walk of input_schema properties keys and nested title/description.
        let args_tokens = match item.input_schema.as_ref() {
            Some(schema) => extract_schema_args(schema),
            None => Vec::new(),
        };

        // Build trigram indices from name + tags tokens (len >= 3 chars).
        let mut token_trigrams: Vec<Vec<u64>> = Vec::new();
        let mut all_trigrams: Vec<u64> = Vec::new();
        let mut seen_tri_tokens: HashSet<&str> = HashSet::new();
        for tok in name_tokens.iter().chain(tag_tokens.iter()) {
            if seen_tri_tokens.insert(tok.as_str()) {
                let tris = trigrams_u64(tok);
                if !tris.is_empty() {
                    all_trigrams.extend_from_slice(&tris);
                    token_trigrams.push(tris);
                }
            }
        }
        all_trigrams.sort_unstable();
        all_trigrams.dedup();

        let tf_name = build_tf_list(name_tokens);
        let tf_tags = build_tf_list(tag_tokens);
        let tf_summary = build_tf_list(summary_tokens);
        let tf_args = build_tf_list(args_tokens);

        let tf = [tf_name.0, tf_tags.0, tf_summary.0, tf_args.0];
        let field_len = [tf_name.1, tf_tags.1, tf_summary.1, tf_args.1];

        let mut all_terms: Vec<String> = Vec::with_capacity(
            tf[FIELD_NAME].len()
                + tf[FIELD_TAGS].len()
                + tf[FIELD_SUMMARY].len()
                + tf[FIELD_ARGS].len(),
        );
        for list in &tf {
            for (term, _) in list {
                all_terms.push(term.clone());
            }
        }
        all_terms.sort_unstable();
        all_terms.dedup();

        let tdwa_vec = encode_doc_tdwa(&tf, &config.bm25f_weights, config.enable_synonyms);

        let mut doc = Self {
            item,
            tf,
            field_len,
            all_terms,
            id_lower,
            name_lower,
            id_suffix_lower,
            name_alias,
            source_lower,
            all_trigrams,
            token_trigrams,
            tdwa_row,
            doc_hash: 0,
        };
        doc.doc_hash = compute_doc_hash(&doc);
        (doc, tdwa_vec)
    }
}

/// Deterministic order-independent 64-bit hash over a document's catalog identity and searchable fields.
fn compute_doc_hash(doc: &IndexedDoc) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let prime: u64 = 0x0000_0100_0000_01b3;

    let mut feed = |bytes: &[u8]| {
        hash ^= (bytes.len() as u64).to_be();
        hash = hash.wrapping_mul(prime);
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(prime);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(prime);
    };

    let item = &doc.item;
    feed(item.id.as_bytes());
    feed(&[match item.kind {
        CatalogItemKind::Skill => 1,
        CatalogItemKind::McpTool => 2,
    }]);
    feed(&[match item.tier {
        PinTier::Pinned => 1,
        PinTier::Lazy => 2,
        PinTier::Excluded => 3,
    }]);
    feed(item.source.as_bytes());
    feed(item.name.as_bytes());
    feed(item.summary.as_bytes());
    feed(item.description.as_bytes());
    match item.server_name.as_deref() {
        Some(srv) => {
            feed(&[1]);
            feed(srv.as_bytes());
        }
        None => feed(&[0]),
    }
    feed(&item.estimated_tokens.to_be_bytes());
    feed(&item.search_hits.to_be_bytes());
    feed(&(item.tags.len() as u64).to_be_bytes());
    for tag in &item.tags {
        feed(tag.as_bytes());
    }
    for len in doc.field_len {
        feed(&(len as u64).to_be_bytes());
    }
    feed(&(doc.tf.len() as u64).to_be_bytes());
    for tf_list in &doc.tf {
        feed(&(tf_list.len() as u64).to_be_bytes());
        for (term, tf) in tf_list {
            feed(term.as_bytes());
            feed(&(*tf as u64).to_be_bytes());
        }
    }
    match &item.input_schema {
        Some(schema) => {
            feed(&[1]);
            let canonical = serde_json::to_vec(schema).unwrap_or_default();
            feed(&canonical);
        }
        None => feed(&[0]),
    }
    feed(&(doc.all_terms.len() as u64).to_be_bytes());
    for term in &doc.all_terms {
        feed(term.as_bytes());
    }

    splitmix64(hash)
}

pub(crate) fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Incremental corpus-level statistics excluding `PinTier::Excluded` entries.
#[derive(Debug, Clone, Default)]
pub(crate) struct IndexStats {
    pub active_count: usize,
    pub total_field_len: [usize; 4],
    pub df: HashMap<String, usize>,
}

impl IndexStats {
    pub(crate) fn add_doc(&mut self, doc: &IndexedDoc) {
        if doc.item.tier == PinTier::Excluded {
            return;
        }
        self.active_count += 1;
        for (slot, &len) in self.total_field_len.iter_mut().zip(doc.field_len.iter()) {
            *slot += len;
        }
        for term in &doc.all_terms {
            *self.df.entry(term.clone()).or_insert(0) += 1;
        }
    }

    pub(crate) fn remove_doc(&mut self, doc: &IndexedDoc) {
        if doc.item.tier == PinTier::Excluded {
            return;
        }
        self.active_count = self.active_count.saturating_sub(1);
        for (slot, &len) in self.total_field_len.iter_mut().zip(doc.field_len.iter()) {
            *slot = slot.saturating_sub(len);
        }
        for term in &doc.all_terms {
            if let Some(count) = self.df.get_mut(term) {
                if *count <= 1 {
                    self.df.remove(term);
                } else {
                    *count -= 1;
                }
            }
        }
    }

    fn avg_field_len(&self) -> [f64; 4] {
        if self.active_count == 0 {
            return [1.0; 4];
        }
        let n = self.active_count as f64;
        [
            (self.total_field_len[0] as f64 / n).max(1.0),
            (self.total_field_len[1] as f64 / n).max(1.0),
            (self.total_field_len[2] as f64 / n).max(1.0),
            (self.total_field_len[3] as f64 / n).max(1.0),
        ]
    }
}

struct QueryTerm {
    term: String,
    weight: f64,
    is_literal: bool,
    trigrams: Vec<u64>,
    char_len: usize,
}

struct CandidateScore<'a> {
    doc: &'a IndexedDoc,
    bm25: f64,
    sem: f32,
    tri: f64,
    exact_tier: u8,
    r_bm25: Option<usize>,
    r_sem: Option<usize>,
    r_tri: Option<usize>,
}

pub(crate) struct RankInput<'a> {
    pub catalog: &'a BTreeMap<String, IndexedDoc>,
    pub stats: &'a IndexStats,
    pub matrix: &'a DenseMatrix,
    pub external_pack: Option<&'a EmbeddingsPack>,
    pub config: &'a RetrievalConfig,
    pub query: &'a str,
    pub kind: LazyFindKind,
    pub source_filter: Option<&'a str>,
}

/// Rank catalog items using pre-indexed `BM25F`, char-trigram typo rescue,
/// pure-Rust TDWA dense cosine (or optional external `EmbeddingsPack`),
/// and `RRF (k = config.rrf_k)` anchored by exact-match tier.
pub(crate) fn rank_items<'a>(params: RankInput<'a>) -> Vec<ScoredItem<'a>> {
    let RankInput {
        catalog,
        stats,
        matrix,
        external_pack,
        config,
        query,
        kind,
        source_filter,
    } = params;
    let query_trimmed = query.trim();
    let query_lower = query_trimmed.to_lowercase();
    let raw_terms = tokenize(query_trimmed);
    if raw_terms.is_empty() {
        return Vec::new();
    }
    let query_alias = normalize_alias(query_trimmed);

    // Deduplicate literal terms first (weight 1.0), then append 1-hop synonyms (weight 0.65).
    let mut literal_terms: Vec<String> = Vec::new();
    let mut term_index: HashMap<String, usize> = HashMap::new();
    let mut query_terms: Vec<QueryTerm> = Vec::new();

    for term in raw_terms {
        if !term_index.contains_key(&term) {
            let char_len = term.chars().count();
            let trigrams = if char_len >= 3 {
                trigrams_u64(&term)
            } else {
                Vec::new()
            };
            let idx = query_terms.len();
            term_index.insert(term.clone(), idx);
            literal_terms.push(term.clone());
            query_terms.push(QueryTerm {
                term,
                weight: 1.0,
                is_literal: true,
                trigrams,
                char_len,
            });
        }
    }

    let mut tdwa_query_terms = literal_terms.clone();
    if config.enable_synonyms {
        for lit in &literal_terms {
            let expanded = synonyms::expand(lit);
            if !expanded.is_empty() {
                for &syn in expanded {
                    if !term_index.contains_key(syn) {
                        let idx = query_terms.len();
                        term_index.insert(syn.to_string(), idx);
                        query_terms.push(QueryTerm {
                            term: syn.to_string(),
                            weight: SYNONYM_WEIGHT,
                            is_literal: false,
                            trigrams: Vec::new(),
                            char_len: 0,
                        });
                    }
                }
            } else {
                for piece in synonyms::split_hangul_compound(lit) {
                    if !tdwa_query_terms.iter().any(|t| t == piece) {
                        tdwa_query_terms.push(piece.to_string());
                    }
                    if !term_index.contains_key(piece) {
                        let idx = query_terms.len();
                        term_index.insert(piece.to_string(), idx);
                        query_terms.push(QueryTerm {
                            term: piece.to_string(),
                            weight: SYNONYM_WEIGHT,
                            is_literal: false,
                            trigrams: Vec::new(),
                            char_len: 0,
                        });
                    }
                    for &syn in synonyms::expand(piece) {
                        if !term_index.contains_key(syn) {
                            let idx = query_terms.len();
                            term_index.insert(syn.to_string(), idx);
                            query_terms.push(QueryTerm {
                                term: syn.to_string(),
                                weight: SYNONYM_WEIGHT,
                                is_literal: false,
                                trigrams: Vec::new(),
                                char_len: 0,
                            });
                        }
                    }
                }
            }
        }
    }

    // Precompute Lucene BM25 IDF once per query term.
    let n = stats.active_count as f64;
    let avg_lens = stats.avg_field_len();
    let safe_w = |w: f64| if w.is_finite() && w > 0.0 { w } else { 0.0 };
    let field_weights = [
        safe_w(config.bm25f_weights.name),
        safe_w(config.bm25f_weights.tags),
        safe_w(config.bm25f_weights.summary),
        safe_w(config.bm25f_weights.args),
    ];
    let active_bm25_terms: Vec<(usize, f64)> = query_terms
        .iter()
        .enumerate()
        .filter_map(|(idx, qt)| {
            let df = *stats.df.get(&qt.term).unwrap_or(&0);
            if df == 0 {
                return None;
            }
            let df_f = df as f64;
            let idf = (1.0 + (n - df_f + 0.5) / (df_f + 0.5)).ln();
            Some((idx, idf))
        })
        .collect();

    // Prepare semantic query vector (never mixing external pack space with built-in TDWA space).
    let ext_query_vec = if config.enable_semantic_rrf {
        external_pack.and_then(|pack| pack.encode_query(&literal_terms))
    } else {
        None
    };
    let using_external_pack = ext_query_vec.is_some();
    let tdwa_query_vec = if config.enable_semantic_rrf && !using_external_pack {
        let v = encode_query_tdwa(&tdwa_query_terms, config.enable_synonyms);
        if is_nonzero(&v) {
            Some(v)
        } else {
            None
        }
    } else {
        None
    };

    let source_filter_lower = source_filter
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    // Single pass over pre-indexed catalog docs (zero per-doc tokenization or allocation).
    let mut candidates: Vec<CandidateScore<'a>> = Vec::with_capacity(catalog.len());
    let mut matched_qt = vec![false; query_terms.len()];
    for doc in catalog.values() {
        if doc.item.tier == PinTier::Excluded {
            continue;
        }
        if !matches_kind(doc.item.kind, kind) {
            continue;
        }
        if let Some(ref filter) = source_filter_lower {
            if !doc.source_lower.contains(filter.as_str()) {
                continue;
            }
        }

        matched_qt.fill(false);

        // Field-weighted BM25F score (skipping terms with df == 0).
        let mut bm25 = 0.0f64;
        for &(qt_idx, idf) in &active_bm25_terms {
            let qt = &query_terms[qt_idx];
            let mut weighted_tf = 0.0f64;
            for f in 0..4 {
                if field_weights[f] == 0.0 || doc.field_len[f] == 0 {
                    continue;
                }
                let tf = lookup_tf(&doc.tf[f], &qt.term) as f64;
                if tf > 0.0 {
                    let norm_tf = tf
                        / (1.0 - BM25F_B[f] + BM25F_B[f] * (doc.field_len[f] as f64 / avg_lens[f]));
                    weighted_tf += field_weights[f] * norm_tf;
                }
            }
            if weighted_tf > 0.0 {
                matched_qt[qt_idx] = true;
                let term_factor = if !weighted_tf.is_finite() {
                    BM25F_K1 + 1.0
                } else {
                    let numer = weighted_tf * (BM25F_K1 + 1.0);
                    let denom = weighted_tf + BM25F_K1;
                    if numer.is_finite() && denom.is_finite() && denom > 0.0 {
                        numer / denom
                    } else {
                        BM25F_K1 + 1.0
                    }
                };
                bm25 += qt.weight * idf * term_factor;
            }
        }

        // Typo rescue: runs per unmatched literal query term (`char_len >= 3`).
        let mut tri = 0.0f64;
        if !doc.all_trigrams.is_empty() {
            for (qt_idx, qt) in query_terms.iter().enumerate() {
                if !qt.is_literal || matched_qt[qt_idx] || qt.char_len < 3 || qt.trigrams.is_empty()
                {
                    continue;
                }
                let min_shared = if qt.char_len >= 4 { 2 } else { 1 };
                if intersect_sorted_u64(&qt.trigrams, &doc.all_trigrams) < min_shared {
                    continue;
                }
                let q_len = qt.trigrams.len();
                let mut best_dice = 0.0f64;
                for doc_tok_tri in &doc.token_trigrams {
                    let d_len = doc_tok_tri.len();
                    if d_len > 4 * q_len || q_len > 4 * d_len {
                        continue;
                    }
                    let shared = intersect_sorted_u64(&qt.trigrams, doc_tok_tri);
                    if shared < min_shared {
                        continue;
                    }
                    let denom = (q_len + d_len) as f64;
                    let dice = (2.0 * shared as f64) / denom;
                    if dice >= MIN_TRIGRAM_DICE && dice > best_dice {
                        best_dice = dice;
                    }
                }
                if best_dice >= MIN_TRIGRAM_DICE {
                    tri += TRIGRAM_SCORE_SCALE * best_dice;
                }
            }
        }

        // Dense vector cosine similarity.
        let sem = if let (Some(pack), Some(ref q_vec)) = (external_pack, &ext_query_vec) {
            pack.item_vector(&doc.item.id)
                .map_or(0.0f32, |d_vec| dot_product(q_vec, d_vec))
        } else if let Some(ref q_vec) = tdwa_query_vec {
            dot_product(q_vec, matrix.row(doc.tdwa_row))
        } else {
            0.0f32
        };

        let exact_tier = exact_match_tier(doc, &query_lower, &query_alias);

        candidates.push(CandidateScore {
            doc,
            bm25,
            sem,
            tri,
            exact_tier,
            r_bm25: None,
            r_sem: None,
            r_tri: None,
        });
    }

    // Assign 1-based competition ranks for each active retrieval signal so tied scores
    // share the same rank and `usage_boost` can break genuine ties without overriding deltas.
    let mut order: Vec<usize> = (0..candidates.len()).collect();

    assign_competition_ranks(
        &mut candidates,
        &mut order,
        |c| c.bm25,
        |s| s > 0.0,
        |c, rank| c.r_bm25 = Some(rank),
    );

    if config.enable_semantic_rrf && (using_external_pack || tdwa_query_vec.is_some()) {
        assign_competition_ranks(
            &mut candidates,
            &mut order,
            |c| f64::from(c.sem),
            |s| s >= f64::from(MIN_COSINE),
            |c, rank| c.r_sem = Some(rank),
        );
    }

    assign_competition_ranks(
        &mut candidates,
        &mut order,
        |c| c.tri,
        |s| s > 0.0,
        |c, rank| c.r_tri = Some(rank),
    );

    // Fuse via Reciprocal Rank Fusion (RRF) with exact-match anchor safeguard.
    let k = config.rrf_k.max(1) as f64;
    let mut results: Vec<(u8, ScoredItem<'a>)> = Vec::new();
    for c in candidates {
        let sem_only_admitted = config.enable_semantic_rrf
            && if using_external_pack {
                c.sem >= MIN_COSINE
            } else {
                c.sem >= SEMANTIC_ONLY_MIN_COSINE
            };

        if c.r_bm25.is_none() && c.r_tri.is_none() && c.exact_tier == 0 && !sem_only_admitted {
            continue;
        }

        let rrf = c.r_bm25.map_or(0.0, |r| RRF_W_BM25 / (k + r as f64))
            + c.r_sem.map_or(0.0, |r| RRF_W_SEM / (k + r as f64))
            + c.r_tri.map_or(0.0, |r| RRF_W_TRI / (k + r as f64));

        if rrf > 0.0 || c.exact_tier > 0 {
            let usage_boost = (0.00002 * (1.0 + c.doc.item.search_hits as f64).ln()).min(0.0001);
            results.push((
                c.exact_tier,
                ScoredItem {
                    item: &c.doc.item,
                    score: rrf + usage_boost,
                },
            ));
        }
    }

    results.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.score.total_cmp(&a.1.score))
            .then_with(|| tier_rank(a.1.item.tier).cmp(&tier_rank(b.1.item.tier)))
            .then_with(|| a.1.item.id.cmp(&b.1.item.id))
    });

    results.into_iter().map(|(_, scored)| scored).collect()
}

fn exact_match_tier(doc: &IndexedDoc, query_lower: &str, query_alias: &str) -> u8 {
    if doc.id_lower == query_lower || doc.name_lower == query_lower {
        3
    } else if (!query_alias.is_empty() && doc.name_alias == query_alias)
        || doc.id_suffix_lower == query_lower
    {
        2
    } else if doc.name_lower.starts_with(query_lower)
        || (!query_alias.is_empty() && doc.name_alias.starts_with(query_alias))
    {
        1
    } else {
        0
    }
}

fn build_tf_list(mut tokens: Vec<String>) -> (Vec<(String, u32)>, usize) {
    let total_len = tokens.len();
    if total_len == 0 {
        return (Vec::new(), 0);
    }
    tokens.sort_unstable();
    let mut out: Vec<(String, u32)> = Vec::new();
    for tok in tokens {
        if let Some((last_tok, count)) = out.last_mut() {
            if *last_tok == tok {
                *count += 1;
                continue;
            }
        }
        out.push((tok, 1));
    }
    (out, total_len)
}

#[inline]
fn lookup_tf(tf_list: &[(String, u32)], term: &str) -> u32 {
    match tf_list.binary_search_by(|(k, _)| k.as_str().cmp(term)) {
        Ok(idx) => tf_list[idx].1,
        Err(_) => 0,
    }
}

/// Bounded recursive extraction of `input_schema` property keys and nested `title`/`description`.
fn extract_schema_args(schema: &Value) -> Vec<String> {
    let mut tokens = Vec::new();
    collect_schema_tokens(schema, 0, &mut tokens);
    tokens
}

fn collect_schema_tokens(value: &Value, depth: usize, out: &mut Vec<String>) {
    if depth >= MAX_SCHEMA_DEPTH || out.len() >= MAX_SCHEMA_TOKENS {
        return;
    }
    match value {
        Value::Object(map) => {
            if let Some(title) = map.get("title").and_then(Value::as_str) {
                extend_bounded(out, tokenize(title));
            }
            if let Some(desc) = map.get("description").and_then(Value::as_str) {
                extend_bounded(out, tokenize(desc));
            }
            if let Some(Value::Object(props)) = map.get("properties") {
                for (prop_name, prop_schema) in props {
                    if out.len() >= MAX_SCHEMA_TOKENS {
                        return;
                    }
                    extend_bounded(out, tokenize(prop_name));
                    collect_schema_tokens(prop_schema, depth + 1, out);
                }
            }
            if let Some(items) = map.get("items") {
                collect_schema_tokens(items, depth + 1, out);
            }
            for def_key in ["$defs", "definitions"] {
                if let Some(Value::Object(defs)) = map.get(def_key) {
                    for (def_name, def_schema) in defs {
                        if out.len() >= MAX_SCHEMA_TOKENS {
                            return;
                        }
                        extend_bounded(out, tokenize(def_name));
                        collect_schema_tokens(def_schema, depth + 1, out);
                    }
                }
            }
            if let Some(Value::Array(enum_vals)) = map.get("enum") {
                for val in enum_vals.iter().take(MAX_ENUM_ENTRIES_PER_NODE) {
                    if out.len() >= MAX_SCHEMA_TOKENS {
                        return;
                    }
                    if let Some(s) = val.as_str() {
                        extend_bounded(out, tokenize(s));
                    }
                }
            }
            for key in ["anyOf", "oneOf", "allOf"] {
                if let Some(Value::Array(variants)) = map.get(key) {
                    for variant in variants {
                        if out.len() >= MAX_SCHEMA_TOKENS {
                            return;
                        }
                        collect_schema_tokens(variant, depth + 1, out);
                    }
                }
            }
        }
        Value::Array(arr) => {
            for elem in arr {
                if out.len() >= MAX_SCHEMA_TOKENS {
                    return;
                }
                collect_schema_tokens(elem, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn extend_bounded(out: &mut Vec<String>, tokens: Vec<String>) {
    let remaining = MAX_SCHEMA_TOKENS.saturating_sub(out.len());
    if remaining == 0 {
        return;
    }
    out.extend(tokens.into_iter().take(remaining));
}

fn matches_kind(item_kind: CatalogItemKind, filter: LazyFindKind) -> bool {
    match filter {
        LazyFindKind::All => true,
        LazyFindKind::Skill => item_kind == CatalogItemKind::Skill,
        LazyFindKind::McpTool => item_kind == CatalogItemKind::McpTool,
    }
}

const fn tier_rank(tier: PinTier) -> u8 {
    match tier {
        PinTier::Pinned => 0,
        PinTier::Lazy => 1,
        PinTier::Excluded => 2,
    }
}

fn assign_competition_ranks(
    candidates: &mut [CandidateScore<'_>],
    order: &mut [usize],
    get_score: impl Fn(&CandidateScore<'_>) -> f64,
    include: impl Fn(f64) -> bool,
    set_rank: impl Fn(&mut CandidateScore<'_>, usize),
) {
    order.sort_by(|&a, &b| {
        get_score(&candidates[b])
            .total_cmp(&get_score(&candidates[a]))
            .then_with(|| {
                tier_rank(candidates[a].doc.item.tier).cmp(&tier_rank(candidates[b].doc.item.tier))
            })
            .then_with(|| candidates[a].doc.item.id.cmp(&candidates[b].doc.item.id))
    });
    let mut pos = 0usize;
    let mut current_rank = 0usize;
    let mut prev_score: Option<f64> = None;
    for &idx in order.iter() {
        let score = get_score(&candidates[idx]);
        if include(score) {
            pos += 1;
            if prev_score.is_none_or(|prev| (prev - score).abs() > 1e-12) {
                current_rank = pos;
                prev_score = Some(score);
            }
            set_rank(&mut candidates[idx], current_rank);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::Bm25fWeights;

    #[test]
    fn rank_items_guards_non_finite_bm25f_weights() {
        let config = RetrievalConfig {
            bm25f_weights: Bm25fWeights {
                name: f64::INFINITY,
                tags: f64::NAN,
                summary: -1.0,
                args: 1.0,
            },
            enable_semantic_rrf: false,
            ..RetrievalConfig::default()
        };
        let item = CatalogItem {
            id: "skill:inf".to_string(),
            kind: CatalogItemKind::Skill,
            name: "alpha".to_string(),
            source: "workspace".to_string(),
            summary: "alpha summary".to_string(),
            description: "alpha summary".to_string(),
            tier: PinTier::Lazy,
            estimated_tokens: 10,
            input_schema: Some(serde_json::json!({
                "type": "object",
                "properties": { "alpha": { "type": "string" } }
            })),
            skill_body: None,
            references: vec![],
            server_name: None,
            tags: vec!["alpha".to_string()],
            search_hits: 0,
        };
        let (doc, vec) = IndexedDoc::build(item, &config, 0);
        let mut stats = IndexStats::default();
        stats.add_doc(&doc);
        let mut matrix = DenseMatrix::default();
        matrix.push_row(&vec);
        let mut catalog = BTreeMap::new();
        catalog.insert(doc.item.id.clone(), doc);

        let hits = rank_items(RankInput {
            catalog: &catalog,
            stats: &stats,
            matrix: &matrix,
            external_pack: None,
            config: &config,
            query: "alpha",
            kind: LazyFindKind::All,
            source_filter: None,
        });
        assert_eq!(hits.len(), 1);
        assert!(hits[0].score.is_finite());
    }

    #[test]
    fn rank_items_saturates_huge_finite_bm25f_weights_without_nan() {
        let config = RetrievalConfig {
            bm25f_weights: Bm25fWeights {
                name: 1e308,
                tags: 1e308,
                summary: 1e308,
                args: 1e308,
            },
            enable_semantic_rrf: false,
            ..RetrievalConfig::default()
        };
        let item = CatalogItem {
            id: "skill:huge".to_string(),
            kind: CatalogItemKind::Skill,
            name: "alpha".to_string(),
            source: "workspace".to_string(),
            summary: "alpha summary".to_string(),
            description: "alpha summary".to_string(),
            tier: PinTier::Lazy,
            estimated_tokens: 10,
            input_schema: Some(serde_json::json!({
                "type": "object",
                "properties": { "alpha": { "type": "string" } }
            })),
            skill_body: None,
            references: vec![],
            server_name: None,
            tags: vec!["alpha".to_string()],
            search_hits: 0,
        };
        let (doc, vec) = IndexedDoc::build(item, &config, 0);
        let mut stats = IndexStats::default();
        stats.add_doc(&doc);
        let mut matrix = DenseMatrix::default();
        matrix.push_row(&vec);
        let mut catalog = BTreeMap::new();
        catalog.insert(doc.item.id.clone(), doc);

        let hits = rank_items(RankInput {
            catalog: &catalog,
            stats: &stats,
            matrix: &matrix,
            external_pack: None,
            config: &config,
            query: "alpha",
            kind: LazyFindKind::All,
            source_filter: None,
        });
        assert_eq!(hits.len(), 1);
        assert!(hits[0].score.is_finite());
    }
}
