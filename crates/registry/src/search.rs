use crate::text::{normalize_alias, tokenize};
use agy_lazy_contracts::{CatalogItem, CatalogItemKind, LazyFindKind, PinTier};
use std::collections::{BTreeMap, BTreeSet};

const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;

const WEIGHT_NAME: f64 = 3.0;
const WEIGHT_TAGS: f64 = 2.5;
const WEIGHT_SOURCE: f64 = 1.5;
const WEIGHT_BODY: f64 = 1.0;

const BOOST_EXACT_ID_OR_NAME: f64 = 10.0;
const BOOST_EXACT_ALIAS: f64 = 6.0;
const BOOST_NAME_PREFIX: f64 = 2.5;

pub(crate) struct ScoredItem<'a> {
    pub item: &'a CatalogItem,
    pub score: f64,
}

struct DocTokens {
    name: Vec<String>,
    tags: Vec<String>,
    source: Vec<String>,
    body: Vec<String>,
    all_terms: BTreeSet<String>,
    total_len: usize,
}

impl DocTokens {
    fn from_item(item: &CatalogItem) -> Self {
        let mut name_raw = item.name.clone();
        if let Some(ref server) = item.server_name {
            name_raw.push(' ');
            name_raw.push_str(server);
        }
        let name = tokenize(&name_raw);
        let tags = item
            .tags
            .iter()
            .flat_map(|t| tokenize(t))
            .collect::<Vec<_>>();
        let source = tokenize(&item.source);
        let mut body_raw = String::with_capacity(item.summary.len() + item.description.len() + 1);
        body_raw.push_str(&item.summary);
        body_raw.push(' ');
        body_raw.push_str(&item.description);
        let body = tokenize(&body_raw);

        let total_len = name.len() + tags.len() + source.len() + body.len();
        let mut all_terms = BTreeSet::new();
        for t in name
            .iter()
            .chain(tags.iter())
            .chain(source.iter())
            .chain(body.iter())
        {
            all_terms.insert(t.clone());
        }

        Self {
            name,
            tags,
            source,
            body,
            all_terms,
            total_len,
        }
    }
}

/// Rank catalog items matching `(query, kind, source)` using Lucene-IDF BM25 plus
/// weighted name/tag/source/alias boosts.
pub(crate) fn rank_items<'a>(
    catalog: &'a BTreeMap<String, CatalogItem>,
    query: &str,
    kind: LazyFindKind,
    source_filter: Option<&str>,
) -> Vec<ScoredItem<'a>> {
    let query_trimmed = query.trim();
    let query_lower = query_trimmed.to_lowercase();
    let query_terms = tokenize(query_trimmed);
    if query_terms.is_empty() {
        return Vec::new();
    }
    let unique_query_terms: Vec<String> = {
        let mut seen = BTreeSet::new();
        query_terms
            .iter()
            .filter(|t| seen.insert((*t).clone()))
            .cloned()
            .collect()
    };
    let query_alias = normalize_alias(query_trimmed);

    // Pre-tokenize full catalog for stable IDF and average field length.
    let mut all_docs: Vec<(&'a CatalogItem, DocTokens)> = Vec::with_capacity(catalog.len());
    let mut doc_freq: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_tokens: usize = 0;

    for item in catalog.values() {
        if item.tier == PinTier::Excluded {
            continue;
        }
        let doc = DocTokens::from_item(item);
        total_tokens += doc.total_len;
        for term in &unique_query_terms {
            if doc.all_terms.contains(term) {
                *doc_freq.entry(term.clone()).or_insert(0) += 1;
            }
        }
        all_docs.push((item, doc));
    }

    let n = all_docs.len() as f64;
    let avg_doc_len = if n > 0.0 {
        (total_tokens as f64 / n).max(1.0)
    } else {
        1.0
    };

    let source_filter_lower = source_filter.map(|s| s.trim().to_lowercase());
    let mut results = Vec::new();

    for (item, doc) in all_docs {
        if !matches_kind(item.kind, kind) {
            continue;
        }
        if let Some(ref filter) = source_filter_lower {
            if !filter.is_empty() && !item.source.to_lowercase().contains(filter.as_str()) {
                continue;
            }
        }

        let mut score = 0.0f64;

        for term in &unique_query_terms {
            let df = *doc_freq.get(term).unwrap_or(&0) as f64;
            // Strictly non-negative Lucene BM25 IDF formula.
            let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();

            let tf_name = count_term(&doc.name, term) as f64;
            let tf_tags = count_term(&doc.tags, term) as f64;
            let tf_source = count_term(&doc.source, term) as f64;
            let tf_body = count_term(&doc.body, term) as f64;

            let weighted_tf = WEIGHT_NAME * tf_name
                + WEIGHT_TAGS * tf_tags
                + WEIGHT_SOURCE * tf_source
                + WEIGHT_BODY * tf_body;

            if weighted_tf > 0.0 {
                let norm = 1.0 - BM25_B + BM25_B * ((doc.total_len as f64) / avg_doc_len).max(0.1);
                let tf_component = (weighted_tf * (BM25_K1 + 1.0)) / (weighted_tf + BM25_K1 * norm);
                score += idf * tf_component;
            }
        }

        // Exact ID, name, alias, and prefix boosts.
        let id_lower = item.id.to_lowercase();
        let name_lower = item.name.to_lowercase();
        let name_alias = normalize_alias(&item.name);

        if id_lower == query_lower || name_lower == query_lower {
            score += BOOST_EXACT_ID_OR_NAME;
        } else if !query_alias.is_empty() && name_alias == query_alias {
            score += BOOST_EXACT_ALIAS;
        } else if name_lower.starts_with(&query_lower)
            || (!query_alias.is_empty() && name_alias.starts_with(&query_alias))
        {
            score += BOOST_NAME_PREFIX;
        } else if id_lower
            .rsplit(':')
            .next()
            .is_some_and(|suffix| suffix == query_lower)
        {
            score += BOOST_EXACT_ALIAS;
        }

        if score > 0.0 {
            results.push(ScoredItem { item, score });
        }
    }

    results.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| tier_rank(a.item.tier).cmp(&tier_rank(b.item.tier)))
            .then_with(|| a.item.id.cmp(&b.item.id))
    });

    results
}

fn count_term(tokens: &[String], needle: &str) -> usize {
    tokens.iter().filter(|t| t.as_str() == needle).count()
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
