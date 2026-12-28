use agy_lazy_contracts::{
    CatalogItem, CatalogItemKind, PinCandidate, PinTier, TelemetryBreakdown, TelemetryEvent,
    TelemetryReport, TELEMETRY_SCHEMA_VERSION,
};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet};

/// Precomputed server-level eager token accounting matching `PinningEngine`:
/// pinning any MCP tool on a server exposes all non-excluded MCP tools sharing `server_name`.
/// Skills and MCP tools without `server_name` are billed individually by `estimated_tokens`.
pub(crate) struct ServerEagerAccounting<'a> {
    pub(crate) server_total_tokens: BTreeMap<&'a str, u64>,
    pub(crate) pinned_servers: BTreeSet<&'a str>,
    pub(crate) server_pinned_counts: BTreeMap<&'a str, usize>,
    pub(crate) total_pinned_tokens: u64,
}

impl<'a> ServerEagerAccounting<'a> {
    pub(crate) fn from_catalog(catalog: &'a [CatalogItem]) -> Self {
        let mut server_total_tokens: BTreeMap<&'a str, u64> = BTreeMap::new();
        let mut pinned_servers: BTreeSet<&'a str> = BTreeSet::new();
        let mut server_pinned_counts: BTreeMap<&'a str, usize> = BTreeMap::new();
        let mut total_pinned_tokens: u64 = 0;

        for item in catalog {
            if item.tier == PinTier::Excluded {
                continue;
            }
            match (item.kind, item.server_name.as_deref()) {
                (CatalogItemKind::McpTool, Some(srv)) => {
                    let entry = server_total_tokens.entry(srv).or_insert(0);
                    *entry = entry.saturating_add(item.estimated_tokens);
                    if item.tier == PinTier::Pinned {
                        pinned_servers.insert(srv);
                        *server_pinned_counts.entry(srv).or_insert(0) += 1;
                    }
                }
                _ => {
                    if item.tier == PinTier::Pinned {
                        total_pinned_tokens =
                            total_pinned_tokens.saturating_add(item.estimated_tokens);
                    }
                }
            }
        }

        for srv in &pinned_servers {
            if let Some(&srv_total) = server_total_tokens.get(srv) {
                total_pinned_tokens = total_pinned_tokens.saturating_add(srv_total);
            }
        }

        Self {
            server_total_tokens,
            pinned_servers,
            server_pinned_counts,
            total_pinned_tokens,
        }
    }
}

/// Pure input payload for computing a [`TelemetryReport`].
#[derive(Debug, Clone)]
pub struct TelemetryInput<'a> {
    pub turns: u64,
    pub meta_tool_tokens_per_turn: u64,
    pub promote_after_searches: u64,
    pub catalog: &'a [CatalogItem],
    pub events: &'a [TelemetryEvent],
    pub generated_at: DateTime<Utc>,
}

/// Pure in-memory calculator producing schema-aligned [`TelemetryReport`] values.
pub struct TelemetryCalculator;

impl TelemetryCalculator {
    /// Builds a [`TelemetryReport`] matching `schemas/telemetry-report.schema.json`.
    ///
    /// Accounting formulas (per `sot:agy-lazy/hybrid-pinning-policy`):
    /// - `baseline_static_tokens = turns * T_all_static` (sum of non-excluded catalog items)
    /// - `hybrid_tokens = turns * (T_pinned + T_meta) + search_turn_tokens_total + lazy_loaded_tokens_total`
    /// - `net_savings_tokens = baseline_static_tokens - hybrid_tokens`
    /// - `net_savings_ratio = net_savings_tokens / baseline_static_tokens` (0.0 if baseline is 0)
    /// - `inversion_detected = net_savings_tokens < 0`
    pub fn build_report(input: &TelemetryInput<'_>) -> TelemetryReport {
        let turns = input.turns.max(1);
        let threshold = input.promote_after_searches.max(1);

        let all_static_per_turn: u64 = input
            .catalog
            .iter()
            .filter(|item| item.tier != PinTier::Excluded)
            .map(|item| item.estimated_tokens)
            .fold(0u64, u64::saturating_add);

        let pinned_per_turn =
            ServerEagerAccounting::from_catalog(input.catalog).total_pinned_tokens;

        let mut search_turn_tokens_total: u64 = 0;
        let mut lazy_loaded_tokens_total: u64 = 0;
        let mut observed_find_hits: BTreeMap<&str, u64> = BTreeMap::new();

        for event in input.events {
            match event {
                TelemetryEvent::Find {
                    returned_ids,
                    estimated_tokens,
                    ..
                } => {
                    search_turn_tokens_total =
                        search_turn_tokens_total.saturating_add(*estimated_tokens);
                    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
                    for id in returned_ids {
                        if seen_ids.insert(id.as_str()) {
                            *observed_find_hits.entry(id.as_str()).or_insert(0) += 1;
                        }
                    }
                }
                TelemetryEvent::Inspect {
                    estimated_tokens, ..
                } => {
                    lazy_loaded_tokens_total =
                        lazy_loaded_tokens_total.saturating_add(*estimated_tokens);
                }
                TelemetryEvent::Call { .. } => {}
            }
        }

        let baseline_static_tokens = turns.saturating_mul(all_static_per_turn);
        let pinned_tokens_total = turns.saturating_mul(pinned_per_turn);
        let meta_tool_tokens_total = turns.saturating_mul(input.meta_tool_tokens_per_turn);
        let one_time_lazy_overhead =
            search_turn_tokens_total.saturating_add(lazy_loaded_tokens_total);

        let hybrid_tokens = pinned_tokens_total
            .saturating_add(meta_tool_tokens_total)
            .saturating_add(one_time_lazy_overhead);

        let net_savings_i128 = i128::from(baseline_static_tokens) - i128::from(hybrid_tokens);
        let net_savings_tokens =
            net_savings_i128.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        let net_savings_ratio = if baseline_static_tokens == 0 {
            0.0
        } else {
            net_savings_i128 as f64 / baseline_static_tokens as f64
        };

        let break_even_turn = compute_break_even_turn(
            all_static_per_turn,
            pinned_per_turn.saturating_add(input.meta_tool_tokens_per_turn),
            one_time_lazy_overhead,
        );

        let inversion_detected = net_savings_tokens < 0;

        let mut pin_candidates: Vec<PinCandidate> = input
            .catalog
            .iter()
            .filter(|item| item.tier == PinTier::Lazy)
            .filter_map(|item| {
                let event_hits = observed_find_hits
                    .get(item.id.as_str())
                    .copied()
                    .unwrap_or(0);
                let hits = item.search_hits.max(event_hits);
                if hits >= threshold {
                    Some(PinCandidate {
                        id: item.id.clone(),
                        kind: item.kind,
                        search_hits: hits,
                        estimated_tokens: item.estimated_tokens,
                        reason: format!(
                            "searched {hits} times >= promote_after_searches ({threshold})"
                        ),
                    })
                } else {
                    None
                }
            })
            .collect();

        pin_candidates.sort_by(|a, b| {
            b.search_hits
                .cmp(&a.search_hits)
                .then_with(|| a.id.cmp(&b.id))
        });

        TelemetryReport {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            generated_at: input.generated_at,
            turns,
            baseline_static_tokens,
            hybrid_tokens,
            breakdown: Some(TelemetryBreakdown {
                pinned_tokens_total: Some(pinned_tokens_total),
                meta_tool_tokens_total: Some(meta_tool_tokens_total),
                search_turn_tokens_total: Some(search_turn_tokens_total),
                lazy_loaded_tokens_total: Some(lazy_loaded_tokens_total),
            }),
            net_savings_tokens,
            net_savings_ratio,
            break_even_turn,
            inversion_detected,
            pin_candidates,
        }
    }
}

/// Computes the earliest turn `k >= 1` where:
/// `k * fixed_hybrid_per_turn + one_time_lazy_overhead <= k * static_per_turn`.
///
/// Returns `None` if hybrid cumulative cost never catches up to static loading.
pub fn compute_break_even_turn(
    static_per_turn: u64,
    fixed_hybrid_per_turn: u64,
    one_time_lazy_overhead: u64,
) -> Option<u64> {
    let per_turn_savings = i128::from(static_per_turn) - i128::from(fixed_hybrid_per_turn);
    if one_time_lazy_overhead == 0 {
        return (per_turn_savings >= 0).then_some(1);
    }
    if per_turn_savings <= 0 {
        return None;
    }
    let delta = per_turn_savings as u128;
    let overhead = u128::from(one_time_lazy_overhead);
    let turns = overhead.div_ceil(delta);
    u64::try_from(turns).ok()
}
