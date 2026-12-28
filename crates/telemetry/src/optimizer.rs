use crate::calculator::ServerEagerAccounting;
use agy_lazy_contracts::{
    AgyLazyError, ApplyTiming, CatalogItem, CatalogItemKind, ErrorCode, OptimizationAction,
    OptimizationPlan, OptimizationRecommendation, PinTier, TelemetryEvent,
    OPTIMIZATION_PLAN_SCHEMA_VERSION,
};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet};

/// Default Exponential-Decay LFU half-life in days.
pub const DEFAULT_HALF_LIFE_DAYS: f64 = 7.0;

/// Default idle duration threshold (in days) before a `pinned` item becomes eligible for demotion.
pub const DEFAULT_DEMOTE_AFTER_IDLE_DAYS: f64 = 14.0;

/// Default minimum decayed score before a `lazy` item becomes eligible for promotion.
pub const DEFAULT_PROMOTE_SCORE_THRESHOLD: f64 = 3.0;

const SECONDS_PER_DAY: f64 = 86_400.0;
const WEIGHT_CALL_OK: f64 = 1.0;
const WEIGHT_CALL_ERR: f64 = 0.0;
const WEIGHT_INSPECT: f64 = 0.5;
const WEIGHT_FIND: f64 = 0.25;

/// Pure input payload for computing a session-boundary [`OptimizationPlan`].
#[derive(Debug, Clone)]
pub struct OptimizationInput<'a> {
    pub catalog: &'a [CatalogItem],
    pub events: &'a [TelemetryEvent],
    pub protected_ids: &'a BTreeSet<String>,
    pub generated_at: DateTime<Utc>,
    pub max_pinned_tokens: u64,
    pub half_life_days: f64,
    pub demote_after_idle_days: f64,
    pub promote_score_threshold: f64,
    pub inversion_detected: bool,
    pub baseline_net_savings_ratio: f64,
}

#[derive(Debug, Default)]
struct ItemUsageStats {
    decayed_score: f64,
    raw_hits: u64,
    call_count: u64,
    last_used_at: Option<DateTime<Utc>>,
}

struct PromoteCandidate<'a> {
    item: &'a CatalogItem,
    decayed_score: f64,
    raw_hits: u64,
    call_count: u64,
    last_used_at: Option<DateTime<Utc>>,
    idle_days: Option<f64>,
}

impl ItemUsageStats {
    fn record_score(&mut self, weight: f64, age_days: f64, half_life_days: f64) {
        if weight == 0.0 {
            return;
        }
        let decay = (-age_days / half_life_days).exp2();
        self.decayed_score += weight * decay;
    }

    fn record_active_use(&mut self, timestamp: DateTime<Utc>) {
        self.last_used_at = match self.last_used_at {
            Some(prev) if prev >= timestamp => Some(prev),
            _ => Some(timestamp),
        };
    }
}

/// Pure in-memory Exponential-Decay LFU optimizer producing session-boundary-only
/// [`OptimizationPlan`] snapshots aligned with `schemas/optimization-plan.schema.json`.
pub struct TelemetryOptimizer;

impl TelemetryOptimizer {
    /// Builds a deterministic [`OptimizationPlan`] without mutating live pinning state.
    ///
    /// Scoring formula (`f64::exp2`, clamping future timestamps to `0.0`):
    /// - `age_days = ((generated_at - event.timestamp).num_seconds() as f64 / 86_400.0).max(0.0)`
    /// - `decayed_score = sum(weight * 2^(-age_days / half_life_days))`
    /// - Weights: `Call { ok: true } = 1.0`, `Call { ok: false } = 0.0`, `Inspect = 0.5`,
    ///   `Find` (per unique `returned_ids` entry in the event) = `0.25`.
    /// - `last_used_at`: latest timestamp of `Inspect` or `Call { ok: true }` (passive `Find`
    ///   and failed `Call` events are excluded so stale pinned items still age out).
    ///
    /// Recommendations are always emitted with `apply_timing = ApplyTiming::SessionBoundary`.
    pub fn build_plan(input: &OptimizationInput<'_>) -> Result<OptimizationPlan, AgyLazyError> {
        validate_input(input)?;

        let mut stats_by_id: BTreeMap<&str, ItemUsageStats> = BTreeMap::new();
        let mut oldest_event_ts: Option<DateTime<Utc>> = None;

        for event in input.events {
            let ts = event_timestamp(event);
            oldest_event_ts = match oldest_event_ts {
                Some(prev) if prev <= ts => Some(prev),
                _ => Some(ts),
            };
            let age_days = compute_age_days(input.generated_at, ts);

            match event {
                TelemetryEvent::Find { returned_ids, .. } => {
                    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
                    for id in returned_ids {
                        if seen_ids.insert(id.as_str()) {
                            let entry = stats_by_id.entry(id.as_str()).or_default();
                            entry.raw_hits = entry.raw_hits.saturating_add(1);
                            entry.record_score(WEIGHT_FIND, age_days, input.half_life_days);
                        }
                    }
                }
                TelemetryEvent::Inspect { id, .. } => {
                    let entry = stats_by_id.entry(id.as_str()).or_default();
                    entry.record_score(WEIGHT_INSPECT, age_days, input.half_life_days);
                    entry.record_active_use(ts);
                }
                TelemetryEvent::Call { id, ok, .. } => {
                    let entry = stats_by_id.entry(id.as_str()).or_default();
                    entry.call_count = entry.call_count.saturating_add(1);
                    if *ok {
                        entry.record_score(WEIGHT_CALL_OK, age_days, input.half_life_days);
                        entry.record_active_use(ts);
                    } else {
                        entry.record_score(WEIGHT_CALL_ERR, age_days, input.half_life_days);
                    }
                }
            }
        }

        let mut accounting = ServerEagerAccounting::from_catalog(input.catalog);
        let current_pinned_tokens = accounting.total_pinned_tokens;

        let history_span_days = oldest_event_ts.map(|ts| compute_age_days(input.generated_at, ts));
        let demotion_guard_open =
            history_span_days.is_some_and(|span| span >= input.demote_after_idle_days);

        let mut projected_pinned_tokens = current_pinned_tokens;
        let mut recommendations: Vec<OptimizationRecommendation> = Vec::new();

        // Phase 1: compute demotions first to reclaim pinned token budget before promotions.
        // Sort eligible demotions by `id` before decrementing server-level pinned counts so
        // reclaimed server attribution is deterministic regardless of input catalog order.
        if demotion_guard_open {
            struct DemoteCandidate<'a> {
                item: &'a CatalogItem,
                decayed_score: f64,
                raw_hits: u64,
                call_count: u64,
                last_used_at: Option<DateTime<Utc>>,
                idle_days: Option<f64>,
                days: f64,
            }

            let mut demote_candidates: Vec<DemoteCandidate<'_>> = Vec::new();
            for item in input.catalog {
                if item.tier != PinTier::Pinned || input.protected_ids.contains(&item.id) {
                    continue;
                }
                let stats = stats_by_id.get(item.id.as_str());
                let decayed_score = ensure_finite_non_negative(
                    stats.map_or(0.0, |s| s.decayed_score),
                    "decayed_score",
                    &item.id,
                )?;
                let raw_hits = stats.map_or(0, |s| s.raw_hits);
                let call_count = stats.map_or(0, |s| s.call_count);
                let last_used_at = stats.and_then(|s| s.last_used_at);
                let idle_days = match last_used_at {
                    Some(ts) => Some(ensure_finite_non_negative(
                        compute_age_days(input.generated_at, ts),
                        "idle_days",
                        &item.id,
                    )?),
                    None => match history_span_days {
                        Some(span) => {
                            Some(ensure_finite_non_negative(span, "idle_days", &item.id)?)
                        }
                        None => None,
                    },
                };

                let Some(days) = idle_days else {
                    continue;
                };
                if days < input.demote_after_idle_days
                    || decayed_score >= input.promote_score_threshold
                {
                    continue;
                }

                demote_candidates.push(DemoteCandidate {
                    item,
                    decayed_score,
                    raw_hits,
                    call_count,
                    last_used_at,
                    idle_days,
                    days,
                });
            }

            demote_candidates.sort_by(|a, b| a.item.id.cmp(&b.item.id));

            for candidate in demote_candidates {
                let item = candidate.item;
                let reclaimed_tokens = match (item.kind, item.server_name.as_deref()) {
                    (CatalogItemKind::McpTool, Some(srv)) => {
                        if let Some(count) = accounting.server_pinned_counts.get_mut(srv) {
                            *count = count.saturating_sub(1);
                            if *count == 0 {
                                accounting.pinned_servers.remove(srv);
                                accounting
                                    .server_total_tokens
                                    .get(srv)
                                    .copied()
                                    .unwrap_or(0)
                            } else {
                                0
                            }
                        } else {
                            0
                        }
                    }
                    _ => item.estimated_tokens,
                };

                projected_pinned_tokens = projected_pinned_tokens.saturating_sub(reclaimed_tokens);
                let savings_delta = i64::try_from(reclaimed_tokens).unwrap_or(i64::MAX);
                let reason = format!(
                    "idle {:.2}d >= demote_after_idle_days ({:.2}d) and decayed_score ({:.4}) < promote_score_threshold ({:.4})",
                    candidate.days,
                    input.demote_after_idle_days,
                    candidate.decayed_score,
                    input.promote_score_threshold
                );

                recommendations.push(OptimizationRecommendation {
                    id: item.id.clone(),
                    kind: item.kind,
                    action: OptimizationAction::Demote,
                    current_tier: PinTier::Pinned,
                    target_tier: PinTier::Lazy,
                    decayed_score: candidate.decayed_score,
                    raw_hits: candidate.raw_hits,
                    call_count: candidate.call_count,
                    last_used_at: candidate.last_used_at,
                    idle_days: candidate.idle_days,
                    estimated_tokens: item.estimated_tokens,
                    estimated_savings_delta_tokens: savings_delta,
                    reason,
                });
            }
        }

        // Phase 2: gather eligible lazy promotion candidates and prioritize hottest items
        // strictly within remaining max_pinned_tokens budget.
        let mut promote_candidates: Vec<PromoteCandidate<'_>> = Vec::new();

        for item in input.catalog {
            if item.tier != PinTier::Lazy {
                continue;
            }
            let Some(stats) = stats_by_id.get(item.id.as_str()) else {
                continue;
            };
            let decayed_score =
                ensure_finite_non_negative(stats.decayed_score, "decayed_score", &item.id)?;
            if decayed_score < input.promote_score_threshold {
                continue;
            }
            let Some(last_used_ts) = stats.last_used_at else {
                continue;
            };
            let days = ensure_finite_non_negative(
                compute_age_days(input.generated_at, last_used_ts),
                "idle_days",
                &item.id,
            )?;
            if days >= input.demote_after_idle_days {
                continue;
            }
            promote_candidates.push(PromoteCandidate {
                item,
                decayed_score,
                raw_hits: stats.raw_hits,
                call_count: stats.call_count,
                last_used_at: Some(last_used_ts),
                idle_days: Some(days),
            });
        }

        promote_candidates.sort_by(|a, b| {
            b.decayed_score
                .total_cmp(&a.decayed_score)
                .then_with(|| a.item.estimated_tokens.cmp(&b.item.estimated_tokens))
                .then_with(|| a.item.id.cmp(&b.item.id))
        });

        for candidate in promote_candidates {
            let cost = match (candidate.item.kind, candidate.item.server_name.as_deref()) {
                (CatalogItemKind::McpTool, Some(srv)) => {
                    if accounting.pinned_servers.contains(srv) {
                        0
                    } else {
                        accounting
                            .server_total_tokens
                            .get(srv)
                            .copied()
                            .unwrap_or(candidate.item.estimated_tokens)
                    }
                }
                _ => candidate.item.estimated_tokens,
            };
            let Some(next_pinned_tokens) = projected_pinned_tokens.checked_add(cost) else {
                continue;
            };
            if next_pinned_tokens > input.max_pinned_tokens {
                continue;
            }
            projected_pinned_tokens = next_pinned_tokens;
            if candidate.item.kind == CatalogItemKind::McpTool {
                if let Some(srv) = candidate.item.server_name.as_deref() {
                    accounting.pinned_servers.insert(srv);
                }
            }

            let token_cost = i64::try_from(cost).unwrap_or(i64::MAX);
            let savings_delta = token_cost.saturating_neg();
            let reason = if input.inversion_detected {
                format!(
                    "decayed_score {:.4} >= promote_score_threshold ({:.4}); prioritizing overhead reduction during token inversion",
                    candidate.decayed_score, input.promote_score_threshold
                )
            } else {
                format!(
                    "decayed_score {:.4} >= promote_score_threshold ({:.4})",
                    candidate.decayed_score, input.promote_score_threshold
                )
            };

            recommendations.push(OptimizationRecommendation {
                id: candidate.item.id.clone(),
                kind: candidate.item.kind,
                action: OptimizationAction::Promote,
                current_tier: PinTier::Lazy,
                target_tier: PinTier::Pinned,
                decayed_score: candidate.decayed_score,
                raw_hits: candidate.raw_hits,
                call_count: candidate.call_count,
                last_used_at: candidate.last_used_at,
                idle_days: candidate.idle_days,
                estimated_tokens: candidate.item.estimated_tokens,
                estimated_savings_delta_tokens: savings_delta,
                reason,
            });
        }

        // Deterministic output ordering:
        // Demote before Promote, then estimated_savings_delta_tokens DESC, decayed_score DESC, id ASC.
        recommendations.sort_by(|a, b| {
            action_rank(a.action)
                .cmp(&action_rank(b.action))
                .then_with(|| {
                    b.estimated_savings_delta_tokens
                        .cmp(&a.estimated_savings_delta_tokens)
                })
                .then_with(|| b.decayed_score.total_cmp(&a.decayed_score))
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(OptimizationPlan {
            schema_version: OPTIMIZATION_PLAN_SCHEMA_VERSION,
            generated_at: input.generated_at,
            half_life_days: input.half_life_days,
            demote_after_idle_days: input.demote_after_idle_days,
            promote_score_threshold: input.promote_score_threshold,
            apply_timing: ApplyTiming::SessionBoundary,
            current_pinned_tokens,
            projected_pinned_tokens,
            max_pinned_tokens: input.max_pinned_tokens,
            inversion_detected: input.inversion_detected,
            baseline_net_savings_ratio: input.baseline_net_savings_ratio,
            recommendations,
        })
    }
}

fn validate_input(input: &OptimizationInput<'_>) -> Result<(), AgyLazyError> {
    if !input.half_life_days.is_finite() || input.half_life_days <= 0.0 {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "half_life_days must be finite and > 0.0 (got {})",
                input.half_life_days
            ),
        ));
    }
    if !input.demote_after_idle_days.is_finite() || input.demote_after_idle_days < 1.0 {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "demote_after_idle_days must be finite and >= 1.0 (got {})",
                input.demote_after_idle_days
            ),
        ));
    }
    if !input.promote_score_threshold.is_finite() || input.promote_score_threshold <= 0.0 {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "promote_score_threshold must be finite and > 0.0 (got {})",
                input.promote_score_threshold
            ),
        ));
    }
    if !input.baseline_net_savings_ratio.is_finite() {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "baseline_net_savings_ratio must be finite (got {})",
                input.baseline_net_savings_ratio
            ),
        ));
    }
    Ok(())
}

fn ensure_finite_non_negative(value: f64, field: &str, id: &str) -> Result<f64, AgyLazyError> {
    if !value.is_finite() || value < 0.0 {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("computed {field} for `{id}` must be finite and >= 0.0 (got {value})"),
        ));
    }
    Ok(value)
}

fn event_timestamp(event: &TelemetryEvent) -> DateTime<Utc> {
    match event {
        TelemetryEvent::Find { timestamp, .. }
        | TelemetryEvent::Inspect { timestamp, .. }
        | TelemetryEvent::Call { timestamp, .. } => *timestamp,
    }
}

fn compute_age_days(now: DateTime<Utc>, timestamp: DateTime<Utc>) -> f64 {
    let secs = (now - timestamp).num_seconds();
    if secs <= 0 {
        0.0
    } else {
        secs as f64 / SECONDS_PER_DAY
    }
}

const fn action_rank(action: OptimizationAction) -> u8 {
    match action {
        OptimizationAction::Demote => 0,
        OptimizationAction::Promote => 1,
    }
}
