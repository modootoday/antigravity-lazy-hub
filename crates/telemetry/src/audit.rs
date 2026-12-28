use agy_lazy_contracts::{
    KvCacheCostAnalysis, ProjectionScope, PromptAuditReport, PromptBudgetBreakdown,
    ServerHealthEntry, TokenHogCategory, TokenHogEntry, AUDIT_REPORT_SCHEMA_VERSION,
};
use chrono::{DateTime, Utc};

/// Default KV-Cache read token discount factor (`90%` cheaper on prefix cache hits).
pub const DEFAULT_CACHE_READ_DISCOUNT: f64 = 0.90;

const MAX_TOP_HOGS: usize = 10;

/// Inputs for [`PromptAuditCalculator::build_report`].
#[derive(Debug, Clone)]
pub struct PromptAuditInput {
    pub scope: ProjectionScope,
    pub turns: u64,
    pub before_per_turn: PromptBudgetBreakdown,
    pub after_per_turn: PromptBudgetBreakdown,
    pub top_remaining_hogs: Vec<TokenHogEntry>,
    pub unhealthy_servers: Vec<ServerHealthEntry>,
    pub warnings: Vec<String>,
    pub generated_at: Option<DateTime<Utc>>,
}

/// Pure calculator producing real per-turn prompt & KV-Cache cost audit reports.
pub struct PromptAuditCalculator;

impl PromptAuditCalculator {
    /// Estimates per-turn system-prompt tokens for a single skill index line
    /// (`- <name> (<path>): <description>`).
    pub fn estimate_skill_index_tokens(name: &str, path_hint: &str, description: &str) -> u64 {
        let line = format!("- {name} ({path_hint}): {description}");
        agy_lazy_contracts::estimate_tokens_conservative(&line).max(1)
    }

    /// Conservative `bytes / 3.5` ceiling token estimator matching `agy-lazy` meta-tool accounting.
    pub fn estimate_bytes_tokens(bytes: u64) -> u64 {
        if bytes == 0 {
            0
        } else {
            (bytes.saturating_mul(10)).div_ceil(35)
        }
    }

    pub fn build_report(input: PromptAuditInput) -> PromptAuditReport {
        let turns = input.turns.max(1);
        let before = finalize_breakdown(input.before_per_turn);
        let after = finalize_breakdown(input.after_per_turn);

        let saved_per_turn = i64::try_from(before.total_tokens)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(after.total_tokens).unwrap_or(i64::MAX));
        let net_savings_ratio = if before.total_tokens == 0 {
            0.0
        } else {
            saved_per_turn as f64 / before.total_tokens as f64
        };

        let discount = DEFAULT_CACHE_READ_DISCOUNT;
        let cached_factor = 1.0 - discount;
        let eager_effective = effective_kv_tokens(before.total_tokens, turns, cached_factor);
        let dynamic_mutation_effective = before.total_tokens.saturating_mul(turns);
        let agy_lazy_effective = effective_kv_tokens(after.total_tokens, turns, cached_factor);

        let savings_vs_eager_ratio = ratio(eager_effective, agy_lazy_effective);
        let savings_vs_dynamic_mutation_ratio =
            ratio(dynamic_mutation_effective, agy_lazy_effective);

        let mut hogs = input.top_remaining_hogs;
        hogs.sort_by(|a, b| {
            b.tokens_per_turn
                .cmp(&a.tokens_per_turn)
                .then_with(|| a.name.cmp(&b.name))
        });
        hogs.truncate(MAX_TOP_HOGS);

        let mut unhealthy = input.unhealthy_servers;
        unhealthy.sort_by(|a, b| {
            b.circuit_open
                .cmp(&a.circuit_open)
                .then_with(|| a.server_name.cmp(&b.server_name))
        });

        PromptAuditReport {
            schema_version: AUDIT_REPORT_SCHEMA_VERSION,
            generated_at: input.generated_at.unwrap_or_else(Utc::now),
            scope: input.scope,
            turns,
            before_per_turn: before,
            after_per_turn: after,
            saved_per_turn,
            net_savings_ratio,
            kv_cache_cost: KvCacheCostAnalysis {
                cache_read_discount: discount,
                eager_effective_tokens: eager_effective,
                dynamic_tools_mutation_effective_tokens: dynamic_mutation_effective,
                agy_lazy_effective_tokens: agy_lazy_effective,
                savings_vs_eager_ratio,
                savings_vs_dynamic_mutation_ratio,
            },
            top_remaining_hogs: hogs,
            unhealthy_servers: unhealthy,
            warnings: input.warnings,
        }
    }

    pub fn hog(
        category: TokenHogCategory,
        name: String,
        item_count: usize,
        tokens_per_turn: u64,
        note: String,
    ) -> TokenHogEntry {
        TokenHogEntry {
            category,
            name,
            item_count,
            tokens_per_turn,
            note,
        }
    }
}

fn finalize_breakdown(mut b: PromptBudgetBreakdown) -> PromptBudgetBreakdown {
    b.total_tokens = b
        .mcp_schema_tokens
        .saturating_add(b.skill_index_tokens)
        .saturating_add(b.rules_tokens)
        .saturating_add(b.meta_tool_tokens);
    b
}

fn effective_kv_tokens(per_turn: u64, turns: u64, cached_factor: f64) -> u64 {
    if turns == 0 {
        return 0;
    }
    let cache_reads = turns.saturating_sub(1);
    let eff = per_turn as f64 + (cache_reads as f64 * per_turn as f64 * cached_factor);
    eff.round().max(0.0) as u64
}

fn ratio(baseline: u64, actual: u64) -> f64 {
    if baseline == 0 {
        0.0
    } else {
        (baseline as f64 - actual as f64) / baseline as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kv_cache_math_and_hog_ranking_are_deterministic() {
        let report = PromptAuditCalculator::build_report(PromptAuditInput {
            scope: ProjectionScope::Global,
            turns: 5,
            before_per_turn: PromptBudgetBreakdown {
                mcp_schema_tokens: 40_000,
                skill_index_tokens: 10_000,
                rules_tokens: 10_000,
                meta_tool_tokens: 0,
                total_tokens: 0,
            },
            after_per_turn: PromptBudgetBreakdown {
                mcp_schema_tokens: 0,
                skill_index_tokens: 1_000,
                rules_tokens: 9_000,
                meta_tool_tokens: 288,
                total_tokens: 0,
            },
            top_remaining_hogs: vec![
                PromptAuditCalculator::hog(
                    TokenHogCategory::PluginSkills,
                    "small".into(),
                    1,
                    100,
                    "s".into(),
                ),
                PromptAuditCalculator::hog(
                    TokenHogCategory::PluginRules,
                    "big".into(),
                    2,
                    4_000,
                    "b".into(),
                ),
            ],
            unhealthy_servers: vec![],
            warnings: vec![],
            generated_at: None,
        });
        assert_eq!(report.before_per_turn.total_tokens, 60_000);
        assert_eq!(report.after_per_turn.total_tokens, 10_288);
        assert_eq!(report.saved_per_turn, 49_712);
        // 60000 + 4 * 60000 * 0.1 = 84000
        assert_eq!(report.kv_cache_cost.eager_effective_tokens, 84_000);
        // 60000 * 5 = 300000 (dynamic tool mutation breaks prefix cache every turn)
        assert_eq!(
            report.kv_cache_cost.dynamic_tools_mutation_effective_tokens,
            300_000
        );
        assert_eq!(report.top_remaining_hogs[0].name, "big");
        assert!(
            report.kv_cache_cost.savings_vs_dynamic_mutation_ratio
                > report.kv_cache_cost.savings_vs_eager_ratio
        );
    }
}
