use agy_lazy_contracts::{
    AgyLazyError, CatalogItem, CatalogItemKind, DefaultPinTier, ErrorCode, PinTier, PinningConfig,
    PolicyContext, PolicyEnginePort,
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_PINNED_TOKENS_CAP: u64 = 16_384;
const MIN_META_TOOL_TOKENS: u64 = 100;
const MAX_META_TOOL_TOKENS: u64 = 1_000;

/// Validates `PinningConfig` against canonical `schemas/config.schema.json` bounds.
pub fn validate_pinning_config(config: &PinningConfig) -> Result<(), AgyLazyError> {
    if config.max_pinned_tokens > MAX_PINNED_TOKENS_CAP {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "pinning.max_pinned_tokens ({}) exceeds schema maximum ({MAX_PINNED_TOKENS_CAP})",
                config.max_pinned_tokens
            ),
        ));
    }
    if !(MIN_META_TOOL_TOKENS..=MAX_META_TOOL_TOKENS).contains(&config.max_meta_tool_tokens) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "pinning.max_meta_tool_tokens ({}) must be in [{MIN_META_TOOL_TOKENS}, {MAX_META_TOOL_TOKENS}]",
                config.max_meta_tool_tokens
            ),
        ));
    }
    Ok(())
}

/// Summary metrics emitted after evaluating a catalog through [`PinningEngine`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinningSummary {
    pub pinned_count: usize,
    pub lazy_count: usize,
    pub excluded_count: usize,
    pub pinned_tokens_used: u64,
    pub max_pinned_tokens: u64,
    pub demoted_ids: Vec<String>,
}

/// Complete deterministic classification output.
#[derive(Debug, Clone, PartialEq)]
pub struct PinningOutcome {
    pub items: Vec<CatalogItem>,
    pub summary: PinningSummary,
}

/// Three-tier hybrid pinning engine enforcing precedence and Tier 0 token budgets.
///
/// Precedence (highest to lowest):
/// 1. Explicit `config.excluded` (always wins; blocks discovery and execution).
/// 2. Explicit `config.pinned` (in config order, within `max_pinned_tokens`; overflow demotes to `lazy`).
/// 3. Optional injected [`PolicyEnginePort`] result (`pinned` respects remaining budget; overflow demotes to `lazy`).
/// 4. `config.default_tier` (`lazy` or `excluded`).
#[derive(Debug, Clone)]
pub struct PinningEngine {
    config: PinningConfig,
    promote_after_searches: u64,
    baseline_turns: u64,
    excluded_set: BTreeSet<String>,
    pinned_priority: BTreeMap<String, usize>,
    workspace_markers: Vec<String>,
    active_profile: Option<String>,
}

impl PinningEngine {
    /// Creates a new pinning engine from configuration fields.
    pub fn new(config: PinningConfig, promote_after_searches: u64, baseline_turns: u64) -> Self {
        let excluded_set: BTreeSet<String> = config.excluded.iter().cloned().collect();
        let mut pinned_priority = BTreeMap::new();
        for (idx, id) in config.pinned.iter().enumerate() {
            pinned_priority.entry(id.clone()).or_insert(idx);
        }

        Self {
            config,
            promote_after_searches,
            baseline_turns,
            excluded_set,
            pinned_priority,
            workspace_markers: Vec::new(),
            active_profile: None,
        }
    }

    /// Attaches shallow workspace markers (trimmed, sorted, deduplicated) forwarded to policy evaluation.
    pub fn with_workspace_markers(mut self, markers: Vec<String>) -> Self {
        let mut normalized: Vec<String> = markers
            .into_iter()
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty())
            .collect();
        normalized.sort();
        normalized.dedup();
        self.workspace_markers = normalized;
        self
    }

    /// Attaches an optional normalized active profile ID forwarded to policy evaluation.
    pub fn with_active_profile(mut self, profile: Option<String>) -> Self {
        self.active_profile = profile
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty());
        self
    }

    /// Returns `true` if `id` is explicitly excluded in static configuration.
    pub fn is_excluded_id(&self, id: &str) -> bool {
        self.excluded_set.contains(id)
    }

    /// Enforces execution policy for a single classified catalog item.
    ///
    /// Returns `Err(ErrorCode::PolicyDenied)` if the item is excluded either
    /// statically or via its assigned `PinTier::Excluded`.
    pub fn check_callable(&self, item: &CatalogItem) -> Result<(), AgyLazyError> {
        if item.tier == PinTier::Excluded || self.excluded_set.contains(&item.id) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!("catalog item `{}` is excluded by pinning policy", item.id),
            ));
        }
        Ok(())
    }

    /// Classifies all items deterministically and returns sorted items plus summary.
    ///
    /// Output items are ordered by tier (`pinned`, `lazy`, `excluded`), then `id` ascending.
    pub fn classify_all(
        &self,
        items: &[CatalogItem],
        policy: Option<&dyn PolicyEnginePort>,
    ) -> PinningOutcome {
        let mut cloned = items.to_vec();
        let summary = self.apply(&mut cloned, policy);
        cloned.sort_by(|a, b| {
            tier_rank(a.tier)
                .cmp(&tier_rank(b.tier))
                .then_with(|| a.id.cmp(&b.id))
        });
        PinningOutcome {
            items: cloned,
            summary,
        }
    }

    /// Classifies items in place according to canonical precedence and budget rules.
    pub fn apply(
        &self,
        items: &mut [CatalogItem],
        policy: Option<&dyn PolicyEnginePort>,
    ) -> PinningSummary {
        let mut summary = PinningSummary {
            max_pinned_tokens: self.config.max_pinned_tokens,
            ..PinningSummary::default()
        };

        let mut pinned_indices: Vec<(usize, usize)> = Vec::new();
        let mut remaining_indices: Vec<usize> = Vec::new();

        // Pass 1: explicit `excluded` always wins.
        for (idx, item) in items.iter_mut().enumerate() {
            if self.excluded_set.contains(&item.id) {
                item.tier = PinTier::Excluded;
                summary.excluded_count += 1;
            } else if let Some(&priority) = self.pinned_priority.get(&item.id) {
                pinned_indices.push((priority, idx));
            } else {
                remaining_indices.push(idx);
            }
        }

        // Pre-evaluate `policy` on remaining MCP tools sharing a server so dynamically
        // excluded tools do not inflate `server_total_tokens` in Pass 2 or Pass 3.
        let mut server_tool_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for item in items.iter() {
            if item.kind == CatalogItemKind::McpTool && !self.excluded_set.contains(&item.id) {
                if let Some(srv) = item.server_name.as_deref() {
                    *server_tool_counts.entry(srv).or_insert(0) += 1;
                }
            }
        }

        let mut dynamic_excluded: BTreeSet<usize> = BTreeSet::new();
        if let Some(engine) = policy {
            let initial_ctx = PolicyContext {
                pinned_tokens_used: 0,
                max_pinned_tokens: self.config.max_pinned_tokens,
                promote_after_searches: self.promote_after_searches,
                baseline_turns: self.baseline_turns,
                workspace_markers: self.workspace_markers.clone(),
                active_profile: self.active_profile.clone(),
            };
            for &idx in &remaining_indices {
                let item = &items[idx];
                let shares_server = item.kind == CatalogItemKind::McpTool
                    && item
                        .server_name
                        .as_deref()
                        .and_then(|srv| server_tool_counts.get(srv))
                        .copied()
                        .unwrap_or(0)
                        > 1;
                if shares_server
                    && engine.classify(&item.to_policy_view(), &initial_ctx) == PinTier::Excluded
                {
                    dynamic_excluded.insert(idx);
                }
            }
        }

        // Precompute server-level eager token cost across all non-excluded MCP tools
        // sharing `server_name` (pinning any tool on a server exposes that server's tools).
        let mut server_total_tokens: BTreeMap<String, u64> = BTreeMap::new();
        for (idx, item) in items.iter().enumerate() {
            if item.kind == CatalogItemKind::McpTool
                && !self.excluded_set.contains(&item.id)
                && !dynamic_excluded.contains(&idx)
            {
                if let Some(ref srv) = item.server_name {
                    let entry = server_total_tokens.entry(srv.clone()).or_insert(0);
                    *entry = entry.saturating_add(item.estimated_tokens);
                }
            }
        }
        let mut pinned_servers: BTreeSet<String> = BTreeSet::new();

        // Pass 2: explicit `pinned` ordered by config priority, then `id` ascending.
        pinned_indices.sort_by(|&(prio_a, idx_a), &(prio_b, idx_b)| {
            prio_a
                .cmp(&prio_b)
                .then_with(|| items[idx_a].id.cmp(&items[idx_b].id))
        });
        for (_, idx) in pinned_indices {
            let item = &mut items[idx];
            try_assign_pinned(
                item,
                self.config.max_pinned_tokens,
                &server_total_tokens,
                &mut pinned_servers,
                &mut summary,
            );
        }

        // Pass 3: remaining items sorted by hottest (`search_hits` DESC), then
        // `estimated_tokens` ASC, then `id` ASC so hot items get budget priority.
        remaining_indices.sort_by(|&a, &b| {
            items[b]
                .search_hits
                .cmp(&items[a].search_hits)
                .then_with(|| items[a].estimated_tokens.cmp(&items[b].estimated_tokens))
                .then_with(|| items[a].id.cmp(&items[b].id))
        });
        let default_tier = match self.config.default_tier {
            DefaultPinTier::Lazy => PinTier::Lazy,
            DefaultPinTier::Excluded => PinTier::Excluded,
        };

        for idx in remaining_indices {
            let item = &mut items[idx];
            let requested = if dynamic_excluded.contains(&idx) {
                PinTier::Excluded
            } else {
                match policy {
                    Some(engine) => {
                        let ctx = PolicyContext {
                            pinned_tokens_used: summary.pinned_tokens_used,
                            max_pinned_tokens: self.config.max_pinned_tokens,
                            promote_after_searches: self.promote_after_searches,
                            baseline_turns: self.baseline_turns,
                            workspace_markers: self.workspace_markers.clone(),
                            active_profile: self.active_profile.clone(),
                        };
                        engine.classify(&item.to_policy_view(), &ctx)
                    }
                    None => default_tier,
                }
            };

            match requested {
                PinTier::Pinned => {
                    try_assign_pinned(
                        item,
                        self.config.max_pinned_tokens,
                        &server_total_tokens,
                        &mut pinned_servers,
                        &mut summary,
                    );
                }
                PinTier::Lazy => {
                    item.tier = PinTier::Lazy;
                    summary.lazy_count += 1;
                }
                PinTier::Excluded => {
                    item.tier = PinTier::Excluded;
                    summary.excluded_count += 1;
                }
            }
        }

        summary.demoted_ids.sort();
        summary
    }
}

fn try_assign_pinned(
    item: &mut CatalogItem,
    max_budget: u64,
    server_total_tokens: &BTreeMap<String, u64>,
    pinned_servers: &mut BTreeSet<String>,
    summary: &mut PinningSummary,
) {
    let cost = match (item.kind, item.server_name.as_deref()) {
        (CatalogItemKind::McpTool, Some(srv)) => {
            if pinned_servers.contains(srv) {
                0
            } else {
                server_total_tokens
                    .get(srv)
                    .copied()
                    .unwrap_or(item.estimated_tokens)
            }
        }
        _ => item.estimated_tokens,
    };
    let next_total = summary.pinned_tokens_used.saturating_add(cost);
    if next_total <= max_budget {
        item.tier = PinTier::Pinned;
        summary.pinned_tokens_used = next_total;
        summary.pinned_count += 1;
        if item.kind == CatalogItemKind::McpTool {
            if let Some(srv) = item.server_name.as_ref() {
                pinned_servers.insert(srv.clone());
            }
        }
    } else {
        // Overflow items are demoted cleanly to `lazy`.
        item.tier = PinTier::Lazy;
        summary.lazy_count += 1;
        summary.demoted_ids.push(item.id.clone());
    }
}

const fn tier_rank(tier: PinTier) -> u8 {
    match tier {
        PinTier::Pinned => 0,
        PinTier::Lazy => 1,
        PinTier::Excluded => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::PolicyItemView;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct BudgetDivergentPolicy {
        excluded_tool_id: &'static str,
        calls_for_excluded: AtomicUsize,
    }

    impl PolicyEnginePort for BudgetDivergentPolicy {
        fn classify(&self, item: &PolicyItemView, ctx: &PolicyContext) -> PinTier {
            if item.id == self.excluded_tool_id {
                self.calls_for_excluded.fetch_add(1, Ordering::Relaxed);
                // Returns Excluded during the pre-pass (pinned_tokens_used == 0),
                // but would return Pinned if re-evaluated with non-zero budget.
                if ctx.pinned_tokens_used == 0 {
                    PinTier::Excluded
                } else {
                    PinTier::Pinned
                }
            } else {
                PinTier::Pinned
            }
        }
    }

    #[test]
    fn pass3_reuses_prepass_dynamic_excluded_without_reinvoking_policy() {
        let cfg = PinningConfig {
            max_pinned_tokens: 1000,
            ..PinningConfig::default()
        };
        let engine = PinningEngine::new(cfg, 1, 1);
        let policy = BudgetDivergentPolicy {
            excluded_tool_id: "mcp:srv:drop",
            calls_for_excluded: AtomicUsize::new(0),
        };
        let mut items = vec![
            CatalogItem {
                id: "skill:first".to_string(),
                kind: CatalogItemKind::Skill,
                name: "first".to_string(),
                source: "workspace".to_string(),
                summary: "first".to_string(),
                description: "first".to_string(),
                server_name: None,
                input_schema: None,
                skill_body: None,
                references: vec![],
                tags: vec![],
                tier: PinTier::Lazy,
                estimated_tokens: 200,
                search_hits: 10,
            },
            CatalogItem {
                id: "mcp:srv:keep".to_string(),
                kind: CatalogItemKind::McpTool,
                name: "keep".to_string(),
                source: "workspace".to_string(),
                summary: "keep".to_string(),
                description: "keep".to_string(),
                server_name: Some("srv".to_string()),
                input_schema: None,
                skill_body: None,
                references: vec![],
                tags: vec![],
                tier: PinTier::Lazy,
                estimated_tokens: 300,
                search_hits: 5,
            },
            CatalogItem {
                id: "mcp:srv:drop".to_string(),
                kind: CatalogItemKind::McpTool,
                name: "drop".to_string(),
                source: "workspace".to_string(),
                summary: "drop".to_string(),
                description: "drop".to_string(),
                server_name: Some("srv".to_string()),
                input_schema: None,
                skill_body: None,
                references: vec![],
                tags: vec![],
                tier: PinTier::Lazy,
                estimated_tokens: 800,
                search_hits: 4,
            },
        ];

        let summary = engine.apply(&mut items, Some(&policy));
        assert_eq!(policy.calls_for_excluded.load(Ordering::Relaxed), 1);
        assert_eq!(summary.pinned_tokens_used, 500);
        assert_eq!(summary.excluded_count, 1);
        let drop_item = items.iter().find(|i| i.id == "mcp:srv:drop").unwrap();
        assert_eq!(drop_item.tier, PinTier::Excluded);
        let keep_item = items.iter().find(|i| i.id == "mcp:srv:keep").unwrap();
        assert_eq!(keep_item.tier, PinTier::Pinned);
    }
}
