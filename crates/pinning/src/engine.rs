use agy_lazy_contracts::{
    AgyLazyError, CatalogItem, DefaultPinTier, ErrorCode, PinTier, PinningConfig, PolicyContext,
    PolicyEnginePort,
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

        // Pass 2: explicit `pinned` ordered by config priority, then `id` ascending.
        pinned_indices.sort_by(|&(prio_a, idx_a), &(prio_b, idx_b)| {
            prio_a
                .cmp(&prio_b)
                .then_with(|| items[idx_a].id.cmp(&items[idx_b].id))
        });
        for (_, idx) in pinned_indices {
            let item = &mut items[idx];
            try_assign_pinned(item, self.config.max_pinned_tokens, &mut summary);
        }

        // Pass 3: remaining items sorted deterministically by `id` ascending.
        remaining_indices.sort_by(|&a, &b| items[a].id.cmp(&items[b].id));
        let default_tier = match self.config.default_tier {
            DefaultPinTier::Lazy => PinTier::Lazy,
            DefaultPinTier::Excluded => PinTier::Excluded,
        };

        for idx in remaining_indices {
            let item = &mut items[idx];
            let requested = match policy {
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
            };

            match requested {
                PinTier::Pinned => {
                    try_assign_pinned(item, self.config.max_pinned_tokens, &mut summary);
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

fn try_assign_pinned(item: &mut CatalogItem, max_budget: u64, summary: &mut PinningSummary) {
    let next_total = summary
        .pinned_tokens_used
        .saturating_add(item.estimated_tokens);
    if next_total <= max_budget {
        item.tier = PinTier::Pinned;
        summary.pinned_tokens_used = next_total;
        summary.pinned_count += 1;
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
