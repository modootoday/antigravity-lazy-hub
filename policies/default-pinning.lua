-- Canonical default pinning policy for agy-lazy.
-- Contract: classify(item, ctx) -> "pinned" | "lazy" | "excluded"
--
-- item: { id, kind, name, source, estimated_tokens, search_hits }
-- ctx:  { pinned_tokens_used, max_pinned_tokens, promote_after_searches, baseline_turns }
--
-- Conservative defaults:
-- - Explicit static `excluded` and `pinned` lists are enforced before this policy runs.
-- - Only promote a `lazy` item to `pinned` when:
--   1. Its observed `search_hits` meets or exceeds `ctx.promote_after_searches`.
--   2. Its token footprint fits inside the remaining Tier 0 budget.
--   3. Its token footprint does not exceed half of `ctx.max_pinned_tokens`
--      (prevents a single large tool/skill from starving the pinned budget).
-- - Never auto-exclude items in the default policy; keep everything else `lazy`.

function classify(item, ctx)
  if type(item) ~= "table" or type(ctx) ~= "table" then
    return "lazy"
  end

  local max_budget = ctx.max_pinned_tokens or 0
  local used_budget = ctx.pinned_tokens_used or 0
  local remaining = max_budget - used_budget
  if remaining <= 0 then
    return "lazy"
  end

  local threshold = ctx.promote_after_searches or 3
  if threshold < 1 then
    threshold = 1
  end

  local hits = item.search_hits or 0
  local est_tokens = item.estimated_tokens or 0
  local max_single_auto_pin = math.floor(max_budget / 2)

  if hits >= threshold and est_tokens > 0 and est_tokens <= remaining and est_tokens <= max_single_auto_pin then
    return "pinned"
  end

  return "lazy"
end
