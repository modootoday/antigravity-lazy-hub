-- Canonical default pinning policy for agy-lazy.
-- Contract: classify(item, ctx) -> "pinned" | "lazy" | "excluded"
--
-- item: { id, kind, name, source, estimated_tokens, search_hits }
-- ctx:  {
--   pinned_tokens_used,
--   max_pinned_tokens,
--   promote_after_searches,
--   baseline_turns,
--   workspace_markers, -- read-only 1-indexed array of shallow root markers
--   active_profile,    -- optional normalized profile ID overriding auto-detection
-- }
--
-- Conservative defaults:
-- - Explicit static `excluded` and `pinned` lists are enforced before this policy runs.
-- - Domain profiles (rust-core, cloudflare-worker, firebase-app, android, design)
--   activate relevant plugin sets (unioned when multiple markers match) and sleep
--   unrelated domain plugins to "lazy" even when hot.
-- - Shared core plugins remain active-eligible across all matched profiles.
-- - When no profile or marker matches, falls back conservatively (all non-excluded
--   items remain eligible for hit-based auto-pin within budget).
-- - Never auto-exclude items in the default policy; keep everything else "lazy".

local SHARED_CORE = {
  ["agy-lazy"] = true,
  ["agent-guard"] = true,
  ["x-ws-github"] = true,
  ["dev-engineering-kit"] = true,
  ["context-weaver"] = true,
}

local SCIENCE_SLEEP = {
  ["chemistry"] = true,
  ["genomics"] = true,
  ["structural-biology"] = true,
  ["science-overview"] = true,
  ["scientific-literature"] = true,
}

local WORKSPACE_GOOGLE_SLEEP = {
  ["gcalendar"] = true,
  ["gdocs"] = true,
  ["gdrive"] = true,
  ["gmail"] = true,
  ["gsheets"] = true,
  ["gslides"] = true,
}

local function merge_sets(...)
  local out = {}
  local count = select("#", ...)
  for i = 1, count do
    local tbl = select(i, ...)
    if type(tbl) == "table" then
      for k, v in pairs(tbl) do
        if v then
          out[k] = true
        end
      end
    end
  end
  return out
end

local PROFILES = {
  ["rust-core"] = {
    active = {
      ["dev-engineering-kit"] = true,
      ["x-ws-github"] = true,
      ["google-antigravity-sdk"] = true,
    },
    sleep = merge_sets(SCIENCE_SLEEP, WORKSPACE_GOOGLE_SLEEP, {
      ["cloudflare"] = true,
      ["firebase"] = true,
      ["android-cli-plugin"] = true,
      ["stitch"] = true,
      ["apps-in-toss"] = true,
      ["dev-web-kit"] = true,
      ["modern-web-guidance-plugin"] = true,
      ["chrome-devtools-plugin"] = true,
    }),
  },
  ["cloudflare-worker"] = {
    active = {
      ["cloudflare"] = true,
      ["dev-web-kit"] = true,
      ["modern-web-guidance-plugin"] = true,
      ["x-ws-github"] = true,
    },
    sleep = merge_sets(SCIENCE_SLEEP, WORKSPACE_GOOGLE_SLEEP, {
      ["firebase"] = true,
      ["android-cli-plugin"] = true,
      ["stitch"] = true,
      ["apps-in-toss"] = true,
    }),
  },
  ["firebase-app"] = {
    active = {
      ["firebase"] = true,
      ["google-cloud-developer"] = true,
      ["dev-web-kit"] = true,
      ["modern-web-guidance-plugin"] = true,
      ["x-ws-github"] = true,
    },
    sleep = merge_sets(SCIENCE_SLEEP, WORKSPACE_GOOGLE_SLEEP, {
      ["cloudflare"] = true,
      ["android-cli-plugin"] = true,
      ["stitch"] = true,
      ["apps-in-toss"] = true,
    }),
  },
  ["android"] = {
    active = {
      ["android-cli-plugin"] = true,
      ["firebase"] = true,
      ["x-ws-github"] = true,
    },
    sleep = merge_sets(SCIENCE_SLEEP, WORKSPACE_GOOGLE_SLEEP, {
      ["cloudflare"] = true,
      ["stitch"] = true,
      ["dev-web-kit"] = true,
      ["modern-web-guidance-plugin"] = true,
      ["chrome-devtools-plugin"] = true,
    }),
  },
  ["design"] = {
    active = {
      ["stitch"] = true,
      ["media-studio"] = true,
      ["modern-web-guidance-plugin"] = true,
      ["chrome-devtools-plugin"] = true,
      ["dev-web-kit"] = true,
    },
    sleep = merge_sets(SCIENCE_SLEEP, WORKSPACE_GOOGLE_SLEEP, {
      ["cloudflare"] = true,
      ["firebase"] = true,
      ["android-cli-plugin"] = true,
    }),
  },
}

local function trim_lower(value)
  if type(value) ~= "string" then
    return ""
  end
  local trimmed = string.gsub(value, "^%s+", "")
  trimmed = string.gsub(trimmed, "%s+$", "")
  return string.lower(trimmed)
end

local function normalize_marker(marker)
  local m = trim_lower(marker)
  m = string.gsub(m, "^%./+", "")
  m = string.gsub(m, "/+$", "")
  return m
end

local function starts_with(text, prefix)
  return string.sub(text, 1, #prefix) == prefix
end

local function detect_profiles(ctx)
  local matched = {}
  local any = false

  local explicit = trim_lower(ctx.active_profile)
  if explicit ~= "" then
    if PROFILES[explicit] ~= nil then
      matched[explicit] = true
      return matched, true
    end
    return matched, false
  end

  local markers = ctx.workspace_markers
  if type(markers) ~= "table" then
    return matched, false
  end

  local n = #markers
  for i = 1, n do
    local m = normalize_marker(markers[i])
    if m == "cargo.toml" then
      matched["rust-core"] = true
      any = true
    elseif starts_with(m, "wrangler.") then
      matched["cloudflare-worker"] = true
      any = true
    elseif m == "firebase.json" or m == "apphosting.yaml" or m == ".firebaserc" or m == "firestore.rules" then
      matched["firebase-app"] = true
      any = true
    elseif starts_with(m, "build.gradle") or starts_with(m, "settings.gradle") or m == "androidmanifest.xml" then
      matched["android"] = true
      any = true
    elseif m == ".stitch" or m == "design.md" or m == "design-tokens.json" or starts_with(m, "figma.config.") then
      matched["design"] = true
      any = true
    end
  end

  return matched, any
end

local function extract_item_keys(item)
  local keys = {}
  local source = trim_lower(item.source)
  local plugin = nil
  if source ~= "" then
    keys[#keys + 1] = source
    plugin = string.match(source, ":plugin:([^/:]+)$")
    if plugin ~= nil and plugin ~= "" and plugin ~= source then
      keys[#keys + 1] = plugin
    end
  end

  local id = trim_lower(item.id)
  if id ~= "" then
    local rest = string.match(id, "^skill:(.+)$") or string.match(id, "^mcp:(.+)$")
    if rest ~= nil then
      local prefix = string.match(rest, "^([^/:]+)")
      if prefix ~= nil and prefix ~= "" and prefix ~= source and prefix ~= plugin then
        keys[#keys + 1] = prefix
      end
    end
  end

  return keys
end

local function is_allowed_by_profiles(item, ctx)
  local profiles, has_profile = detect_profiles(ctx)
  if not has_profile then
    -- Conservative fallback when no profile or workspace marker matches.
    return true
  end

  local active = merge_sets(SHARED_CORE)
  local sleep = {}
  for profile_name, enabled in pairs(profiles) do
    if enabled then
      local def = PROFILES[profile_name]
      if def ~= nil then
        for k, v in pairs(def.active) do
          if v then
            active[k] = true
          end
        end
        for k, v in pairs(def.sleep) do
          if v then
            sleep[k] = true
          end
        end
      end
    end
  end

  local keys = extract_item_keys(item)
  for i = 1, #keys do
    if active[keys[i]] then
      return true
    end
  end
  for i = 1, #keys do
    if sleep[keys[i]] then
      return false
    end
  end

  return true
end

function classify(item, ctx)
  if type(item) ~= "table" or type(ctx) ~= "table" then
    return "lazy"
  end

  if not is_allowed_by_profiles(item, ctx) then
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
