use agy_lazy_contracts::{
    OfficialMarketplacePolicy, PluginCapabilitySummary, ProjectionPlan, ProtectedPluginRecord,
    ProtectionReason, WhitelistedServerRecord,
};
use std::collections::{BTreeMap, BTreeSet};

/// Official and partner Antigravity plugin marketplaces protected from automatic disabling.
const OFFICIAL_MARKETPLACES: [&str; 2] = [
    "antigravity-plugins-official",
    "antigravity-plugins-partners",
];

/// Canonical output of the single SSOT protection evaluator (`evaluate_protection`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectionEvaluation {
    /// Sorted, deduplicated plugin names safe to disable (disjoint from `protected_plugins`).
    pub disable_plugins: Vec<String>,
    /// Sorted plugins protected from disabling, each with sorted deduplicated reasons.
    pub protected_plugins: Vec<ProtectedPluginRecord>,
    /// Sorted MCP servers retained natively in `mcp_config.json`, each with reasons.
    pub whitelisted_servers: Vec<WhitelistedServerRecord>,
    /// Set of all server names retained natively in `mcp_config.json` (meta + pinned + whitelisted).
    pub keep_server_names: BTreeSet<String>,
}

/// Returns a platform-appropriate dedup/lookup key for plugin names.
/// Case-insensitive on Windows and macOS; case-preserving on Linux.
pub(crate) fn plugin_name_key(name: &str) -> String {
    let trimmed = name.trim();
    if cfg!(any(windows, target_os = "macos")) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Evaluates plugin protection, official marketplace whitelisting, OAuth/managed MCP server
/// retention, and explicit allowlists deterministically as the single source of truth for
/// both `sync()` and `dry_run_sync()`.
pub fn evaluate_protection(plan: &ProjectionPlan) -> ProtectionEvaluation {
    let cap_by_name: BTreeMap<String, &PluginCapabilitySummary> = plan
        .plugin_capabilities
        .iter()
        .map(|cap| (plugin_name_key(&cap.plugin_name), cap))
        .collect();

    // Keyed by platform-normalized plugin_name_key -> (canonical display name, reasons).
    let mut plugin_reasons: BTreeMap<String, (String, BTreeSet<ProtectionReason>)> =
        BTreeMap::new();

    // Hard invariant: never disable self-plugin "agy-lazy".
    plugin_reasons
        .entry(plugin_name_key("agy-lazy"))
        .or_insert_with(|| ("agy-lazy".to_string(), BTreeSet::new()))
        .1
        .insert(ProtectionReason::SelfPlugin);

    // Capability-based plugin protections.
    for cap in &plan.plugin_capabilities {
        let mut reasons = BTreeSet::new();
        if plan.protection.protect_hooks_rules_agents {
            if cap.has_hooks {
                reasons.insert(ProtectionReason::HasHooks);
            }
            if cap.has_rules {
                reasons.insert(ProtectionReason::HasRules);
            }
            if cap.has_agents {
                reasons.insert(ProtectionReason::HasAgents);
            }
            if cap.has_commands {
                reasons.insert(ProtectionReason::HasCommands);
            }
            if cap.has_workflows {
                reasons.insert(ProtectionReason::HasWorkflows);
            }
            if cap.has_sidecars {
                reasons.insert(ProtectionReason::HasSidecars);
            }
            if cap.has_themes {
                reasons.insert(ProtectionReason::HasThemes);
            }
        }
        let has_auth = cap.has_auth_providers || !cap.auth_providers.is_empty();
        match plan.protection.official_marketplace_policy {
            OfficialMarketplacePolicy::All => {
                if is_official_marketplace(cap.marketplace.as_deref()) {
                    reasons.insert(ProtectionReason::OfficialMarketplace);
                }
                if !cap.oauth_managed_servers.is_empty() {
                    reasons.insert(ProtectionReason::OAuthManagedMcp);
                }
                if has_auth {
                    reasons.insert(ProtectionReason::AuthProvider);
                }
            }
            OfficialMarketplacePolicy::CapabilitiesOnly => {
                if !cap.oauth_managed_servers.is_empty() {
                    reasons.insert(ProtectionReason::OAuthManagedMcp);
                }
                if has_auth {
                    reasons.insert(ProtectionReason::AuthProvider);
                }
            }
            OfficialMarketplacePolicy::None => {}
        }
        if !reasons.is_empty() {
            plugin_reasons
                .entry(plugin_name_key(&cap.plugin_name))
                .or_insert_with(|| (cap.plugin_name.clone(), BTreeSet::new()))
                .1
                .extend(reasons);
        }
    }

    // Explicit plugin allowlist.
    for raw in &plan.protection.protected_plugins {
        let name = raw.trim();
        if !name.is_empty() {
            plugin_reasons
                .entry(plugin_name_key(name))
                .or_insert_with(|| (name.to_string(), BTreeSet::new()))
                .1
                .insert(ProtectionReason::ExplicitPluginAllowlist);
        }
    }

    // Server whitelisting.
    let explicit_servers: BTreeSet<String> = plan
        .protection
        .protected_servers
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let mut server_map: BTreeMap<String, (Option<String>, BTreeSet<ProtectionReason>)> =
        BTreeMap::new();

    for server in plan
        .inventory
        .servers
        .iter()
        .chain(plan.pinned_servers.iter())
    {
        let src_plugin = extract_source_plugin(&server.source);
        let mut reasons = BTreeSet::new();

        if let Some(plugin_name) = src_plugin {
            let pkey = plugin_name_key(plugin_name);
            if let Some((_, plugin_r)) = plugin_reasons.get(&pkey) {
                reasons.extend(plugin_r.iter().copied());
            }
            match plan.protection.official_marketplace_policy {
                OfficialMarketplacePolicy::All => {
                    if let Some(cap) = cap_by_name.get(&pkey) {
                        if is_official_marketplace(cap.marketplace.as_deref()) {
                            reasons.insert(ProtectionReason::OfficialMarketplace);
                        }
                        if cap
                            .oauth_managed_servers
                            .iter()
                            .any(|oauth_name| oauth_name == &server.name)
                        {
                            reasons.insert(ProtectionReason::OAuthManagedMcp);
                        }
                        if cap.has_auth_providers || !cap.auth_providers.is_empty() {
                            reasons.insert(ProtectionReason::AuthProvider);
                        }
                    }
                }
                OfficialMarketplacePolicy::CapabilitiesOnly => {
                    if let Some(cap) = cap_by_name.get(&pkey) {
                        if cap
                            .oauth_managed_servers
                            .iter()
                            .any(|oauth_name| oauth_name == &server.name)
                        {
                            reasons.insert(ProtectionReason::OAuthManagedMcp);
                        }
                        if cap.has_auth_providers || !cap.auth_providers.is_empty() {
                            reasons.insert(ProtectionReason::AuthProvider);
                        }
                    }
                }
                OfficialMarketplacePolicy::None => {}
            }
        }

        if explicit_servers.contains(&server.name) {
            reasons.insert(ProtectionReason::ExplicitServerAllowlist);
        }

        if !reasons.is_empty() {
            let entry = server_map
                .entry(server.name.clone())
                .or_insert_with(|| (src_plugin.map(str::to_string), BTreeSet::new()));
            if entry.0.is_none() && src_plugin.is_some() {
                entry.0 = src_plugin.map(str::to_string);
            }
            entry.1.extend(reasons);
        }
    }

    // Ensure OAuth/managed servers declared in plugin capabilities are whitelisted even if absent
    // from `inventory.servers`.
    if plan.protection.official_marketplace_policy != OfficialMarketplacePolicy::None {
        for cap in &plan.plugin_capabilities {
            for oauth_name in &cap.oauth_managed_servers {
                let trimmed = oauth_name.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let entry = server_map
                    .entry(trimmed.to_string())
                    .or_insert_with(|| (Some(cap.plugin_name.clone()), BTreeSet::new()));
                if entry.0.is_none() {
                    entry.0 = Some(cap.plugin_name.clone());
                }
                entry.1.insert(ProtectionReason::OAuthManagedMcp);
            }
        }
    }

    // Ensure explicit server allowlist entries are always recorded.
    for server_name in explicit_servers {
        let entry = server_map
            .entry(server_name)
            .or_insert_with(|| (None, BTreeSet::new()));
        entry.1.insert(ProtectionReason::ExplicitServerAllowlist);
    }

    let mut protected_plugins: Vec<ProtectedPluginRecord> = plugin_reasons
        .values()
        .map(|(plugin_name, reasons)| ProtectedPluginRecord {
            plugin_name: plugin_name.clone(),
            reasons: reasons.iter().copied().collect(),
        })
        .collect();
    protected_plugins.sort_by(|a, b| a.plugin_name.cmp(&b.plugin_name));

    let whitelisted_servers: Vec<WhitelistedServerRecord> = server_map
        .iter()
        .map(
            |(server_name, (source_plugin, reasons))| WhitelistedServerRecord {
                server_name: server_name.clone(),
                source_plugin: source_plugin.clone(),
                reasons: reasons.iter().copied().collect(),
            },
        )
        .collect();

    let mut disable_set = BTreeSet::new();
    for raw in &plan.disable_plugins {
        let name = raw.trim();
        if !name.is_empty()
            && !name.eq_ignore_ascii_case("agy-lazy")
            && !plugin_reasons.contains_key(&plugin_name_key(name))
        {
            disable_set.insert(name.to_string());
        }
    }
    let disable_plugins: Vec<String> = disable_set.into_iter().collect();

    let mut keep_server_names = BTreeSet::new();
    keep_server_names.insert(plan.meta_server.name.clone());
    for server in &plan.pinned_servers {
        keep_server_names.insert(server.name.clone());
    }
    for name in server_map.keys() {
        keep_server_names.insert(name.clone());
    }

    ProtectionEvaluation {
        disable_plugins,
        protected_plugins,
        whitelisted_servers,
        keep_server_names,
    }
}

pub(crate) fn is_official_marketplace(marketplace: Option<&str>) -> bool {
    let Some(raw) = marketplace else {
        return false;
    };
    let trimmed = raw.trim();
    OFFICIAL_MARKETPLACES
        .iter()
        .any(|official| official.eq_ignore_ascii_case(trimmed))
}

pub(crate) fn extract_source_plugin(source: &str) -> Option<&str> {
    source
        .strip_prefix("workspace:plugin:")
        .or_else(|| source.strip_prefix("global:plugin:"))
        .filter(|name| !name.trim().is_empty())
}
