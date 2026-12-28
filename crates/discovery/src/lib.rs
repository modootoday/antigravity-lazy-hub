#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Antigravity `SKILL.md`, `mcp_config.json`, `skills.json`, and `plugins/` discovery adapter.

pub mod cache;
pub mod capabilities;
pub mod frontmatter;
pub mod health;
pub mod manifest;
pub mod scanner;

pub use cache::{
    cache_entry_key, cache_scope_for_source, current_unix_ms, current_unix_sec,
    prune_orphaned_cache_files, CacheLookup, SchemaCache, CACHE_SCHEMA_VERSION,
    INDEX_STAMP_FILENAME, MAX_CACHE_TTL_MS,
};
pub use capabilities::{
    detect_workspace_markers, discover_direct_skill_dirs, discover_direct_skill_links,
    discover_plugin_mcp_proxy_targets, discover_plugin_rule_demote_targets,
    discover_plugin_skill_vault_targets, is_always_on_rule_filename, is_official_marketplace,
    is_plugin_manifest_disabled, load_agy_plugin_metadata, measure_plugin_rules_bytes,
    measure_plugin_rules_files, measure_rule_file_effective_bytes, parse_agy_plugin_list_json,
    read_disabled_plugins_from_config, scan_plugin_capabilities,
    strip_partial_auth_overlay_entries_json, PluginExternalMeta, OFFICIAL_MARKETPLACES,
    PLUGIN_MCP_CONFIG_CANDIDATES,
};
pub use frontmatter::{parse_skill_markdown, SkillFrontmatter};
pub use health::{ServerHealthStore, SERVER_HEALTH_FILENAME};
pub use manifest::{
    parse_mcp_config, parse_mcp_config_detailed, parse_plugins_manifest, parse_skills_manifest,
    ManifestFilter, ManifestScopedRule, ParsedMcpServer,
};
pub use scanner::{
    dir_has_executable_scripts, estimate_tokens, is_self_server, merge_inventory, resolve_home_dir,
    AntigravityDiscovery, DiscoveryOptions,
};
