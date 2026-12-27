#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Antigravity `SKILL.md`, `mcp_config.json`, `skills.json`, and `plugins/` discovery adapter.

pub mod cache;
pub mod capabilities;
pub mod frontmatter;
pub mod manifest;
pub mod scanner;

pub use cache::{
    cache_scope_for_source, current_unix_ms, current_unix_sec, CacheLookup, SchemaCache,
    CACHE_SCHEMA_VERSION, INDEX_STAMP_FILENAME, MAX_CACHE_TTL_MS,
};
pub use capabilities::{
    detect_workspace_markers, discover_direct_skill_dirs, discover_direct_skill_links,
    is_official_marketplace, load_agy_plugin_metadata, parse_agy_plugin_list_json,
    read_disabled_plugins_from_config, scan_plugin_capabilities, PluginExternalMeta,
    OFFICIAL_MARKETPLACES,
};
pub use frontmatter::{parse_skill_markdown, SkillFrontmatter};
pub use manifest::{
    parse_mcp_config, parse_mcp_config_detailed, parse_plugins_manifest, parse_skills_manifest,
    ManifestFilter, ParsedMcpServer,
};
pub use scanner::{
    estimate_tokens, is_self_server, merge_inventory, AntigravityDiscovery, DiscoveryOptions,
};
