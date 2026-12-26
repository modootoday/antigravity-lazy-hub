#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Antigravity `SKILL.md`, `mcp_config.json`, `skills.json`, and `plugins/` discovery adapter.

pub mod cache;
pub mod frontmatter;
pub mod manifest;
pub mod scanner;

pub use cache::{current_unix_sec, CacheLookup, SchemaCache};
pub use frontmatter::{parse_skill_markdown, SkillFrontmatter};
pub use manifest::{
    parse_mcp_config, parse_plugins_manifest, parse_skills_manifest, ManifestFilter,
};
pub use scanner::{
    estimate_tokens, is_self_server, merge_inventory, AntigravityDiscovery, DiscoveryOptions,
};
