#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Non-destructive Google Antigravity projection and SHA-256 snapshot restore adapter.

pub mod adapter;
pub mod integrity;
pub mod projection;

pub use adapter::{AntigravityAdapter, DEFAULT_TARGET_FILES, SNAPSHOT_MANIFEST_FILENAME};
