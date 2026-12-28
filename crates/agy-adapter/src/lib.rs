#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Non-destructive Google Antigravity projection and SHA-256 snapshot restore adapter.

pub mod adapter;
pub mod integrity;
pub mod lock;
pub mod projection;
pub mod protection;
pub mod vault;

pub use adapter::{
    AdapterGcReport, AntigravityAdapter, DEFAULT_GLOBAL_TARGET_FILES, DEFAULT_TARGET_FILES,
    INVENTORY_FILENAME, SNAPSHOT_MANIFEST_FILENAME,
};
pub use protection::{evaluate_protection, ProtectionEvaluation};
