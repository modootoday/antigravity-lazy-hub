#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Unified skill and MCP tool catalog index and BM25 ranked search engine.

mod cursor;
pub mod index;
mod search;
pub mod text;

pub use index::CatalogRegistry;
pub use text::{compact_summary, truncate_utf8_chars};
