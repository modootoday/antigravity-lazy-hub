#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Unified skill and MCP tool catalog index and hybrid `BM25F` + TDWA + `RRF` search engine.

mod cursor;
pub mod index;
mod search;
pub mod semantic;
pub mod synonyms;
pub mod text;

pub use index::CatalogRegistry;
pub use semantic::{EmbeddingsPack, DEFAULT_DIM, MIN_COSINE};
pub use text::{compact_summary, trigrams_u64, truncate_utf8_chars};
