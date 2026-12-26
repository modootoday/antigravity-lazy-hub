#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Unified 3-meta-tool router and lazy Stdio / Streamable HTTP MCP proxy.

pub mod definitions;
pub mod dispatcher;
pub mod transport;

pub use definitions::{
    estimate_tokens_conservative, estimate_tokens_punct_split, meta_tool_definitions,
    McpToolDefinition, META_TOOL_CALL, META_TOOL_FIND, META_TOOL_INSPECT,
};
pub use dispatcher::MetaToolRouter;
pub use transport::LazyMcpTransport;
