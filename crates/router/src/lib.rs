#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Unified 3-meta-tool router and lazy Stdio / Streamable HTTP MCP proxy.

pub mod definitions;
pub mod dispatcher;
pub mod oauth;
pub mod output_guard;
pub mod transport;

pub use definitions::{
    canonicalize_json, estimate_tokens_conservative, estimate_tokens_punct_split,
    meta_tool_definitions, McpToolDefinition, META_TOOL_CALL, META_TOOL_FIND, META_TOOL_INSPECT,
};
pub use dispatcher::{MetaToolRouter, PipelineRunner};
pub use oauth::{
    AuthorizationCallbackResult, AuthorizationServerMetadata, OAuthBroker, OAuthChallenge,
    OAuthClientCredentials, PkcePair, ProtectedResourceMetadata, StoredToken,
    OAUTH_TOKEN_SCHEMA_VERSION,
};
pub use output_guard::{GuardedOutput, OutputGuard, MAX_SELECT_DEPTH};
pub use transport::{LazyMcpTransport, ListChangedCallback};
