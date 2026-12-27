use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Pure status DTO for `agy-lazy auth status`.
///
/// Intentionally contains zero secret fields (no access tokens, refresh tokens,
/// client secrets, PKCE verifiers, or authorization codes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthServerStatus {
    pub server_name: String,
    pub authenticated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_refresh_token: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_server: Option<String>,
}
