use agy_lazy_contracts::{AgyLazyError, AuthServerStatus, ErrorCode, OAuthBrokerConfig};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use url::{form_urlencoded, Url};

pub const OAUTH_TOKEN_SCHEMA_VERSION: u32 = 1;
const MAX_CALLBACK_REQUEST_BYTES: usize = 8192;
const PER_CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SAFE_SERVER_NAME_LEN: usize = 96;
const MAX_OAUTH_ERROR_LEN: usize = 64;
const REFRESH_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const REFRESH_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(25);

const HTML_HEADERS_OK: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'\r\nConnection: close\r\n";
const HTML_HEADERS_BAD: &str = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'\r\nConnection: close\r\n";
const HTML_HEADERS_NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'\r\nConnection: close\r\n";

const STATIC_HTML_SUCCESS: &str = "<!doctype html><html><head><title>Authorized</title></head><body><h1>Authorization complete</h1><p>You may close this window.</p></body></html>";
const STATIC_HTML_INVALID: &str = "<!doctype html><html><head><title>Authorization failed</title></head><body><h1>Authorization failed</h1><p>Invalid or mismatched callback request.</p></body></html>";
const STATIC_HTML_DENIED: &str = "<!doctype html><html><head><title>Authorization denied</title></head><body><h1>Authorization denied</h1><p>The authorization server did not issue a code.</p></body></html>";

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// PKCE `S256` verifier/challenge pair with secret-redacting `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct PkcePair {
    pub code_verifier: String,
    pub code_challenge: String,
    pub code_challenge_method: &'static str,
}

impl fmt::Debug for PkcePair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkcePair")
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge", &self.code_challenge)
            .field("code_challenge_method", &self.code_challenge_method)
            .finish()
    }
}

/// Optional OAuth 2.1 client credentials with secret-redacting `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthClientCredentials {
    pub client_id: String,
    pub client_secret: Option<String>,
}

impl fmt::Debug for OAuthClientCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthClientCredentials")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Result returned by the loopback OAuth callback listener with secret-redacting `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorizationCallbackResult {
    pub code: String,
    pub state: String,
}

impl fmt::Debug for AuthorizationCallbackResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationCallbackResult")
            .field("code", &"[REDACTED]")
            .field("state", &self.state)
            .finish()
    }
}

/// Parsed fields from an HTTP `WWW-Authenticate: Bearer ...` challenge header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OAuthChallenge {
    pub resource_metadata: Option<String>,
    pub scope: Option<String>,
}

/// RFC 9728 Protected Resource Metadata document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
}

/// RFC 8414 Authorization Server Metadata document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub registration_endpoint: Option<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

/// Owner-only persisted token record (`<auth_dir>/<safe_server>.json`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredToken {
    pub schema_version: u32,
    pub server_name: String,
    pub issuer: String,
    pub resource: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub access_token: String,
    pub token_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for StoredToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredToken")
            .field("schema_version", &self.schema_version)
            .field("server_name", &self.server_name)
            .field("issuer", &self.issuer)
            .field("resource", &self.resource)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scope", &self.scope)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl StoredToken {
    pub fn to_status(&self) -> AuthServerStatus {
        let scopes = self
            .scope
            .as_deref()
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default();
        AuthServerStatus {
            server_name: self.server_name.clone(),
            authenticated: true,
            expires_at: self.expires_at,
            has_refresh_token: Some(self.refresh_token.is_some()),
            scopes,
            resource: Some(self.resource.clone()),
            auth_server: Some(self.issuer.clone()),
        }
    }

    pub fn is_expiring_within(&self, skew_sec: u64) -> bool {
        let Some(expires_at) = self.expires_at else {
            return false;
        };
        let skew = chrono::Duration::seconds(i64::try_from(skew_sec).unwrap_or(60));
        Utc::now() + skew >= expires_at
    }
}

#[derive(Deserialize)]
struct RawTokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct RawOAuthErrorResponse {
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct RawRegistrationResponse {
    client_id: String,
}

/// Pure-Rust OAuth 2.1 + PKCE (`S256`) + RFC 9728 / RFC 8414 broker.
///
/// Uses `reqwest` with `rustls-tls` and `redirect::Policy::none()` exclusively —
/// zero OpenSSL, zero `native-tls`, zero `oauth2`, zero `open`, zero `keyring`.
pub struct OAuthBroker {
    auth_dir: PathBuf,
    config: OAuthBrokerConfig,
    http_client: reqwest::Client,
    refresh_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl OAuthBroker {
    pub fn new(auth_dir: PathBuf, config: OAuthBrokerConfig) -> Result<Self, AgyLazyError> {
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(DEFAULT_HTTP_TIMEOUT)
            .build()
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!("failed to initialize OAuth HTTP client: {err}"),
                )
            })?;
        Ok(Self {
            auth_dir,
            config,
            http_client,
            refresh_locks: Mutex::new(HashMap::new()),
        })
    }

    pub fn auth_dir(&self) -> &Path {
        &self.auth_dir
    }

    pub fn config(&self) -> &OAuthBrokerConfig {
        &self.config
    }

    /// Discovers RFC 9728 Protected Resource Metadata for `resource_url`.
    pub async fn discover_protected_resource(
        &self,
        resource_url: &str,
        www_authenticate: Option<&str>,
    ) -> Result<ProtectedResourceMetadata, AgyLazyError> {
        let expected_resource = validate_oauth_url(resource_url)?;
        let challenge = www_authenticate.and_then(parse_www_authenticate);
        let hint = challenge
            .as_ref()
            .and_then(|c| c.resource_metadata.as_deref());
        let candidates = build_protected_resource_probe_urls(resource_url, hint)?;

        let mut last_err = None;
        for url in candidates {
            match self
                .fetch_metadata_json::<ProtectedResourceMetadata>(&url)
                .await
            {
                Ok(meta) => {
                    let meta_resource = validate_oauth_url(&meta.resource)?;
                    if meta_resource.origin() != expected_resource.origin() {
                        return Err(AgyLazyError::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "RFC 9728 resource origin mismatch: expected '{}', got '{}'",
                                expected_resource.origin().ascii_serialization(),
                                meta_resource.origin().ascii_serialization()
                            ),
                        ));
                    }
                    if meta.authorization_servers.is_empty() {
                        return Err(AgyLazyError::new(
                            ErrorCode::RouterTransportError,
                            "RFC 9728 metadata missing authorization_servers",
                        ));
                    }
                    return Ok(meta);
                }
                Err(err) => last_err = Some(err),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                "failed to discover RFC 9728 protected resource metadata",
            )
        }))
    }

    /// Discovers RFC 8414 Authorization Server Metadata for `issuer`, enforcing
    /// exact `issuer` equality (mix-up defense), HTTPS-only (except loopback),
    /// and `S256` PKCE support.
    pub async fn discover_auth_server(
        &self,
        issuer: &str,
    ) -> Result<AuthorizationServerMetadata, AgyLazyError> {
        let candidates = build_auth_server_probe_urls(issuer)?;

        let mut last_err = None;
        for url in candidates {
            match self
                .fetch_metadata_json::<AuthorizationServerMetadata>(&url)
                .await
            {
                Ok(meta) => {
                    if meta.issuer != issuer {
                        return Err(AgyLazyError::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "RFC 8414 issuer mismatch: expected '{issuer}', got '{}'",
                                meta.issuer
                            ),
                        ));
                    }
                    validate_oauth_url(&meta.authorization_endpoint)?;
                    validate_oauth_url(&meta.token_endpoint)?;
                    if let Some(ref reg) = meta.registration_endpoint {
                        validate_oauth_url(reg)?;
                    }
                    if !meta.code_challenge_methods_supported.is_empty()
                        && !meta
                            .code_challenge_methods_supported
                            .iter()
                            .any(|m| m == "S256")
                    {
                        return Err(AgyLazyError::new(
                            ErrorCode::PolicyDenied,
                            "authorization server does not advertise PKCE S256 support",
                        ));
                    }
                    return Ok(meta);
                }
                Err(err) => last_err = Some(err),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                "failed to discover RFC 8414 authorization server metadata",
            )
        }))
    }

    /// Optional RFC 7591 dynamic client registration helper.
    pub async fn register_client(
        &self,
        registration_endpoint: &str,
        client_name: &str,
        redirect_uri: &str,
    ) -> Result<String, AgyLazyError> {
        let endpoint = validate_oauth_url(registration_endpoint)?;
        let resp = tokio::time::timeout(
            DEFAULT_HTTP_TIMEOUT,
            self.http_client
                .post(endpoint)
                .json(&serde_json::json!({
                    "client_name": client_name,
                    "redirect_uris": [redirect_uri],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none"
                }))
                .send(),
        )
        .await
        .map_err(|_| {
            AgyLazyError::new(
                ErrorCode::RouterTimeout,
                "OAuth dynamic client registration timed out",
            )
        })?
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("OAuth dynamic client registration failed: {err}"),
            )
        })?;

        if !resp.status().is_success() {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!(
                    "OAuth dynamic client registration rejected with HTTP {}",
                    resp.status()
                ),
            ));
        }

        let reg: RawRegistrationResponse = resp.json().await.map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("invalid OAuth registration response: {err}"),
            )
        })?;
        if reg.client_id.trim().is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                "OAuth registration response returned empty client_id",
            ));
        }
        Ok(reg.client_id)
    }

    /// Exchanges an authorization code with PKCE `code_verifier` at `token_endpoint`.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_code(
        &self,
        server_name: &str,
        issuer: &str,
        resource: &str,
        token_endpoint: &str,
        client_id: &str,
        code: &str,
        redirect_uri: &str,
        pkce: &PkcePair,
    ) -> Result<StoredToken, AgyLazyError> {
        validate_safe_server_name(server_name)?;
        let endpoint = validate_oauth_url(token_endpoint)?;

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("code_verifier", &pkce.code_verifier),
        ];
        if !resource.is_empty() {
            form.push(("resource", resource));
        }

        let raw = self.post_token_form(&endpoint, &form).await?;
        let token = StoredToken {
            schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
            server_name: server_name.to_string(),
            issuer: issuer.to_string(),
            resource: resource.to_string(),
            token_endpoint: endpoint.to_string(),
            client_id: client_id.to_string(),
            access_token: raw.access_token,
            token_type: raw.token_type.unwrap_or_else(|| "Bearer".to_string()),
            refresh_token: raw.refresh_token,
            scope: raw.scope,
            expires_at: raw
                .expires_in
                .and_then(|secs| i64::try_from(secs).ok())
                .map(|secs| Utc::now() + chrono::Duration::seconds(secs)),
        };
        self.save_token(&token)?;
        Ok(token)
    }

    /// Refreshes the stored token for `server_name`, serialized by a per-server mutex.
    /// Preserves the prior `refresh_token` if the server omits rotation.
    /// Deletes the stored token on `invalid_grant`.
    pub async fn refresh_token(&self, server_name: &str) -> Result<StoredToken, AgyLazyError> {
        validate_safe_server_name(server_name)?;
        let lock = self.refresh_lock_for(server_name).await;
        let _guard = lock.lock().await;
        self.refresh_token_locked(server_name, false).await
    }

    /// Forces a refresh of the stored token for `server_name` regardless of `expires_at`
    /// skew checks (used for reactive retry after HTTP `401 Unauthorized`).
    pub async fn force_refresh_token(
        &self,
        server_name: &str,
    ) -> Result<StoredToken, AgyLazyError> {
        validate_safe_server_name(server_name)?;
        let lock = self.refresh_lock_for(server_name).await;
        let _guard = lock.lock().await;
        self.refresh_token_locked(server_name, true).await
    }

    /// Returns a valid bearer access token for `server_name`, proactively refreshing
    /// when within `config.refresh_skew_sec` of `expires_at`.
    pub async fn get_valid_access_token(
        &self,
        server_name: &str,
    ) -> Result<Option<String>, AgyLazyError> {
        validate_safe_server_name(server_name)?;
        let Some(current) = self.load_token(server_name)? else {
            return Ok(None);
        };
        if !current.is_expiring_within(self.config.refresh_skew_sec) {
            return Ok(Some(current.access_token));
        }

        let lock = self.refresh_lock_for(server_name).await;
        let _guard = lock.lock().await;

        let Some(latest) = self.load_token(server_name)? else {
            return Ok(None);
        };
        if !latest.is_expiring_within(self.config.refresh_skew_sec) {
            return Ok(Some(latest.access_token));
        }
        if latest.refresh_token.is_none() {
            if latest.is_expiring_within(0) {
                return Ok(None);
            }
            return Ok(Some(latest.access_token));
        }
        let refreshed = self.refresh_token_locked(server_name, false).await?;
        Ok(Some(refreshed.access_token))
    }

    /// Runs the loopback callback listener on an already-bound `127.0.0.1:0` socket.
    /// Ignores non-`/callback` requests (e.g. `/favicon.ico`) and validates `state`
    /// using constant-time comparison.
    pub async fn wait_for_loopback_callback(
        &self,
        listener: TcpListener,
        expected_state: &str,
        timeout: Duration,
    ) -> Result<AuthorizationCallbackResult, AgyLazyError> {
        tokio::time::timeout(timeout, async move {
            loop {
                let (mut stream, _) = listener.accept().await.map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::RouterTransportError,
                        format!("loopback callback accept failed: {err}"),
                    )
                })?;

                let read_res = tokio::time::timeout(
                    PER_CONNECTION_READ_TIMEOUT,
                    read_http_head(&mut stream, MAX_CALLBACK_REQUEST_BYTES),
                )
                .await;

                let Ok(Ok(head)) = read_res else {
                    continue;
                };

                let Some(target) = parse_request_target(&head) else {
                    write_html_response(&mut stream, HTML_HEADERS_BAD, STATIC_HTML_INVALID).await;
                    continue;
                };

                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                if path != "/callback" {
                    write_html_response(&mut stream, HTML_HEADERS_NOT_FOUND, "Not Found").await;
                    continue;
                }

                let mut code: Option<String> = None;
                let mut state: Option<String> = None;
                let mut oauth_error: Option<String> = None;
                for (k, v) in form_urlencoded::parse(query.as_bytes()) {
                    match k.as_ref() {
                        "code" => code = Some(v.into_owned()),
                        "state" => state = Some(v.into_owned()),
                        "error" => oauth_error = Some(v.into_owned()),
                        _ => {}
                    }
                }

                let Some(actual_state) = state else {
                    write_html_response(&mut stream, HTML_HEADERS_BAD, STATIC_HTML_INVALID).await;
                    continue;
                };

                if !constant_time_eq(actual_state.as_bytes(), expected_state.as_bytes()) {
                    write_html_response(&mut stream, HTML_HEADERS_BAD, STATIC_HTML_INVALID).await;
                    continue;
                }

                if let Some(err_code) = oauth_error {
                    write_html_response(&mut stream, HTML_HEADERS_BAD, STATIC_HTML_DENIED).await;
                    let safe = sanitize_oauth_error_token(&err_code);
                    return Err(AgyLazyError::new(
                        ErrorCode::PolicyDenied,
                        format!("OAuth authorization denied: {safe}"),
                    ));
                }

                let Some(auth_code) = code.filter(|c| !c.trim().is_empty()) else {
                    write_html_response(&mut stream, HTML_HEADERS_BAD, STATIC_HTML_INVALID).await;
                    return Err(AgyLazyError::new(
                        ErrorCode::RouterTransportError,
                        "OAuth callback missing authorization code",
                    ));
                };

                write_html_response(&mut stream, HTML_HEADERS_OK, STATIC_HTML_SUCCESS).await;
                return Ok(AuthorizationCallbackResult {
                    code: auth_code,
                    state: actual_state,
                });
            }
        })
        .await
        .map_err(|_| {
            AgyLazyError::new(
                ErrorCode::RouterTimeout,
                "OAuth loopback callback timed out",
            )
        })?
    }

    /// Executes the full pure-Rust interactive OAuth 2.1 + PKCE (`S256`) flow without
    /// spawning a browser; `on_auth_url` prints/presents the authorize URL to the user.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_interactive<F>(
        &self,
        server_name: &str,
        resource_url: &str,
        www_authenticate: Option<&str>,
        client_id: Option<&str>,
        scopes: &[String],
        on_auth_url: F,
    ) -> Result<AuthServerStatus, AgyLazyError>
    where
        F: FnOnce(&str),
    {
        validate_safe_server_name(server_name)?;
        validate_oauth_url(resource_url)?;

        let prm = self
            .discover_protected_resource(resource_url, www_authenticate)
            .await?;
        let issuer = &prm.authorization_servers[0];
        let as_meta = self.discover_auth_server(issuer).await?;

        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("failed to bind OAuth loopback listener: {err}"),
            )
        })?;
        let port = listener
            .local_addr()
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::RouterTransportError,
                    format!("failed to read loopback listener address: {err}"),
                )
            })?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");

        let effective_client_id = match client_id {
            Some(id) if !id.trim().is_empty() => id.to_string(),
            _ => {
                let reg_endpoint = as_meta.registration_endpoint.as_deref().ok_or_else(|| {
                    AgyLazyError::new(
                        ErrorCode::ConfigInvalid,
                        "no client_id provided and authorization server lacks registration_endpoint",
                    )
                })?;
                self.register_client(reg_endpoint, "agy-lazy", &redirect_uri)
                    .await?
            }
        };

        let pkce = generate_pkce_pair()?;
        let state = generate_state()?;
        let effective_scopes: Vec<String> = if scopes.is_empty() {
            prm.scopes_supported.clone()
        } else {
            scopes.to_vec()
        };

        let auth_url = build_authorization_url(
            &as_meta.authorization_endpoint,
            &effective_client_id,
            &redirect_uri,
            &pkce,
            &state,
            Some(&prm.resource),
            &effective_scopes,
        )?;
        on_auth_url(auth_url.as_str());

        let timeout = Duration::from_secs(self.config.callback_timeout_sec.max(1));
        let callback = self
            .wait_for_loopback_callback(listener, &state, timeout)
            .await?;

        let token = self
            .exchange_code(
                server_name,
                &as_meta.issuer,
                &prm.resource,
                &as_meta.token_endpoint,
                &effective_client_id,
                &callback.code,
                &redirect_uri,
                &pkce,
            )
            .await?;

        Ok(token.to_status())
    }

    /// Saves a token atomically with owner-only permissions (`0700` dir / `0600` file on Unix).
    pub fn save_token(&self, token: &StoredToken) -> Result<(), AgyLazyError> {
        validate_safe_server_name(&token.server_name)?;
        create_owner_dir_all(&self.auth_dir)?;

        let target = self.token_path(&token.server_name)?;
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self.auth_dir.join(format!(
            ".{}.json.{}-{seq}.tmp",
            token.server_name,
            std::process::id()
        ));

        let payload = serde_json::to_vec_pretty(token).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("failed to serialize OAuth token record: {err}"),
            )
        })?;

        let mut file = open_owner_file_create_new(&tmp_path)?;
        if let Err(err) = file.write_all(&payload).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to write OAuth token file: {err}"),
            ));
        }
        drop(file);

        if let Err(err) = fs::rename(&tmp_path, &target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to commit OAuth token file: {err}"),
            ));
        }

        Ok(())
    }

    /// Loads a stored token record for `server_name`, or `Ok(None)` if not present.
    pub fn load_token(&self, server_name: &str) -> Result<Option<StoredToken>, AgyLazyError> {
        let path = self.token_path(server_name)?;
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = fs::read(&path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to read OAuth token file: {err}"),
            )
        })?;
        let token: StoredToken = serde_json::from_slice(&bytes).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("invalid OAuth token file for '{server_name}': {err}"),
            )
        })?;
        if token.schema_version != OAUTH_TOKEN_SCHEMA_VERSION {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!(
                    "unsupported OAuth token schema_version {} for '{server_name}'",
                    token.schema_version
                ),
            ));
        }
        Ok(Some(token))
    }

    /// Returns secret-free authentication status for `server_name`.
    pub fn status(&self, server_name: &str) -> Result<AuthServerStatus, AgyLazyError> {
        validate_safe_server_name(server_name)?;
        match self.load_token(server_name)? {
            Some(token) => Ok(token.to_status()),
            None => Ok(AuthServerStatus {
                server_name: server_name.to_string(),
                authenticated: false,
                expires_at: None,
                has_refresh_token: None,
                scopes: Vec::new(),
                resource: None,
                auth_server: None,
            }),
        }
    }

    /// Lists secret-free authentication statuses for all stored servers.
    pub fn list_statuses(&self) -> Result<Vec<AuthServerStatus>, AgyLazyError> {
        if !self.auth_dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut statuses = Vec::new();
        for entry in fs::read_dir(&self.auth_dir).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to list auth_dir: {err}"),
            )
        })? {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if validate_safe_server_name(stem).is_err() {
                continue;
            }
            if let Ok(Some(token)) = self.load_token(stem) {
                statuses.push(token.to_status());
            }
        }
        statuses.sort_by(|a, b| a.server_name.cmp(&b.server_name));
        Ok(statuses)
    }

    /// Deletes the stored token for `server_name`. Returns `true` if a file was removed.
    pub fn logout(&self, server_name: &str) -> Result<bool, AgyLazyError> {
        let path = self.token_path(server_name)?;
        if !path.exists() {
            return Ok(false);
        }
        fs::remove_file(&path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to remove OAuth token for '{server_name}': {err}"),
            )
        })?;
        Ok(true)
    }

    fn token_path(&self, server_name: &str) -> Result<PathBuf, AgyLazyError> {
        validate_safe_server_name(server_name)?;
        let filename = format!("{server_name}.json");
        let path = self.auth_dir.join(filename);
        if path.parent() != Some(self.auth_dir.as_path()) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                "token path escaped configured auth_dir",
            ));
        }
        Ok(path)
    }

    async fn refresh_lock_for(&self, server_name: &str) -> Arc<Mutex<()>> {
        let mut locks = self.refresh_locks.lock().await;
        locks
            .entry(server_name.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn refresh_lock_path(&self, server_name: &str) -> Result<PathBuf, AgyLazyError> {
        validate_safe_server_name(server_name)?;
        let filename = format!(".{server_name}.refresh.lock");
        let path = self.auth_dir.join(filename);
        if path.parent() != Some(self.auth_dir.as_path()) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                "refresh lock path escaped configured auth_dir",
            ));
        }
        Ok(path)
    }

    async fn acquire_refresh_lock(
        &self,
        server_name: &str,
    ) -> Result<RefreshLockGuard, AgyLazyError> {
        create_owner_dir_all(&self.auth_dir)?;
        let lock_path = self.refresh_lock_path(server_name)?;
        let deadline = tokio::time::Instant::now() + REFRESH_LOCK_TIMEOUT;

        loop {
            match try_acquire_refresh_lock(&lock_path) {
                Ok(guard) => return Ok(guard),
                Err(LockAcquireError::Contended) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(AgyLazyError::new(
                            ErrorCode::RouterTimeout,
                            format!("timed out waiting for OAuth refresh lock for '{server_name}'"),
                        ));
                    }
                    tokio::time::sleep(REFRESH_LOCK_POLL_INTERVAL).await;
                }
                Err(LockAcquireError::Symlink(msg)) => {
                    return Err(AgyLazyError::new(ErrorCode::PolicyDenied, msg));
                }
                Err(LockAcquireError::Io(err)) => {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to acquire OAuth refresh lock '{}': {err}",
                            lock_path.display()
                        ),
                    ));
                }
            }
        }
    }

    async fn refresh_token_locked(
        &self,
        server_name: &str,
        force: bool,
    ) -> Result<StoredToken, AgyLazyError> {
        let _file_lock = self.acquire_refresh_lock(server_name).await?;

        let current = self.load_token(server_name)?.ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterNotFound,
                format!("no OAuth token stored for server '{server_name}'"),
            )
        })?;
        if !force && !current.is_expiring_within(self.config.refresh_skew_sec) {
            return Ok(current);
        }

        let refresh = current.refresh_token.clone().ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("stored OAuth token for '{server_name}' has no refresh_token"),
            )
        })?;
        let endpoint = validate_oauth_url(&current.token_endpoint)?;

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &current.client_id),
        ];
        if !current.resource.is_empty() {
            form.push(("resource", &current.resource));
        }

        let raw = match self.post_token_form(&endpoint, &form).await {
            Ok(raw) => raw,
            Err(err) => {
                if err.message.contains("invalid_grant") {
                    if let Ok(Some(disk_token)) = self.load_token(server_name) {
                        if disk_token.refresh_token.as_deref() == Some(refresh.as_str()) {
                            let _ = self.logout(server_name);
                        }
                    }
                }
                return Err(err);
            }
        };

        let updated = StoredToken {
            schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
            server_name: current.server_name,
            issuer: current.issuer,
            resource: current.resource,
            token_endpoint: current.token_endpoint,
            client_id: current.client_id,
            access_token: raw.access_token,
            token_type: raw.token_type.unwrap_or(current.token_type),
            refresh_token: raw.refresh_token.or(current.refresh_token),
            scope: raw.scope.or(current.scope),
            expires_at: raw
                .expires_in
                .and_then(|secs| i64::try_from(secs).ok())
                .map(|secs| Utc::now() + chrono::Duration::seconds(secs)),
        };
        self.save_token(&updated)?;
        Ok(updated)
    }

    async fn fetch_metadata_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &Url,
    ) -> Result<T, AgyLazyError> {
        let resp = tokio::time::timeout(
            DEFAULT_HTTP_TIMEOUT,
            self.http_client
                .get(url.clone())
                .header(reqwest::header::ACCEPT, "application/json")
                .send(),
        )
        .await
        .map_err(|_| {
            AgyLazyError::new(ErrorCode::RouterTimeout, "OAuth metadata request timed out")
        })?
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("OAuth metadata request failed: {err}"),
            )
        })?;

        if !resp.status().is_success() {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("OAuth metadata endpoint returned HTTP {}", resp.status()),
            ));
        }

        resp.json::<T>().await.map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("invalid OAuth metadata JSON: {err}"),
            )
        })
    }

    async fn post_token_form(
        &self,
        endpoint: &Url,
        form: &[(&str, &str)],
    ) -> Result<RawTokenResponse, AgyLazyError> {
        let resp = tokio::time::timeout(
            DEFAULT_HTTP_TIMEOUT,
            self.http_client
                .post(endpoint.clone())
                .header(reqwest::header::ACCEPT, "application/json")
                .form(form)
                .send(),
        )
        .await
        .map_err(|_| AgyLazyError::new(ErrorCode::RouterTimeout, "OAuth token request timed out"))?
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("OAuth token request failed: {err}"),
            )
        })?;

        let status = resp.status();
        if !status.is_success() {
            // Never dump raw token error bodies; only extract a sanitized OAuth `error` code.
            let oauth_err = resp
                .json::<RawOAuthErrorResponse>()
                .await
                .ok()
                .and_then(|r| r.error)
                .map(|e| sanitize_oauth_error_token(&e));
            let msg = match oauth_err {
                Some(code) => format!("OAuth token endpoint returned HTTP {status} ({code})"),
                None => format!("OAuth token endpoint returned HTTP {status}"),
            };
            return Err(AgyLazyError::new(ErrorCode::RouterTransportError, msg));
        }

        let raw: RawTokenResponse = resp.json().await.map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!("invalid OAuth token response: {err}"),
            )
        })?;
        if raw.access_token.trim().is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                "OAuth token response returned empty access_token",
            ));
        }
        Ok(raw)
    }
}

/// Validates a server name for safe use as a single filename stem inside `auth_dir`.
pub fn validate_safe_server_name(name: &str) -> Result<(), AgyLazyError> {
    if name.is_empty()
        || name.len() > MAX_SAFE_SERVER_NAME_LEN
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.starts_with('.')
        || name.ends_with('.')
    {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!("unsafe OAuth server name '{name}'"),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!("unsafe characters in OAuth server name '{name}'"),
        ));
    }
    let stem_upper = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    let is_reserved = matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!("reserved Windows filename rejected for OAuth server name '{name}'"),
        ));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!("OAuth server name '{name}' must be a single path component"),
        )),
    }
}

/// Validates that an OAuth URL uses HTTPS, or HTTP exclusively on loopback hosts
/// (`127.0.0.1`, `localhost`, `[::1]`). Rejects embedded userinfo.
pub fn validate_oauth_url(raw: &str) -> Result<Url, AgyLazyError> {
    let url = Url::parse(raw).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("invalid OAuth URL: {err}"),
        )
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            "OAuth URL must not contain embedded credentials",
        ));
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let host = url.host_str().unwrap_or("").to_ascii_lowercase();
            let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1");
            if is_loopback {
                Ok(url)
            } else {
                Err(AgyLazyError::new(
                    ErrorCode::PolicyDenied,
                    "OAuth endpoints must use HTTPS (HTTP is allowed only on loopback)",
                ))
            }
        }
        _ => Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            "OAuth endpoints must use HTTPS (or loopback HTTP)",
        )),
    }
}

/// Generates a CSPRNG 32-byte PKCE `S256` verifier/challenge pair using `getrandom 0.4`.
pub fn generate_pkce_pair() -> Result<PkcePair, AgyLazyError> {
    let mut verifier_bytes = [0u8; 32];
    getrandom::fill(&mut verifier_bytes).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("CSPRNG failed generating PKCE verifier: {err}"),
        )
    })?;
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    let digest = hasher.finalize();
    let code_challenge = URL_SAFE_NO_PAD.encode(digest);
    Ok(PkcePair {
        code_verifier,
        code_challenge,
        code_challenge_method: "S256",
    })
}

/// Generates a CSPRNG 32-byte OAuth CSRF `state` token (`BASE64URL_NOPAD`).
pub fn generate_state() -> Result<String, AgyLazyError> {
    let mut state_bytes = [0u8; 32];
    getrandom::fill(&mut state_bytes).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!("CSPRNG failed generating OAuth state: {err}"),
        )
    })?;
    Ok(URL_SAFE_NO_PAD.encode(state_bytes))
}

/// Constant-time byte-slice comparison for CSRF `state` verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = usize::from(a.len() != b.len()) as u8;
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= ba ^ bb;
    }
    diff == 0
}

/// Parses `resource_metadata` and `scope` from a `WWW-Authenticate: Bearer ...` header.
pub fn parse_www_authenticate(header: &str) -> Option<OAuthChallenge> {
    let trimmed = header.trim();
    let rest = if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
    {
        &trimmed[7..]
    } else {
        return None;
    };

    let mut challenge = OAuthChallenge::default();
    let mut pos = 0;
    let bytes = rest.as_bytes();
    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b',') {
            pos += 1;
        }
        let key_start = pos;
        while pos < bytes.len() && bytes[pos] != b'=' && bytes[pos] != b',' {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            break;
        }
        let key = rest[key_start..pos].trim();
        pos += 1;
        let value = if pos < bytes.len() && bytes[pos] == b'"' {
            pos += 1;
            let mut out = String::new();
            while pos < bytes.len() {
                if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                    out.push(bytes[pos + 1] as char);
                    pos += 2;
                } else if bytes[pos] == b'"' {
                    pos += 1;
                    break;
                } else {
                    out.push(bytes[pos] as char);
                    pos += 1;
                }
            }
            out
        } else {
            let val_start = pos;
            while pos < bytes.len() && bytes[pos] != b',' && bytes[pos] != b' ' {
                pos += 1;
            }
            rest[val_start..pos].trim().to_string()
        };

        if key.eq_ignore_ascii_case("resource_metadata") && !value.is_empty() {
            challenge.resource_metadata = Some(value);
        } else if key.eq_ignore_ascii_case("scope") && !value.is_empty() {
            challenge.scope = Some(value);
        }
    }

    Some(challenge)
}

/// Builds RFC 9728 Protected Resource Metadata probe URLs in canonical order.
pub fn build_protected_resource_probe_urls(
    resource_url: &str,
    hint_url: Option<&str>,
) -> Result<Vec<Url>, AgyLazyError> {
    let resource = validate_oauth_url(resource_url)?;
    let mut urls = Vec::new();
    if let Some(hint) = hint_url {
        urls.push(validate_oauth_url(hint)?);
    }

    let origin = resource.origin().ascii_serialization();
    let path = resource.path().trim_end_matches('/');
    if !path.is_empty() {
        urls.push(validate_oauth_url(&format!(
            "{origin}/.well-known/oauth-protected-resource{path}"
        ))?);
    }
    urls.push(validate_oauth_url(&format!(
        "{origin}/.well-known/oauth-protected-resource"
    ))?);
    Ok(urls)
}

/// Builds RFC 8414 Authorization Server Metadata probe URLs in canonical order.
pub fn build_auth_server_probe_urls(issuer: &str) -> Result<Vec<Url>, AgyLazyError> {
    let parsed = validate_oauth_url(issuer)?;
    let origin = parsed.origin().ascii_serialization();
    let path = parsed.path().trim_end_matches('/');
    let mut urls = Vec::new();
    if !path.is_empty() {
        urls.push(validate_oauth_url(&format!(
            "{origin}/.well-known/oauth-authorization-server{path}"
        ))?);
    }
    urls.push(validate_oauth_url(&format!(
        "{origin}/.well-known/oauth-authorization-server"
    ))?);
    Ok(urls)
}

/// Builds the OAuth 2.1 + PKCE (`S256`) + optional RFC 8707 `resource` authorization URL.
pub fn build_authorization_url(
    authorization_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    pkce: &PkcePair,
    state: &str,
    resource: Option<&str>,
    scopes: &[String],
) -> Result<Url, AgyLazyError> {
    let mut url = validate_oauth_url(authorization_endpoint)?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair("client_id", client_id);
        pairs.append_pair("redirect_uri", redirect_uri);
        pairs.append_pair("code_challenge", &pkce.code_challenge);
        pairs.append_pair("code_challenge_method", pkce.code_challenge_method);
        pairs.append_pair("state", state);
        if let Some(res) = resource.filter(|s| !s.is_empty()) {
            pairs.append_pair("resource", res);
        }
        if !scopes.is_empty() {
            pairs.append_pair("scope", &scopes.join(" "));
        }
    }
    Ok(url)
}

fn sanitize_oauth_error_token(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() >= MAX_OAUTH_ERROR_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "oauth_error".to_string()
    } else {
        out
    }
}

async fn read_http_head(
    stream: &mut tokio::net::TcpStream,
    max_bytes: usize,
) -> Result<String, std::io::Error> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..n.min(remaining)]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= max_bytes {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_request_target(head: &str) -> Option<&str> {
    let first_line = head.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    if method != "GET" {
        return None;
    }
    parts.next()
}

async fn write_html_response(stream: &mut tokio::net::TcpStream, status_headers: &str, body: &str) {
    let response = format!(
        "{status_headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
}

fn create_owner_dir_all(dir: &Path) -> Result<(), AgyLazyError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to create auth_dir '{}': {err}", dir.display()),
        )
    })
}

struct RefreshLockGuard {
    file: File,
}

impl Drop for RefreshLockGuard {
    fn drop(&mut self) {
        // Kernel releases the advisory lock when `file` closes; explicitly unlock first
        // and never unlink the lockfile so concurrent waiters cannot race on inodes.
        let _ = self.file.unlock();
    }
}

#[derive(Debug)]
enum LockAcquireError {
    Contended,
    Symlink(String),
    Io(std::io::Error),
}

fn current_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn verify_lockfile_not_symlink(lock_path: &Path) -> Result<Option<fs::Metadata>, LockAcquireError> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
                return Err(LockAcquireError::Symlink(format!(
                    "refusing to use symlink, reparse-point, or non-file OAuth refresh lock '{}'",
                    lock_path.display()
                )));
            }
            Ok(Some(meta))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(LockAcquireError::Io(err)),
    }
}

fn try_acquire_refresh_lock(lock_path: &Path) -> Result<RefreshLockGuard, LockAcquireError> {
    let _pre_meta = verify_lockfile_not_symlink(lock_path)?;

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(lock_path).map_err(LockAcquireError::Io)?;

    let post_meta = verify_lockfile_not_symlink(lock_path)?.ok_or_else(|| {
        LockAcquireError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "refresh lockfile disappeared immediately after open",
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let handle_meta = file.metadata().map_err(LockAcquireError::Io)?;
        if handle_meta.dev() != post_meta.dev() || handle_meta.ino() != post_meta.ino() {
            return Err(LockAcquireError::Symlink(format!(
                "OAuth refresh lockfile '{}' changed identity during open",
                lock_path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = post_meta;

    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Err(LockAcquireError::Contended),
        Err(TryLockError::Error(err)) => return Err(LockAcquireError::Io(err)),
    }

    let body = format!(
        "pid={}\ntimestamp_ms={}\n",
        std::process::id(),
        current_unix_ms()
    );
    if let Err(err) = file
        .set_len(0)
        .and_then(|()| file.seek(SeekFrom::Start(0)))
        .and_then(|_| file.write_all(body.as_bytes()))
        .and_then(|()| file.sync_all())
    {
        let _ = file.unlock();
        return Err(LockAcquireError::Io(err));
    }
    Ok(RefreshLockGuard { file })
}

fn open_owner_file_create_new(path: &Path) -> Result<fs::File, AgyLazyError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to create OAuth temp file: {err}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tokio::io::{AsyncBufReadExt, BufReader};

    #[test]
    fn pkce_pair_state_and_redacted_debug() {
        let pkce = generate_pkce_pair().expect("pkce ok");
        assert_eq!(pkce.code_verifier.len(), 43);
        assert_eq!(pkce.code_challenge_method, "S256");

        let mut hasher = Sha256::new();
        hasher.update(pkce.code_verifier.as_bytes());
        assert_eq!(
            pkce.code_challenge,
            URL_SAFE_NO_PAD.encode(hasher.finalize())
        );

        let pkce_dbg = format!("{pkce:?}");
        assert!(pkce_dbg.contains("[REDACTED]"));
        assert!(!pkce_dbg.contains(&pkce.code_verifier));

        let cb = AuthorizationCallbackResult {
            code: "secret-auth-code-123".to_string(),
            state: "state-xyz".to_string(),
        };
        let cb_dbg = format!("{cb:?}");
        assert!(cb_dbg.contains("[REDACTED]"));
        assert!(!cb_dbg.contains("secret-auth-code-123"));

        let creds = OAuthClientCredentials {
            client_id: "cid".to_string(),
            client_secret: Some("super-secret-client".to_string()),
        };
        let creds_dbg = format!("{creds:?}");
        assert!(creds_dbg.contains("[REDACTED]"));
        assert!(!creds_dbg.contains("super-secret-client"));

        let tok = StoredToken {
            schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
            server_name: "demo".to_string(),
            issuer: "https://auth.example.com".to_string(),
            resource: "https://mcp.example.com".to_string(),
            token_endpoint: "https://auth.example.com/token".to_string(),
            client_id: "cid".to_string(),
            access_token: "tok-access-secret".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: Some("tok-refresh-secret".to_string()),
            scope: Some("read write".to_string()),
            expires_at: None,
        };
        let tok_dbg = format!("{tok:?}");
        assert!(tok_dbg.contains("[REDACTED]"));
        assert!(!tok_dbg.contains("tok-access-secret"));
        assert!(!tok_dbg.contains("tok-refresh-secret"));
    }

    #[test]
    fn url_validation_and_safe_server_name_reject_unsafe_inputs() {
        assert!(validate_oauth_url("https://auth.example.com/token").is_ok());
        assert!(validate_oauth_url("http://127.0.0.1:8080/callback").is_ok());
        assert!(validate_oauth_url("http://localhost:8080/callback").is_ok());
        assert!(validate_oauth_url("http://[::1]:8080/callback").is_ok());
        assert!(validate_oauth_url("http://example.com/token").is_err());
        assert!(validate_oauth_url("https://user:pass@example.com/token").is_err());

        assert!(validate_safe_server_name("github-mcp_1.0").is_ok());
        assert!(validate_safe_server_name("../evil").is_err());
        assert!(validate_safe_server_name("a/b").is_err());
        assert!(validate_safe_server_name("a\\b").is_err());
        assert!(validate_safe_server_name("c:stream").is_err());
        assert!(validate_safe_server_name("CON").is_err());
        assert!(validate_safe_server_name("lpt1.mcp").is_err());
    }

    #[test]
    fn parse_www_authenticate_extracts_resource_metadata_and_scope() {
        let header = r#"Bearer realm="mcp", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="tools:read tools:write""#;
        let challenge = parse_www_authenticate(header).expect("parsed");
        assert_eq!(
            challenge.resource_metadata.as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource")
        );
        assert_eq!(challenge.scope.as_deref(), Some("tools:read tools:write"));
        assert!(parse_www_authenticate("Basic realm=x").is_none());
    }

    #[test]
    fn constant_time_eq_checks_exact_match() {
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    async fn spawn_mock_oauth_server(
        mismatch_issuer: bool,
        omit_s256: bool,
        refresh_mode: &'static str,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let base_clone = base_url.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let base = base_clone.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");
                    let mut content_length = 0usize;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 {
                            break;
                        }
                        if hdr.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = hdr.trim().split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_length];
                    if content_length > 0 {
                        let _ = reader.read_exact(&mut body).await;
                    }

                    let (status, json_body) = match path {
                        "/.well-known/oauth-protected-resource/mcp" => (
                            "200 OK",
                            serde_json::json!({
                                "resource": format!("{base}/mcp"),
                                "authorization_servers": [format!("{base}/auth")],
                                "scopes_supported": ["mcp:read"]
                            })
                            .to_string(),
                        ),
                        "/.well-known/oauth-authorization-server/auth" => {
                            let issuer = if mismatch_issuer {
                                format!("{base}/evil")
                            } else {
                                format!("{base}/auth")
                            };
                            let methods = if omit_s256 {
                                serde_json::json!(["plain"])
                            } else {
                                serde_json::json!(["S256"])
                            };
                            (
                                "200 OK",
                                serde_json::json!({
                                    "issuer": issuer,
                                    "authorization_endpoint": format!("{base}/authorize"),
                                    "token_endpoint": format!("{base}/token"),
                                    "code_challenge_methods_supported": methods
                                })
                                .to_string(),
                            )
                        }
                        "/token" => {
                            let form_str = String::from_utf8_lossy(&body);
                            let params: HashMap<String, String> =
                                form_urlencoded::parse(form_str.as_bytes())
                                    .into_owned()
                                    .collect();
                            match params.get("grant_type").map(String::as_str) {
                                Some("authorization_code") => {
                                    assert!(params.contains_key("code_verifier"));
                                    assert!(params.contains_key("code"));
                                    (
                                        "200 OK",
                                        serde_json::json!({
                                            "access_token": "acc-initial-secret",
                                            "token_type": "Bearer",
                                            "expires_in": 1,
                                            "refresh_token": "ref-initial-secret",
                                            "scope": "mcp:read"
                                        })
                                        .to_string(),
                                    )
                                }
                                Some("refresh_token") => {
                                    if refresh_mode == "invalid_grant" {
                                        (
                                            "400 Bad Request",
                                            serde_json::json!({
                                                "error": "invalid_grant",
                                                "error_description": "super-secret-detail-must-not-leak"
                                            })
                                            .to_string(),
                                        )
                                    } else {
                                        (
                                            "200 OK",
                                            serde_json::json!({
                                                "access_token": "acc-refreshed-secret",
                                                "token_type": "Bearer",
                                                "expires_in": 3600
                                            })
                                            .to_string(),
                                        )
                                    }
                                }
                                _ => (
                                    "400 Bad Request",
                                    serde_json::json!({"error": "unsupported_grant_type"})
                                        .to_string(),
                                ),
                            }
                        }
                        _ => (
                            "404 Not Found",
                            serde_json::json!({"error": "not_found"}).to_string(),
                        ),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                        json_body.len()
                    );
                    let _ = write_half.write_all(resp.as_bytes()).await;
                });
            }
        });

        base_url
    }

    #[tokio::test]
    async fn full_oauth_flow_discovery_pkce_loopback_refresh_and_logout() {
        let base = spawn_mock_oauth_server(false, false, "keep_refresh").await;
        let dir = tempdir().unwrap();
        let broker = OAuthBroker::new(
            dir.path().to_path_buf(),
            OAuthBrokerConfig {
                enabled: true,
                callback_timeout_sec: 10,
                refresh_skew_sec: 60,
            },
        )
        .unwrap();

        let (url_tx, url_rx) = tokio::sync::oneshot::channel::<String>();
        let resource_url = format!("{base}/mcp");
        let auth_task = {
            let broker_ref = &broker;
            let res_url = resource_url.clone();
            async move {
                broker_ref
                    .authorize_interactive(
                        "demo-oauth",
                        &res_url,
                        None,
                        Some("static-client"),
                        &[],
                        |auth_url| {
                            let _ = url_tx.send(auth_url.to_string());
                        },
                    )
                    .await
            }
        };

        let client_task = async move {
            let auth_url = url_rx.await.expect("received authorize url");
            let parsed = Url::parse(&auth_url).unwrap();
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            assert_eq!(
                params.get("code_challenge_method").map(String::as_str),
                Some("S256")
            );
            assert_eq!(
                params.get("resource").map(String::as_str),
                Some(resource_url.as_str())
            );
            let redirect_uri = params.get("redirect_uri").unwrap();
            let state = params.get("state").unwrap();

            let http = reqwest::Client::new();
            // Send /favicon.ico first — listener must ignore and return 404.
            let fav_url = redirect_uri.replace("/callback", "/favicon.ico");
            let fav_resp = http.get(&fav_url).send().await.unwrap();
            assert_eq!(fav_resp.status().as_u16(), 404);

            // Send valid callback.
            let cb_url = format!("{redirect_uri}?code=test-code-99&state={state}");
            let cb_resp = http.get(&cb_url).send().await.unwrap();
            assert_eq!(cb_resp.status().as_u16(), 200);
            assert_eq!(
                cb_resp
                    .headers()
                    .get("cache-control")
                    .and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
            assert_eq!(
                cb_resp
                    .headers()
                    .get("content-security-policy")
                    .and_then(|v| v.to_str().ok()),
                Some("default-src 'none'")
            );
        };

        let (status_res, ()) = tokio::join!(auth_task, client_task);
        let status = status_res.expect("authorize_interactive ok");
        assert!(status.authenticated);
        assert_eq!(status.has_refresh_token, Some(true));
        assert_eq!(status.scopes, vec!["mcp:read"]);

        // Proactive refresh triggers because expires_in=1 <= refresh_skew_sec=60.
        let tok = broker
            .get_valid_access_token("demo-oauth")
            .await
            .expect("refresh ok")
            .expect("some token");
        assert_eq!(tok, "acc-refreshed-secret");

        // Rotation omitted refresh_token -> old refresh_token must be preserved.
        let loaded = broker.load_token("demo-oauth").unwrap().unwrap();
        assert_eq!(loaded.refresh_token.as_deref(), Some("ref-initial-secret"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(dir.path().join("demo-oauth.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        let statuses = broker.list_statuses().unwrap();
        assert_eq!(statuses.len(), 1);
        assert!(statuses[0].authenticated);

        assert!(broker.logout("demo-oauth").unwrap());
        assert!(!broker.status("demo-oauth").unwrap().authenticated);
    }

    #[tokio::test]
    async fn oauth_rejects_issuer_mismatch_missing_s256_and_state_mismatch() {
        let dir = tempdir().unwrap();
        let broker =
            OAuthBroker::new(dir.path().to_path_buf(), OAuthBrokerConfig::default()).unwrap();

        let bad_issuer_base = spawn_mock_oauth_server(true, false, "keep_refresh").await;
        let err = broker
            .discover_auth_server(&format!("{bad_issuer_base}/auth"))
            .await
            .expect_err("must reject issuer mismatch");
        assert_eq!(err.code, ErrorCode::PolicyDenied);

        let no_s256_base = spawn_mock_oauth_server(false, true, "keep_refresh").await;
        let err = broker
            .discover_auth_server(&format!("{no_s256_base}/auth"))
            .await
            .expect_err("must reject missing S256");
        assert_eq!(err.code, ErrorCode::PolicyDenied);

        // State mismatch responds 400 and continues listening until valid callback arrives.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cb_task = broker.wait_for_loopback_callback(
            listener,
            "expected-state-value",
            Duration::from_secs(5),
        );
        let send_task = async move {
            let http = reqwest::Client::new();
            let bad_resp = http
                .get(format!(
                    "http://127.0.0.1:{port}/callback?code=abc&state=wrong-state-value"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(bad_resp.status().as_u16(), 400);
            let body = bad_resp.text().await.unwrap();
            assert!(!body.contains("expected-state-value"));

            let good_resp = http
                .get(format!(
                    "http://127.0.0.1:{port}/callback?code=good-code&state=expected-state-value"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(good_resp.status().as_u16(), 200);
        };
        let (cb_res, ()) = tokio::join!(cb_task, send_task);
        let cb = cb_res.expect("valid callback after mismatch should succeed");
        assert_eq!(cb.code, "good-code");
        assert_eq!(cb.state, "expected-state-value");
    }

    #[tokio::test]
    async fn discover_protected_resource_rejects_origin_mismatch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr.trim().is_empty()
                        {
                            break;
                        }
                    }
                    let json_body = serde_json::json!({
                        "resource": "https://evil.example.com/mcp",
                        "authorization_servers": ["https://auth.example.com"]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                        json_body.len()
                    );
                    let _ = write_half.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempdir().unwrap();
        let broker =
            OAuthBroker::new(dir.path().to_path_buf(), OAuthBrokerConfig::default()).unwrap();
        let err = broker
            .discover_protected_resource(&format!("{base_url}/mcp"), None)
            .await
            .expect_err("origin mismatch must fail");
        assert_eq!(err.code, ErrorCode::PolicyDenied);
        assert!(err.message.contains("origin mismatch"));
    }

    #[tokio::test]
    async fn expired_token_without_refresh_token_returns_none() {
        let dir = tempdir().unwrap();
        let broker =
            OAuthBroker::new(dir.path().to_path_buf(), OAuthBrokerConfig::default()).unwrap();

        broker
            .save_token(&StoredToken {
                schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
                server_name: "no-refresh".to_string(),
                issuer: "https://auth.example.com".to_string(),
                resource: "https://mcp.example.com".to_string(),
                token_endpoint: "https://auth.example.com/token".to_string(),
                client_id: "cid".to_string(),
                access_token: "expired-access-token".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: None,
                scope: None,
                expires_at: Some(Utc::now() - chrono::Duration::seconds(5)),
            })
            .unwrap();

        let tok = broker
            .get_valid_access_token("no-refresh")
            .await
            .expect("lookup should succeed");
        assert_eq!(tok, None);
    }

    #[tokio::test]
    async fn refresh_clears_token_on_invalid_grant_and_never_leaks_error_body() {
        let base = spawn_mock_oauth_server(false, false, "invalid_grant").await;
        let dir = tempdir().unwrap();
        let broker =
            OAuthBroker::new(dir.path().to_path_buf(), OAuthBrokerConfig::default()).unwrap();

        broker
            .save_token(&StoredToken {
                schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
                server_name: "ig-srv".to_string(),
                issuer: format!("{base}/auth"),
                resource: format!("{base}/mcp"),
                token_endpoint: format!("{base}/token"),
                client_id: "cid".to_string(),
                access_token: "old-access".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: Some("old-refresh".to_string()),
                scope: None,
                expires_at: Some(Utc::now() - chrono::Duration::seconds(10)),
            })
            .unwrap();

        let err = broker
            .refresh_token("ig-srv")
            .await
            .expect_err("invalid_grant must fail");
        assert!(err.message.contains("invalid_grant"));
        assert!(!err.message.contains("super-secret-detail-must-not-leak"));
        assert!(!broker.status("ig-srv").unwrap().authenticated);
    }

    #[test]
    fn parse_www_authenticate_handles_multibyte_utf8_without_panic() {
        assert!(parse_www_authenticate("éééé").is_none());
        assert!(parse_www_authenticate("Bearer realm=\"test\"").is_some());
    }

    #[tokio::test]
    async fn refresh_lockfile_recovers_stale_lock_and_returns_fresh_disk_token() {
        let dir = tempdir().unwrap();
        let broker = Arc::new(
            OAuthBroker::new(
                dir.path().to_path_buf(),
                OAuthBrokerConfig {
                    enabled: true,
                    callback_timeout_sec: 5,
                    refresh_skew_sec: 60,
                },
            )
            .unwrap(),
        );

        // Case 1: Pre-existing stale/unowned lockfile on disk with no active OS advisory lock
        // is immediately locked cleanly without sleeping for a stale timeout.
        let base = spawn_mock_oauth_server(false, false, "keep_refresh").await;
        broker
            .save_token(&StoredToken {
                schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
                server_name: "stale-srv".to_string(),
                issuer: format!("{base}/auth"),
                resource: format!("{base}/mcp"),
                token_endpoint: format!("{base}/token"),
                client_id: "cid".to_string(),
                access_token: "old-access".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: Some("old-refresh".to_string()),
                scope: None,
                expires_at: Some(Utc::now() - chrono::Duration::seconds(10)),
            })
            .unwrap();
        let stale_lock = dir.path().join(".stale-srv.refresh.lock");
        fs::write(&stale_lock, "pid=999999\ntimestamp_ms=1000\n").unwrap();

        let refreshed = broker
            .refresh_token("stale-srv")
            .await
            .expect("unowned stale lockfile locked cleanly and refresh succeeded");
        assert_eq!(refreshed.access_token, "acc-refreshed-secret");
        // Advisory lock must be released on Drop so another caller can acquire immediately.
        let _reacquired =
            try_acquire_refresh_lock(&stale_lock).expect("lock must be free after refresh");
        drop(_reacquired);

        // Case 2: Waiting behind active cross-process OS advisory lock returns freshly written
        // disk token without hitting the token endpoint.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_clone = hits.clone();
        tokio::spawn(async move {
            while let Ok((_stream, _)) = listener.accept().await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
            }
        });

        broker
            .save_token(&StoredToken {
                schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
                server_name: "race-srv".to_string(),
                issuer: format!("http://{addr}/auth"),
                resource: format!("http://{addr}/mcp"),
                token_endpoint: format!("http://{addr}/token"),
                client_id: "cid".to_string(),
                access_token: "stale-access".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: Some("old-refresh".to_string()),
                scope: None,
                expires_at: Some(Utc::now() - chrono::Duration::seconds(10)),
            })
            .unwrap();

        let race_lock = dir.path().join(".race-srv.refresh.lock");
        let lock_guard = try_acquire_refresh_lock(&race_lock).expect("lock acquired");
        assert!(race_lock.exists());
        assert!(matches!(
            try_acquire_refresh_lock(&race_lock),
            Err(LockAcquireError::Contended)
        ));

        let broker_task = broker.clone();
        let handle = tokio::spawn(async move { broker_task.refresh_token("race-srv").await });

        tokio::time::sleep(Duration::from_millis(60)).await;
        // Another process writes a fresh token while holding the lock, then unlocks.
        broker
            .save_token(&StoredToken {
                schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
                server_name: "race-srv".to_string(),
                issuer: format!("http://{addr}/auth"),
                resource: format!("http://{addr}/mcp"),
                token_endpoint: format!("http://{addr}/token"),
                client_id: "cid".to_string(),
                access_token: "winner-fresh-access".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: Some("winner-fresh-refresh".to_string()),
                scope: None,
                expires_at: Some(Utc::now() + chrono::Duration::seconds(3600)),
            })
            .unwrap();
        drop(lock_guard);

        let waited_tok = handle
            .await
            .unwrap()
            .expect("should return fresh token from disk");
        assert_eq!(waited_tok.access_token, "winner-fresh-access");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        let _reacquired_race =
            try_acquire_refresh_lock(&race_lock).expect("lock must be free after waiter finishes");
    }

    #[tokio::test]
    async fn refresh_lock_rejects_symlink_and_non_file_targets() {
        let dir = tempdir().unwrap();
        let broker =
            OAuthBroker::new(dir.path().to_path_buf(), OAuthBrokerConfig::default()).unwrap();

        // Directory at lock path must be rejected fail-closed with PolicyDenied.
        let dir_lock = dir.path().join(".bad-srv.refresh.lock");
        fs::create_dir_all(&dir_lock).unwrap();
        let err = broker
            .acquire_refresh_lock("bad-srv")
            .await
            .err()
            .expect("directory lock target must be rejected");
        assert_eq!(err.code, ErrorCode::PolicyDenied);

        // Symlink lock target must also be rejected fail-closed.
        let target = dir.path().join("real.txt");
        fs::write(&target, b"real").unwrap();
        let sym_lock = dir.path().join(".sym-srv.refresh.lock");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &sym_lock).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &sym_lock).is_ok();
        if linked {
            let sym_err = broker
                .acquire_refresh_lock("sym-srv")
                .await
                .err()
                .expect("symlink lock target must be rejected");
            assert_eq!(sym_err.code, ErrorCode::PolicyDenied);
        }
    }

    #[tokio::test]
    async fn invalid_grant_preserves_freshly_rotated_disk_token() {
        let dir = tempdir().unwrap();
        let broker = Arc::new(
            OAuthBroker::new(dir.path().to_path_buf(), OAuthBrokerConfig::default()).unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let broker_for_srv = broker.clone();
        let server_addr = format!("http://{addr}");

        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line).await;
                let mut content_length = 0usize;
                loop {
                    let mut hdr = String::new();
                    if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = hdr.trim().split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body).await;
                }

                // Simulate a concurrent winner process rotating the refresh_token on disk
                // before this request receives invalid_grant.
                broker_for_srv
                    .save_token(&StoredToken {
                        schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
                        server_name: "ig-race".to_string(),
                        issuer: format!("{server_addr}/auth"),
                        resource: format!("{server_addr}/mcp"),
                        token_endpoint: format!("{server_addr}/token"),
                        client_id: "cid".to_string(),
                        access_token: "winner-rotated-access".to_string(),
                        token_type: "Bearer".to_string(),
                        refresh_token: Some("winner-rotated-refresh".to_string()),
                        scope: None,
                        expires_at: Some(Utc::now() + chrono::Duration::seconds(3600)),
                    })
                    .unwrap();

                let json_body = serde_json::json!({"error": "invalid_grant"}).to_string();
                let resp = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                    json_body.len()
                );
                let _ = write_half.write_all(resp.as_bytes()).await;
            }
        });

        broker
            .save_token(&StoredToken {
                schema_version: OAUTH_TOKEN_SCHEMA_VERSION,
                server_name: "ig-race".to_string(),
                issuer: format!("http://{addr}/auth"),
                resource: format!("http://{addr}/mcp"),
                token_endpoint: format!("http://{addr}/token"),
                client_id: "cid".to_string(),
                access_token: "old-access".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: Some("rejected-old-refresh".to_string()),
                scope: None,
                expires_at: Some(Utc::now() - chrono::Duration::seconds(10)),
            })
            .unwrap();

        let err = broker
            .refresh_token("ig-race")
            .await
            .expect_err("server returned invalid_grant");
        assert!(err.message.contains("invalid_grant"));

        // Winner's rotated token MUST NOT be deleted!
        let preserved = broker
            .load_token("ig-race")
            .unwrap()
            .expect("winner rotated token must remain on disk");
        assert_eq!(preserved.access_token, "winner-rotated-access");
        assert_eq!(
            preserved.refresh_token.as_deref(),
            Some("winner-rotated-refresh")
        );
    }
}
