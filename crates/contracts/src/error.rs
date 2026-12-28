use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;
use thiserror::Error;

/// Canonical namespaced error codes matching `^AGY_LAZY_[A-Z0-9]+_[A-Z0-9_]+$`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    #[serde(rename = "AGY_LAZY_ROUTER_NOT_FOUND")]
    RouterNotFound,
    #[serde(rename = "AGY_LAZY_ROUTER_TIMEOUT")]
    RouterTimeout,
    #[serde(rename = "AGY_LAZY_ROUTER_SPAWN_FAILED")]
    RouterSpawnFailed,
    #[serde(rename = "AGY_LAZY_ROUTER_CONCURRENCY_LIMIT")]
    RouterConcurrencyLimit,
    #[serde(rename = "AGY_LAZY_ROUTER_TRANSPORT_ERROR")]
    RouterTransportError,
    #[serde(rename = "AGY_LAZY_ROUTER_TOOL_ERROR")]
    RouterToolError,
    #[serde(rename = "AGY_LAZY_POLICY_DENIED")]
    PolicyDenied,
    #[serde(rename = "AGY_LAZY_POLICY_SANDBOX_ERROR")]
    PolicySandboxError,
    #[serde(rename = "AGY_LAZY_SCHEMA_INVALID")]
    SchemaInvalid,
    #[serde(rename = "AGY_LAZY_DISCOVERY_PARSE_ERROR")]
    DiscoveryParseError,
    #[serde(rename = "AGY_LAZY_CONFIG_INVALID")]
    ConfigInvalid,
    #[serde(rename = "AGY_LAZY_ADAPTER_CHECKSUM_MISMATCH")]
    AdapterChecksumMismatch,
    #[serde(rename = "AGY_LAZY_ADAPTER_SNAPSHOT_INVALID")]
    AdapterSnapshotInvalid,
    #[serde(rename = "AGY_LAZY_ADAPTER_IO_ERROR")]
    AdapterIoError,
}

impl ErrorCode {
    pub const ALL: [Self; 14] = [
        Self::RouterNotFound,
        Self::RouterTimeout,
        Self::RouterSpawnFailed,
        Self::RouterConcurrencyLimit,
        Self::RouterTransportError,
        Self::RouterToolError,
        Self::PolicyDenied,
        Self::PolicySandboxError,
        Self::SchemaInvalid,
        Self::DiscoveryParseError,
        Self::ConfigInvalid,
        Self::AdapterChecksumMismatch,
        Self::AdapterSnapshotInvalid,
        Self::AdapterIoError,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RouterNotFound => "AGY_LAZY_ROUTER_NOT_FOUND",
            Self::RouterTimeout => "AGY_LAZY_ROUTER_TIMEOUT",
            Self::RouterSpawnFailed => "AGY_LAZY_ROUTER_SPAWN_FAILED",
            Self::RouterConcurrencyLimit => "AGY_LAZY_ROUTER_CONCURRENCY_LIMIT",
            Self::RouterTransportError => "AGY_LAZY_ROUTER_TRANSPORT_ERROR",
            Self::RouterToolError => "AGY_LAZY_ROUTER_TOOL_ERROR",
            Self::PolicyDenied => "AGY_LAZY_POLICY_DENIED",
            Self::PolicySandboxError => "AGY_LAZY_POLICY_SANDBOX_ERROR",
            Self::SchemaInvalid => "AGY_LAZY_SCHEMA_INVALID",
            Self::DiscoveryParseError => "AGY_LAZY_DISCOVERY_PARSE_ERROR",
            Self::ConfigInvalid => "AGY_LAZY_CONFIG_INVALID",
            Self::AdapterChecksumMismatch => "AGY_LAZY_ADAPTER_CHECKSUM_MISMATCH",
            Self::AdapterSnapshotInvalid => "AGY_LAZY_ADAPTER_SNAPSHOT_INVALID",
            Self::AdapterIoError => "AGY_LAZY_ADAPTER_IO_ERROR",
        }
    }

    pub const fn default_retryable(self) -> bool {
        matches!(
            self,
            Self::RouterTimeout | Self::RouterConcurrencyLimit | Self::RouterTransportError
        )
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Wire error envelope matching `schemas/meta-tools.schema.json#/$defs/errorEnvelope`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorEnvelope {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Map<String, Value>>,
}

impl ErrorEnvelope {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: code.default_retryable(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: Map<String, Value>) -> Self {
        self.details = Some(details);
        self
    }
}

/// Canonical domain error type across all `agy-lazy` crates.
#[derive(Debug, Error, Clone, PartialEq)]
#[error("[{code}] {message}")]
pub struct AgyLazyError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub details: Option<Map<String, Value>>,
}

impl AgyLazyError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: code.default_retryable(),
            details: None,
        }
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn with_details(mut self, details: Map<String, Value>) -> Self {
        self.details = Some(details);
        self
    }

    pub fn into_envelope(self) -> ErrorEnvelope {
        ErrorEnvelope {
            code: self.code,
            message: self.message,
            retryable: self.retryable,
            details: self.details,
        }
    }

    pub fn to_envelope(&self) -> ErrorEnvelope {
        ErrorEnvelope {
            code: self.code,
            message: self.message.clone(),
            retryable: self.retryable,
            details: self.details.clone(),
        }
    }
}

impl From<AgyLazyError> for ErrorEnvelope {
    fn from(err: AgyLazyError) -> Self {
        err.into_envelope()
    }
}
