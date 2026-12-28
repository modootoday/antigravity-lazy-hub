#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Sandboxed Lua 5.4 dynamic pinning policy engine.
//!
//! Executes `classify(item, ctx) -> "pinned" | "lazy" | "excluded"` under strict
//! stdlib restrictions, instruction count hooks, and memory limits. Always fails
//! closed to `PinTier::Lazy` via [`PolicyEnginePort`].

mod pipeline;
mod sandbox;

use agy_lazy_contracts::{
    AgyLazyError, ErrorCode, LuaPolicyConfig, PinTier, PolicyContext, PolicyEnginePort,
    PolicyItemView,
};
use sandbox::LuaSandbox;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

pub use pipeline::{
    CallOptions, LuaPipelineExecutor, PipelineLimits, PipelineResult, DEFAULT_PIPELINE_MAX_CALLS,
    DEFAULT_PIPELINE_MAX_RESULT_BYTES, DEFAULT_PIPELINE_MAX_VALUE_DEPTH, MAX_PIPELINE_MAX_CALLS,
    MAX_PIPELINE_MAX_RESULT_BYTES, MAX_PIPELINE_MAX_VALUE_DEPTH,
};
pub use sandbox::validate_lua_policy_config;

/// Thread-safe, sandboxed Lua 5.4 implementation of [`PolicyEnginePort`].
pub struct LuaPolicyEngine {
    state: EngineState,
}

enum EngineState {
    Disabled,
    Active(Mutex<LuaSandbox>),
}

impl LuaPolicyEngine {
    /// Creates a disabled policy engine that always returns `PinTier::Lazy`.
    pub fn disabled() -> Self {
        Self {
            state: EngineState::Disabled,
        }
    }

    /// Compiles and sandboxes a Lua 5.4 policy script from source text.
    pub fn from_source(source: &str, config: &LuaPolicyConfig) -> Result<Self, AgyLazyError> {
        if !config.enabled {
            validate_lua_policy_config(config)?;
            return Ok(Self::disabled());
        }
        let sandbox = LuaSandbox::new(source, config)?;
        Ok(Self {
            state: EngineState::Active(Mutex::new(sandbox)),
        })
    }

    /// Reads, compiles, and sandboxes a Lua 5.4 policy script from disk.
    pub fn from_file(
        path: impl AsRef<Path>,
        config: &LuaPolicyConfig,
    ) -> Result<Self, AgyLazyError> {
        if !config.enabled {
            validate_lua_policy_config(config)?;
            return Ok(Self::disabled());
        }
        let path_ref = path.as_ref();
        let source = fs::read_to_string(path_ref).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!(
                    "failed to read Lua policy script `{}`: {err}",
                    path_ref.display()
                ),
            )
        })?;
        Self::from_source(&source, config)
    }

    /// Loads a policy engine according to `config`.
    ///
    /// When `config.enabled` is `false`, returns a disabled engine.
    /// When `config.enabled` is `true`, `config.script_path` must be set.
    pub fn from_config(config: &LuaPolicyConfig) -> Result<Self, AgyLazyError> {
        if !config.enabled {
            validate_lua_policy_config(config)?;
            return Ok(Self::disabled());
        }
        let script_path = config.script_path.as_deref().ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                "lua_policy.script_path is required when lua_policy.enabled is true",
            )
        })?;
        Self::from_file(script_path, config)
    }

    /// Evaluates `classify(item, ctx)` and surfaces sandbox/contract errors explicitly.
    ///
    /// For fail-closed classification, use [`PolicyEnginePort::classify`].
    pub fn evaluate(
        &self,
        item: &PolicyItemView,
        ctx: &PolicyContext,
    ) -> Result<PinTier, AgyLazyError> {
        match &self.state {
            EngineState::Disabled => Ok(PinTier::Lazy),
            EngineState::Active(mutex) => {
                let guard = mutex.lock().map_err(|_| {
                    AgyLazyError::new(
                        ErrorCode::PolicySandboxError,
                        "Lua policy sandbox mutex poisoned",
                    )
                })?;
                guard.evaluate(item, ctx)
            }
        }
    }
}

impl PolicyEnginePort for LuaPolicyEngine {
    fn classify(&self, item: &PolicyItemView, ctx: &PolicyContext) -> PinTier {
        // Fail-closed: any Lua runtime/contract/quota error defaults to `lazy`.
        self.evaluate(item, ctx).unwrap_or(PinTier::Lazy)
    }
}
