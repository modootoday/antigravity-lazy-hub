use crate::sandbox::{
    create_sandboxed_lua, resolve_readonly_backing, sandbox_err, validate_sandbox_limits,
    wrap_readonly,
};
use agy_lazy_contracts::{AgyLazyError, ErrorCode, LuaPolicyConfig};
use mlua::{ChunkMode, Lua, Table, Value};
use serde_json::{Map, Number, Value as JsonValue};
use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Optional per-call execution overrides passed as the 3rd argument to `call`/`try_call`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallOptions {
    pub cwd: Option<String>,
    pub timeout_ms: Option<u64>,
}

pub const DEFAULT_PIPELINE_MAX_CALLS: usize = 16;
pub const MAX_PIPELINE_MAX_CALLS: usize = 64;
pub const DEFAULT_PIPELINE_MAX_VALUE_DEPTH: usize = 16;
pub const MAX_PIPELINE_MAX_VALUE_DEPTH: usize = 64;
pub const DEFAULT_PIPELINE_MAX_RESULT_BYTES: usize = 262_144;
pub const MAX_PIPELINE_MAX_RESULT_BYTES: usize = 4_194_304;

/// Resource quotas enforced on each ephemeral [`LuaPipelineExecutor`] run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineLimits {
    pub max_calls: usize,
    pub instruction_limit: u64,
    pub memory_limit_bytes: u64,
    pub max_value_depth: usize,
    pub max_result_bytes: usize,
}

impl Default for PipelineLimits {
    fn default() -> Self {
        Self {
            max_calls: DEFAULT_PIPELINE_MAX_CALLS,
            instruction_limit: 100_000,
            memory_limit_bytes: 4_194_304,
            max_value_depth: DEFAULT_PIPELINE_MAX_VALUE_DEPTH,
            max_result_bytes: DEFAULT_PIPELINE_MAX_RESULT_BYTES,
        }
    }
}

impl PipelineLimits {
    /// Builds pipeline limits inheriting instruction and memory quotas from `LuaPolicyConfig`.
    pub fn from_policy_config(config: &LuaPolicyConfig) -> Self {
        Self {
            instruction_limit: config.instruction_limit,
            memory_limit_bytes: config.memory_limit_bytes,
            ..Self::default()
        }
    }

    /// Validates all pipeline quotas against safe bounds.
    pub fn validate(&self) -> Result<(), AgyLazyError> {
        validate_sandbox_limits(self.instruction_limit, self.memory_limit_bytes, "pipeline")?;
        if !(1..=MAX_PIPELINE_MAX_CALLS).contains(&self.max_calls) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "pipeline.max_calls ({}) must be in [1, {MAX_PIPELINE_MAX_CALLS}]",
                    self.max_calls
                ),
            ));
        }
        if !(1..=MAX_PIPELINE_MAX_VALUE_DEPTH).contains(&self.max_value_depth) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "pipeline.max_value_depth ({}) must be in [1, {MAX_PIPELINE_MAX_VALUE_DEPTH}]",
                    self.max_value_depth
                ),
            ));
        }
        if !(1..=MAX_PIPELINE_MAX_RESULT_BYTES).contains(&self.max_result_bytes) {
            return Err(AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "pipeline.max_result_bytes ({}) must be in [1, {MAX_PIPELINE_MAX_RESULT_BYTES}]",
                    self.max_result_bytes
                ),
            ));
        }
        Ok(())
    }
}

/// Output produced by executing a sandboxed Lua pipeline script.
#[derive(Debug, Clone, PartialEq)]
pub struct PipelineResult {
    pub value: JsonValue,
    pub calls_made: usize,
}

/// Ephemeral sandboxed Lua 5.4 executor for `lazy_call(pipeline=...)`.
///
/// Each call to [`LuaPipelineExecutor::execute`] creates a fresh VM with the same
/// stripped stdlib, forbidden globals, instruction hook, and memory limit as
/// [`crate::LuaPolicyEngine`], injects read-only `input` and host functions
/// `call(id, args, opts)` and `try_call(id, args, opts)`, and drops the VM upon
/// return to prevent cross-call state leakage.
#[derive(Debug, Clone)]
pub struct LuaPipelineExecutor {
    limits: PipelineLimits,
}

impl LuaPipelineExecutor {
    /// Creates a new pipeline executor after validating `limits`.
    pub fn new(limits: PipelineLimits) -> Result<Self, AgyLazyError> {
        limits.validate()?;
        Ok(Self { limits })
    }

    /// Creates a pipeline executor with default limits.
    pub fn with_defaults() -> Self {
        Self {
            limits: PipelineLimits::default(),
        }
    }

    /// Returns the configured [`PipelineLimits`].
    pub fn limits(&self) -> &PipelineLimits {
        &self.limits
    }

    /// Executes `script` inside a fresh ephemeral Lua 5.4 VM.
    ///
    /// Designed to be invoked synchronously (e.g. inside `tokio::task::spawn_blocking`,
    /// where `dispatcher` bridges async host calls via `Handle::current().block_on(...)`).
    ///
    /// - Script errors, escape attempts, quota violations, cyclic tables, depth overflows,
    ///   and oversized outputs map to `ErrorCode::PolicySandboxError`.
    /// - Errors returned directly by `dispatcher` preserve their original [`AgyLazyError`].
    pub fn execute<F>(
        &self,
        script: &str,
        input: &JsonValue,
        mut dispatcher: F,
    ) -> Result<PipelineResult, AgyLazyError>
    where
        F: FnMut(String, JsonValue, CallOptions) -> Result<JsonValue, AgyLazyError>,
    {
        self.limits.validate()?;
        if script.trim().is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                "Lua pipeline script must not be empty",
            ));
        }

        let vm = create_sandboxed_lua(
            self.limits.instruction_limit,
            self.limits.memory_limit_bytes,
        )?;
        let mut input_bytes_used = 0usize;
        let input_val = json_to_lua(
            &vm.lua,
            Some(&vm.readonly_metatable),
            input,
            0,
            self.limits.max_value_depth,
            self.limits.max_result_bytes,
            &mut input_bytes_used,
        )?;
        vm.lua
            .globals()
            .raw_set("input", input_val)
            .map_err(sandbox_err)?;

        let calls_made = Arc::new(AtomicUsize::new(0));
        let max_calls = self.limits.max_calls;
        let max_depth = self.limits.max_value_depth;
        let max_result_bytes = self.limits.max_result_bytes;
        let readonly_key = &vm.readonly_metatable;
        let dispatcher_cell = RefCell::new(&mut dispatcher);

        vm.instructions_used.store(0, Ordering::Relaxed);

        let eval_result: mlua::Result<JsonValue> = vm.lua.scope(|scope| {
            let calls_counter = Arc::clone(&calls_made);
            let call_disp = &dispatcher_cell;
            let call_fn = scope.create_function(
                move |lua,
                      (id, args, opts): (String, Option<Value>, Option<Value>)|
                      -> mlua::Result<Value> {
                    let response = dispatch_pipeline_call(
                        lua,
                        readonly_key,
                        &calls_counter,
                        max_calls,
                        max_depth,
                        max_result_bytes,
                        call_disp,
                        id,
                        args,
                        opts,
                    )?
                    .map_err(|err| mlua::Error::ExternalError(Arc::new(err)))?;

                    let mut resp_bytes_used = 0usize;
                    json_to_lua(
                        lua,
                        None,
                        &response,
                        0,
                        max_depth,
                        max_result_bytes,
                        &mut resp_bytes_used,
                    )
                    .map_err(|err| mlua::Error::ExternalError(Arc::new(err)))
                },
            )?;

            let try_calls_counter = Arc::clone(&calls_made);
            let try_call_disp = &dispatcher_cell;
            let try_call_fn = scope.create_function(
                move |lua,
                      (id, args, opts): (String, Option<Value>, Option<Value>)|
                      -> mlua::Result<(bool, Value)> {
                    match dispatch_pipeline_call(
                        lua,
                        readonly_key,
                        &try_calls_counter,
                        max_calls,
                        max_depth,
                        max_result_bytes,
                        try_call_disp,
                        id,
                        args,
                        opts,
                    )? {
                        Ok(response) => {
                            let mut resp_bytes_used = 0usize;
                            match json_to_lua(
                                lua,
                                None,
                                &response,
                                0,
                                max_depth,
                                max_result_bytes,
                                &mut resp_bytes_used,
                            ) {
                                Ok(val) => Ok((true, val)),
                                Err(err) => Ok((false, make_lua_error_table(lua, &err)?)),
                            }
                        }
                        Err(err) => Ok((false, make_lua_error_table(lua, &err)?)),
                    }
                },
            )?;

            vm.lua.globals().raw_set("call", call_fn)?;
            vm.lua.globals().raw_set("try_call", try_call_fn)?;

            let returned: Value = vm
                .lua
                .load(script)
                .set_name("agy-lazy-pipeline")
                .set_mode(ChunkMode::Text)
                .eval()?;

            let mut visited = HashSet::new();
            let mut bytes_used = 0usize;
            lua_to_json(
                &vm.lua,
                readonly_key,
                &returned,
                0,
                max_depth,
                max_result_bytes,
                &mut visited,
                &mut bytes_used,
            )
            .map_err(|err| mlua::Error::ExternalError(Arc::new(err)))
        });

        let value = match eval_result {
            Ok(v) => v,
            Err(err) => {
                if vm.instructions_used.load(Ordering::Relaxed) > vm.instruction_limit {
                    return Err(AgyLazyError::new(
                        ErrorCode::PolicySandboxError,
                        format!(
                            "Lua pipeline exceeded instruction limit ({})",
                            vm.instruction_limit
                        ),
                    ));
                }
                return Err(unwrap_pipeline_error(&err));
            }
        };

        let serialized_len = serde_json::to_vec(&value)
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::PolicySandboxError,
                    format!("failed to serialize Lua pipeline output: {err}"),
                )
            })?
            .len();
        if serialized_len > self.limits.max_result_bytes {
            return Err(AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!(
                    "Lua pipeline result ({serialized_len} bytes) exceeds max_result_bytes ({})",
                    self.limits.max_result_bytes
                ),
            ));
        }

        let total_calls = calls_made
            .load(Ordering::Relaxed)
            .min(self.limits.max_calls);
        Ok(PipelineResult {
            value,
            calls_made: total_calls,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_pipeline_call<F>(
    lua: &Lua,
    readonly_key: &mlua::RegistryKey,
    calls_counter: &Arc<AtomicUsize>,
    max_calls: usize,
    max_depth: usize,
    max_result_bytes: usize,
    dispatcher_cell: &RefCell<&mut F>,
    id: String,
    args: Option<Value>,
    opts: Option<Value>,
) -> mlua::Result<Result<JsonValue, AgyLazyError>>
where
    F: FnMut(String, JsonValue, CallOptions) -> Result<JsonValue, AgyLazyError>,
{
    if id.trim().is_empty() {
        return Err(mlua::Error::RuntimeError(
            "call(id, args, opts): id must be a non-empty string".to_string(),
        ));
    }

    // Increment before dispatching so failed calls also count toward the cap.
    let prev = calls_counter.fetch_add(1, Ordering::Relaxed);
    if prev >= max_calls {
        return Err(mlua::Error::RuntimeError(format!(
            "pipeline call limit exceeded ({max_calls})"
        )));
    }

    let args_json = match args {
        None | Some(Value::Nil) => JsonValue::Object(Map::new()),
        Some(val) => {
            let mut visited = HashSet::new();
            let mut bytes_used = 0usize;
            lua_to_json(
                lua,
                readonly_key,
                &val,
                0,
                max_depth,
                max_result_bytes,
                &mut visited,
                &mut bytes_used,
            )
            .map_err(|err| mlua::Error::ExternalError(Arc::new(err)))?
        }
    };

    let args_len = serde_json::to_vec(&args_json)
        .map_err(|err| {
            mlua::Error::ExternalError(Arc::new(AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!("failed to serialize pipeline call args: {err}"),
            )))
        })?
        .len();
    if args_len > max_result_bytes {
        return Err(mlua::Error::ExternalError(Arc::new(AgyLazyError::new(
            ErrorCode::PolicySandboxError,
            format!(
                "pipeline call args ({args_len} bytes) exceed max_result_bytes ({max_result_bytes})"
            ),
        ))));
    }

    let call_opts = parse_call_options(lua, readonly_key, opts)?;
    let mut disp = dispatcher_cell.try_borrow_mut().map_err(|_| {
        mlua::Error::RuntimeError("re-entrant pipeline dispatcher invocation".to_string())
    })?;
    Ok((**disp)(id, args_json, call_opts))
}

fn parse_call_options(
    lua: &Lua,
    readonly_key: &mlua::RegistryKey,
    opts: Option<Value>,
) -> mlua::Result<CallOptions> {
    let Some(val) = opts else {
        return Ok(CallOptions::default());
    };
    if matches!(val, Value::Nil) {
        return Ok(CallOptions::default());
    }
    let Value::Table(tbl) = val else {
        return Err(mlua::Error::RuntimeError(format!(
            "call(id, args, opts): opts must be a table, got {}",
            val.type_name()
        )));
    };
    let backing = resolve_readonly_backing(lua, readonly_key, &tbl)
        .map_err(|err| mlua::Error::ExternalError(Arc::new(err)))?;
    let mut parsed = CallOptions::default();

    for pair in backing.pairs::<Value, Value>() {
        let (k, v) = pair?;
        let Value::String(k_str) = k else {
            return Err(mlua::Error::RuntimeError(format!(
                "call opts keys must be strings, got {}",
                k.type_name()
            )));
        };
        let key_name = k_str.to_str()?;
        match &*key_name {
            "cwd" => match v {
                Value::Nil => parsed.cwd = None,
                Value::String(s) => {
                    let cwd = s.to_str()?.to_owned();
                    if cwd.trim().is_empty() {
                        return Err(mlua::Error::RuntimeError(
                            "call opts.cwd must not be empty".to_string(),
                        ));
                    }
                    parsed.cwd = Some(cwd);
                }
                other => {
                    return Err(mlua::Error::RuntimeError(format!(
                        "call opts.cwd must be a string, got {}",
                        other.type_name()
                    )));
                }
            },
            "timeout_ms" => match v {
                Value::Nil => parsed.timeout_ms = None,
                Value::Integer(i) => {
                    if i <= 0 {
                        return Err(mlua::Error::RuntimeError(format!(
                            "call opts.timeout_ms must be > 0, got {i}"
                        )));
                    }
                    parsed.timeout_ms = Some(i as u64);
                }
                other => {
                    return Err(mlua::Error::RuntimeError(format!(
                        "call opts.timeout_ms must be an integer, got {}",
                        other.type_name()
                    )));
                }
            },
            other => {
                return Err(mlua::Error::RuntimeError(format!(
                    "unknown call option `{other}`"
                )));
            }
        }
    }

    Ok(parsed)
}

fn unwrap_pipeline_error(err: &mlua::Error) -> AgyLazyError {
    match err {
        mlua::Error::ExternalError(inner) => {
            if let Some(agy_err) = inner.downcast_ref::<AgyLazyError>() {
                return agy_err.clone();
            }
        }
        mlua::Error::CallbackError { cause, .. } => {
            if let Some(agy_err) = find_external_agy_error(cause) {
                return agy_err;
            }
        }
        _ => {}
    }
    AgyLazyError::new(
        ErrorCode::PolicySandboxError,
        format!("Lua pipeline execution error: {err}"),
    )
}

fn find_external_agy_error(err: &mlua::Error) -> Option<AgyLazyError> {
    match err {
        mlua::Error::ExternalError(inner) => inner.downcast_ref::<AgyLazyError>().cloned(),
        mlua::Error::CallbackError { cause, .. } => find_external_agy_error(cause),
        _ => None,
    }
}

fn make_lua_error_table(lua: &Lua, err: &AgyLazyError) -> mlua::Result<Value> {
    let err_tbl = lua.create_table()?;
    err_tbl.set("code", err.code.as_str())?;
    err_tbl.set("message", err.message.as_str())?;
    err_tbl.set("retryable", err.retryable)?;
    Ok(Value::Table(err_tbl))
}

fn json_to_lua(
    lua: &Lua,
    readonly_key: Option<&mlua::RegistryKey>,
    value: &JsonValue,
    depth: usize,
    max_depth: usize,
    max_bytes: usize,
    bytes_used: &mut usize,
) -> Result<Value, AgyLazyError> {
    if depth > max_depth {
        return Err(AgyLazyError::new(
            ErrorCode::PolicySandboxError,
            format!("value nesting depth exceeded limit ({max_depth})"),
        ));
    }

    match value {
        JsonValue::Null => {
            add_bytes(bytes_used, 4, max_bytes)?;
            Ok(Value::Nil)
        }
        JsonValue::Bool(b) => {
            add_bytes(bytes_used, if *b { 4 } else { 5 }, max_bytes)?;
            Ok(Value::Boolean(*b))
        }
        JsonValue::Number(n) => {
            add_bytes(bytes_used, 8, max_bytes)?;
            if let Some(i) = n.as_i64() {
                Ok(Value::Integer(i))
            } else if let Some(u) = n.as_u64() {
                Ok(Value::Number(u as f64))
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(AgyLazyError::new(
                        ErrorCode::PolicySandboxError,
                        "non-finite number cannot be passed to Lua",
                    ));
                }
                Ok(Value::Number(f))
            } else {
                Err(AgyLazyError::new(
                    ErrorCode::PolicySandboxError,
                    "unsupported JSON number representation",
                ))
            }
        }
        JsonValue::String(s) => {
            add_bytes(bytes_used, s.len().saturating_add(2), max_bytes)?;
            Ok(Value::String(lua.create_string(s).map_err(sandbox_err)?))
        }
        JsonValue::Array(items) => {
            add_bytes(bytes_used, 2, max_bytes)?;
            let tbl = lua
                .create_table_with_capacity(items.len(), 0)
                .map_err(sandbox_err)?;
            for (idx, item) in items.iter().enumerate() {
                add_bytes(bytes_used, 1, max_bytes)?;
                let lua_item = json_to_lua(
                    lua,
                    readonly_key,
                    item,
                    depth + 1,
                    max_depth,
                    max_bytes,
                    bytes_used,
                )?;
                tbl.raw_set(idx + 1, lua_item).map_err(sandbox_err)?;
            }
            match readonly_key {
                Some(key) => Ok(Value::Table(wrap_readonly(lua, key, tbl)?)),
                None => Ok(Value::Table(tbl)),
            }
        }
        JsonValue::Object(map) => {
            add_bytes(bytes_used, 2, max_bytes)?;
            let tbl = lua
                .create_table_with_capacity(0, map.len())
                .map_err(sandbox_err)?;
            for (k, v) in map {
                add_bytes(bytes_used, k.len().saturating_add(4), max_bytes)?;
                let lua_val = json_to_lua(
                    lua,
                    readonly_key,
                    v,
                    depth + 1,
                    max_depth,
                    max_bytes,
                    bytes_used,
                )?;
                tbl.raw_set(k.as_str(), lua_val).map_err(sandbox_err)?;
            }
            match readonly_key {
                Some(key) => Ok(Value::Table(wrap_readonly(lua, key, tbl)?)),
                None => Ok(Value::Table(tbl)),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lua_to_json(
    lua: &Lua,
    readonly_key: &mlua::RegistryKey,
    value: &Value,
    depth: usize,
    max_depth: usize,
    max_bytes: usize,
    visited: &mut HashSet<usize>,
    bytes_used: &mut usize,
) -> Result<JsonValue, AgyLazyError> {
    if depth > max_depth {
        return Err(AgyLazyError::new(
            ErrorCode::PolicySandboxError,
            format!("Lua value nesting depth exceeded limit ({max_depth})"),
        ));
    }

    match value {
        Value::Nil => {
            add_bytes(bytes_used, 4, max_bytes)?;
            Ok(JsonValue::Null)
        }
        Value::Boolean(b) => {
            add_bytes(bytes_used, if *b { 4 } else { 5 }, max_bytes)?;
            Ok(JsonValue::Bool(*b))
        }
        Value::Integer(i) => {
            add_bytes(bytes_used, 8, max_bytes)?;
            Ok(JsonValue::Number(Number::from(*i)))
        }
        Value::Number(f) => {
            if !f.is_finite() {
                return Err(AgyLazyError::new(
                    ErrorCode::PolicySandboxError,
                    "Lua pipeline cannot return NaN or Infinity",
                ));
            }
            let num = Number::from_f64(*f).ok_or_else(|| {
                AgyLazyError::new(
                    ErrorCode::PolicySandboxError,
                    "Lua number could not be represented in JSON",
                )
            })?;
            add_bytes(bytes_used, 8, max_bytes)?;
            Ok(JsonValue::Number(num))
        }
        Value::String(s) => {
            let text = s.to_str().map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::PolicySandboxError,
                    format!("Lua pipeline string is not valid UTF-8: {err}"),
                )
            })?;
            add_bytes(bytes_used, text.len().saturating_add(2), max_bytes)?;
            Ok(JsonValue::String(text.to_owned()))
        }
        Value::Table(tbl) => {
            let backing = resolve_readonly_backing(lua, readonly_key, tbl)?;
            let ptr = backing.to_pointer() as usize;
            if !visited.insert(ptr) {
                return Err(AgyLazyError::new(
                    ErrorCode::PolicySandboxError,
                    "cyclic Lua table rejected by serializer",
                ));
            }

            let conversion = convert_table_to_json(
                lua,
                readonly_key,
                &backing,
                depth,
                max_depth,
                max_bytes,
                visited,
                bytes_used,
            );
            visited.remove(&ptr);
            conversion
        }
        other => Err(AgyLazyError::new(
            ErrorCode::PolicySandboxError,
            format!(
                "unsupported Lua value type `{}` in pipeline payload/result",
                other.type_name()
            ),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn convert_table_to_json(
    lua: &Lua,
    readonly_key: &mlua::RegistryKey,
    table: &Table,
    depth: usize,
    max_depth: usize,
    max_bytes: usize,
    visited: &mut HashSet<usize>,
    bytes_used: &mut usize,
) -> Result<JsonValue, AgyLazyError> {
    let mut entries: Vec<(Value, Value)> = Vec::new();
    let mut is_array = true;
    let mut max_index: usize = 0;

    for pair in table.pairs::<Value, Value>() {
        let (k, v) = pair.map_err(sandbox_err)?;
        match &k {
            Value::Integer(i) if *i >= 1 => {
                if let Ok(idx) = usize::try_from(*i) {
                    if idx > max_index {
                        max_index = idx;
                    }
                } else {
                    is_array = false;
                }
            }
            _ => {
                is_array = false;
            }
        }
        entries.push((k, v));
    }

    if entries.is_empty() {
        add_bytes(bytes_used, 2, max_bytes)?;
        return Ok(JsonValue::Object(Map::new()));
    }

    // Only emit a JSON array for dense 1..=N integer keys (prevents sparse-array OOM).
    if is_array && max_index == entries.len() {
        add_bytes(bytes_used, 2, max_bytes)?;
        let mut array = vec![JsonValue::Null; max_index];
        for (k, v) in entries {
            let Value::Integer(i) = k else {
                unreachable!("verified integer key")
            };
            let idx = (i - 1) as usize;
            add_bytes(bytes_used, 1, max_bytes)?;
            array[idx] = lua_to_json(
                lua,
                readonly_key,
                &v,
                depth + 1,
                max_depth,
                max_bytes,
                visited,
                bytes_used,
            )?;
        }
        return Ok(JsonValue::Array(array));
    }

    add_bytes(bytes_used, 2, max_bytes)?;
    let mut map = Map::with_capacity(entries.len());
    let mut keyed: Vec<(String, Value)> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        let key_str = match k {
            Value::String(s) => s
                .to_str()
                .map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::PolicySandboxError,
                        format!("Lua table key is not valid UTF-8: {err}"),
                    )
                })?
                .to_owned(),
            Value::Integer(i) => i.to_string(),
            other => {
                return Err(AgyLazyError::new(
                    ErrorCode::PolicySandboxError,
                    format!(
                        "unsupported Lua table key type `{}` (expected string or integer)",
                        other.type_name()
                    ),
                ));
            }
        };
        keyed.push((key_str, v));
    }

    // Deterministic output order regardless of Lua hash table iteration order.
    keyed.sort_by(|(a, _), (b, _)| a.cmp(b));
    for (key_str, v) in keyed {
        if map.contains_key(&key_str) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!("duplicate stringified Lua table key `{key_str}` rejected"),
            ));
        }
        add_bytes(bytes_used, key_str.len().saturating_add(4), max_bytes)?;
        let json_val = lua_to_json(
            lua,
            readonly_key,
            &v,
            depth + 1,
            max_depth,
            max_bytes,
            visited,
            bytes_used,
        )?;
        map.insert(key_str, json_val);
    }
    Ok(JsonValue::Object(map))
}

fn add_bytes(bytes_used: &mut usize, delta: usize, max_bytes: usize) -> Result<(), AgyLazyError> {
    *bytes_used = bytes_used.saturating_add(delta);
    if *bytes_used > max_bytes {
        return Err(AgyLazyError::new(
            ErrorCode::PolicySandboxError,
            format!("Lua pipeline value exceeds max_result_bytes ({max_bytes})"),
        ));
    }
    Ok(())
}
