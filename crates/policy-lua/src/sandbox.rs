use agy_lazy_contracts::{
    AgyLazyError, ErrorCode, LuaPolicyConfig, PinTier, PolicyContext, PolicyItemView,
};
use mlua::{ChunkMode, Function, HookTriggers, Lua, LuaOptions, StdLib, Table, Value, VmState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const MIN_INSTRUCTION_LIMIT: u64 = 1_000;
const MAX_INSTRUCTION_LIMIT: u64 = 10_000_000;
const MIN_MEMORY_LIMIT_BYTES: u64 = 65_536;
const MAX_MEMORY_LIMIT_BYTES: u64 = 67_108_864;

const FORBIDDEN_GLOBALS: &[&str] = &[
    "io",
    "os",
    "debug",
    "package",
    "require",
    "dofile",
    "loadfile",
    "load",
    "collectgarbage",
    "pcall",
    "xpcall",
    "print",
    "warn",
];

/// Validates `LuaPolicyConfig` against canonical `schemas/config.schema.json` bounds.
pub fn validate_lua_policy_config(config: &LuaPolicyConfig) -> Result<(), AgyLazyError> {
    if !(MIN_INSTRUCTION_LIMIT..=MAX_INSTRUCTION_LIMIT).contains(&config.instruction_limit) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "lua_policy.instruction_limit ({}) must be in [{MIN_INSTRUCTION_LIMIT}, {MAX_INSTRUCTION_LIMIT}]",
                config.instruction_limit
            ),
        ));
    }
    if !(MIN_MEMORY_LIMIT_BYTES..=MAX_MEMORY_LIMIT_BYTES).contains(&config.memory_limit_bytes) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "lua_policy.memory_limit_bytes ({}) must be in [{MIN_MEMORY_LIMIT_BYTES}, {MAX_MEMORY_LIMIT_BYTES}]",
                config.memory_limit_bytes
            ),
        ));
    }
    Ok(())
}

pub(crate) struct LuaSandbox {
    lua: Lua,
    instructions_used: Arc<AtomicU64>,
    instruction_limit: u64,
    readonly_metatable: mlua::RegistryKey,
}

impl LuaSandbox {
    pub(crate) fn new(source: &str, config: &LuaPolicyConfig) -> Result<Self, AgyLazyError> {
        validate_lua_policy_config(config)?;

        let allowed_stdlib = StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8;
        let lua = Lua::new_with(allowed_stdlib, LuaOptions::default()).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!("failed to initialize Lua 5.4 VM: {err}"),
            )
        })?;

        scrub_globals(&lua)?;
        let readonly_metatable = build_readonly_metatable(&lua)?;

        let instructions_used = Arc::new(AtomicU64::new(0));
        let limit = config.instruction_limit;
        let step = (limit / 100).clamp(1, 1_000) as u32;
        let hook_counter = Arc::clone(&instructions_used);
        lua.set_hook(
            HookTriggers::new().every_nth_instruction(step),
            move |_lua, _debug| {
                let total = hook_counter
                    .fetch_add(u64::from(step), Ordering::Relaxed)
                    .saturating_add(u64::from(step));
                if total > limit {
                    Err(mlua::Error::RuntimeError(format!(
                        "instruction limit exceeded ({limit})"
                    )))
                } else {
                    Ok(VmState::Continue)
                }
            },
        );

        let memory_limit = usize::try_from(config.memory_limit_bytes).map_err(|_| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                "lua_policy.memory_limit_bytes does not fit in usize",
            )
        })?;
        lua.set_memory_limit(memory_limit).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!("failed to apply Lua memory limit ({memory_limit} bytes): {err}"),
            )
        })?;

        instructions_used.store(0, Ordering::Relaxed);
        lua.load(source)
            .set_name("agy-lazy-policy")
            .set_mode(ChunkMode::Text)
            .exec()
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::PolicySandboxError,
                    format!("failed to load Lua policy script: {err}"),
                )
            })?;

        // Verify `classify` is defined and callable right after script load.
        let classify_val: Value = lua.globals().get("classify").map_err(|err| {
            AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!("failed to inspect `classify` global: {err}"),
            )
        })?;
        if !matches!(classify_val, Value::Function(_)) {
            return Err(AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                "Lua policy must define global function `classify(item, ctx)`",
            ));
        }

        Ok(Self {
            lua,
            instructions_used,
            instruction_limit: limit,
            readonly_metatable,
        })
    }

    pub(crate) fn evaluate(
        &self,
        item: &PolicyItemView,
        ctx: &PolicyContext,
    ) -> Result<PinTier, AgyLazyError> {
        self.instructions_used.store(0, Ordering::Relaxed);

        let result = self.invoke_classify(item, ctx);
        // Reclaim any temporary Lua allocations created during evaluation.
        let _ = self.lua.gc_collect();

        if result.is_err()
            && self.instructions_used.load(Ordering::Relaxed) > self.instruction_limit
        {
            return Err(AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!(
                    "Lua policy exceeded instruction limit ({})",
                    self.instruction_limit
                ),
            ));
        }

        result
    }

    fn invoke_classify(
        &self,
        item: &PolicyItemView,
        ctx: &PolicyContext,
    ) -> Result<PinTier, AgyLazyError> {
        let globals = self.lua.globals();
        let classify: Function = globals.get("classify").map_err(|err| {
            AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!("missing or non-function `classify`: {err}"),
            )
        })?;

        let item_table = self.make_item_table(item)?;
        let ctx_table = self.make_ctx_table(ctx)?;

        let value: Value = classify.call((item_table, ctx_table)).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!("Lua `classify` execution error: {err}"),
            )
        })?;

        parse_pin_tier(value)
    }

    fn make_item_table(&self, item: &PolicyItemView) -> Result<Table, AgyLazyError> {
        let backing = self.lua.create_table().map_err(sandbox_err)?;
        backing.set("id", item.id.as_str()).map_err(sandbox_err)?;
        backing
            .set("kind", item.kind.as_str())
            .map_err(sandbox_err)?;
        backing
            .set("name", item.name.as_str())
            .map_err(sandbox_err)?;
        backing
            .set("source", item.source.as_str())
            .map_err(sandbox_err)?;
        backing
            .set("estimated_tokens", item.estimated_tokens)
            .map_err(sandbox_err)?;
        backing
            .set("search_hits", item.search_hits)
            .map_err(sandbox_err)?;
        self.wrap_readonly(backing)
    }

    fn make_ctx_table(&self, ctx: &PolicyContext) -> Result<Table, AgyLazyError> {
        let backing = self.lua.create_table().map_err(sandbox_err)?;
        backing
            .set("pinned_tokens_used", ctx.pinned_tokens_used)
            .map_err(sandbox_err)?;
        backing
            .set("max_pinned_tokens", ctx.max_pinned_tokens)
            .map_err(sandbox_err)?;
        backing
            .set("promote_after_searches", ctx.promote_after_searches)
            .map_err(sandbox_err)?;
        backing
            .set("baseline_turns", ctx.baseline_turns)
            .map_err(sandbox_err)?;
        self.wrap_readonly(backing)
    }

    fn wrap_readonly(&self, backing: Table) -> Result<Table, AgyLazyError> {
        let proxy = self.lua.create_table().map_err(sandbox_err)?;
        let mt = self.lua.create_table().map_err(sandbox_err)?;
        let template: Table = self
            .lua
            .registry_value(&self.readonly_metatable)
            .map_err(sandbox_err)?;
        let deny_write: Function = template.get("__newindex").map_err(sandbox_err)?;
        mt.set("__index", backing).map_err(sandbox_err)?;
        mt.set("__newindex", deny_write).map_err(sandbox_err)?;
        mt.set("__metatable", false).map_err(sandbox_err)?;
        proxy.set_metatable(Some(mt));
        Ok(proxy)
    }
}

fn scrub_globals(lua: &Lua) -> Result<(), AgyLazyError> {
    let globals = lua.globals();
    for name in FORBIDDEN_GLOBALS {
        globals.raw_set(*name, Value::Nil).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!("failed to remove forbidden global `{name}`: {err}"),
            )
        })?;
    }

    // Remove bytecode dumping as defense-in-depth alongside removing `load`.
    if let Ok(string_tbl) = globals.get::<Table>("string") {
        let _ = string_tbl.raw_set("dump", Value::Nil);
    }

    Ok(())
}

fn build_readonly_metatable(lua: &Lua) -> Result<mlua::RegistryKey, AgyLazyError> {
    let mt = lua.create_table().map_err(sandbox_err)?;
    let deny_write = lua
        .create_function(
            |_lua, (_tbl, key, _val): (Table, Value, Value)| -> mlua::Result<()> {
                Err(mlua::Error::RuntimeError(format!(
                    "attempt to mutate read-only policy table field: {key:?}"
                )))
            },
        )
        .map_err(sandbox_err)?;
    mt.set("__newindex", deny_write).map_err(sandbox_err)?;
    lua.create_registry_value(mt).map_err(sandbox_err)
}

fn parse_pin_tier(value: Value) -> Result<PinTier, AgyLazyError> {
    let Value::String(s) = value else {
        return Err(AgyLazyError::new(
            ErrorCode::PolicySandboxError,
            format!(
                "Lua `classify` must return string \"pinned\" | \"lazy\" | \"excluded\", got {}",
                value.type_name()
            ),
        ));
    };

    let text = s.to_str().map_err(|err| {
        AgyLazyError::new(
            ErrorCode::PolicySandboxError,
            format!("Lua `classify` returned non-UTF-8 string: {err}"),
        )
    })?;

    match &*text {
        "pinned" => Ok(PinTier::Pinned),
        "lazy" => Ok(PinTier::Lazy),
        "excluded" => Ok(PinTier::Excluded),
        other => Err(AgyLazyError::new(
            ErrorCode::PolicySandboxError,
            format!(
                "Lua `classify` returned invalid tier \"{other}\" (expected \"pinned\", \"lazy\", or \"excluded\")"
            ),
        )),
    }
}

fn sandbox_err(err: mlua::Error) -> AgyLazyError {
    AgyLazyError::new(
        ErrorCode::PolicySandboxError,
        format!("Lua sandbox error: {err}"),
    )
}
