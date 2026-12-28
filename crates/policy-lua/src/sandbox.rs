use agy_lazy_contracts::{
    AgyLazyError, ErrorCode, LuaPolicyConfig, PinTier, PolicyContext, PolicyItemView,
};
use mlua::{ChunkMode, Function, HookTriggers, Lua, LuaOptions, StdLib, Table, Value, VmState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub(crate) const MIN_INSTRUCTION_LIMIT: u64 = 1_000;
pub(crate) const MAX_INSTRUCTION_LIMIT: u64 = 10_000_000;
pub(crate) const MIN_MEMORY_LIMIT_BYTES: u64 = 65_536;
pub(crate) const MAX_MEMORY_LIMIT_BYTES: u64 = 67_108_864;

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
    "rawset",
];

/// Validates instruction and memory limits against canonical sandbox bounds.
pub(crate) fn validate_sandbox_limits(
    instruction_limit: u64,
    memory_limit_bytes: u64,
    prefix: &str,
) -> Result<(), AgyLazyError> {
    if !(MIN_INSTRUCTION_LIMIT..=MAX_INSTRUCTION_LIMIT).contains(&instruction_limit) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "{prefix}.instruction_limit ({instruction_limit}) must be in [{MIN_INSTRUCTION_LIMIT}, {MAX_INSTRUCTION_LIMIT}]"
            ),
        ));
    }
    if !(MIN_MEMORY_LIMIT_BYTES..=MAX_MEMORY_LIMIT_BYTES).contains(&memory_limit_bytes) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "{prefix}.memory_limit_bytes ({memory_limit_bytes}) must be in [{MIN_MEMORY_LIMIT_BYTES}, {MAX_MEMORY_LIMIT_BYTES}]"
            ),
        ));
    }
    Ok(())
}

/// Validates `LuaPolicyConfig` against canonical `schemas/config.schema.json` bounds.
pub fn validate_lua_policy_config(config: &LuaPolicyConfig) -> Result<(), AgyLazyError> {
    validate_sandbox_limits(
        config.instruction_limit,
        config.memory_limit_bytes,
        "lua_policy",
    )
}

/// Pre-hardened Lua 5.4 VM shared by both `LuaPolicyEngine` and `LuaPipelineExecutor`.
pub(crate) struct SandboxedVm {
    pub(crate) lua: Lua,
    pub(crate) instructions_used: Arc<AtomicU64>,
    pub(crate) instruction_limit: u64,
    pub(crate) readonly_metatable: mlua::RegistryKey,
}

/// Constructs a hardened Lua 5.4 VM with restricted stdlib, scrubbed globals,
/// read-only proxy support, instruction-count abort hook, and memory quota.
pub(crate) fn create_sandboxed_lua(
    instruction_limit: u64,
    memory_limit_bytes: u64,
) -> Result<SandboxedVm, AgyLazyError> {
    let allowed_stdlib = StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8;
    let lua = Lua::new_with(allowed_stdlib, LuaOptions::default()).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::PolicySandboxError,
            format!("failed to initialize Lua 5.4 VM: {err}"),
        )
    })?;

    let instructions_used = Arc::new(AtomicU64::new(0));
    scrub_globals(&lua, Arc::clone(&instructions_used), instruction_limit)?;
    guard_string_patterns(&lua)?;
    let readonly_metatable = build_readonly_metatable(&lua)?;

    let step = (instruction_limit / 100).clamp(1, 1_000) as u32;
    let hook_counter = Arc::clone(&instructions_used);
    lua.set_hook(
        HookTriggers::new().every_nth_instruction(step),
        move |_lua, _debug| {
            let total = hook_counter
                .fetch_add(u64::from(step), Ordering::Relaxed)
                .saturating_add(u64::from(step));
            if total > instruction_limit {
                Err(mlua::Error::RuntimeError(format!(
                    "instruction limit exceeded ({instruction_limit})"
                )))
            } else {
                Ok(VmState::Continue)
            }
        },
    );

    let memory_limit = usize::try_from(memory_limit_bytes).map_err(|_| {
        AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            "memory_limit_bytes does not fit in usize",
        )
    })?;
    lua.set_memory_limit(memory_limit).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::PolicySandboxError,
            format!("failed to apply Lua memory limit ({memory_limit} bytes): {err}"),
        )
    })?;

    Ok(SandboxedVm {
        lua,
        instructions_used,
        instruction_limit,
        readonly_metatable,
    })
}

pub(crate) struct LuaSandbox {
    vm: SandboxedVm,
    eval_count: AtomicU64,
}

impl LuaSandbox {
    pub(crate) fn new(source: &str, config: &LuaPolicyConfig) -> Result<Self, AgyLazyError> {
        validate_lua_policy_config(config)?;
        let vm = create_sandboxed_lua(config.instruction_limit, config.memory_limit_bytes)?;

        vm.instructions_used.store(0, Ordering::Relaxed);
        vm.lua
            .load(source)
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
        let classify_val: Value = vm.lua.globals().get("classify").map_err(|err| {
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
            vm,
            eval_count: AtomicU64::new(0),
        })
    }

    pub(crate) fn evaluate(
        &self,
        item: &PolicyItemView,
        ctx: &PolicyContext,
    ) -> Result<PinTier, AgyLazyError> {
        self.vm.instructions_used.store(0, Ordering::Relaxed);

        let result = self.invoke_classify(item, ctx);
        // Amortize full GC every 32 classifications (and always on error to reclaim failed bursts).
        let count = self
            .eval_count
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if count.is_multiple_of(32) || result.is_err() {
            let _ = self.vm.lua.gc_collect();
        }

        if result.is_err()
            && self.vm.instructions_used.load(Ordering::Relaxed) > self.vm.instruction_limit
        {
            return Err(AgyLazyError::new(
                ErrorCode::PolicySandboxError,
                format!(
                    "Lua policy exceeded instruction limit ({})",
                    self.vm.instruction_limit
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
        let globals = self.vm.lua.globals();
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
        let backing = self.vm.lua.create_table().map_err(sandbox_err)?;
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
        wrap_readonly(&self.vm.lua, &self.vm.readonly_metatable, backing)
    }

    fn make_ctx_table(&self, ctx: &PolicyContext) -> Result<Table, AgyLazyError> {
        let backing = self.vm.lua.create_table().map_err(sandbox_err)?;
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

        let markers_backing = self.vm.lua.create_table().map_err(sandbox_err)?;
        for (idx, marker) in ctx.workspace_markers.iter().enumerate() {
            markers_backing
                .raw_set(idx + 1, marker.as_str())
                .map_err(sandbox_err)?;
        }
        let markers_proxy =
            wrap_readonly(&self.vm.lua, &self.vm.readonly_metatable, markers_backing)?;
        backing
            .set("workspace_markers", markers_proxy)
            .map_err(sandbox_err)?;

        match ctx.active_profile.as_deref() {
            Some(profile) => backing
                .set("active_profile", profile)
                .map_err(sandbox_err)?,
            None => backing
                .set("active_profile", Value::Nil)
                .map_err(sandbox_err)?,
        }

        wrap_readonly(&self.vm.lua, &self.vm.readonly_metatable, backing)
    }
}

pub(crate) fn scrub_globals(
    lua: &Lua,
    instructions_used: Arc<AtomicU64>,
    instruction_limit: u64,
) -> Result<(), AgyLazyError> {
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

    // Cap `table.move` range size and charge element count against the VM instruction budget,
    // and wrap `table.insert`/`table.remove` to charge `(#t - pos + 1)` shifts against the budget
    // to block C-loop DoS that bypasses VM instruction hooks.
    const MAX_TABLE_MOVE_ELEMENTS: i128 = 10_000;
    fn charge_instructions(counter: &AtomicU64, charge: u64, limit: u64) -> mlua::Result<()> {
        let total = counter
            .fetch_add(charge, Ordering::Relaxed)
            .saturating_add(charge);
        if total > limit {
            Err(mlua::Error::RuntimeError(format!(
                "instruction limit exceeded ({limit})"
            )))
        } else {
            Ok(())
        }
    }

    if let Ok(table_tbl) = globals.get::<Table>("table") {
        if let Ok(orig_move) = table_tbl.get::<Function>("move") {
            let move_counter = Arc::clone(&instructions_used);
            let wrapped_move = lua
                .create_function(move |lua, args: mlua::MultiValue| {
                    let f: i64 = mlua::FromLua::from_lua(
                        args.get(1).cloned().unwrap_or(Value::Nil),
                        lua,
                    )?;
                    let e: i64 = mlua::FromLua::from_lua(
                        args.get(2).cloned().unwrap_or(Value::Nil),
                        lua,
                    )?;
                    if e >= f {
                        let count = (e as i128) - (f as i128) + 1;
                        if count > MAX_TABLE_MOVE_ELEMENTS {
                            return Err(mlua::Error::RuntimeError(format!(
                                "table.move range ({count}) exceeds {MAX_TABLE_MOVE_ELEMENTS} elements"
                            )));
                        }
                        charge_instructions(&move_counter, count as u64, instruction_limit)?;
                    }
                    orig_move.call::<mlua::MultiValue>(args)
                })
                .map_err(sandbox_err)?;
            table_tbl
                .raw_set("move", wrapped_move)
                .map_err(sandbox_err)?;
        }

        if let Ok(orig_insert) = table_tbl.get::<Function>("insert") {
            let insert_counter = Arc::clone(&instructions_used);
            let wrapped_insert = lua
                .create_function(move |lua, args: mlua::MultiValue| {
                    let charge = if let Some(Value::Table(tbl)) = args.front() {
                        if table_has_len_metamethod(tbl)? {
                            return Err(mlua::Error::RuntimeError(
                                "table.insert rejected: custom __len metamethod not allowed in sandbox".to_string(),
                            ));
                        }
                        if args.len() >= 3 {
                            let pos: i64 = mlua::FromLua::from_lua(
                                args.get(1).cloned().unwrap_or(Value::Nil),
                                lua,
                            )?;
                            table_shift_charge(tbl.raw_len(), pos)
                        } else {
                            1
                        }
                    } else {
                        1
                    };
                    charge_instructions(&insert_counter, charge, instruction_limit)?;
                    orig_insert.call::<mlua::MultiValue>(args)
                })
                .map_err(sandbox_err)?;
            table_tbl
                .raw_set("insert", wrapped_insert)
                .map_err(sandbox_err)?;
        }

        if let Ok(orig_remove) = table_tbl.get::<Function>("remove") {
            let remove_counter = Arc::clone(&instructions_used);
            let wrapped_remove = lua
                .create_function(move |lua, args: mlua::MultiValue| {
                    let charge = if let Some(Value::Table(tbl)) = args.front() {
                        if table_has_len_metamethod(tbl)? {
                            return Err(mlua::Error::RuntimeError(
                                "table.remove rejected: custom __len metamethod not allowed in sandbox".to_string(),
                            ));
                        }
                        if args.len() >= 2 {
                            let pos_val = args.get(1).cloned().unwrap_or(Value::Nil);
                            if !matches!(pos_val, Value::Nil) {
                                let pos: i64 = mlua::FromLua::from_lua(pos_val, lua)?;
                                table_shift_charge(tbl.raw_len(), pos)
                            } else {
                                1
                            }
                        } else {
                            1
                        }
                    } else {
                        1
                    };
                    charge_instructions(&remove_counter, charge, instruction_limit)?;
                    orig_remove.call::<mlua::MultiValue>(args)
                })
                .map_err(sandbox_err)?;
            table_tbl
                .raw_set("remove", wrapped_remove)
                .map_err(sandbox_err)?;
        }
    }

    Ok(())
}

pub(crate) fn build_readonly_metatable(lua: &Lua) -> Result<mlua::RegistryKey, AgyLazyError> {
    let template = lua.create_table().map_err(sandbox_err)?;
    let deny_write = lua
        .create_function(
            |_lua, (_tbl, key, _val): (Table, Value, Value)| -> mlua::Result<()> {
                Err(mlua::Error::RuntimeError(format!(
                    "attempt to mutate read-only sandbox table field: {key:?}"
                )))
            },
        )
        .map_err(sandbox_err)?;
    let next_fn: Function = lua.globals().raw_get("next").map_err(sandbox_err)?;

    // Registry-only weak-key map so Rust serializers can inspect read-only proxies
    // without ever exposing the backing table to Lua code.
    let proxies = lua.create_table().map_err(sandbox_err)?;
    let proxies_mt = lua.create_table().map_err(sandbox_err)?;
    proxies_mt.set("__mode", "k").map_err(sandbox_err)?;
    proxies.set_metatable(Some(proxies_mt));

    template
        .set("__newindex", deny_write)
        .map_err(sandbox_err)?;
    template.set("__next", next_fn).map_err(sandbox_err)?;
    template.set("__proxies", proxies).map_err(sandbox_err)?;
    lua.create_registry_value(template).map_err(sandbox_err)
}

pub(crate) fn wrap_readonly(
    lua: &Lua,
    template_key: &mlua::RegistryKey,
    backing: Table,
) -> Result<Table, AgyLazyError> {
    let proxy = lua.create_table().map_err(sandbox_err)?;
    let mt = lua.create_table().map_err(sandbox_err)?;
    let template: Table = lua.registry_value(template_key).map_err(sandbox_err)?;
    let deny_write: Function = template.get("__newindex").map_err(sandbox_err)?;
    let next_fn: Function = template.get("__next").map_err(sandbox_err)?;
    let proxies: Table = template.get("__proxies").map_err(sandbox_err)?;

    let backing_len = backing.clone();
    let len_fn = lua
        .create_function(move |_lua, _tbl: Table| Ok(backing_len.raw_len()))
        .map_err(sandbox_err)?;

    let backing_pairs = backing.clone();
    let iter_fn = lua
        .create_function(move |_lua, (_tbl, key): (Table, Value)| {
            let (k, v): (Value, Value) = next_fn.call((backing_pairs.clone(), key))?;
            Ok((k, v))
        })
        .map_err(sandbox_err)?;
    let pairs_fn = lua
        .create_function(move |_lua, tbl: Table| Ok((iter_fn.clone(), tbl, Value::Nil)))
        .map_err(sandbox_err)?;

    mt.set("__index", backing.clone()).map_err(sandbox_err)?;
    mt.set("__newindex", deny_write).map_err(sandbox_err)?;
    mt.set("__len", len_fn).map_err(sandbox_err)?;
    mt.set("__pairs", pairs_fn).map_err(sandbox_err)?;
    mt.set("__metatable", false).map_err(sandbox_err)?;
    proxy.set_metatable(Some(mt));

    proxies
        .raw_set(proxy.clone(), backing)
        .map_err(sandbox_err)?;
    Ok(proxy)
}

/// Resolves a read-only proxy table back to its private backing table for Rust-side serialization.
pub(crate) fn resolve_readonly_backing(
    lua: &Lua,
    template_key: &mlua::RegistryKey,
    table: &Table,
) -> Result<Table, AgyLazyError> {
    let template: Table = lua.registry_value(template_key).map_err(sandbox_err)?;
    let proxies: Table = template.get("__proxies").map_err(sandbox_err)?;
    let mut current = table.clone();
    for _ in 0..8 {
        match proxies
            .raw_get::<Value>(current.clone())
            .map_err(sandbox_err)?
        {
            Value::Table(backing) => current = backing,
            _ => return Ok(current),
        }
    }
    Ok(current)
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

pub(crate) fn sandbox_err(err: mlua::Error) -> AgyLazyError {
    AgyLazyError::new(
        ErrorCode::PolicySandboxError,
        format!("Lua sandbox error: {err}"),
    )
}

fn table_has_len_metamethod(tbl: &Table) -> mlua::Result<bool> {
    if let Some(mt) = tbl.metatable() {
        let len_mm: Value = mt.raw_get("__len")?;
        return Ok(!matches!(len_mm, Value::Nil));
    }
    Ok(false)
}

fn table_shift_charge(raw_len: usize, pos: i64) -> u64 {
    let len = raw_len as i128;
    if pos >= 1 && (pos as i128) <= len {
        (len - (pos as i128) + 1).clamp(1, u64::MAX as i128) as u64
    } else {
        1
    }
}

fn lua_number_str_len(f: f64) -> usize {
    let s = f.to_string();
    if f.is_finite() && !s.contains(['.', 'e', 'E']) {
        s.len().saturating_add(2)
    } else {
        s.len()
    }
}

fn decimal_digits(mut n: usize) -> usize {
    let mut digits = 1usize;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

fn gsub_value_repl_len(val: &Value) -> Option<usize> {
    match val {
        Value::String(s) => Some(s.as_bytes().len()),
        Value::Integer(n) => Some(n.to_string().len()),
        Value::Number(f) => Some(lua_number_str_len(*f)),
        Value::Nil | Value::Boolean(false) => Some(0),
        _ => None,
    }
}

/// Guards Lua's C-side pattern matching (`string.find`, `match`, `gmatch`, `gsub`)
/// against exponential backtracking (ReDoS), which bypasses Lua VM instruction hooks.
fn guard_string_patterns(lua: &Lua) -> Result<(), AgyLazyError> {
    const MAX_PATTERN_INPUT_BYTES: usize = 16_384;
    const MAX_UNANCHORED_WILDCARD_INPUT_BYTES: usize = 1_024;
    const MAX_PATTERN_BYTES: usize = 256;
    const MAX_UNBOUNDED_QUANTIFIERS: usize = 1;
    const MAX_GSUB_REPL_BYTES: usize = 4_096;
    const MAX_GSUB_OUTPUT_BYTES: usize = 65_536;
    const MAX_GSUB_TABLE_INSPECT_ENTRIES: usize = 1_024;

    let globals = lua.globals();
    let string_tbl: Table = globals.get("string").map_err(sandbox_err)?;

    for fn_name in ["find", "match", "gmatch", "gsub"] {
        let orig: Function = string_tbl.get(fn_name).map_err(sandbox_err)?;
        let is_find = fn_name == "find";
        let is_gsub = fn_name == "gsub";
        let allow_caret_anchor = fn_name != "gmatch";
        let wrapped = lua
            .create_function(move |lua, args: mlua::MultiValue| {
                let s = args.front().and_then(|v| v.as_string());
                let pat = args.get(1).and_then(|v| v.as_string());
                let plain = is_find && args.get(3).and_then(|v| v.as_boolean()).unwrap_or(false);
                if !plain {
                    let mut unanchored_wildcard = false;
                    let mut pat_is_anchored = false;
                    let mut pat_has_pos_capture = false;
                    if let Some(p) = pat {
                        let p_bytes = p.as_bytes();
                        if p_bytes.len() > MAX_PATTERN_BYTES {
                            return Err(mlua::Error::RuntimeError(format!(
                                "string.{fn_name} pattern exceeds {MAX_PATTERN_BYTES} bytes"
                            )));
                        }
                        if has_dangerous_quantifiers(
                            &p_bytes,
                            MAX_UNBOUNDED_QUANTIFIERS,
                            allow_caret_anchor,
                        ) {
                            return Err(mlua::Error::RuntimeError(format!(
                                "string.{fn_name} pattern rejected: excessive backtracking risk"
                            )));
                        }
                        unanchored_wildcard =
                            has_unanchored_wildcard(&p_bytes, allow_caret_anchor);
                        pat_is_anchored = allow_caret_anchor && p_bytes.first() == Some(&b'^');
                        if is_gsub {
                            pat_has_pos_capture = has_position_capture(&p_bytes);
                        }
                    }
                    let input_len = s.as_ref().map(|input| input.as_bytes().len()).unwrap_or(0);
                    if s.is_some() {
                        if input_len > MAX_PATTERN_INPUT_BYTES {
                            return Err(mlua::Error::RuntimeError(format!(
                                "string.{fn_name} input exceeds {MAX_PATTERN_INPUT_BYTES} bytes"
                            )));
                        }
                        if unanchored_wildcard && input_len > MAX_UNANCHORED_WILDCARD_INPUT_BYTES {
                            return Err(mlua::Error::RuntimeError(format!(
                                "string.{fn_name} unanchored wildcard input exceeds {MAX_UNANCHORED_WILDCARD_INPUT_BYTES} bytes"
                            )));
                        }
                    }
                    if is_gsub {
                        let default_max_matches = if pat_is_anchored {
                            1usize
                        } else {
                            input_len.saturating_add(1)
                        };
                        let max_matches = match args.get(3) {
                            Some(Value::Integer(n)) if *n <= 0 => 0usize,
                            Some(Value::Integer(n)) => usize::try_from(*n)
                                .unwrap_or(usize::MAX)
                                .min(default_max_matches),
                            Some(Value::Number(f)) if f.is_finite() && *f <= 0.0 => 0usize,
                            Some(Value::Number(f)) if f.is_finite() => {
                                (*f as usize).min(default_max_matches)
                            }
                            _ => default_max_matches,
                        };
                        let mut override_repl: Option<Value> = None;
                        match args.get(2) {
                            Some(Value::String(repl)) => {
                                let r_bytes = repl.as_bytes();
                                if r_bytes.len() > MAX_GSUB_REPL_BYTES {
                                    return Err(mlua::Error::RuntimeError(format!(
                                        "string.gsub replacement exceeds {MAX_GSUB_REPL_BYTES} bytes"
                                    )));
                                }
                                let (lit_bytes, whole_capture_refs, numbered_capture_refs) =
                                    count_gsub_repl_cost(&r_bytes);
                                let pos_capture_bytes = if pat_has_pos_capture {
                                    max_matches.saturating_mul(decimal_digits(
                                        input_len.saturating_add(1),
                                    ))
                                } else {
                                    0
                                };
                                let worst_case = input_len
                                    .saturating_add(max_matches.saturating_mul(lit_bytes))
                                    .saturating_add(whole_capture_refs.saturating_mul(input_len))
                                    .saturating_add(
                                        numbered_capture_refs
                                            .saturating_mul(input_len.max(pos_capture_bytes)),
                                    );
                                if worst_case > MAX_GSUB_OUTPUT_BYTES {
                                    return Err(mlua::Error::RuntimeError(format!(
                                        "string.gsub worst-case expansion ({worst_case} bytes) exceeds {MAX_GSUB_OUTPUT_BYTES} bytes"
                                    )));
                                }
                            }
                            Some(Value::Integer(n)) => {
                                let r_len = n.to_string().len();
                                if r_len > MAX_GSUB_REPL_BYTES {
                                    return Err(mlua::Error::RuntimeError(format!(
                                        "string.gsub replacement exceeds {MAX_GSUB_REPL_BYTES} bytes"
                                    )));
                                }
                                let worst_case =
                                    input_len.saturating_add(max_matches.saturating_mul(r_len));
                                if worst_case > MAX_GSUB_OUTPUT_BYTES {
                                    return Err(mlua::Error::RuntimeError(format!(
                                        "string.gsub worst-case expansion ({worst_case} bytes) exceeds {MAX_GSUB_OUTPUT_BYTES} bytes"
                                    )));
                                }
                            }
                            Some(Value::Number(f)) => {
                                let r_len = lua_number_str_len(*f);
                                if r_len > MAX_GSUB_REPL_BYTES {
                                    return Err(mlua::Error::RuntimeError(format!(
                                        "string.gsub replacement exceeds {MAX_GSUB_REPL_BYTES} bytes"
                                    )));
                                }
                                let worst_case =
                                    input_len.saturating_add(max_matches.saturating_mul(r_len));
                                if worst_case > MAX_GSUB_OUTPUT_BYTES {
                                    return Err(mlua::Error::RuntimeError(format!(
                                        "string.gsub worst-case expansion ({worst_case} bytes) exceeds {MAX_GSUB_OUTPUT_BYTES} bytes"
                                    )));
                                }
                            }
                            Some(Value::Table(tbl)) => {
                                let mut needs_wrapper = tbl.metatable().is_some();
                                if !needs_wrapper {
                                    let mut inspected = 0usize;
                                    let mut max_repl_len = 0usize;
                                    for entry in tbl.pairs::<Value, Value>() {
                                        let (_k, v) = entry?;
                                        inspected += 1;
                                        if inspected > MAX_GSUB_TABLE_INSPECT_ENTRIES {
                                            needs_wrapper = true;
                                            break;
                                        }
                                        if let Some(len) = gsub_value_repl_len(&v) {
                                            if len > MAX_GSUB_REPL_BYTES {
                                                return Err(mlua::Error::RuntimeError(format!(
                                                    "string.gsub table replacement exceeds {MAX_GSUB_REPL_BYTES} bytes"
                                                )));
                                            }
                                            max_repl_len = max_repl_len.max(len);
                                        }
                                    }
                                    if !needs_wrapper {
                                        let worst_case = input_len.saturating_add(
                                            max_matches.saturating_mul(max_repl_len),
                                        );
                                        if worst_case > MAX_GSUB_OUTPUT_BYTES {
                                            return Err(mlua::Error::RuntimeError(format!(
                                                "string.gsub worst-case expansion ({worst_case} bytes) exceeds {MAX_GSUB_OUTPUT_BYTES} bytes"
                                            )));
                                        }
                                    }
                                }
                                if needs_wrapper {
                                    let tbl_clone = tbl.clone();
                                    let cumulative = Arc::new(AtomicU64::new(input_len as u64));
                                    let wrapper = lua.create_function(
                                        move |_lua, cb_args: mlua::MultiValue| {
                                            let key = cb_args.front().cloned().unwrap_or(Value::Nil);
                                            let val: Value = tbl_clone.get(key)?;
                                            if let Some(len) = gsub_value_repl_len(&val) {
                                                if len > MAX_GSUB_REPL_BYTES {
                                                    return Err(mlua::Error::RuntimeError(format!(
                                                        "string.gsub replacement exceeds {MAX_GSUB_REPL_BYTES} bytes"
                                                    )));
                                                }
                                                let total = cumulative
                                                    .fetch_add(len as u64, Ordering::Relaxed)
                                                    .saturating_add(len as u64);
                                                if total > MAX_GSUB_OUTPUT_BYTES as u64 {
                                                    return Err(mlua::Error::RuntimeError(format!(
                                                        "string.gsub worst-case expansion ({total} bytes) exceeds {MAX_GSUB_OUTPUT_BYTES} bytes"
                                                    )));
                                                }
                                            }
                                            Ok(val)
                                        },
                                    )?;
                                    override_repl = Some(Value::Function(wrapper));
                                }
                            }
                            Some(Value::Function(func)) => {
                                let func_clone = func.clone();
                                let cumulative = Arc::new(AtomicU64::new(input_len as u64));
                                let wrapper = lua.create_function(
                                    move |_lua, cb_args: mlua::MultiValue| {
                                        let val: Value = func_clone.call(cb_args)?;
                                        if let Some(len) = gsub_value_repl_len(&val) {
                                            if len > MAX_GSUB_REPL_BYTES {
                                                return Err(mlua::Error::RuntimeError(format!(
                                                    "string.gsub replacement exceeds {MAX_GSUB_REPL_BYTES} bytes"
                                                )));
                                            }
                                            let total = cumulative
                                                .fetch_add(len as u64, Ordering::Relaxed)
                                                .saturating_add(len as u64);
                                            if total > MAX_GSUB_OUTPUT_BYTES as u64 {
                                                return Err(mlua::Error::RuntimeError(format!(
                                                    "string.gsub worst-case expansion ({total} bytes) exceeds {MAX_GSUB_OUTPUT_BYTES} bytes"
                                                )));
                                            }
                                        }
                                        Ok(val)
                                    },
                                )?;
                                override_repl = Some(Value::Function(wrapper));
                            }
                            _ => {}
                        }
                        if let Some(new_repl) = override_repl {
                            let mut new_args: Vec<Value> = args.into_iter().collect();
                            if new_args.len() > 2 {
                                new_args[2] = new_repl;
                            }
                            return orig.call::<mlua::MultiValue>(mlua::MultiValue::from_vec(
                                new_args,
                            ));
                        }
                    }
                }
                orig.call::<mlua::MultiValue>(args)
            })
            .map_err(sandbox_err)?;
        string_tbl.set(fn_name, wrapped).map_err(sandbox_err)?;
    }

    Ok(())
}

fn count_gsub_repl_cost(repl: &[u8]) -> (usize, usize, usize) {
    let mut lit_bytes = 0usize;
    let mut whole_capture_refs = 0usize;
    let mut numbered_capture_refs = 0usize;
    let mut i = 0usize;
    while i < repl.len() {
        if repl[i] == b'%' {
            match repl.get(i + 1) {
                Some(b'%') => {
                    lit_bytes += 1;
                    i += 2;
                    continue;
                }
                Some(b'0') => {
                    whole_capture_refs += 1;
                    i += 2;
                    continue;
                }
                Some(b'1'..=b'9') => {
                    numbered_capture_refs += 1;
                    i += 2;
                    continue;
                }
                _ => {
                    lit_bytes += 1;
                    i += 1;
                    continue;
                }
            }
        }
        lit_bytes += 1;
        i += 1;
    }
    (lit_bytes, whole_capture_refs, numbered_capture_refs)
}

/// Returns `true` if `pattern` contains a Lua position capture `()` outside character classes
/// and `%`-escapes. Fails closed (`true`) on unclosed character classes.
fn has_position_capture(pattern: &[u8]) -> bool {
    let mut i = 0usize;
    while i < pattern.len() {
        let b = pattern[i];
        if b == b'%' {
            if pattern.get(i + 1) == Some(&b'b') {
                i = (i + 4).min(pattern.len());
            } else {
                i = (i + 2).min(pattern.len());
            }
            continue;
        }
        if b == b'[' {
            let Some(next) = consume_char_class(pattern, i) else {
                return true;
            };
            i = next;
            continue;
        }
        if b == b'(' && pattern.get(i + 1) == Some(&b')') {
            return true;
        }
        i += 1;
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevAtom {
    None,
    Literal,
    Meta,
}

/// Advances past a Lua 5.4 `[...]` character class starting at `open_bracket_idx`,
/// matching `lstrlib.c` `classend` (`do { ... } while (*p != ']')`):
/// optional leading `^` is skipped, the first member byte is consumed unconditionally
/// (so `[]` and `[^]` keep `]` as a literal member), and `%` skips its escaped byte.
/// Returns `None` for unclosed classes so callers fail closed.
fn consume_char_class(pattern: &[u8], open_bracket_idx: usize) -> Option<usize> {
    let mut j = open_bracket_idx + 1;
    if pattern.get(j) == Some(&b'^') {
        j += 1;
    }
    loop {
        if j >= pattern.len() {
            return None;
        }
        let c = pattern[j];
        j += 1;
        if c == b'%' {
            if j >= pattern.len() {
                return None;
            }
            j += 1;
        }
        if pattern.get(j) == Some(&b']') {
            return Some(j + 1);
        }
    }
}

fn has_unanchored_wildcard(pattern: &[u8], allow_caret_anchor: bool) -> bool {
    if allow_caret_anchor && pattern.first() == Some(&b'^') {
        return false;
    }
    let mut i = 0usize;
    let mut prev_atom = PrevAtom::None;
    while i < pattern.len() {
        let b = pattern[i];
        if b == b'%' {
            if pattern.get(i + 1) == Some(&b'b') {
                // Lua `%bxy` balance matching is unmemoized O(n^2) in C (`matchbalance`).
                return true;
            }
            i = (i + 2).min(pattern.len());
            prev_atom = PrevAtom::Meta;
            continue;
        }
        if b == b'[' {
            let Some(next) = consume_char_class(pattern, i) else {
                // Unclosed character class — fail closed.
                return true;
            };
            i = next;
            prev_atom = PrevAtom::Meta;
            continue;
        }
        if matches!(b, b'*' | b'+' | b'-' | b'?') && prev_atom != PrevAtom::None {
            return true;
        }
        prev_atom = match b {
            b'.' => PrevAtom::Meta,
            b'(' => PrevAtom::None,
            _ => PrevAtom::Literal,
        };
        i += 1;
    }
    false
}

fn has_dangerous_quantifiers(
    pattern: &[u8],
    max_unbounded: usize,
    allow_caret_anchor: bool,
) -> bool {
    let mut i = 0usize;
    let mut unbounded = 0usize;
    let mut prev_was_quant = false;
    let mut prev_atom = PrevAtom::None;
    while i < pattern.len() {
        let b = pattern[i];
        if b == b'%' {
            // Skip `%bxy` balanced-delimiter matcher (4 bytes) or escaped literal/class token.
            if pattern.get(i + 1) == Some(&b'b') {
                // Count `%bxy` as unbounded work so combining it with `.*`/`+` fails closed.
                unbounded += 1;
                if unbounded > max_unbounded {
                    return true;
                }
                i = (i + 4).min(pattern.len());
            } else {
                i = (i + 2).min(pattern.len());
            }
            prev_was_quant = false;
            prev_atom = PrevAtom::Meta;
            continue;
        }
        if b == b'[' {
            let Some(next) = consume_char_class(pattern, i) else {
                // Unclosed character class — fail closed.
                return true;
            };
            i = next;
            prev_atom = PrevAtom::Meta;
            prev_was_quant = false;
            continue;
        }
        if matches!(b, b'*' | b'+' | b'-' | b'?') {
            if prev_was_quant || prev_atom != PrevAtom::None {
                unbounded += 1;
                if prev_was_quant || unbounded > max_unbounded {
                    return true;
                }
                prev_was_quant = true;
                prev_atom = PrevAtom::None;
            } else {
                prev_atom = PrevAtom::Literal;
                prev_was_quant = false;
            }
        } else if b == b'.' {
            prev_atom = PrevAtom::Meta;
            prev_was_quant = false;
        } else if b == b')' {
            prev_atom = if prev_was_quant {
                PrevAtom::Meta
            } else {
                PrevAtom::Literal
            };
        } else if b == b'('
            || (allow_caret_anchor && b == b'^' && i == 0)
            || (b == b'$' && i + 1 == pattern.len())
        {
            prev_atom = PrevAtom::None;
            prev_was_quant = false;
        } else {
            prev_atom = PrevAtom::Literal;
            prev_was_quant = false;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod pattern_guard_tests {
    use super::*;

    #[test]
    fn rejects_catastrophic_backtracking_and_allows_normal_patterns() {
        assert!(has_dangerous_quantifiers(b".*.*.*$", 1, true));
        assert!(has_dangerous_quantifiers(b"(.*)(.*)b", 1, true));
        assert!(has_dangerous_quantifiers(b"(.*)*", 1, true));
        assert!(has_dangerous_quantifiers(b"a+b+", 1, true));
        assert!(has_dangerous_quantifiers(b"a*a*a*b", 1, true));
        assert!(has_dangerous_quantifiers(b".-.-$", 1, true));
        assert!(has_dangerous_quantifiers(b"%s-%w-", 1, true));
        assert!(has_dangerous_quantifiers(b"a-a-a-a-a-a-a-a-a-a-b", 1, true));
        assert!(has_dangerous_quantifiers(b"my-plugin-name", 1, true));
        assert!(has_dangerous_quantifiers(b"-leading-hyphen-flag", 1, true));
        assert!(!has_dangerous_quantifiers(b"^[a-z0-9_-]+$", 1, true));
        assert!(!has_dangerous_quantifiers(b"skill:.*$", 1, true));
        assert!(has_dangerous_quantifiers(b"^%s*(.-)%s*$", 1, true));
        assert!(!has_dangerous_quantifiers(b"^%s+", 1, true));
        assert!(!has_dangerous_quantifiers(b"%s+$", 1, true));
        assert!(!has_dangerous_quantifiers(b"my%-plugin%-name", 1, true));
        assert!(!has_dangerous_quantifiers(b"-leading", 1, true));
        assert!(!has_dangerous_quantifiers(b"^-anchored-hyphen", 1, true));
    }

    #[test]
    fn lua_sandbox_blocks_rawset_and_redos_pattern() {
        let vm = create_sandboxed_lua(10_000, 1_048_576).unwrap();
        let rawset_val: Value = vm.lua.globals().get("rawset").unwrap();
        assert!(matches!(rawset_val, Value::Nil));
        let err = vm
            .lua
            .load(r#"return string.match("aaaaaaaaaaaaaaaaaaaa!", "(.*)(.*)b")"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(err.to_string().contains("backtracking"));

        let lazy_literal_err = vm
            .lua
            .load(r#"return string.match("aaaaaaaaaaaa!", "a-a-a-a-a-a-a-a-a-a-b")"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(lazy_literal_err.to_string().contains("backtracking"));

        let plain_ok: Option<usize> = vm
            .lua
            .load(r#"return string.find("skill:my-plugin-name:tool", "my-plugin-name", 1, true)"#)
            .eval()
            .unwrap();
        assert_eq!(plain_ok, Some(7));

        let escaped_ok: Option<usize> = vm
            .lua
            .load(r#"return string.find("skill:my-plugin-name:tool", "my%-plugin%-name")"#)
            .eval()
            .unwrap();
        assert_eq!(escaped_ok, Some(7));

        let oversized_err = vm
            .lua
            .load(r#"return string.find(string.rep("a", 16385), "b")"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(oversized_err.to_string().contains("16384"));

        let trim_bypass_err = vm
            .lua
            .load(r#"return string.gsub("  hello world  ", "^%s*(.-)%s*$", "%1")"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(trim_bypass_err
            .to_string()
            .contains("excessive backtracking"));

        let trimmed: String = vm
            .lua
            .load(r#"local s = string.gsub("  hello world  ", "^%s+", ""); s = string.gsub(s, "%s+$", ""); return s"#)
            .eval()
            .unwrap();
        assert_eq!(trimmed, "hello world");
    }

    #[test]
    fn rejects_optional_quantifier_bombs_and_unanchored_wildcard_large_inputs() {
        assert!(has_dangerous_quantifiers(b"a?a?a?a?", 1, true));
        assert!(has_dangerous_quantifiers(b"a+?b", 1, true));
        assert!(!has_dangerous_quantifiers(b"prefix?", 1, true));
        assert!(!has_dangerous_quantifiers(b"prefix%?", 1, true));
        assert!(!has_dangerous_quantifiers(b"?leading", 1, true));

        let vm = create_sandboxed_lua(10_000, 1_048_576).unwrap();
        let rep_opt_err = vm
            .lua
            .load(r#"return string.match(string.rep("a", 40), string.rep("a?", 40))"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(rep_opt_err.to_string().contains("backtracking"));

        let unanchored_err = vm
            .lua
            .load(r#"return string.match(string.rep("a", 1500), ".*b")"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(unanchored_err.to_string().contains("unanchored wildcard"));

        let anchored_ok: Option<String> = vm
            .lua
            .load(r#"return string.match(string.rep("a", 1500), "^a+$")"#)
            .eval()
            .unwrap();
        assert!(anchored_ok.is_some());
    }

    #[test]
    fn rejects_balanced_delimiter_bracket_and_paren_redos_bypass() {
        let opt_bypass = format!("%b[x{}b", "a?".repeat(30));
        assert!(has_dangerous_quantifiers(opt_bypass.as_bytes(), 1, true));
        assert!(has_unanchored_wildcard(opt_bypass.as_bytes(), true));

        let star_bypass = b"%b([(.*)(.*)(.*)(.*)(.*)b";
        assert!(has_dangerous_quantifiers(star_bypass, 1, true));
        assert!(has_unanchored_wildcard(star_bypass, true));

        let vm = create_sandboxed_lua(10_000, 1_048_576).unwrap();
        let err1 = vm
            .lua
            .load(r#"return string.match(string.rep("a", 40), "%b[x" .. string.rep("a?", 30) .. "b")"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(err1.to_string().contains("backtracking"));

        let err2 = vm
            .lua
            .load(r#"return string.match(string.rep("a", 40), "%b([(.*)(.*)(.*)(.*)(.*)b")"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(err2.to_string().contains("backtracking"));
    }

    #[test]
    fn table_move_caps_element_count_and_handles_i64_overflow() {
        let vm = create_sandboxed_lua(10_000, 1_048_576).unwrap();

        let ok_len: usize = vm
            .lua
            .load(r#"local src = {1, 2, 3}; local dst = {}; table.move(src, 1, 3, 1, dst); return #dst"#)
            .eval()
            .unwrap();
        assert_eq!(ok_len, 3);

        let big_err = vm
            .lua
            .load(r#"local t = {}; table.move(t, 1, 10001, 1); return true"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(big_err.to_string().contains("table.move range"));

        let huge_err = vm
            .lua
            .load(r#"local t = {}; table.move(t, 1, 1000000000, 1); return true"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(huge_err.to_string().contains("table.move range"));

        let overflow_err = vm
            .lua
            .load(
                r#"local t = {}; table.move(t, math.mininteger, math.maxinteger, 1); return true"#,
            )
            .eval::<Value>()
            .unwrap_err();
        assert!(overflow_err.to_string().contains("table.move range"));

        // Empty range (e < f) is a harmless no-op in Lua.
        let empty_ok: bool = vm
            .lua
            .load(r#"local t = {}; table.move(t, 5, 1, 1); return true"#)
            .eval()
            .unwrap();
        assert!(empty_ok);
    }

    #[test]
    fn balance_matcher_bxy_is_flagged_as_unbounded_and_unanchored() {
        assert!(has_unanchored_wildcard(b"%b()", true));
        assert!(has_unanchored_wildcard(b"^.*b", false));
        assert!(has_unanchored_wildcard(b"^%b()", false));
        assert!(!has_unanchored_wildcard(b"^.*b", true));
        assert!(!has_unanchored_wildcard(b"^%b()", true));
        assert!(has_dangerous_quantifiers(b"^.*%b()", 1, true));
        assert!(has_dangerous_quantifiers(b"%b()%b[]", 1, true));

        let vm = create_sandboxed_lua(10_000, 1_048_576).unwrap();
        let err1 = vm
            .lua
            .load(r#"local it = string.gmatch(string.rep("^", 1500), "^.*b"); return it()"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            err1.to_string().contains("unanchored wildcard"),
            "unexpected err1: {err1}"
        );
        let err2 = vm
            .lua
            .load(r#"local it = string.gmatch(string.rep("^(", 750), "^%b()"); return it()"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            err2.to_string().contains("unanchored wildcard"),
            "unexpected err2: {err2}"
        );

        // Regression: Lua 5.4 `[]` / `[^]` / `%f[]` keep leading `]` as a literal class member.
        let tail = "a?".repeat(30) + "b";
        for prefix in ["^[]%b]%[", "[]%b]%[", "^[^]%b]%[", "%f[]%b]%["] {
            let pat = format!("{prefix}{tail}");
            assert!(
                has_dangerous_quantifiers(pat.as_bytes(), 1, true),
                "expected classend bypass rejected for {pat}"
            );
        }
        // Unclosed character classes fail closed.
        assert!(has_dangerous_quantifiers(b"[abc", 1, true));
        assert!(has_unanchored_wildcard(b"[abc", false));
        // Valid `[]]` and `[^]a-z]+` classes are accepted.
        assert!(!has_dangerous_quantifiers(b"^[]]$", 1, true));
        assert!(!has_dangerous_quantifiers(b"^[^]a-z]+$", 1, true));
        // Regression: `string.gmatch` treats leading `^` as a literal char, never an anchor.
        assert!(has_dangerous_quantifiers(b"^*.*b", 1, false));
        assert!(has_dangerous_quantifiers(b"^*%b^)", 1, false));
        assert!(has_dangerous_quantifiers(b"^%s*(.-)%s*$", 1, false));
        let err3 = vm
            .lua
            .load(r#"local it = string.gmatch(string.rep("^", 1024), "^*.*b"); return it()"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            err3.to_string().contains("excessive backtracking"),
            "unexpected err3: {err3}"
        );
        let err4 = vm
            .lua
            .load(r#"local it = string.gmatch(string.rep("^", 1024), "^*%b^)"); return it()"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            err4.to_string().contains("excessive backtracking"),
            "unexpected err4: {err4}"
        );
    }

    #[test]
    fn table_move_charges_instruction_budget() {
        let vm = create_sandboxed_lua(15_000, 1_048_576).unwrap();
        let err = vm
            .lua
            .load(r#"local t = {}; for i = 1, 100 do table.move(t, 1, 10000, 1) end; return true"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            err.to_string().contains("instruction limit exceeded"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn gsub_caps_repl_length_and_worst_case_expansion() {
        let vm = create_sandboxed_lua(100_000, 1_048_576).unwrap();

        let big_repl = vm
            .lua
            .load(r#"return string.gsub("a", "a", string.rep("x", 4097))"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            big_repl.to_string().contains("replacement exceeds"),
            "unexpected err: {big_repl}"
        );

        let expansion_err = vm
            .lua
            .load(r#"return string.gsub(string.rep("a", 1000), "a", string.rep("b", 200))"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            expansion_err.to_string().contains("worst-case expansion"),
            "unexpected err: {expansion_err}"
        );

        let capture_bomb = vm
            .lua
            .load(r#"return string.gsub(string.rep("a", 1000), "(a)", string.rep("%1", 100))"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            capture_bomb.to_string().contains("worst-case expansion"),
            "unexpected err: {capture_bomb}"
        );

        // Normal replacement and explicit single replacement still succeed.
        let ok: String = vm
            .lua
            .load(r#"return (string.gsub("a/b/c", "/", "_"))"#)
            .eval()
            .unwrap();
        assert_eq!(ok, "a_b_c");
        let capped_n: String = vm
            .lua
            .load(r#"return (string.gsub(string.rep("a", 1000), "a", string.rep("b", 200), 1))"#)
            .eval()
            .unwrap();
        assert_eq!(capped_n.len(), 1199);
    }

    #[test]
    fn table_insert_and_remove_charge_shift_cost_against_instruction_budget() {
        let vm = create_sandboxed_lua(10_000, 1_048_576).unwrap();
        let insert_err = vm
            .lua
            .load(
                r#"
                local t = {}
                for i = 1, 500 do t[i] = i end
                for i = 1, 50 do table.insert(t, 1, 0) end
                return #t
                "#,
            )
            .eval::<Value>()
            .unwrap_err();
        assert!(
            insert_err
                .to_string()
                .contains("instruction limit exceeded"),
            "unexpected insert err: {insert_err}"
        );

        let vm2 = create_sandboxed_lua(10_000, 1_048_576).unwrap();
        let remove_err = vm2
            .lua
            .load(
                r#"
                local t = {}
                for i = 1, 500 do t[i] = i end
                for i = 1, 50 do table.remove(t, 1) end
                return #t
                "#,
            )
            .eval::<Value>()
            .unwrap_err();
        assert!(
            remove_err
                .to_string()
                .contains("instruction limit exceeded"),
            "unexpected remove err: {remove_err}"
        );
    }

    #[test]
    fn gsub_guards_table_number_function_and_position_captures() {
        let vm = create_sandboxed_lua(500_000, 1_048_576).unwrap();

        // Integer & Number replacements.
        let int_err = vm
            .lua
            .load(r#"return string.gsub(string.rep("a", 10000), "a", 1234567890)"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            int_err.to_string().contains("worst-case expansion"),
            "unexpected int_err: {int_err}"
        );

        let num_err = vm
            .lua
            .load(r#"return string.gsub(string.rep("a", 10000), "a", 1234567890.5)"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            num_err.to_string().contains("worst-case expansion"),
            "unexpected num_err: {num_err}"
        );

        let num_ok: String = vm
            .lua
            .load(r#"return (string.gsub("a/b", "/", 42))"#)
            .eval()
            .unwrap();
        assert_eq!(num_ok, "a42b");

        // Table replacement: huge entry & worst-case expansion & metatable __index.
        let tbl_big_entry = vm
            .lua
            .load(r#"return string.gsub("a", "a", { a = string.rep("x", 4097) })"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            tbl_big_entry.to_string().contains("replacement exceeds"),
            "unexpected tbl_big_entry: {tbl_big_entry}"
        );

        let tbl_expand = vm
            .lua
            .load(r#"return string.gsub(string.rep("a", 1000), "a", { a = string.rep("b", 200) })"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            tbl_expand.to_string().contains("worst-case expansion"),
            "unexpected tbl_expand: {tbl_expand}"
        );

        let tbl_mt_err = vm
            .lua
            .load(
                r#"
                local t = setmetatable({}, { __index = function() return string.rep("z", 100) end })
                return string.gsub(string.rep("a", 1000), "a", t)
                "#,
            )
            .eval::<Value>()
            .unwrap_err();
        assert!(
            tbl_mt_err.to_string().contains("worst-case expansion"),
            "unexpected tbl_mt_err: {tbl_mt_err}"
        );

        let tbl_ok: String = vm
            .lua
            .load(r#"return (string.gsub("a b c", " ", { [" "] = "_" }))"#)
            .eval()
            .unwrap();
        assert_eq!(tbl_ok, "a_b_c");

        // Function replacement: huge single return & cumulative expansion.
        let fn_big = vm
            .lua
            .load(r#"return string.gsub("a", "a", function() return string.rep("x", 4097) end)"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            fn_big.to_string().contains("replacement exceeds"),
            "unexpected fn_big: {fn_big}"
        );

        let fn_expand = vm
            .lua
            .load(
                r#"return string.gsub(string.rep("a", 1000), "a", function() return string.rep("y", 100) end)"#,
            )
            .eval::<Value>()
            .unwrap_err();
        assert!(
            fn_expand.to_string().contains("worst-case expansion"),
            "unexpected fn_expand: {fn_expand}"
        );

        let fn_ok: String = vm
            .lua
            .load(r#"return (string.gsub("abc", "(a)", function(c) return string.upper(c) end))"#)
            .eval()
            .unwrap();
        assert_eq!(fn_ok, "Abc");

        // Position captures `()`.
        assert!(has_position_capture(b"()"));
        assert!(!has_position_capture(b"%(%)"));
        assert!(!has_position_capture(b"[()]"));
        assert!(!has_position_capture(b"%b()"));

        let pos_triple = vm
            .lua
            .load(r#"return string.gsub(string.rep("a", 16384), "()", "%1%1%1")"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            pos_triple.to_string().contains("worst-case expansion"),
            "unexpected pos_triple: {pos_triple}"
        );

        let pos_single = vm
            .lua
            .load(r#"return string.gsub(string.rep("a", 16384), "()", "%1")"#)
            .eval::<Value>()
            .unwrap_err();
        assert!(
            pos_single.to_string().contains("worst-case expansion"),
            "unexpected pos_single: {pos_single}"
        );

        let pos_small_ok: String = vm
            .lua
            .load(r#"return (string.gsub("ab", "()", "%1"))"#)
            .eval()
            .unwrap();
        assert_eq!(pos_small_ok, "1a2b3");
    }

    #[test]
    fn table_insert_and_remove_coerce_pos_and_reject_custom_len() {
        // String `"1"` and float `1.0` must charge shift cost just like integer `1`.
        for pos_expr in [r#""1""#, "1.0"] {
            let vm = create_sandboxed_lua(10_000, 1_048_576).unwrap();
            let err = vm
                .lua
                .load(format!(
                    r#"
                    local t = {{}}
                    for i = 1, 500 do t[i] = i end
                    for i = 1, 50 do table.insert(t, {pos_expr}, 0) end
                    return #t
                    "#
                ))
                .eval::<Value>()
                .unwrap_err();
            assert!(
                err.to_string().contains("instruction limit exceeded"),
                "insert with pos {pos_expr} bypassed budget: {err}"
            );

            let vm2 = create_sandboxed_lua(10_000, 1_048_576).unwrap();
            let err2 = vm2
                .lua
                .load(format!(
                    r#"
                    local t = {{}}
                    for i = 1, 500 do t[i] = i end
                    for i = 1, 50 do table.remove(t, {pos_expr}) end
                    return #t
                    "#
                ))
                .eval::<Value>()
                .unwrap_err();
            assert!(
                err2.to_string().contains("instruction limit exceeded"),
                "remove with pos {pos_expr} bypassed budget: {err2}"
            );
        }

        // Custom `__len` metamethod must be rejected on both `table.insert` and `table.remove`.
        let vm3 = create_sandboxed_lua(10_000, 1_048_576).unwrap();
        let insert_mm_err = vm3
            .lua
            .load(
                r#"
                local n = 0
                local t = setmetatable({1, 2, 3}, { __len = function() n = n + 1; return n end })
                table.insert(t, 1, 9)
                "#,
            )
            .eval::<Value>()
            .unwrap_err();
        assert!(
            insert_mm_err.to_string().contains("custom __len"),
            "unexpected insert_mm_err: {insert_mm_err}"
        );

        let remove_mm_err = vm3
            .lua
            .load(
                r#"
                local t = setmetatable({1, 2, 3}, { __len = function() return 3 end })
                table.remove(t, 1)
                "#,
            )
            .eval::<Value>()
            .unwrap_err();
        assert!(
            remove_mm_err.to_string().contains("custom __len"),
            "unexpected remove_mm_err: {remove_mm_err}"
        );

        // Plain table remove with explicit nil still works.
        let rem_nil: i64 = vm3
            .lua
            .load(r#"local t = {10, 20, 30}; return table.remove(t, nil)"#)
            .eval()
            .unwrap();
        assert_eq!(rem_nil, 30);
    }
}
