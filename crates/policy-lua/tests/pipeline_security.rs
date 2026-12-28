use agy_lazy_contracts::{AgyLazyError, ErrorCode};
use agy_lazy_policy_lua::{CallOptions, LuaPipelineExecutor, PipelineLimits};
use serde_json::{json, Value};

#[test]
fn multi_call_pipeline_batches_filters_and_transforms() {
    let executor = LuaPipelineExecutor::with_defaults();
    let input = json!({
        "ids": ["alpha", "beta", "gamma"],
        "min_score": 50
    });

    let script = r#"
        local kept = {}
        for _, id in ipairs(input.ids) do
            local res = call("mcp:metrics:get", { name = id })
            if res.score >= input.min_score then
                kept[#kept + 1] = { id = id, score = res.score }
            end
        end
        return { count = #kept, items = kept }
    "#;

    let mut seen_ids = Vec::new();
    let out = executor
        .execute(script, &input, |tool_id, args, opts| {
            assert_eq!(opts, CallOptions::default());
            seen_ids.push(tool_id.clone());
            assert_eq!(tool_id, "mcp:metrics:get");
            let name = args.get("name").and_then(Value::as_str).unwrap();
            let score = match name {
                "alpha" => 80,
                "beta" => 20,
                "gamma" => 95,
                _ => 0,
            };
            Ok(json!({ "name": name, "score": score }))
        })
        .unwrap();

    assert_eq!(out.calls_made, 3);
    assert_eq!(seen_ids.len(), 3);
    assert_eq!(
        out.value,
        json!({
            "count": 2,
            "items": [
                { "id": "alpha", "score": 80 },
                { "id": "gamma", "score": 95 }
            ]
        })
    );
}

#[test]
fn pipeline_input_is_readonly_and_returnable() {
    let executor = LuaPipelineExecutor::with_defaults();
    let input = json!({ "nested": { "value": 42 }, "tags": ["a", "b"] });

    // Returning input directly must preserve nested contents via proxy resolution.
    let passthrough = executor
        .execute("return input", &input, |_id, _args, _opts| Ok(json!({})))
        .unwrap();
    assert_eq!(passthrough.value, input);

    // Mutating top-level or nested input must abort with PolicySandboxError.
    for script in [
        "input.nested = 1; return input",
        "input.nested.value = 99; return input",
        "input.tags[1] = 'z'; return input",
    ] {
        let err = executor
            .execute(script, &input, |_id, _args, _opts| Ok(json!({})))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicySandboxError);
    }

    // `pairs` and `#` work cleanly on read-only input tables.
    let summary = executor
        .execute(
            r#"
            local keys = 0
            for _k, _v in pairs(input) do keys = keys + 1 end
            return { keys = keys, tag_count = #input.tags }
            "#,
            &input,
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap();
    assert_eq!(summary.value, json!({ "keys": 2, "tag_count": 2 }));
}

#[test]
fn pipeline_enforces_max_calls_cap() {
    let limits = PipelineLimits {
        max_calls: 3,
        ..PipelineLimits::default()
    };
    let executor = LuaPipelineExecutor::new(limits).unwrap();
    let mut dispatched = 0usize;

    let err = executor
        .execute(
            r#"
            for i = 1, 5 do
                call("mcp:srv:ping", { i = i })
            end
            return "ok"
            "#,
            &json!({}),
            |_id, _args, _opts| {
                dispatched += 1;
                Ok(json!({ "ok": true }))
            },
        )
        .unwrap_err();

    assert_eq!(err.code, ErrorCode::PolicySandboxError);
    assert!(
        err.message.contains("call limit"),
        "unexpected error: {}",
        err.message
    );
    assert_eq!(dispatched, 3);
}

#[test]
fn pipeline_aborts_infinite_loop_and_oom_bomb() {
    let loop_limits = PipelineLimits {
        instruction_limit: 1_000,
        ..PipelineLimits::default()
    };
    let loop_exec = LuaPipelineExecutor::new(loop_limits).unwrap();
    let err = loop_exec
        .execute("while true do end", &json!({}), |_id, _args, _opts| {
            Ok(json!({}))
        })
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicySandboxError);
    assert!(
        err.message.contains("instruction limit"),
        "unexpected error: {}",
        err.message
    );

    // `pcall`-wrapped infinite loop is blocked immediately because `pcall` is scrubbed.
    let pcall_err = loop_exec
        .execute(
            "while true do pcall(function() while true do end end) end",
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap_err();
    assert_eq!(pcall_err.code, ErrorCode::PolicySandboxError);
    assert!(
        pcall_err.message.contains("pcall") || pcall_err.message.contains("instruction limit"),
        "unexpected error: {}",
        pcall_err.message
    );

    let oom_limits = PipelineLimits {
        instruction_limit: 1_000_000,
        memory_limit_bytes: 262_144, // 256 KiB
        ..PipelineLimits::default()
    };
    let oom_exec = LuaPipelineExecutor::new(oom_limits).unwrap();
    let oom_err = oom_exec
        .execute(
            r#"
            local t = {}
            for i = 1, 10000 do
                t[i] = string.rep("X", 1024)
            end
            return t
            "#,
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap_err();
    assert_eq!(oom_err.code, ErrorCode::PolicySandboxError);
}

#[test]
fn pipeline_rejects_cyclic_tables_deep_nesting_and_dag_bombs() {
    let executor = LuaPipelineExecutor::with_defaults();

    // Direct self-cycle return.
    let err = executor
        .execute(
            "local t = {}; t.self = t; return t",
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicySandboxError);
    assert!(
        err.message.contains("cyclic"),
        "unexpected: {}",
        err.message
    );

    // Nested mutual cycle return.
    let err = executor
        .execute(
            "local a = {}; local b = { a = a }; a.b = b; return a",
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicySandboxError);

    // Cyclic table passed into host `call()`.
    let err = executor
        .execute(
            "local t = {}; t.loop = t; return call('mcp:srv:x', t)",
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicySandboxError);

    // Shared non-cyclic DAG is allowed.
    let dag_ok = executor
        .execute(
            "local leaf = { v = 7 }; return { a = leaf, b = leaf }",
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap();
    assert_eq!(dag_ok.value, json!({ "a": { "v": 7 }, "b": { "v": 7 } }));

    // Exponential DAG blowup caught by max_result_bytes.
    let small_exec = LuaPipelineExecutor::new(PipelineLimits {
        max_result_bytes: 1024,
        max_value_depth: 32,
        ..PipelineLimits::default()
    })
    .unwrap();
    let bomb_err = small_exec
        .execute(
            r#"
            local t = { x = "payload" }
            for i = 1, 20 do
                t = { t, t }
            end
            return t
            "#,
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap_err();
    assert_eq!(bomb_err.code, ErrorCode::PolicySandboxError);

    // Excessive nesting depth rejected.
    let depth_err = LuaPipelineExecutor::new(PipelineLimits {
        max_value_depth: 4,
        ..PipelineLimits::default()
    })
    .unwrap()
    .execute(
        r#"
        local t = { leaf = true }
        for i = 1, 6 do t = { inner = t } end
        return t
        "#,
        &json!({}),
        |_id, _args, _opts| Ok(json!({})),
    )
    .unwrap_err();
    assert_eq!(depth_err.code, ErrorCode::PolicySandboxError);

    // Oversized flat string result rejected.
    let size_err = small_exec
        .execute(
            r#"return { data = string.rep("a", 4096) }"#,
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap_err();
    assert_eq!(size_err.code, ErrorCode::PolicySandboxError);
}

#[test]
fn pipeline_blocks_all_14_forbidden_globals_and_coroutine() {
    let executor = LuaPipelineExecutor::with_defaults();
    let checks = [
        ("io", "io == nil"),
        ("os", "os == nil"),
        ("debug", "debug == nil"),
        ("package", "package == nil"),
        ("require", "require == nil"),
        ("dofile", "dofile == nil"),
        ("loadfile", "loadfile == nil"),
        ("load", "load == nil"),
        ("collectgarbage", "collectgarbage == nil"),
        ("pcall", "pcall == nil"),
        ("xpcall", "xpcall == nil"),
        ("print", "print == nil"),
        ("warn", "warn == nil"),
        ("string.dump", "string.dump == nil"),
        ("coroutine", "coroutine == nil"),
    ];

    for (name, expr) in checks {
        let out = executor
            .execute(
                &format!("return ({expr})"),
                &json!({}),
                |_id, _args, _opts| Ok(json!({})),
            )
            .unwrap_or_else(|e| panic!("checking {name} failed: {e}"));
        assert_eq!(out.value, json!(true), "global `{name}` was accessible!");
    }

    for escape in [
        r#"io.open("/etc/passwd", "r")"#,
        r#"os.execute("whoami")"#,
        r#"debug.getregistry()"#,
        r#"require("os")"#,
        r#"load("return 1")()"#,
    ] {
        let err = executor
            .execute(escape, &json!({}), |_id, _args, _opts| Ok(json!({})))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicySandboxError);
    }
}

#[test]
fn pipeline_preserves_host_errors_isolates_vms_and_validates_limits() {
    let executor = LuaPipelineExecutor::with_defaults();

    // Downstream PolicyDenied error propagates cleanly.
    let err = executor
        .execute(
            r#"return call("mcp:blocked:tool", {})"#,
            &json!({}),
            |_id, _args, _opts| Err(AgyLazyError::new(ErrorCode::PolicyDenied, "blocked")),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicyDenied);

    // Ephemeral VM isolation: globals do not leak across calls.
    let first = executor
        .execute(
            "secret_state = 123; return secret_state",
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap();
    assert_eq!(first.value, json!(123));

    let second = executor
        .execute(
            "return secret_state == nil",
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap();
    assert_eq!(second.value, json!(true));

    // Reject non-finite numbers, functions, and empty scripts.
    for bad in ["return 1/0", "return 0/0", "return function() end", "   "] {
        let err = executor
            .execute(bad, &json!({}), |_id, _args, _opts| Ok(json!({})))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicySandboxError);
    }

    // Invalid PipelineLimits rejected with ConfigInvalid.
    assert_eq!(
        LuaPipelineExecutor::new(PipelineLimits {
            max_calls: 0,
            ..PipelineLimits::default()
        })
        .unwrap_err()
        .code,
        ErrorCode::ConfigInvalid
    );
    assert_eq!(
        LuaPipelineExecutor::new(PipelineLimits {
            instruction_limit: 500,
            ..PipelineLimits::default()
        })
        .unwrap_err()
        .code,
        ErrorCode::ConfigInvalid
    );
    assert_eq!(
        LuaPipelineExecutor::new(PipelineLimits {
            memory_limit_bytes: 1024,
            ..PipelineLimits::default()
        })
        .unwrap_err()
        .code,
        ErrorCode::ConfigInvalid
    );
    assert_eq!(
        LuaPipelineExecutor::new(PipelineLimits {
            max_value_depth: 0,
            ..PipelineLimits::default()
        })
        .unwrap_err()
        .code,
        ErrorCode::ConfigInvalid
    );
    assert_eq!(
        LuaPipelineExecutor::new(PipelineLimits {
            max_result_bytes: 0,
            ..PipelineLimits::default()
        })
        .unwrap_err()
        .code,
        ErrorCode::ConfigInvalid
    );
}

#[test]
fn pipeline_forwards_call_options_and_rejects_invalid_opts() {
    let executor = LuaPipelineExecutor::with_defaults();
    let mut seen_opts = Vec::new();
    let out = executor
        .execute(
            r#"
            local a = call("mcp:fs:read", { path = "a" }, { cwd = "/repo/a", timeout_ms = 5000 })
            local b = call("mcp:fs:read", { path = "b" }, nil)
            local c = call("mcp:fs:read", { path = "c" })
            return { a = a.ok, b = b.ok, c = c.ok }
            "#,
            &json!({}),
            |_id, _args, opts| {
                seen_opts.push(opts);
                Ok(json!({ "ok": true }))
            },
        )
        .unwrap();

    assert_eq!(out.calls_made, 3);
    assert_eq!(
        seen_opts,
        vec![
            CallOptions {
                cwd: Some("/repo/a".to_string()),
                timeout_ms: Some(5000),
            },
            CallOptions::default(),
            CallOptions::default(),
        ]
    );

    // Invalid opts fail closed with PolicySandboxError.
    for bad_script in [
        r#"return call("mcp:fs:read", {}, "bad-opts")"#,
        r#"return call("mcp:fs:read", {}, { cwd = "" })"#,
        r#"return call("mcp:fs:read", {}, { cwd = 123 })"#,
        r#"return call("mcp:fs:read", {}, { timeout_ms = 0 })"#,
        r#"return call("mcp:fs:read", {}, { timeout_ms = 1.5 })"#,
        r#"return call("mcp:fs:read", {}, { unknown = true })"#,
    ] {
        let err = executor
            .execute(bad_script, &json!({}), |_id, _args, _opts| Ok(json!({})))
            .unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::PolicySandboxError,
            "script: {bad_script}"
        );
    }
}

#[test]
fn pipeline_try_call_catches_dispatcher_errors_without_exposing_pcall() {
    let executor = LuaPipelineExecutor::with_defaults();
    let script = r#"
        local ok1, res1 = try_call("mcp:net:fetch", { url = "https://a" }, { cwd = "/tmp", timeout_ms = 2500 })
        local ok2, res2 = try_call("mcp:net:fetch", { url = "https://b" }, { timeout_ms = 1000 })
        return {
            pcall_nil = (pcall == nil),
            xpcall_nil = (xpcall == nil),
            ok1 = ok1,
            res1 = res1,
            ok2 = ok2,
            res2 = res2,
        }
    "#;

    let mut seen_opts = Vec::new();
    let out = executor
        .execute(script, &json!({}), |_id, args, opts| {
            seen_opts.push(opts);
            let url = args.get("url").and_then(Value::as_str).unwrap();
            if url == "https://a" {
                Err(AgyLazyError::new(ErrorCode::RouterTimeout, "timed out"))
            } else {
                Ok(json!({ "status": 200 }))
            }
        })
        .unwrap();

    assert_eq!(out.calls_made, 2);
    assert_eq!(
        seen_opts,
        vec![
            CallOptions {
                cwd: Some("/tmp".to_string()),
                timeout_ms: Some(2500),
            },
            CallOptions {
                cwd: None,
                timeout_ms: Some(1000),
            },
        ]
    );
    assert_eq!(
        out.value,
        json!({
            "pcall_nil": true,
            "xpcall_nil": true,
            "ok1": false,
            "res1": {
                "code": "AGY_LAZY_ROUTER_TIMEOUT",
                "message": "timed out",
                "retryable": true,
            },
            "ok2": true,
            "res2": { "status": 200 },
        })
    );

    // try_call still enforces max_calls cap and cannot swallow sandbox errors.
    let limited = LuaPipelineExecutor::new(PipelineLimits {
        max_calls: 1,
        ..PipelineLimits::default()
    })
    .unwrap();
    let cap_err = limited
        .execute(
            r#"
            try_call("mcp:a:b", {})
            return try_call("mcp:a:b", {})
            "#,
            &json!({}),
            |_id, _args, _opts| Err(AgyLazyError::new(ErrorCode::RouterToolError, "fail")),
        )
        .unwrap_err();
    assert_eq!(cap_err.code, ErrorCode::PolicySandboxError);
    assert!(cap_err.message.contains("call limit"));
}

#[test]
fn pipeline_try_call_catches_json_to_lua_depth_and_size_overflows() {
    let executor = LuaPipelineExecutor::new(PipelineLimits {
        max_value_depth: 3,
        max_result_bytes: 512,
        ..PipelineLimits::default()
    })
    .unwrap();

    let script = r#"
        local ok_depth, err_depth = try_call("mcp:srv:deep", {})
        local ok_size, err_size = try_call("mcp:srv:big", {})
        local ok_good, val_good = try_call("mcp:srv:ok", {})
        return {
            ok_depth = ok_depth,
            depth_code = err_depth.code,
            ok_size = ok_size,
            size_code = err_size.code,
            ok_good = ok_good,
            val_good = val_good,
        }
    "#;

    let out = executor
        .execute(script, &json!({}), |id, _args, _opts| match id.as_str() {
            "mcp:srv:deep" => Ok(json!({ "a": { "b": { "c": { "d": { "e": 1 } } } } })),
            "mcp:srv:big" => Ok(json!({ "blob": "x".repeat(1024) })),
            _ => Ok(json!({ "ok": true })),
        })
        .expect("try_call must catch json_to_lua conversion errors instead of aborting pipeline");

    assert_eq!(out.calls_made, 3);
    assert_eq!(out.value["ok_depth"], json!(false));
    assert_eq!(
        out.value["depth_code"],
        json!("AGY_LAZY_POLICY_SANDBOX_ERROR")
    );
    assert_eq!(out.value["ok_size"], json!(false));
    assert_eq!(
        out.value["size_code"],
        json!("AGY_LAZY_POLICY_SANDBOX_ERROR")
    );
    assert_eq!(out.value["ok_good"], json!(true));
    assert_eq!(out.value["val_good"], json!({ "ok": true }));
}

#[test]
fn pipeline_blocks_balanced_delimiter_pattern_redos_bypass() {
    let executor = LuaPipelineExecutor::with_defaults();
    for script in [
        r#"return string.match(string.rep("a", 40), "%b[x" .. string.rep("a?", 30) .. "b")"#,
        r#"return string.match(string.rep("a", 40), "%b([(.*)(.*)(.*)(.*)(.*)b")"#,
    ] {
        let err = executor
            .execute(script, &json!({}), |_id, _args, _opts| Ok(json!({})))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicySandboxError);
        assert!(
            err.message.contains("backtracking"),
            "unexpected error for {script}: {}",
            err.message
        );
    }
}

#[test]
fn pipeline_rejects_colliding_stringified_table_keys() {
    let executor = LuaPipelineExecutor::with_defaults();
    let err = executor
        .execute(
            r#"return { [1] = "int-one", ["1"] = "str-one" }"#,
            &json!({}),
            |_id, _args, _opts| Ok(json!({})),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicySandboxError);
    assert!(
        err.message.contains("duplicate stringified"),
        "unexpected error: {}",
        err.message
    );
}

#[test]
fn pipeline_rejects_serialized_call_args_exceeding_max_result_bytes() {
    let executor = LuaPipelineExecutor::new(PipelineLimits {
        max_result_bytes: 512,
        ..PipelineLimits::default()
    })
    .unwrap();
    let mut called = false;
    // 200 raw U+0001 bytes pass lua_to_json's raw byte check, but expand to ~1200 bytes in JSON (`\u0001`).
    let err = executor
        .execute(
            r#"return call("mcp:srv:echo", { payload = string.rep("\001", 200) })"#,
            &json!({}),
            |_id, _args, _opts| {
                called = true;
                Ok(json!({ "ok": true }))
            },
        )
        .unwrap_err();
    assert!(
        !called,
        "dispatcher must not run when serialized args exceed limit"
    );
    assert_eq!(err.code, ErrorCode::PolicySandboxError);
    assert!(
        err.message.contains("pipeline call args"),
        "unexpected error: {}",
        err.message
    );
}
