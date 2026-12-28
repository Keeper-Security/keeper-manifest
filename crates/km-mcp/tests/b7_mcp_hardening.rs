//! Targeted negative tests proving all B7 `km-mcp` hardening closures (#1–#6).
#![allow(clippy::disallowed_methods)]

use km_mcp::{
    DEFAULT_MAX_REQUEST_BYTES, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, McpServerConfig, call_tool,
    dispatch_jsonrpc_line, handle_rpc_request, run_stdio_streams,
};
use serde_json::{Value, json};

const CANARY: &str = "CANARY_MCP_NON_ECHO_TOKEN_9f3a7b";

#[tokio::test]
async fn b7_default_frame_limit_is_1mib_and_oversized_frame_is_rejected() {
    assert_eq!(DEFAULT_MAX_REQUEST_BYTES, 1024 * 1024);

    let cfg = McpServerConfig::new();
    let pad_len = 1024 * 1024 + 100 * 1024; // ~1.1 MiB
    let oversized = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
        "x".repeat(pad_len)
    );

    let mut out = Vec::new();
    run_stdio_streams(oversized.as_bytes(), &mut out, cfg.clone())
        .await
        .expect("stdio loop");
    let frame: Value = serde_json::from_slice(out.trim_ascii()).expect("valid JSON error frame");
    assert_eq!(frame["error"]["code"], JSONRPC_INVALID_REQUEST);
    assert!(!frame.to_string().contains("xxxx"));

    // dispatch_jsonrpc_line enforces 1 MiB too.
    let line_resp = dispatch_jsonrpc_line(oversized.trim_end(), &cfg)
        .await
        .expect("oversize line response");
    let line_val: Value = serde_json::from_str(&line_resp).unwrap();
    assert_eq!(line_val["error"]["code"], JSONRPC_INVALID_REQUEST);
}

#[tokio::test]
async fn b7_tools_call_enforces_256kib_args_and_depth_32_caps() {
    let cfg = McpServerConfig::new();

    // 300 KiB arguments (> 256 KiB cap) rejected even though total frame < 1 MiB.
    let big_args_req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "keeper-manifest.list_records",
            "arguments": { "pad": "a".repeat(300 * 1024) }
        }
    });
    let big_resp = handle_rpc_request(big_args_req, &cfg)
        .await
        .expect("oversize args response");
    assert_eq!(big_resp["error"]["code"], JSONRPC_INVALID_PARAMS);
    assert_eq!(big_resp["error"]["data"]["receipt"]["inputs"], Value::Null);

    // Depth-35 nested arguments (> depth 32 cap) rejected even though frame depth < 64.
    let mut nested = json!("leaf");
    for _ in 0..35 {
        nested = json!({ "n": nested });
    }
    let deep_args_req = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "keeper-manifest.list_records",
            "arguments": { "nested": nested }
        }
    });
    let deep_resp = handle_rpc_request(deep_args_req, &cfg)
        .await
        .expect("deep args response");
    assert_eq!(deep_resp["error"]["code"], JSONRPC_INVALID_PARAMS);
    assert_eq!(deep_resp["error"]["data"]["receipt"]["inputs"], Value::Null);
}

#[tokio::test]
async fn b7_in_process_handle_rpc_request_blocks_oversize_and_deep_payloads() {
    let cfg = McpServerConfig::new();

    // Oversized in-process Value (> 1 MiB) blocked directly in handle_rpc_request.
    let huge_req = json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "ping",
        "params": { "pad": "z".repeat(1024 * 1024 + 1024) }
    });
    let huge_resp = handle_rpc_request(huge_req, &cfg)
        .await
        .expect("oversize in-process response");
    assert_eq!(huge_resp["error"]["code"], JSONRPC_INVALID_REQUEST);

    // Deeply nested in-process Value (> DEFAULT_MAX_PARSE_DEPTH) blocked directly.
    let mut deep = json!(1);
    for _ in 0..(km_schema::DEFAULT_MAX_PARSE_DEPTH + 4) {
        deep = json!([deep]);
    }
    let deep_req = json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "ping",
        "params": deep
    });
    let deep_resp = handle_rpc_request(deep_req, &cfg)
        .await
        .expect("deep in-process response");
    assert_eq!(deep_resp["error"]["code"], JSONRPC_INVALID_REQUEST);
}

#[tokio::test]
async fn b7_direct_call_tool_blocks_oversized_document_and_findings_runs() {
    let cfg = McpServerConfig::new();

    let big_doc = json!({
        "schema": "keeper-vault.v1",
        "notes": "d".repeat(2 * 1024 * 1024 + 64)
    });
    let (doc_res, doc_err) = call_tool(
        "keeper-manifest.validate_manifest",
        &json!({ "document": big_doc }),
        &cfg,
    )
    .await;
    assert!(doc_err);
    assert_eq!(doc_res["ok"], false);
    assert_eq!(doc_res["receipt"]["inputs"], Value::Null);

    let big_findings = json!({
        "findings": [{ "pad": "f".repeat(2 * 1024 * 1024 + 64) }]
    });
    let (f_res, f_err) = call_tool(
        "keeper-manifest.propose_keeper_ss_migration",
        &big_findings,
        &cfg,
    )
    .await;
    assert!(f_err);
    assert_eq!(f_res["ok"], false);

    let big_runs = json!({
        "runs": [{ "pad": "r".repeat(2 * 1024 * 1024 + 64) }]
    });
    let (r_res, r_err) = call_tool(
        "keeper-manifest.propose_keeper_ss_migration",
        &big_runs,
        &cfg,
    )
    .await;
    assert!(r_err);
    assert_eq!(r_res["ok"], false);
}

#[tokio::test]
async fn b7_error_bodies_and_receipts_never_echo_canaries() {
    let cfg = McpServerConfig::new();

    // 1. serde_json parse error
    let parse_raw = format!("{{\"jsonrpc\":\"2.0\",\"bad\": {CANARY}");
    let parse_resp = dispatch_jsonrpc_line(&parse_raw, &cfg)
        .await
        .expect("parse error");
    assert!(!parse_resp.contains(CANARY), "parse error leaked canary: {parse_resp}");
    let parse_val: Value = serde_json::from_str(&parse_resp).unwrap();
    assert_eq!(parse_val["error"]["code"], JSONRPC_PARSE_ERROR);

    // 2. nesting-depth error
    let deep_raw = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{CANARY}\",\"params\":{}1{}}}",
        "[".repeat(km_schema::DEFAULT_MAX_PARSE_DEPTH + 4),
        "]".repeat(km_schema::DEFAULT_MAX_PARSE_DEPTH + 4)
    );
    let deep_resp = dispatch_jsonrpc_line(&deep_raw, &cfg)
        .await
        .expect("depth error");
    assert!(!deep_resp.contains(CANARY), "depth error leaked canary: {deep_resp}");

    // 3. unknown method
    let meth_resp = handle_rpc_request(
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": format!("custom.{CANARY}"),
            "params": { "secret_param": CANARY }
        }),
        &cfg,
    )
    .await
    .expect("unknown method");
    assert_eq!(meth_resp["error"]["code"], JSONRPC_METHOD_NOT_FOUND);
    assert!(!meth_resp.to_string().contains(CANARY), "unknown method leaked canary: {meth_resp}");
    assert_eq!(meth_resp["error"]["data"]["receipt"]["inputs"], Value::Null);

    // 4. unknown tool name
    let unk_resp = handle_rpc_request(
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": format!("evil.{CANARY}"),
                "arguments": { "secret_arg": CANARY }
            }
        }),
        &cfg,
    )
    .await
    .expect("unknown tool");
    assert_eq!(unk_resp["error"]["code"], JSONRPC_INVALID_PARAMS);
    assert!(!unk_resp.to_string().contains(CANARY), "unknown tool leaked canary: {unk_resp}");
    assert_eq!(unk_resp["error"]["data"]["receipt"]["inputs"], Value::Null);

    // 5. forbidden mutation tool name
    let mut_resp = handle_rpc_request(
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": format!("{CANARY}.apply_live"),
                "arguments": { "secret_arg": CANARY }
            }
        }),
        &cfg,
    )
    .await
    .expect("forbidden tool");
    assert_eq!(mut_resp["error"]["code"], JSONRPC_INVALID_PARAMS);
    assert!(!mut_resp.to_string().contains(CANARY), "forbidden tool leaked canary: {mut_resp}");
    assert_eq!(mut_resp["error"]["data"]["receipt"]["inputs"], Value::Null);

    // 6. invalid arguments type
    let bad_args_resp = handle_rpc_request(
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": CANARY,
                "arguments": CANARY
            }
        }),
        &cfg,
    )
    .await
    .expect("invalid arguments type");
    assert_eq!(bad_args_resp["error"]["code"], JSONRPC_INVALID_PARAMS);
    assert!(
        !bad_args_resp.to_string().contains(CANARY),
        "invalid args type leaked canary: {bad_args_resp}"
    );

    // 7. tool error (err.format_with_hint() canary in manifest_path & manifest_yaml)
    let tool_err_resp = handle_rpc_request(
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "keeper-manifest.validate_manifest",
                "arguments": { "manifest_path": format!("../{CANARY}.yaml") }
            }
        }),
        &cfg,
    )
    .await
    .expect("tool error");
    assert_eq!(tool_err_resp["result"]["isError"], true);
    assert!(
        !tool_err_resp.to_string().contains(CANARY),
        "tool error leaked canary: {tool_err_resp}"
    );

    let bad_yaml_resp = handle_rpc_request(
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "keeper-manifest.validate_manifest",
                "arguments": { "manifest_yaml": format!("schema: {CANARY}\nrecords: []\n") }
            }
        }),
        &cfg,
    )
    .await
    .expect("bad yaml error");
    assert_eq!(bad_yaml_resp["result"]["structuredContent"]["valid"], false);
    assert!(
        !bad_yaml_resp["result"]["structuredContent"]["error"]
            .as_str()
            .unwrap_or("")
            .contains(CANARY),
        "validate_manifest error leaked canary: {bad_yaml_resp}"
    );
}

#[tokio::test]
async fn b7_invalid_utf8_frames_are_rejected_without_lossy_replacement() {
    let cfg = McpServerConfig::new();

    // Newline-terminated invalid UTF-8 frame.
    let bad_nl: &[u8] = b"\xff\xfe{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
    let mut out_nl = Vec::new();
    run_stdio_streams(bad_nl, &mut out_nl, cfg.clone())
        .await
        .expect("stdio loop nl");
    let frame_nl: Value = serde_json::from_slice(out_nl.trim_ascii()).expect("valid error JSON");
    assert_eq!(frame_nl["error"]["code"], JSONRPC_PARSE_ERROR);
    assert!(
        frame_nl["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("UTF-8")
    );
    assert!(!frame_nl.to_string().contains('\u{FFFD}'));

    // EOF-terminated invalid UTF-8 frame (no trailing newline).
    let bad_eof: &[u8] = b"{\"bad\":\x80\x81}";
    let mut out_eof = Vec::new();
    run_stdio_streams(bad_eof, &mut out_eof, cfg)
        .await
        .expect("stdio loop eof");
    let frame_eof: Value = serde_json::from_slice(out_eof.trim_ascii()).expect("valid error JSON");
    assert_eq!(frame_eof["error"]["code"], JSONRPC_PARSE_ERROR);
    assert!(!frame_eof.to_string().contains('\u{FFFD}'));
}

#[test]
fn b7_from_env_and_args_eagerly_refuses_live_providers() {
    for args in [
        vec!["--provider", "kpr"],
        vec!["--provider=kpr"],
        vec!["--provider", "commander"],
        vec!["--provider=Commander"],
        vec!["--provider", " KPR "],
    ] {
        let err = McpServerConfig::from_env_and_args(args.clone())
            .expect_err(&format!("expected eager refusal for {args:?}"));
        let msg = err.to_string();
        assert!(msg.contains("offline/mock-only"), "unexpected error for {args:?}: {msg}");
        assert!(!msg.contains("KPR") && !msg.contains("Commander"));
    }

    let ok_cfg = McpServerConfig::from_env_and_args(["--provider", "mock"])
        .expect("mock provider must succeed");
    assert_eq!(ok_cfg.provider, "mock");
}
