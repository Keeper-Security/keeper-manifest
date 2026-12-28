//! Security sweep regression tests for `km-mcp`.
#![allow(clippy::disallowed_methods)]

use km_mcp::{handle_rpc_request, McpServerConfig};
use serde_json::{json, Value};

#[tokio::test]
async fn mcp_rejects_oversized_batch_and_traversal_without_workspace_root() {
    let cfg = McpServerConfig::new(); // workspace_root = None

    // 1. JSON-RPC batch > 64 items fails closed with -32600.
    let batch: Vec<Value> = (0..65)
        .map(|i| json!({ "jsonrpc": "2.0", "id": i, "method": "ping" }))
        .collect();
    let resp = handle_rpc_request(Value::Array(batch), &cfg)
        .await
        .expect("batch error response");
    assert_eq!(resp["error"]["code"], json!(-32600));

    // 2. Path traversal ('..') rejected even when workspace_root is None.
    let trav_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "keeper-manifest.validate_manifest",
            "arguments": { "manifest_path": "../../etc/passwd" }
        }
    });
    let trav_resp = handle_rpc_request(trav_req, &cfg)
        .await
        .expect("traversal response");
    assert_eq!(trav_resp["result"]["isError"], json!(true));
    let txt = trav_resp["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        txt.contains("tool execution failed") && !txt.contains("/etc/passwd"),
        "expected generic non-echoing refusal, got: {txt}"
    );

    // 3. Oversized inline YAML (> 2 MiB) rejected at RPC boundary (-32600) AND direct call_tool.
    let huge_yaml = format!("schema: keeper-vault.v1\nnotes: {}\n", "A".repeat(2 * 1024 * 1024 + 16));
    let huge_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "keeper-manifest.validate_manifest",
            "arguments": { "manifest_yaml": huge_yaml.clone() }
        }
    });
    let huge_resp = handle_rpc_request(huge_req, &cfg)
        .await
        .expect("huge yaml response");
    assert_eq!(huge_resp["error"]["code"], json!(-32600));
    let (huge_direct, huge_direct_err) = km_mcp::call_tool(
        "keeper-manifest.validate_manifest",
        &json!({ "manifest_yaml": huge_yaml }),
        &cfg,
    )
    .await;
    assert!(huge_direct_err);
    assert_eq!(huge_direct["ok"], json!(false));

    // 4. Symlink rejected even when workspace_root is None.
    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real.yaml");
        let link = tmp.path().join("link.yaml");
        std::fs::write(&target, "schema: keeper-vault.v1\nrecords: []\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let sym_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "keeper-manifest.validate_manifest",
                "arguments": { "manifest_path": link.to_string_lossy() }
            }
        });
        let sym_resp = handle_rpc_request(sym_req, &cfg)
            .await
            .expect("symlink response");
        assert_eq!(sym_resp["result"]["isError"], json!(true));

        // 5. Regular file path also rejected when workspace_root is None (default-closed).
        let file_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "keeper-manifest.validate_manifest",
                "arguments": { "manifest_path": target.to_string_lossy() }
            }
        });
        let file_resp = handle_rpc_request(file_req, &cfg)
            .await
            .expect("file response without workspace_root");
        assert_eq!(file_resp["result"]["isError"], json!(true));
        let ftxt = file_resp["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            ftxt.contains("tool execution failed") && !ftxt.contains("real.yaml"),
            "expected generic non-echoing refusal without path leak, got: {ftxt}"
        );
    }

    // 6. Oversized inline SARIF and base64 inputs rejected at RPC boundary AND direct call_tool.
    let huge_sarif = format!("{{\"runs\":[],\"pad\":\"{}\"}}", "A".repeat(2 * 1024 * 1024 + 16));
    let sarif_req = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "keeper-manifest.propose_keeper_ss_migration",
            "arguments": { "sarif_json": huge_sarif.clone() }
        }
    });
    let sarif_resp = handle_rpc_request(sarif_req, &cfg).await.expect("sarif resp");
    assert_eq!(sarif_resp["error"]["code"], json!(-32600));
    let (sarif_direct, sarif_direct_err) = km_mcp::call_tool(
        "keeper-manifest.propose_keeper_ss_migration",
        &json!({ "sarif_json": huge_sarif }),
        &cfg,
    )
    .await;
    assert!(sarif_direct_err);
    assert_eq!(sarif_direct["ok"], json!(false));

    // 7. dispatch_jsonrpc_line rejects deeply nested and oversized lines.
    let deep_line = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{}1{}}}",
        "[".repeat(km_schema::DEFAULT_MAX_PARSE_DEPTH + 8),
        "]".repeat(km_schema::DEFAULT_MAX_PARSE_DEPTH + 8)
    );
    let deep_resp_s = km_mcp::dispatch_jsonrpc_line(&deep_line, &cfg)
        .await
        .expect("deep line error");
    let deep_resp: Value = serde_json::from_str(&deep_resp_s).unwrap();
    assert_eq!(deep_resp["error"]["code"], json!(-32600));

    let mut small_cfg = McpServerConfig::new();
    small_cfg.max_request_bytes = 64;
    let over_line = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}",
        "x".repeat(128)
    );
    let over_resp_s = km_mcp::dispatch_jsonrpc_line(&over_line, &small_cfg)
        .await
        .expect("oversize line error");
    let over_resp: Value = serde_json::from_str(&over_resp_s).unwrap();
    assert_eq!(over_resp["error"]["code"], json!(-32600));
}
