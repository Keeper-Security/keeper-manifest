//! Security sweep regression tests for `km-mcp`.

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
    assert!(txt.contains("traversal") || txt.contains("forbidden"), "unexpected text: {txt}");

    // 3. Oversized inline YAML (> 2 MiB) rejected.
    let huge_yaml = format!("schema: keeper-vault.v1\nnotes: {}\n", "A".repeat(2 * 1024 * 1024 + 16));
    let huge_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "keeper-manifest.validate_manifest",
            "arguments": { "manifest_yaml": huge_yaml }
        }
    });
    let huge_resp = handle_rpc_request(huge_req, &cfg)
        .await
        .expect("huge yaml response");
    assert_eq!(huge_resp["result"]["isError"], json!(true));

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
    }
}
