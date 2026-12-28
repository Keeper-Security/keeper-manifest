//! Subprocess E2E verification of `keeper-manifest-mcp` NDJSON JSON-RPC 2.0 stdio framing
//! and all 17 canonical read/propose MCP tools.
//!
//! Verifies:
//! 1. Full MCP stdio lifecycle (`initialize`, silent `notifications/initialized`, `ping`, `tools/list`).
//! 2. Exact 17-tool registration order, `object` input schemas, and read-only safety annotations.
//! 3. Live subprocess `tools/call` across all 17 tools with deterministic SCITT-style SHA-256
//!    receipts, strict secret redaction, and byte-for-byte workspace immutability.
//! 4. Deterministic refusals with receipts for forbidden mutating tool names and workspace
//!    boundary / path-traversal escapes.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};

use km_core::REDACTED_SENTINEL;
use km_core::governance::canonical_sha256;
use km_mcp::{
    CANONICAL_TOOL_NAMES, JSONRPC_INVALID_PARAMS, MCP_PROTOCOL_VERSION, MCP_SERVER_NAME,
};
use serde_json::{Value, json};
use tempfile::TempDir;

const MCP_BIN: &str = env!("CARGO_BIN_EXE_keeper-manifest-mcp");
const SECRET_PW: &str = "super_secret_pw_9876543210!";
const FIXED_MCP_TS: &str = "2026-11-16T12:00:00Z";

struct McpStdioClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr: Option<ChildStderr>,
    closed: bool,
}

impl McpStdioClient {
    fn spawn(manifest_path: &Path, workspace_root: &Path) -> Self {
        let mut cmd = Command::new(MCP_BIN);
        cmd.arg("--manifest")
            .arg(manifest_path)
            .arg("--workspace-root")
            .arg(workspace_root)
            .arg("--provider")
            .arg("mock")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        for key in [
            "KEEPER_MANIFEST_PATH",
            "KEEPER_MANIFEST_FILE",
            "KEEPER_MANIFEST_WORKSPACE_ROOT",
            "KEEPER_MANIFEST_PROVIDER",
            "KEEPER_CONFIG",
            "KEEPER_COMMANDER_CONFIG",
            "KEEPER_DECLARATIVE_FOLDER",
            "KEEPER_MANIFEST_MCP_SECRET",
            "KEEPER_MANIFEST_UNLOCK",
            "KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY",
            "KM_MOCK_FAIL_AFTER",
        ] {
            cmd.env_remove(key);
        }
        cmd.env("KEEPER_MANIFEST_MCP_TIMESTAMP", FIXED_MCP_TS);

        let mut child = cmd
            .spawn()
            .expect("failed to spawn keeper-manifest-mcp binary");
        let stdin = child.stdin.take().expect("piped child stdin");
        let stdout = child.stdout.take().expect("piped child stdout");
        let stderr = child.stderr.take().expect("piped child stderr");

        Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            stderr: Some(stderr),
            closed: false,
        }
    }

    fn send_json(&mut self, msg: &Value) {
        let encoded = serde_json::to_string(msg).expect("serialize JSON-RPC 2.0 message");
        assert!(
            !encoded.contains('\n'),
            "NDJSON outbound message must not contain embedded newlines"
        );
        let stdin = self.stdin.as_mut().expect("child stdin must still be open");
        stdin
            .write_all(encoded.as_bytes())
            .expect("write JSON-RPC frame to child stdin");
        stdin
            .write_all(b"\n")
            .expect("write NDJSON newline to child stdin");
        stdin.flush().expect("flush child stdin");
    }

    fn read_response_line(&mut self) -> (String, Value) {
        let mut raw_line = String::new();
        let n = self
            .stdout
            .read_line(&mut raw_line)
            .expect("read NDJSON response line from child stdout");
        assert!(
            n > 0,
            "unexpected EOF from keeper-manifest-mcp stdout while awaiting response"
        );
        assert!(
            raw_line.ends_with('\n'),
            "NDJSON stdout frame must end with newline: {raw_line:?}"
        );
        let trimmed = raw_line
            .trim_end_matches('\n')
            .trim_end_matches('\r')
            .to_string();
        let parsed: Value = serde_json::from_str(&trimmed).unwrap_or_else(|e| {
            panic!("invalid JSON on keeper-manifest-mcp stdout ({e}): {trimmed}")
        });
        (trimmed, parsed)
    }

    fn request(&mut self, msg: &Value) -> (String, Value) {
        self.send_json(msg);
        self.read_response_line()
    }

    fn call_tool(&mut self, id: i64, name: &str, arguments: Value) -> (String, Value) {
        self.request(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
    }

    fn close_and_wait(&mut self) -> (ExitStatus, String) {
        self.closed = true;
        drop(self.stdin.take());

        let mut trailing_stdout = String::new();
        let extra = self
            .stdout
            .read_line(&mut trailing_stdout)
            .expect("verify stdout EOF after closing stdin");
        assert_eq!(
            extra, 0,
            "expected clean EOF on stdout after closing stdin, got: {trailing_stdout:?}"
        );

        let mut stderr_output = String::new();
        if let Some(mut err_pipe) = self.stderr.take() {
            err_pipe
                .read_to_string(&mut stderr_output)
                .expect("read child stderr");
        }

        let status = self
            .child
            .wait()
            .expect("wait for keeper-manifest-mcp process exit");
        (status, stderr_output)
    }
}

impl Drop for McpStdioClient {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if !self.closed {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn assert_valid_receipt(receipt: &Value, expected_tool: &str) -> String {
    assert!(
        receipt.is_object(),
        "expected receipt object for {expected_tool}, got: {receipt}"
    );
    assert_eq!(
        receipt["tool"].as_str(),
        Some(expected_tool),
        "receipt.tool mismatch for {expected_tool}"
    );
    assert_eq!(
        receipt["timestamp"].as_str(),
        Some(FIXED_MCP_TS),
        "receipt.timestamp must match deterministic KEEPER_MANIFEST_MCP_TIMESTAMP"
    );
    assert_eq!(receipt["signed_by_server"], Value::Bool(false));

    let sha = receipt["sha256"]
        .as_str()
        .expect("receipt.sha256 must be a string");
    assert!(
        is_lower_hex_64(sha),
        "receipt.sha256 must be 64 lowercase hex chars, got: {sha}"
    );

    let plan_sha = receipt["plan_sha256"]
        .as_str()
        .expect("receipt.plan_sha256 must be a string");
    let result_sha = receipt["result_sha256"]
        .as_str()
        .expect("receipt.result_sha256 must be a string");
    assert!(
        is_lower_hex_64(plan_sha),
        "receipt.plan_sha256 must be 64 lowercase hex chars, got: {plan_sha}"
    );
    assert_eq!(plan_sha, result_sha);

    let computed_result_sha = canonical_sha256(&receipt["result_summary"]);
    assert_eq!(
        result_sha, computed_result_sha,
        "receipt.result_sha256 must equal canonical SHA-256 of result_summary"
    );

    let core = json!({
        "inputs": &receipt["inputs"],
        "plan_sha256": plan_sha,
        "timestamp": &receipt["timestamp"],
        "tool": expected_tool,
    });
    let computed_core_sha = canonical_sha256(&core);
    assert_eq!(
        sha, computed_core_sha,
        "receipt.sha256 must equal canonical SHA-256 of SCITT core envelope"
    );

    sha.to_string()
}

fn assert_ok_tool_response(
    raw_line: &str,
    resp: &Value,
    expected_id: i64,
    expected_tool: &str,
) -> Value {
    assert!(
        !raw_line.contains(SECRET_PW),
        "raw NDJSON line leaked secret for {expected_tool}: {raw_line}"
    );
    assert_eq!(resp["jsonrpc"], "2.0");
    assert_eq!(resp["id"], expected_id);
    assert!(
        resp.get("error").is_none_or(Value::is_null),
        "expected error=None for {expected_tool}, got: {}",
        resp["error"]
    );

    let result = resp
        .get("result")
        .filter(|v| v.is_object())
        .unwrap_or_else(|| panic!("expected result object for {expected_tool}, got: {resp}"));
    assert_eq!(
        result["isError"],
        Value::Bool(false),
        "expected isError=false for {expected_tool}, got: {result}"
    );

    let structured = result
        .get("structuredContent")
        .filter(|v| v.is_object())
        .unwrap_or_else(|| panic!("missing structuredContent object for {expected_tool}"));

    let content_arr = result["content"]
        .as_array()
        .unwrap_or_else(|| panic!("missing content array for {expected_tool}"));
    assert_eq!(content_arr.len(), 1);
    assert_eq!(content_arr[0]["type"], "text");
    let content_text = content_arr[0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing content[0].text string for {expected_tool}"));
    assert!(
        !content_text.contains(SECRET_PW),
        "content[0].text leaked secret for {expected_tool}"
    );
    let parsed_text: Value = serde_json::from_str(content_text).unwrap_or_else(|e| {
        panic!("content[0].text is not valid JSON for {expected_tool} ({e}): {content_text}")
    });
    assert!(parsed_text.is_object());

    assert_eq!(structured["mutation"], Value::Bool(false));
    assert_eq!(structured["applied"], Value::Bool(false));
    assert_eq!(structured["redacted"], Value::Bool(true));

    let sha_structured = assert_valid_receipt(&structured["receipt"], expected_tool);
    let sha_parsed_text = assert_valid_receipt(&parsed_text["receipt"], expected_tool);
    let sha_top = assert_valid_receipt(&result["receipt"], expected_tool);
    assert_eq!(sha_structured, sha_parsed_text);
    assert_eq!(sha_structured, sha_top);

    structured.clone()
}


fn snapshot_workspace_files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, current: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(current)
            .expect("read workspace directory")
            .map(|e| e.expect("read dir entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let p = entry.path();
            let meta = fs::symlink_metadata(&p).expect("stat workspace entry");
            if meta.is_dir() {
                walk(root, &p, out);
            } else {
                let rel = p
                    .strip_prefix(root)
                    .expect("workspace entry relative path")
                    .to_path_buf();
                let bytes = fs::read(&p).expect("read workspace file bytes");
                out.insert(rel, bytes);
            }
        }
    }

    let mut snapshot = BTreeMap::new();
    walk(dir, dir, &mut snapshot);
    snapshot
}

struct WorkspaceFixtures {
    vault_path: PathBuf,
}

fn seed_workspace_fixtures(tmp: &TempDir) -> WorkspaceFixtures {
    let root = tmp.path();

    let vault_yaml = format!(
        r#"schema: keeper-vault.v1
lock:
  mode: warn
  unlock: gitops
  reason: "audit trail"
shared_folders:
  - uid_ref: sf.ops
    title: Operations Shared Vault
    permissions:
      manage_records: true
      manage_users: false
    members:
      - email: svc-bot@acme.example
        role: read_write
      - email: alice@acme.example
        role: read
    grants:
      users:
        - svc-bot@acme.example
        - alice@acme.example
      roles:
        - platform-sre
records:
  - uid_ref: vault.svc.bot
    type: login
    title: Acme Service Bot Login
    folder_ref: keeper-vault-sharing:folders:sf.ops
    notes: "Automated service account login managed via GitOps"
    fields:
      - type: login
        value:
          - svc-bot@acme.example
      - type: password
        value:
          - "{SECRET_PW}"
      - type: url
        value:
          - https://portal.acme.example/login
    custom:
      - key: rotation_schedule_days
        value: 30
      - key: owner_team
        value: platform-sre
  - uid_ref: vault.db.analytics
    type: databaseCredentials
    title: Analytics Warehouse Primary DB
    folder_ref: keeper-vault-sharing:folders:sf.ops
    fields:
      - type: host
        value:
          - hostName: db-analytics.internal.acme.example
            port: 5432
      - type: login
        value:
          - svc_analytics_ro
      - type: password
        generate: true
    custom:
      - type: text
        label: database_engine
        value:
          - postgresql-16
      - key: rotation_schedule_days
        value: 14
      - key: rotation_enabled
        value: true
"#
    );
    let vault_path = root.join("vault.yaml");
    fs::write(&vault_path, vault_yaml.as_bytes()).expect("write vault.yaml fixture");

    let vault_prior_yaml = vault_yaml.replace(
        "notes: \"Automated service account login managed via GitOps\"",
        "notes: \"Initial service account login\"",
    );
    fs::write(root.join("vault-prior.yaml"), vault_prior_yaml.as_bytes())
        .expect("write vault-prior.yaml fixture");

    let cyberark_json = json!({
        "value": [
            {
                "id": "ca-101",
                "name": "Prod Bastion SSH",
                "userName": "svc-bastion",
                "address": "bastion.acme.example",
                "safeName": "ProdInfraSafe",
                "platformId": "UnixSSH",
                "secret": SECRET_PW
            },
            {
                "id": "ca-102",
                "name": "Prod Billing Postgres",
                "userName": "svc-billing-db",
                "address": "billing-db.acme.example",
                "safeName": "ProdDatabaseSafe",
                "platformId": "PostgreSQL"
            }
        ]
    });
    fs::write(
        root.join("cyberark.json"),
        serde_json::to_vec_pretty(&cyberark_json).expect("serialize cyberark.json"),
    )
    .expect("write cyberark.json fixture");

    fs::write(
        root.join("app_config.py"),
        b"# synthetic source file scanned by Keeper Secrets Scanner\nACME_PROD_API_KEY = \"placeholder\"\n",
    )
    .expect("write dummy app_config.py");

    let ss_sarif = json!({
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "keeper-secrets-scanner",
                        "version": "1.0.0"
                    }
                },
                "results": [
                    {
                        "ruleId": "KM001",
                        "level": "error",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "app_config.py"
                                    }
                                }
                            }
                        ],
                        "properties": {
                            "key_name": "ACME_PROD_API_KEY",
                            "secret_type": "generic_api_key",
                            "liveness_verified": true
                        }
                    }
                ]
            }
        ]
    });
    fs::write(
        root.join("ss-findings.json"),
        serde_json::to_vec_pretty(&ss_sarif).expect("serialize ss-findings.json"),
    )
    .expect("write ss-findings.json fixture");

    let nhi_yaml = r#"schema: nhi-agent.v1
resources:
  - uid_ref: nhi.svc.bot
    name: Acme Service Bot NHI
    type: service_account
    owner_email: secops@acme.example
    risk_level: medium
    max_rotation_age_days: 30
    scope:
      - keeper-vault:records:vault.svc.bot
"#;
    fs::write(root.join("nhi.yaml"), nhi_yaml.as_bytes()).expect("write nhi.yaml fixture");

    WorkspaceFixtures { vault_path }
}

#[test]
fn mcp_stdio_handshake_tools_list_and_all_17_tools_e2e() {
    let tmp = TempDir::new().expect("create temporary workspace");
    let fixtures = seed_workspace_fixtures(&tmp);

    let vault_bytes_before =
        fs::read(&fixtures.vault_path).expect("read vault.yaml bytes before MCP run");
    assert!(
        std::str::from_utf8(&vault_bytes_before)
            .expect("utf-8 vault.yaml")
            .contains(SECRET_PW),
        "fixture vault.yaml must embed the synthetic plaintext secret on disk"
    );
    let workspace_before = snapshot_workspace_files(tmp.path());

    let mut client = McpStdioClient::spawn(&fixtures.vault_path, tmp.path());

    // 1) initialize handshake
    let (init_raw, init_resp) = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "e2e-test",
                "version": "1.0"
            }
        }
    }));
    assert!(!init_raw.contains(SECRET_PW));
    assert_eq!(init_resp["jsonrpc"], "2.0");
    assert_eq!(init_resp["id"], 1);
    assert!(init_resp.get("error").is_none());
    assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], MCP_SERVER_NAME);
    assert!(init_resp["result"]["capabilities"]["tools"].is_object());
    assert_eq!(
        init_resp["result"]["capabilities"]["tools"]["listChanged"],
        Value::Bool(false)
    );
    let _ = assert_valid_receipt(&init_resp["result"]["_meta"]["receipt"], "mcp.initialize");

    // 2) notifications/initialized (no id) + immediate ping (id: 2) -> zero notification frame
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }));
    let (ping_raw, ping_resp) = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping"
    }));
    assert!(!ping_raw.contains(SECRET_PW));
    assert_eq!(ping_resp["jsonrpc"], "2.0");
    assert_eq!(
        ping_resp["id"], 2,
        "notifications/initialized must emit zero stdout lines; next line must be ping id=2"
    );
    assert_eq!(ping_resp["result"], json!({}));

    // 3) tools/list -> exact 17 canonical tools in order + safety annotations + object schemas
    let (list_raw, list_resp) = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list",
        "params": {}
    }));
    assert!(!list_raw.contains(SECRET_PW));
    assert_eq!(list_resp["id"], 3);
    assert!(list_resp.get("error").is_none());
    let tools_arr = list_resp["result"]["tools"]
        .as_array()
        .expect("result.tools array");
    assert_eq!(tools_arr.len(), 17, "expected exactly 17 MCP tools");
    assert_eq!(tools_arr.len(), CANONICAL_TOOL_NAMES.len());

    let listed_names: Vec<&str> = tools_arr
        .iter()
        .map(|t| t["name"].as_str().expect("tool name string"))
        .collect();
    assert_eq!(
        listed_names.as_slice(),
        CANONICAL_TOOL_NAMES.as_slice(),
        "tools/list must match km_mcp::CANONICAL_TOOL_NAMES in exact order"
    );

    for tool_def in tools_arr {
        let tname = tool_def["name"].as_str().unwrap_or("<unnamed>");
        assert_eq!(
            tool_def["inputSchema"]["type"], "object",
            "tool {tname} must declare inputSchema.type == 'object'"
        );
        assert_eq!(
            tool_def["annotations"]["readOnlyHint"],
            Value::Bool(true),
            "tool {tname} must set readOnlyHint == true"
        );
        assert_eq!(
            tool_def["annotations"]["destructiveHint"],
            Value::Bool(false),
            "tool {tname} must set destructiveHint == false"
        );
    }
    let _ = assert_valid_receipt(&list_resp["result"]["_meta"]["receipt"], "mcp.tools_list");

    // 4) Invoke ALL 17 canonical tools via tools/call over live stdio
    let mut invoked_tools: Vec<&'static str> = Vec::with_capacity(17);
    let mut next_id: i64 = 10;

    let mut invoke_ok = |client: &mut McpStdioClient,
                         tool_name: &'static str,
                         args: Value|
     -> Value {
        let req_id = next_id;
        next_id += 1;
        invoked_tools.push(tool_name);
        let (raw, resp) = client.call_tool(req_id, tool_name, args);
        assert_ok_tool_response(&raw, &resp, req_id, tool_name)
    };

    // Tool 1: keeper-manifest.list_records (+ deterministic receipt replay check)
    let t1 = invoke_ok(&mut client, "keeper-manifest.list_records", json!({}));
    assert_eq!(t1["family"], "keeper-vault.v1");
    assert_eq!(t1["count"], 3);
    let (t1_rep_raw, t1_rep_resp) =
        client.call_tool(900, "keeper-manifest.list_records", json!({}));
    let t1_rep =
        assert_ok_tool_response(&t1_rep_raw, &t1_rep_resp, 900, "keeper-manifest.list_records");
    assert_eq!(
        t1["receipt"]["sha256"], t1_rep["receipt"]["sha256"],
        "identical read-only tool call must emit identical deterministic 64-hex SHA-256 receipt"
    );

    // Tool 2: keeper-manifest.inspect_record
    let t2 = invoke_ok(
        &mut client,
        "keeper-manifest.inspect_record",
        json!({ "uid_ref": "vault.svc.bot" }),
    );
    assert_eq!(t2["found"], Value::Bool(true));
    assert_eq!(t2["uid_ref"], "vault.svc.bot");
    let fields = t2["record"]["fields"].as_array().expect("record.fields");
    let pw_field = fields
        .iter()
        .find(|f| f["type"] == "password")
        .expect("password field present");
    assert_eq!(pw_field["value"], json!([REDACTED_SENTINEL]));
    let login_field = fields
        .iter()
        .find(|f| f["type"] == "login")
        .expect("login field present");
    assert_eq!(login_field["value"], json!(["svc-bot@acme.example"]));

    // Tool 3: keeper-manifest.list_principals
    let t3 = invoke_ok(&mut client, "keeper-manifest.list_principals", json!({}));
    assert_eq!(t3["total_principals"], 3);
    let principal_uids: Vec<&str> = t3["principals"]
        .as_array()
        .expect("principals array")
        .iter()
        .filter_map(|p| p["uid"].as_str())
        .collect();
    assert!(principal_uids.contains(&"svc-bot@acme.example"));

    // Tool 4: keeper-manifest.blast_radius
    let t4 = invoke_ok(
        &mut client,
        "keeper-manifest.blast_radius",
        json!({ "target": "sf.ops" }),
    );
    assert_eq!(t4["found"], Value::Bool(true));
    let ds_principals: Vec<&str> = t4["downstream_principals"]
        .as_array()
        .expect("downstream_principals")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(ds_principals.contains(&"svc-bot@acme.example"));
    let ds_records: Vec<&str> = t4["downstream_records"]
        .as_array()
        .expect("downstream_records")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(ds_records.contains(&"vault.svc.bot"));
    assert!(ds_records.contains(&"vault.db.analytics"));

    // Tool 5: keeper-manifest.refusal_explain
    let t5 = invoke_ok(
        &mut client,
        "keeper-manifest.refusal_explain",
        json!({ "family": "jit-access.v1" }),
    );
    assert!(t5["matched_count"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(t5["families"][0]["family_id"], "jit-access.v1");
    assert_eq!(t5["manifest_policy"]["family"], "keeper-vault.v1");

    // Tool 6: keeper-manifest.propose_rotation
    let t6 = invoke_ok(
        &mut client,
        "keeper-manifest.propose_rotation",
        json!({ "target_uid_ref": "vault.svc.bot", "schedule": "30d" }),
    );
    assert_eq!(t6["plan_object"]["found_in_manifest"], Value::Bool(true));
    assert_eq!(t6["plan_object"]["schedule"], "30d");

    // Tool 7: keeper-manifest.propose_revoke
    let t7 = invoke_ok(
        &mut client,
        "keeper-manifest.propose_revoke",
        json!({ "principal_id": "svc-bot@acme.example" }),
    );
    assert_eq!(t7["plan_object"]["principal_uid"], "svc-bot@acme.example");
    assert!(
        !t7["plan_object"]["changes"]
            .as_array()
            .expect("revoke changes")
            .is_empty()
    );

    // Tool 8: keeper-manifest.propose_offboard
    let t8 = invoke_ok(
        &mut client,
        "keeper-manifest.propose_offboard",
        json!({
            "email_or_principal": "svc-bot@acme.example",
            "transfer_to": "alice@acme.example"
        }),
    );
    assert_eq!(t8["plan_object"]["transfer_to"], "alice@acme.example");
    assert!(
        t8["cascading_plan"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty())
    );

    // Tool 9: keeper-manifest.policy_check
    let t9 = invoke_ok(&mut client, "keeper-manifest.policy_check", json!({}));
    assert_eq!(t9["pack"], "baseline-2026");
    assert_eq!(t9["family"], "keeper-vault.v1");
    assert_eq!(t9["status"], "refused");
    assert!(
        t9["refusals"]
            .as_array()
            .expect("policy refusals")
            .iter()
            .any(|r| r["code"] == "REFUSE.PLAINTEXT_CREDENTIALS")
    );

    // Tool 10: keeper-manifest.validate_manifest
    let t10 = invoke_ok(
        &mut client,
        "keeper-manifest.validate_manifest",
        json!({ "emit_canonical": true }),
    );
    assert_eq!(t10["ok"], Value::Bool(true));
    assert_eq!(t10["valid"], Value::Bool(true));
    assert_eq!(t10["exit_code"], 0);
    assert_eq!(t10["uid_ref_count"], 3);
    assert_eq!(t10["plaintext_credential_warnings"], 1);
    let canon_yaml = t10["canonical_yaml"].as_str().expect("canonical_yaml");
    assert!(canon_yaml.contains(REDACTED_SENTINEL));
    assert!(!canon_yaml.contains(SECRET_PW));

    // Tool 11: keeper-manifest.plan_manifest
    let t11 = invoke_ok(
        &mut client,
        "keeper-manifest.plan_manifest",
        json!({ "explain": true, "state_from": "vault-prior.yaml" }),
    );
    assert_eq!(t11["ok"], Value::Bool(true));
    assert_eq!(t11["family"], "keeper-vault.v1");
    let lock_warnings = t11["lock_warnings"]
        .as_array()
        .expect("lock_warnings array");
    assert!(
        lock_warnings
            .iter()
            .filter_map(Value::as_str)
            .any(|w| w.contains("audit trail")),
        "expected lock warning mentioning 'audit trail', got: {lock_warnings:?}"
    );

    // Tool 12: keeper-manifest.apply_manifest_dry
    let t12 = invoke_ok(
        &mut client,
        "keeper-manifest.apply_manifest_dry",
        json!({ "allow_plaintext_credentials": true, "explain": true }),
    );
    assert_eq!(t12["ok"], Value::Bool(true));
    assert_eq!(t12["dry_run"], Value::Bool(true));
    assert_eq!(t12["applied"], Value::Bool(false));
    assert_eq!(t12["mutation"], Value::Bool(false));
    assert_eq!(t12["summary"]["create"], 3);
    assert_eq!(
        t12["proposed_outcomes"]
            .as_array()
            .expect("proposed_outcomes")
            .len(),
        3
    );

    // Tool 13: keeper-manifest.list_families
    let t13 = invoke_ok(&mut client, "keeper-manifest.list_families", json!({}));
    assert_eq!(t13["count"], 58);
    assert_eq!(t13["total_registered"], 58);
    assert!(
        t13["families"]
            .as_array()
            .expect("families array")
            .iter()
            .any(|f| f == "keeper-automator.v1")
    );

    // Tool 14: keeper-manifest.describe_family
    let t14 = invoke_ok(
        &mut client,
        "keeper-manifest.describe_family",
        json!({ "family": "keeper-automator.v1" }),
    );
    assert_eq!(t14["family_id"], "keeper-automator.v1");
    assert!(
        t14["schema_sha256"]
            .as_str()
            .is_some_and(is_lower_hex_64)
    );
    assert!(t14["schema"].is_object());

    // Tool 15: keeper-manifest.propose_keeper_ss_migration
    let t15 = invoke_ok(
        &mut client,
        "keeper-manifest.propose_keeper_ss_migration",
        json!({ "sarif_path": "ss-findings.json" }),
    );
    assert_eq!(t15["source"], "keeper_ss");
    assert_eq!(t15["total_findings"], 1);
    assert_eq!(t15["unique_keys"], 1);
    assert!(
        t15["vault_yaml"]
            .as_str()
            .is_some_and(|y| y.contains("generate: true"))
    );

    // Tool 16: keeper-manifest.propose_cyberark_import
    let t16 = invoke_ok(
        &mut client,
        "keeper-manifest.propose_cyberark_import",
        json!({ "export_path": "cyberark.json" }),
    );
    assert_eq!(t16["source"], "cyberark");
    assert_eq!(t16["record_count"], 2);
    let cyber_yaml = t16["manifest_yaml"].as_str().expect("manifest_yaml");
    assert!(cyber_yaml.contains(REDACTED_SENTINEL));
    assert!(!cyber_yaml.contains(SECRET_PW));

    // Tool 17: keeper-manifest.nhi_audit
    let t17 = invoke_ok(
        &mut client,
        "keeper-manifest.nhi_audit",
        json!({ "manifest_paths": ["vault.yaml", "nhi.yaml"] }),
    );
    assert_eq!(t17["command"], "nhi-audit");
    assert_eq!(t17["offline"], Value::Bool(true));
    assert_eq!(t17["manifests_evaluated"], 2);
    assert_eq!(t17["summary"]["total_nhis"], 1);

    assert_eq!(
        invoked_tools.as_slice(),
        CANONICAL_TOOL_NAMES.as_slice(),
        "E2E test must invoke all 17 canonical tools in exact order"
    );

    // 5) Clean stdin shutdown -> exit status 0 + byte-for-byte workspace immutability
    let (status, stderr_out) = client.close_and_wait();
    assert!(
        status.success(),
        "keeper-manifest-mcp exited non-zero ({status}); stderr: {stderr_out}"
    );
    assert!(
        !stderr_out.contains(SECRET_PW),
        "stderr must never leak plaintext secret"
    );

    let vault_bytes_after =
        fs::read(&fixtures.vault_path).expect("read vault.yaml bytes after MCP run");
    assert_eq!(
        vault_bytes_before, vault_bytes_after,
        "vault.yaml must remain byte-for-byte identical after apply_manifest_dry and all 17 calls"
    );
    let workspace_after = snapshot_workspace_files(tmp.path());
    assert_eq!(
        workspace_before, workspace_after,
        "no checkpoint, lock, or sidecar files may be created or mutated in workspace"
    );
}


#[test]
fn mcp_stdio_forbids_mutating_tools_and_enforces_workspace_boundary() {
    let tmp = TempDir::new().expect("create temporary workspace");
    let fixtures = seed_workspace_fixtures(&tmp);

    let vault_bytes_before =
        fs::read(&fixtures.vault_path).expect("read vault.yaml bytes before refusal test");
    let workspace_before = snapshot_workspace_files(tmp.path());

    let mut client = McpStdioClient::spawn(&fixtures.vault_path, tmp.path());

    let (_, init_resp) = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "refusal-e2e", "version": "1.0" }
        }
    }));
    assert_eq!(init_resp["result"]["serverInfo"]["name"], MCP_SERVER_NAME);

    // 1) Forbidden mutating tool names -> JSON-RPC -32602 refusal + deterministic 64-hex receipt
    let forbidden_names = [
        "keeper-manifest.apply_live",
        "keeper-manifest.delete_record",
        "keeper-manifest.write",
    ];
    let mut first_apply_live_sha: Option<String> = None;

    for (idx, forbidden) in forbidden_names.iter().enumerate() {
        let req_id = 100 + idx as i64;
        let (raw, resp) = client.call_tool(
            req_id,
            forbidden,
            json!({
                "uid_ref": "vault.svc.bot",
                "password": SECRET_PW
            }),
        );
        assert!(
            !raw.contains(SECRET_PW),
            "forbidden tool refusal leaked plaintext secret for {forbidden}: {raw}"
        );
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], req_id);
        assert!(
            resp.get("result").is_none(),
            "forbidden mutating tool {forbidden} must not return result"
        );

        let err_obj = resp["error"]
            .as_object()
            .unwrap_or_else(|| panic!("expected JSON-RPC error object for {forbidden}: {resp}"));
        assert_eq!(err_obj["code"], JSONRPC_INVALID_PARAMS);
        let msg = err_obj["message"].as_str().expect("error.message");
        assert!(
            msg.contains("forbidden in MCP mode"),
            "unexpected error message for {forbidden}: {msg}"
        );
        assert_eq!(err_obj["data"]["mutation"], Value::Bool(false));
        assert_eq!(err_obj["data"]["redacted"], Value::Bool(true));

        let sha = assert_valid_receipt(&err_obj["data"]["receipt"], "mcp.forbidden_tool");
        assert_eq!(
            err_obj["data"]["receipt"]["inputs"],
            Value::Null,
            "error receipt must never embed caller-supplied args"
        );
        assert!(
            !msg.contains(forbidden),
            "error message must not echo raw forbidden tool name: {msg}"
        );
        if *forbidden == "keeper-manifest.apply_live" {
            first_apply_live_sha = Some(sha);
        }
    }

    // Re-calling forbidden tool with identical arguments yields identical deterministic receipt SHA-256
    let (rep_raw, rep_resp) = client.call_tool(
        109,
        "keeper-manifest.apply_live",
        json!({
            "uid_ref": "vault.svc.bot",
            "password": SECRET_PW
        }),
    );
    assert!(!rep_raw.contains(SECRET_PW));
    let rep_sha = assert_valid_receipt(
        &rep_resp["error"]["data"]["receipt"],
        "mcp.forbidden_tool",
    );
    assert_eq!(first_apply_live_sha.as_deref(), Some(rep_sha.as_str()));

    // 2) Workspace boundary / path-traversal & mutation-flag refusals -> isError=true + receipt
    let assert_tool_refusal = |client: &mut McpStdioClient,
                               req_id: i64,
                               tool_name: &str,
                               args: Value,
                               expected_substr: &str|
     -> String {
        let (raw, resp) = client.call_tool(req_id, tool_name, args);
        assert!(!raw.contains(SECRET_PW));
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], req_id);
        assert!(
            resp.get("error").is_none(),
            "expected structured tool error for {tool_name}, got protocol error: {resp}"
        );

        let result = resp["result"].as_object().expect("result object");
        assert_eq!(result["isError"], Value::Bool(true));
        let structured = result["structuredContent"]
            .as_object()
            .expect("structuredContent object");
        assert_eq!(structured["ok"], Value::Bool(false));
        assert_eq!(structured["mutation"], Value::Bool(false));
        assert_eq!(structured["applied"], Value::Bool(false));
        assert_eq!(structured["redacted"], Value::Bool(true));

        let err_text = structured["error"].as_str().expect("structured error text");
        assert!(
            err_text.contains(expected_substr),
            "expected error containing {expected_substr:?} for {tool_name}, got: {err_text}"
        );

        let sha_struct = assert_valid_receipt(&structured["receipt"], tool_name);
        let sha_top = assert_valid_receipt(&result["receipt"], tool_name);
        assert_eq!(sha_struct, sha_top);
        sha_struct
    };

    // Absolute path outside --workspace-root (/etc/passwd) -> non-echoing generic tool error
    let passwd_sha_1 = assert_tool_refusal(
        &mut client,
        201,
        "keeper-manifest.validate_manifest",
        json!({ "manifest_path": "/etc/passwd" }),
        "tool execution failed",
    );
    let passwd_sha_2 = assert_tool_refusal(
        &mut client,
        202,
        "keeper-manifest.validate_manifest",
        json!({ "manifest_path": "/etc/passwd" }),
        "tool execution failed",
    );
    assert_eq!(
        passwd_sha_1, passwd_sha_2,
        "workspace boundary refusal receipt must be deterministic"
    );

    // Relative '..' traversal outside --workspace-root -> non-echoing generic tool error
    let _ = assert_tool_refusal(
        &mut client,
        203,
        "keeper-manifest.plan_manifest",
        json!({ "manifest_path": "../outside.yaml" }),
        "tool execution failed",
    );

    // Explicit non-dry-run & mutate=true safety gates
    let _ = assert_tool_refusal(
        &mut client,
        204,
        "keeper-manifest.apply_manifest_dry",
        json!({ "dry_run": false }),
        "refuses dry_run=false",
    );
    let _ = assert_tool_refusal(
        &mut client,
        205,
        "keeper-manifest.list_records",
        json!({ "mutate": true }),
        "live writes and mutations are forbidden",
    );

    // 3) Clean shutdown + zero workspace mutation
    let (status, stderr_out) = client.close_and_wait();
    assert!(
        status.success(),
        "keeper-manifest-mcp exited non-zero ({status}); stderr: {stderr_out}"
    );
    assert!(!stderr_out.contains(SECRET_PW));

    let vault_bytes_after =
        fs::read(&fixtures.vault_path).expect("read vault.yaml bytes after refusal test");
    assert_eq!(vault_bytes_before, vault_bytes_after);
    assert_eq!(workspace_before, snapshot_workspace_files(tmp.path()));
}
