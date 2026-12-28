//! Pure-Rust Keeper Manifest MCP JSON-RPC 2.0 stdio server (read + propose only, 17 tools).
//!
//! Exposes both in-process dispatch ([`handle_rpc_request`]) and newline-delimited JSON
//! stdio framing ([`run_stdio_server`], [`run_stdio_streams`]). Every response scrubs
//! secrets via [`km_core::redact_value`] and attaches a tamper-evident receipt via
//! [`km_core::governance::build_receipt`].

pub mod protocol;
pub mod tools;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use km_core::LiveRecord;

pub use protocol::{
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    MCP_INSTRUCTIONS, MCP_PROTOCOL_VERSION, MCP_SERVER_NAME, MCP_SERVER_VERSION, McpError,
    SUPPORTED_PROTOCOL_VERSIONS, dispatch_jsonrpc_line, handle_rpc_request,
};
pub use tools::{
    CANONICAL_TOOL_NAMES, ToolAnnotations, ToolDefinition, all_tool_definitions, call_tool,
    canonicalize_tool_name,
};

/// Default maximum byte length of a single NDJSON request line (1 MiB).
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 1024 * 1024;

fn default_provider_name() -> String {
    "mock".to_string()
}

const fn default_max_request_bytes() -> usize {
    DEFAULT_MAX_REQUEST_BYTES
}

/// Configuration for the pure-Rust Keeper Manifest MCP server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerConfig {
    /// Optional default manifest path used when a tool call omits `manifest_path`.
    #[serde(default)]
    pub default_manifest_path: Option<PathBuf>,
    /// Optional workspace root boundary enforcing symlink-free path containment.
    #[serde(default)]
    pub workspace_root: Option<PathBuf>,
    /// Provider mode (offline/mock-only; `"kpr"` and `"commander"` fail closed).
    #[serde(default = "default_provider_name")]
    pub provider: String,
    /// Optional explicit KPR session config path.
    #[serde(default)]
    pub kpr_config_path: Option<PathBuf>,
    /// Optional explicit Keeper Commander `config.json` path.
    #[serde(default)]
    pub commander_config_path: Option<PathBuf>,
    /// Optional Keeper Vault folder UID scope.
    #[serde(default)]
    pub folder_uid: Option<String>,
    /// Optional KSM credential record UID for headless bootstrap (`--ksm-creds-record-uid`).
    #[serde(default)]
    pub ksm_creds_record_uid: Option<String>,
    /// Optional explicit KSM JSON config path (`--ksm-config`).
    #[serde(default)]
    pub ksm_config_path: Option<PathBuf>,
    /// Maximum allowed bytes per NDJSON request line before rejecting with `-32600`.
    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: usize,
    /// Optional preloaded records for offline / unit-test inspection and graph analysis.
    #[serde(default)]
    pub preloaded_records: Vec<LiveRecord>,
    /// Optional preloaded KSM state (`{"apps": [...], "shares": [...], "clients": [...]}`).
    #[serde(default)]
    pub preloaded_ksm_state: Value,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            default_manifest_path: None,
            workspace_root: None,
            provider: default_provider_name(),
            kpr_config_path: None,
            commander_config_path: None,
            folder_uid: None,
            ksm_creds_record_uid: None,
            ksm_config_path: None,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            preloaded_records: Vec::new(),
            preloaded_ksm_state: Value::Null,
        }
    }
}

impl McpServerConfig {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct configuration from standard `KEEPER_*` environment variables.
    pub fn from_env() -> Self {
        let non_empty_env = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let default_manifest_path = non_empty_env("KEEPER_MANIFEST_PATH")
            .or_else(|| non_empty_env("KEEPER_MANIFEST_FILE"))
            .map(PathBuf::from);
        let workspace_root = non_empty_env("KEEPER_MANIFEST_WORKSPACE_ROOT").map(PathBuf::from);
        let provider =
            non_empty_env("KEEPER_MANIFEST_PROVIDER").unwrap_or_else(default_provider_name);
        let kpr_config_path = non_empty_env("KEEPER_CONFIG").map(PathBuf::from);
        let commander_config_path = non_empty_env("KEEPER_COMMANDER_CONFIG").map(PathBuf::from);
        let folder_uid = non_empty_env("KEEPER_DECLARATIVE_FOLDER");
        let ksm_creds_record_uid = non_empty_env("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID");
        let ksm_config_path = non_empty_env("KEEPER_MANIFEST_KSM_CONFIG").map(PathBuf::from);

        Self {
            default_manifest_path,
            workspace_root,
            provider,
            kpr_config_path,
            commander_config_path,
            folder_uid,
            ksm_creds_record_uid,
            ksm_config_path,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            preloaded_records: Vec::new(),
            preloaded_ksm_state: Value::Null,
        }
    }

    /// Parse CLI flags (`--manifest`, `--workspace-root`, `--provider`, `--folder-uid`,
    /// `--config`, `--commander-config`) layered over [`Self::from_env`].
    pub fn from_env_and_args<I, S>(args: I) -> Result<Self, McpError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut cfg = Self::from_env();
        let mut iter = args.into_iter().peekable();

        while let Some(raw) = iter.next() {
            let flag = raw.as_ref();
            let mut next_val = |_flag_name: &str| -> Result<String, McpError> {
                iter.next()
                    .map(|v| v.as_ref().to_string())
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| McpError::InvalidParams("missing value for CLI flag".to_string()))
            };

            if let Some(v) = flag
                .strip_prefix("--manifest=")
                .or_else(|| flag.strip_prefix("--manifest-path="))
            {
                cfg.default_manifest_path = Some(PathBuf::from(v));
            } else if matches!(flag, "--manifest" | "--manifest-path" | "-m") {
                cfg.default_manifest_path = Some(PathBuf::from(next_val(flag)?));
            } else if let Some(v) = flag.strip_prefix("--workspace-root=") {
                cfg.workspace_root = Some(PathBuf::from(v));
            } else if flag == "--workspace-root" {
                cfg.workspace_root = Some(PathBuf::from(next_val(flag)?));
            } else if let Some(v) = flag.strip_prefix("--provider=") {
                cfg.provider = v.to_string();
            } else if flag == "--provider" {
                cfg.provider = next_val(flag)?;
            } else if let Some(v) = flag.strip_prefix("--folder-uid=") {
                cfg.folder_uid = Some(v.to_string());
            } else if flag == "--folder-uid" {
                cfg.folder_uid = Some(next_val(flag)?);
            } else if let Some(v) = flag.strip_prefix("--config=") {
                cfg.kpr_config_path = Some(PathBuf::from(v));
            } else if flag == "--config" {
                cfg.kpr_config_path = Some(PathBuf::from(next_val(flag)?));
            } else if let Some(v) = flag.strip_prefix("--commander-config=") {
                cfg.commander_config_path = Some(PathBuf::from(v));
            } else if flag == "--commander-config" {
                cfg.commander_config_path = Some(PathBuf::from(next_val(flag)?));
            } else if let Some(v) = flag.strip_prefix("--ksm-creds-record-uid=") {
                cfg.ksm_creds_record_uid = Some(v.to_string());
            } else if flag == "--ksm-creds-record-uid" {
                cfg.ksm_creds_record_uid = Some(next_val(flag)?);
            } else if let Some(v) = flag.strip_prefix("--ksm-config=") {
                cfg.ksm_config_path = Some(PathBuf::from(v));
            } else if flag == "--ksm-config" {
                cfg.ksm_config_path = Some(PathBuf::from(next_val(flag)?));
            } else if matches!(flag, "--stdio" | "serve" | "mcp") {
                // Compatibility no-op flags accepted by common MCP launchers.
            } else {
                return Err(McpError::InvalidParams("unrecognized argument".to_string()));
            }
        }
        if !cfg.provider.trim().eq_ignore_ascii_case("mock") {
            return Err(McpError::InvalidParams(
                "km-mcp is offline/mock-only: only --provider mock is supported; run the keeper-manifest CLI for live operations".to_string(),
            ));
        }
        Ok(cfg)
    }

    pub fn with_manifest_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.default_manifest_path = Some(path.into());
        self
    }

    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    pub fn with_provider(mut self, provider: impl Into<String>) -> Self {
        self.provider = provider.into();
        self
    }

    pub fn with_folder_uid(mut self, folder_uid: impl Into<String>) -> Self {
        self.folder_uid = Some(folder_uid.into());
        self
    }

    pub fn with_records(mut self, records: Vec<LiveRecord>) -> Self {
        self.preloaded_records = records;
        self
    }

    pub fn with_ksm_state(mut self, ksm_state: Value) -> Self {
        self.preloaded_ksm_state = ksm_state;
        self
    }

    pub fn with_max_request_bytes(mut self, max_bytes: usize) -> Self {
        self.max_request_bytes = max_bytes.max(512);
        self
    }
}

enum FrameError {
    TooLarge,
    InvalidUtf8,
}

async fn read_bounded_ndjson_line<B: AsyncBufRead + Unpin>(
    reader: &mut B,
    max_bytes: usize,
) -> std::io::Result<Option<Result<String, FrameError>>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut overflow_len: Option<usize> = None;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if overflow_len.is_some() {
                return Ok(Some(Err(FrameError::TooLarge)));
            }
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(
                String::from_utf8(buf).map_err(|_| FrameError::InvalidUtf8),
            ));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..nl_pos];
            let consumed = nl_pos + 1;
            let res = if overflow_len.is_some() || buf.len() + chunk.len() > max_bytes {
                Err(FrameError::TooLarge)
            } else {
                buf.extend_from_slice(chunk);
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                String::from_utf8(buf).map_err(|_| FrameError::InvalidUtf8)
            };
            reader.consume(consumed);
            return Ok(Some(res));
        }

        let chunk_len = available.len();
        if let Some(ref mut total) = overflow_len {
            *total = total.saturating_add(chunk_len);
        } else if buf.len() + chunk_len > max_bytes {
            overflow_len = Some(buf.len() + chunk_len);
            buf.clear();
        } else {
            buf.extend_from_slice(available);
        }
        reader.consume(chunk_len);
    }
}

/// Run the NDJSON JSON-RPC 2.0 MCP loop over arbitrary async input/output streams.
pub async fn run_stdio_streams<R, W>(
    reader: R,
    mut writer: W,
    cfg: McpServerConfig,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf_reader = BufReader::new(reader);
    let max_bytes = cfg.max_request_bytes.max(512);

    while let Some(line_res) = read_bounded_ndjson_line(&mut buf_reader, max_bytes).await? {
        let out_opt = match line_res {
            Ok(line) => dispatch_jsonrpc_line(&line, &cfg).await,
            Err(FrameError::TooLarge) => {
                let err_val = JsonRpcResponse::error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "NDJSON request line exceeds maximum allowed size",
                    "mcp.frame_limit",
                    &Value::Null,
                );
                serde_json::to_string(&err_val).ok()
            }
            Err(FrameError::InvalidUtf8) => {
                let err_val = JsonRpcResponse::error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    "NDJSON request line is not valid UTF-8",
                    "mcp.invalid_utf8",
                    &Value::Null,
                );
                serde_json::to_string(&err_val).ok()
            }
        };

        if let Some(serialized) = out_opt {
            writer.write_all(serialized.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

/// Run the Keeper Manifest MCP JSON-RPC 2.0 server over process `stdin` and `stdout`.
pub async fn run_stdio_server(cfg: McpServerConfig) -> std::io::Result<()> {
    run_stdio_streams(tokio::io::stdin(), tokio::io::stdout(), cfg).await
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use km_core::REDACTED_SENTINEL;
    use serde_json::json;
    use tempfile::tempdir;

    const SECRET_SENTINEL: &str = "RawSecretPass_NEVER_LEAK_42!";

    fn extract_structured(resp: &Value) -> &Value {
        &resp["result"]["structuredContent"]
    }

    fn assert_redacted_and_receipted(resp: &Value, expected_tool: &str) {
        let raw_json = resp.to_string();
        assert!(
            !raw_json.contains(SECRET_SENTINEL),
            "secret sentinel leaked in MCP response for {expected_tool}: {raw_json}"
        );
        let sc = extract_structured(resp);
        assert_eq!(sc["redacted"], true, "missing redacted=true on {expected_tool}");
        assert_eq!(sc["mutation"], false, "missing mutation=false on {expected_tool}");
        let sha = sc["receipt"]["sha256"]
            .as_str()
            .expect("64-char sha256 receipt required");
        assert_eq!(sha.len(), 64);
        assert_eq!(sc["receipt"]["tool"], expected_tool);
    }

    async fn call_tool_rpc(cfg: &McpServerConfig, name: &str, arguments: Value) -> Value {
        handle_rpc_request(
            json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }),
            cfg,
        )
        .await
        .expect("JSON-RPC response expected for tools/call")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifecycle_and_all_17_tools_enforce_redaction_and_receipts() {
        let dir = tempdir().expect("tempdir");
        let manifest_path = dir.path().join("vault-seed.yaml");
        let manifest_yaml = format!(
            "schema: keeper-vault.v1\nsealed: true\nrecords:\n  - uid_ref: db.primary\n    type: login\n    title: Primary Database\n    fields:\n      - type: login\n        value: [\"dbadmin\"]\n      - type: password\n        value: [\"{SECRET_SENTINEL}\"]\n"
        );
        std::fs::write(&manifest_path, &manifest_yaml).expect("write manifest");

        let nhi_path = dir.path().join("nhi.yaml");
        std::fs::write(
            &nhi_path,
            "schema: nhi-agent.v1\nname: demo-nhi\nversion: '1'\nagents:\n  - uid_ref: agent.triage\n    name: Triage Bot\n    owner_email: secops@example.com\n    permission_tier: read_only\n    rotation_schedule_days: 30\n",
        )
        .expect("write nhi");

        let sarif_path = dir.path().join("scan.sarif.json");
        std::fs::write(
            &sarif_path,
            r#"{"runs":[{"results":[{"ruleId":"KM001","level":"error","properties":{"key_name":"STRIPE_API_KEY","liveness_verified":true}}]}]}"#,
        )
        .expect("write sarif");

        let preloaded = LiveRecord {
            keeper_uid: "KUID_SHARED_1".to_string(),
            title: "Shared Analytics".to_string(),
            resource_type: "login".to_string(),
            folder_uid: Some("FOLD_1".to_string()),
            payload: serde_json::from_value(json!({
                "password": SECRET_SENTINEL,
                "grants": { "users": ["alice@example.com"], "roles": ["dba"] }
            }))
            .unwrap(),
            marker: None,
            owned: false,
        };

        let cfg = McpServerConfig::new()
            .with_workspace_root(dir.path())
            .with_manifest_path(&manifest_path)
            .with_records(vec![preloaded]);

        // 1. initialize, notification (None), ping, tools/list
        let init_resp = handle_rpc_request(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2024-11-05", "clientInfo": { "name": "test" } }
            }),
            &cfg,
        )
        .await
        .expect("init response");
        assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init_resp["result"]["serverInfo"]["name"], MCP_SERVER_NAME);

        let notif_resp = handle_rpc_request(
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            &cfg,
        )
        .await;
        assert!(notif_resp.is_none());

        let ping_resp = handle_rpc_request(
            json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
            &cfg,
        )
        .await
        .expect("ping");
        assert!(ping_resp["result"].is_object());

        let list_resp = handle_rpc_request(
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
            &cfg,
        )
        .await
        .expect("tools/list");
        let tools_arr = list_resp["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools_arr.len(), 17);
        let listed_names: Vec<&str> = tools_arr
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(listed_names, CANONICAL_TOOL_NAMES);

        // Tool 1: list_records
        let r1 = call_tool_rpc(&cfg, "keeper-manifest.list_records", json!({})).await;
        assert_redacted_and_receipted(&r1, "keeper-manifest.list_records");
        assert!(extract_structured(&r1)["count"].as_u64().unwrap() >= 2);

        // Tool 2: inspect_record (both manifest record and preloaded record scrub secrets)
        let r2 = call_tool_rpc(&cfg, "inspect_record", json!({ "uid_ref": "db.primary" })).await;
        assert_redacted_and_receipted(&r2, "keeper-manifest.inspect_record");
        assert_eq!(extract_structured(&r2)["found"], true);
        assert!(r2.to_string().contains(REDACTED_SENTINEL));

        // Tool 3: list_principals (underscore alias test)
        let r3 = call_tool_rpc(&cfg, "keeper_manifest_list_principals", json!({})).await;
        assert_redacted_and_receipted(&r3, "keeper-manifest.list_principals");
        assert!(extract_structured(&r3)["total_principals"].as_u64().unwrap() >= 2);

        // Tool 4: blast_radius
        let r4 = call_tool_rpc(
            &cfg,
            "keeper-manifest.blast_radius",
            json!({ "target": "KUID_SHARED_1" }),
        )
        .await;
        assert_redacted_and_receipted(&r4, "keeper-manifest.blast_radius");
        assert_eq!(extract_structured(&r4)["found"], true);

        // Tool 5: refusal_explain
        let r5 = call_tool_rpc(
            &cfg,
            "keeper-manifest.refusal_explain",
            json!({ "query": "jit-access.v1" }),
        )
        .await;
        assert_redacted_and_receipted(&r5, "keeper-manifest.refusal_explain");
        assert!(extract_structured(&r5)["matched_count"].as_u64().unwrap() >= 1);

        // Tool 6: propose_rotation
        let r6 = call_tool_rpc(
            &cfg,
            "keeper-manifest.propose_rotation",
            json!({ "target_uid_ref": "db.primary", "schedule": "14d" }),
        )
        .await;
        assert_redacted_and_receipted(&r6, "keeper-manifest.propose_rotation");
        assert_eq!(extract_structured(&r6)["applied"], false);

        // Tool 7: propose_revoke
        let r7 = call_tool_rpc(
            &cfg,
            "keeper-manifest.propose_revoke",
            json!({ "principal_id": "alice@example.com", "target_uid_ref": "KUID_SHARED_1" }),
        )
        .await;
        assert_redacted_and_receipted(&r7, "keeper-manifest.propose_revoke");

        // Tool 8: propose_offboard
        let r8 = call_tool_rpc(
            &cfg,
            "keeper-manifest.propose_offboard",
            json!({ "email_or_principal": "alice@example.com", "transfer_to": "bob@example.com" }),
        )
        .await;
        assert_redacted_and_receipted(&r8, "keeper-manifest.propose_offboard");

        // Tool 9: policy_check
        let r9 = call_tool_rpc(&cfg, "keeper-manifest.policy_check", json!({})).await;
        assert_redacted_and_receipted(&r9, "keeper-manifest.policy_check");

        // Tool 10: validate_manifest
        let r10 = call_tool_rpc(
            &cfg,
            "keeper-manifest.validate_manifest",
            json!({ "emit_canonical": true }),
        )
        .await;
        assert_redacted_and_receipted(&r10, "keeper-manifest.validate_manifest");
        assert_eq!(extract_structured(&r10)["valid"], true);

        // Tool 11: plan_manifest
        let r11 = call_tool_rpc(
            &cfg,
            "keeper-manifest.plan_manifest",
            json!({ "explain": true }),
        )
        .await;
        assert_redacted_and_receipted(&r11, "keeper-manifest.plan_manifest");
        assert_eq!(extract_structured(&r11)["ok"], true);

        // Tool 12: apply_manifest_dry (succeeds with ack_sealed=true; refuses dry_run=false)
        let r12 = call_tool_rpc(
            &cfg,
            "keeper-manifest.apply_manifest_dry",
            json!({ "ack_sealed": true }),
        )
        .await;
        assert_redacted_and_receipted(&r12, "keeper-manifest.apply_manifest_dry");
        assert_eq!(extract_structured(&r12)["dry_run"], true);
        assert_eq!(extract_structured(&r12)["applied"], false);

        let r12_refused = call_tool_rpc(
            &cfg,
            "keeper-manifest.apply_manifest_dry",
            json!({ "dry_run": false, "password": SECRET_SENTINEL }),
        )
        .await;
        assert_eq!(r12_refused["result"]["isError"], true);
        assert_redacted_and_receipted(&r12_refused, "keeper-manifest.apply_manifest_dry");

        // Tool 13: list_families
        let r13 = call_tool_rpc(&cfg, "keeper-manifest.list_families", json!({})).await;
        assert_redacted_and_receipted(&r13, "keeper-manifest.list_families");
        assert_eq!(extract_structured(&r13)["count"], 58);

        // Tool 14: describe_family
        let r14 = call_tool_rpc(
            &cfg,
            "keeper-manifest.describe_family",
            json!({ "family": "keeper-vault.v1" }),
        )
        .await;
        assert_redacted_and_receipted(&r14, "keeper-manifest.describe_family");
        assert_eq!(extract_structured(&r14)["family_id"], "keeper-vault.v1");

        // Tool 15: propose_keeper_ss_migration
        let r15 = call_tool_rpc(
            &cfg,
            "keeper-manifest.propose_keeper_ss_migration",
            json!({ "sarif_path": "scan.sarif.json" }),
        )
        .await;
        assert_redacted_and_receipted(&r15, "keeper-manifest.propose_keeper_ss_migration");
        assert_eq!(extract_structured(&r15)["total_findings"], 1);

        // Tool 16: propose_cyberark_import
        let r16 = call_tool_rpc(
            &cfg,
            "keeper-manifest.propose_cyberark_import",
            json!({ "pvwa_host": "pvwa.corp.internal", "username": "admin", "safes": "PROD" }),
        )
        .await;
        assert_redacted_and_receipted(&r16, "keeper-manifest.propose_cyberark_import");
        assert_eq!(extract_structured(&r16)["action"], "cyberark-import");

        // Tool 17: nhi_audit
        let r17 = call_tool_rpc(
            &cfg,
            "keeper-manifest.nhi_audit",
            json!({ "manifest_path": "nhi.yaml" }),
        )
        .await;
        assert_redacted_and_receipted(&r17, "keeper-manifest.nhi_audit");
        assert!(extract_structured(&r17)["summary"]["total_nhis"].as_u64().unwrap() >= 1);

        // Safety refusals: mutating tool names and path traversal
        let mut_err = call_tool_rpc(&cfg, "keeper-manifest.apply_manifest", json!({})).await;
        assert_eq!(mut_err["error"]["code"], JSONRPC_INVALID_PARAMS);
        assert!(mut_err["error"]["data"]["receipt"]["sha256"].is_string());

        let traversal = call_tool_rpc(
            &cfg,
            "keeper-manifest.validate_manifest",
            json!({ "manifest_path": "../outside.yaml" }),
        )
        .await;
        assert_eq!(traversal["result"]["isError"], true);
        assert_redacted_and_receipted(&traversal, "keeper-manifest.validate_manifest");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stdio_ndjson_framing_handles_notifications_batches_and_oversized_lines() {
        let cfg = McpServerConfig::new().with_max_request_bytes(1024);
        let oversized = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\",\"pad\":\"{}\"}}",
            "x".repeat(2048)
        );
        let input_stream = [
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            &oversized,
            r#"[{"jsonrpc":"2.0","id":10,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/cancelled"}]"#,
        ]
        .join("\n")
            + "\n";

        let mut output_buf: Vec<u8> = Vec::new();
        run_stdio_streams(input_stream.as_bytes(), &mut output_buf, cfg)
            .await
            .expect("stdio loop");

        let lines: Vec<&str> = std::str::from_utf8(&output_buf)
            .unwrap()
            .lines()
            .collect();
        assert_eq!(lines.len(), 2, "notification must not emit a response line");

        let err_frame: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(err_frame["error"]["code"], JSONRPC_INVALID_REQUEST);

        let batch_frame: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(batch_frame.as_array().unwrap().len(), 1);
        assert_eq!(batch_frame[0]["id"], 10);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_providers_fail_closed_and_broker_flags_are_rejected() {
        for flag_args in [
            vec!["--discovery-broker", "/bin/true"],
            vec!["--discovery-broker=/bin/true"],
            vec!["--discovery-broker-timeout-secs", "10"],
            vec!["--discovery-broker-timeout-secs=10"],
            vec!["--allow-target-mc", "Acme Corp"],
            vec!["--allow-target-mc=1001"],
        ] {
            let err = McpServerConfig::from_env_and_args(flag_args.clone())
                .expect_err(&format!("removed broker flag should fail: {flag_args:?}"));
            assert!(
                err.to_string().contains("unrecognized argument"),
                "expected unrecognized argument for {flag_args:?}, got: {err}"
            );
        }

        for provider in ["kpr", "commander", "KPR", "Commander"] {
            let cfg = McpServerConfig::new().with_provider(provider);
            for tool in CANONICAL_TOOL_NAMES {
                let resp = call_tool_rpc(&cfg, tool, json!({})).await;
                assert_eq!(
                    resp["result"]["isError"], true,
                    "expected fail-closed error for provider={provider}, tool={tool}"
                );
                let sc = extract_structured(&resp);
                assert_eq!(sc["ok"], false);
                assert_eq!(sc["exit_code"], 5);
                let msg = sc["error"].as_str().unwrap_or("");
                assert!(
                    msg.contains("offline/mock-only"),
                    "expected offline/mock-only message for provider={provider}, tool={tool}, got: {msg}"
                );
                assert!(
                    msg.contains("keeper-manifest CLI"),
                    "expected CLI guidance for provider={provider}, tool={tool}, got: {msg}"
                );
                assert_redacted_and_receipted(&resp, tool);
            }
        }
    }
}
