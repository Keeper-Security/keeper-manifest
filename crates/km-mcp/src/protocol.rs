//! JSON-RPC 2.0 and Model Context Protocol (MCP) message framing and dispatch.
//!
//! Enforces strict read/propose-only safety: mutating methods and tools are
//! refused, every output is scrubbed with [`km_core::redact_value`], and every
//! tool invocation carries a tamper-evident [`km_core::governance::build_receipt`].

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::sync::OnceLock;

use km_core::governance::build_receipt;
use km_core::{redact_str, redact_value};

use crate::McpServerConfig;
use crate::tools::{all_tool_definitions, call_tool, canonicalize_tool_name};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
    "2024-10-07",
];
pub const MCP_SERVER_NAME: &str = "keeper-manifest-mcp";
pub const MCP_SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MCP_INSTRUCTIONS: &str =
    "Keeper Manifest declarative credential manifest - read + propose, never apply";

pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// Maximum serialized byte size of `tools/call` `arguments` (256 KiB, matching Python MCP).
pub const MAX_TOOL_ARGS_BYTES: usize = 256 * 1024;
/// Maximum JSON nesting depth of `tools/call` `arguments` (matching Python MCP).
pub const MAX_TOOL_ARGS_DEPTH: usize = 32;

struct BoundedByteCounter {
    count: usize,
    limit: usize,
}

impl Write for BoundedByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.count.saturating_add(buf.len());
        if next > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "byte limit exceeded",
            ));
        }
        self.count = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Returns `true` iff `value`'s compact JSON serialization fits within `max_bytes`.
/// Short-circuits without allocating a serialized buffer.
pub(crate) fn check_value_byte_limit(value: &Value, max_bytes: usize) -> bool {
    let mut counter = BoundedByteCounter {
        count: 0,
        limit: max_bytes,
    };
    serde_json::to_writer(&mut counter, value).is_ok()
}

/// Typed MCP server protocol and execution errors.
#[derive(Debug, Clone, thiserror::Error)]
pub enum McpError {
    #[error("JSON parse error: {0}")]
    ParseError(String),
    #[error("invalid JSON-RPC 2.0 request: {0}")]
    InvalidRequest(String),
    #[error("method not found: {0}")]
    MethodNotFound(String),
    #[error("invalid params: {0}")]
    InvalidParams(String),
    #[error("read/propose safety refusal: {0}")]
    MutationForbidden(String),
    #[error("{0}")]
    Execution(String),
}

impl McpError {
    pub fn rpc_code(&self) -> i64 {
        match self {
            Self::ParseError(_) => JSONRPC_PARSE_ERROR,
            Self::InvalidRequest(_) => JSONRPC_INVALID_REQUEST,
            Self::MethodNotFound(_) => JSONRPC_METHOD_NOT_FOUND,
            Self::InvalidParams(_) | Self::MutationForbidden(_) => JSONRPC_INVALID_PARAMS,
            Self::Execution(_) => JSONRPC_INTERNAL_ERROR,
        }
    }
}

/// JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// JSON-RPC 2.0 error payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn success(id: Value, result: Value) -> Value {
        serde_json::to_value(Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(redact_value(&result)),
            error: None,
        })
        .unwrap_or_else(|_| json!({"jsonrpc": "2.0", "id": null, "result": {}}))
    }

    pub fn error(
        id: Value,
        code: i64,
        message: impl AsRef<str>,
        tool_tag: &str,
        _args: &Value,
    ) -> Value {
        let safe_msg = redact_str(message.as_ref());
        let err_summary = json!({
            "code": code,
            "error": safe_msg,
            "mutation": false,
            "redacted": true,
        });
        // Never embed caller-supplied params/args in error receipts.
        let receipt = build_receipt(tool_tag, &Value::Null, &err_summary);
        let data = redact_value(&json!({
            "mutation": false,
            "redacted": true,
            "receipt": receipt,
        }));
        serde_json::to_value(Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: safe_msg,
                data: Some(data),
            }),
        })
        .unwrap_or_else(|_| json!({"jsonrpc": "2.0", "id": null, "error": {"code": code, "message": "error"}}))
    }
}

fn is_forbidden_mutation_name(raw_name: &str) -> bool {
    static MUTATION_RE: OnceLock<Regex> = OnceLock::new();
    let re = MUTATION_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|[._-])(apply|apply_manifest|apply_live|delete|delete_record|create_record|update_record|write|mutate|rotate_live|revoke_live|offboard_live)$",
        )
        .expect("valid mutation guard regex")
    });
    let trimmed = raw_name.trim();
    if canonicalize_tool_name(trimmed).is_some() {
        return false;
    }
    re.is_match(trimmed)
}

/// Handle a parsed JSON-RPC 2.0 request (single object or batch array) in-process.
///
/// Returns `None` for notifications (such as `notifications/initialized`) where the
/// JSON-RPC 2.0 specification forbids sending a response frame.
pub async fn handle_rpc_request(req: Value, cfg: &McpServerConfig) -> Option<Value> {
    if km_schema::check_value_nesting_depth(&req, km_schema::DEFAULT_MAX_PARSE_DEPTH).is_err() {
        return Some(JsonRpcResponse::error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "invalid JSON nesting depth",
            "mcp.deep_request",
            &Value::Null,
        ));
    }
    if !check_value_byte_limit(&req, cfg.max_request_bytes) {
        return Some(JsonRpcResponse::error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC request exceeds maximum allowed bytes",
            "mcp.oversize_request",
            &Value::Null,
        ));
    }
    match req {
        Value::Array(batch) => {
            const MAX_BATCH_SIZE: usize = 64;
            if batch.is_empty() {
                return Some(JsonRpcResponse::error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "JSON-RPC batch array must not be empty",
                    "mcp.batch",
                    &Value::Null,
                ));
            }
            if batch.len() > MAX_BATCH_SIZE {
                return Some(JsonRpcResponse::error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "JSON-RPC batch size exceeds maximum allowed",
                    "mcp.batch",
                    &Value::Null,
                ));
            }
            let mut responses = Vec::with_capacity(batch.len());
            for item in batch {
                if let Some(resp) = handle_single_rpc_object(item, cfg).await {
                    responses.push(resp);
                }
            }
            if responses.is_empty() {
                None
            } else {
                Some(Value::Array(responses))
            }
        }
        other => handle_single_rpc_object(other, cfg).await,
    }
}

async fn handle_single_rpc_object(req: Value, cfg: &McpServerConfig) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(JsonRpcResponse::error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC request must be a JSON object",
            "mcp.request",
            &Value::Null,
        ));
    };

    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        if !has_id {
            return None;
        }
        return Some(JsonRpcResponse::error(
            id,
            JSONRPC_INVALID_REQUEST,
            "missing or unsupported jsonrpc version (expected '2.0')",
            "mcp.request",
            &Value::Null,
        ));
    }

    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        if !has_id {
            return None;
        }
        return Some(JsonRpcResponse::error(
            id,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC request missing non-empty string 'method'",
            "mcp.request",
            &Value::Null,
        ));
    };

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications (no `id` key) never emit a response frame.
    if !has_id {
        return None;
    }

    match method {
        "initialize" => {
            let requested_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(MCP_PROTOCOL_VERSION);
            let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested_ver) {
                requested_ver
            } else {
                MCP_PROTOCOL_VERSION
            };
            let init_summary = json!({
                "protocolVersion": negotiated,
                "server": MCP_SERVER_NAME,
                "version": MCP_SERVER_VERSION,
                "readOnly": true,
            });
            let receipt = build_receipt("mcp.initialize", &params, &init_summary);
            Some(JsonRpcResponse::success(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": MCP_SERVER_NAME,
                        "version": MCP_SERVER_VERSION
                    },
                    "instructions": MCP_INSTRUCTIONS,
                    "_meta": {
                        "readOnly": true,
                        "mutation": false,
                        "receipt": receipt
                    }
                }),
            ))
        }
        "notifications/initialized" | "initialized" | "ping" => {
            Some(JsonRpcResponse::success(id, json!({})))
        }
        "tools/list" => {
            let defs = all_tool_definitions();
            let list_summary = json!({ "tool_count": defs.len(), "read_only": true });
            let receipt = build_receipt("mcp.tools_list", &params, &list_summary);
            Some(JsonRpcResponse::success(
                id,
                json!({
                    "tools": defs,
                    "_meta": {
                        "count": defs.len(),
                        "mutation": false,
                        "receipt": receipt
                    }
                }),
            ))
        }
        "resources/list" => Some(JsonRpcResponse::success(id, json!({ "resources": [] }))),
        "prompts/list" => Some(JsonRpcResponse::success(id, json!({ "prompts": [] }))),
        "tools/call" => handle_tools_call(id, &params, cfg).await,
        _ => Some(JsonRpcResponse::error(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            "MCP method not found",
            "mcp.method_not_found",
            &Value::Null,
        )),
    }
}

async fn handle_tools_call(id: Value, params: &Value, cfg: &McpServerConfig) -> Option<Value> {
    let Some(pobj) = params.as_object() else {
        return Some(JsonRpcResponse::error(
            id,
            JSONRPC_INVALID_PARAMS,
            "tools/call 'params' must be a JSON object",
            "mcp.tools_call",
            &Value::Null,
        ));
    };

    let Some(raw_name) = pobj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Some(JsonRpcResponse::error(
            id,
            JSONRPC_INVALID_PARAMS,
            "tools/call requires a non-empty string 'name'",
            "mcp.tools_call",
            &Value::Null,
        ));
    };

    let args = match pobj.get("arguments") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(Value::Object(m)) => Value::Object(m.clone()),
        Some(_) => {
            return Some(JsonRpcResponse::error(
                id,
                JSONRPC_INVALID_PARAMS,
                "tools/call 'arguments' must be a JSON object",
                "mcp.tools_call",
                &Value::Null,
            ));
        }
    };

    if km_schema::check_value_nesting_depth(&args, MAX_TOOL_ARGS_DEPTH).is_err() {
        return Some(JsonRpcResponse::error(
            id,
            JSONRPC_INVALID_PARAMS,
            "tools/call 'arguments' nesting depth exceeds limit",
            "mcp.tools_call",
            &Value::Null,
        ));
    }

    if !check_value_byte_limit(&args, MAX_TOOL_ARGS_BYTES) {
        return Some(JsonRpcResponse::error(
            id,
            JSONRPC_INVALID_PARAMS,
            "tools/call 'arguments' exceeds maximum allowed size",
            "mcp.tools_call",
            &Value::Null,
        ));
    }

    if is_forbidden_mutation_name(raw_name) {
        return Some(JsonRpcResponse::error(
            id,
            JSONRPC_INVALID_PARAMS,
            "read/propose safety refusal: mutating tool is forbidden in MCP mode (zero live writes; use 'keeper-manifest.apply_manifest_dry' for dry-run preview)",
            "mcp.forbidden_tool",
            &Value::Null,
        ));
    }

    let Some(canonical_name) = canonicalize_tool_name(raw_name) else {
        return Some(JsonRpcResponse::error(
            id,
            JSONRPC_INVALID_PARAMS,
            "unknown tool",
            "mcp.unknown_tool",
            &Value::Null,
        ));
    };

    let (raw_payload, is_error) = call_tool(canonical_name, &args, cfg).await;
    let payload = km_core::strip_ansi_and_bidi_value(&raw_payload);
    let serialized = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());

    Some(JsonRpcResponse::success(
        id,
        json!({
            "content": [
                {
                    "type": "text",
                    "text": serialized
                }
            ],
            "structuredContent": payload,
            "isError": is_error,
            "receipt": payload.get("receipt").cloned().unwrap_or(Value::Null)
        }),
    ))
}

/// Parse and dispatch one NDJSON line, returning a compact single-line JSON response if required.
pub async fn dispatch_jsonrpc_line(line: &str, cfg: &McpServerConfig) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() > cfg.max_request_bytes {
        let err_resp = JsonRpcResponse::error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC line exceeds maximum allowed bytes",
            "mcp.oversize_request",
            &Value::Null,
        );
        return serde_json::to_string(&err_resp).ok();
    }
    if km_schema::check_json_nesting_depth(trimmed, km_schema::DEFAULT_MAX_PARSE_DEPTH).is_err() {
        let err_resp = JsonRpcResponse::error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "invalid JSON nesting depth",
            "mcp.deep_request",
            &Value::Null,
        );
        return serde_json::to_string(&err_resp).ok();
    }
    let parsed: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => {
            let err_resp = JsonRpcResponse::error(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                "invalid JSON",
                "mcp.parse_error",
                &Value::Null,
            );
            return serde_json::to_string(&err_resp).ok();
        }
    };
    let resp = handle_rpc_request(parsed, cfg).await?;
    serde_json::to_string(&resp).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mcp_strips_ansi_and_bidi_in_structured_content_and_rejects_unknown_provider() {
        // Unknown / typo provider must fail closed at startup config parsing.
        assert!(McpServerConfig::from_env_and_args(vec![
            "--provider".to_string(),
            "bogus".to_string(),
        ])
        .is_err());
        assert!(McpServerConfig::from_env_and_args(vec![
            "--provider".to_string(),
            "kpr".to_string(),
        ])
        .is_err());
        assert!(McpServerConfig::from_env_and_args(vec![
            "--provider".to_string(),
            "mock".to_string(),
        ])
        .is_ok());

        let cfg = McpServerConfig::from_env().with_provider("mock");
        let inline = "schema: keeper-vault.v1\nrecords:\n  - uid_ref: r1\n    title: \"bad\\u202E\\u001b[31mtitle\"\n    type: login\n";
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "validate_manifest",
                "arguments": {
                    "inline_manifest": inline
                }
            }
        });
        let raw_resp = dispatch_jsonrpc_line(&req.to_string(), &cfg)
            .await
            .expect("mcp response");
        let resp: Value = serde_json::from_str(&raw_resp).expect("parse resp json");
        let structured_str = serde_json::to_string(&resp["result"]["structuredContent"]).unwrap();
        assert!(
            !structured_str.contains('\u{202E}') && !structured_str.contains("\\u202e"),
            "BiDi char leaked into structuredContent: {structured_str}"
        );
        assert!(
            !structured_str.contains('\u{001b}') && !structured_str.contains("\\u001b"),
            "ANSI escape leaked into structuredContent: {structured_str}"
        );
    }
}
