//! All 17 read-only and proposal-only Keeper Manifest MCP tools.
//!
//! Safety invariants:
//! 1. **Zero live writes**: No live create/update/delete/apply method is ever called.
//! 2. **Mandatory redaction**: Every tool response and error passes through [`km_core::redact_value`].
//! 3. **Tamper-evident receipt**: Every tool response includes [`km_core::governance::build_receipt`].

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use base64::{
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
    Engine as _,
};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};

use km_core::domains_enterprise_msp::{APPLY_ENVELOPE_FAMILY, render_apply_envelope_plan_json};
use km_core::governance::{
    blast_radius, build_receipt, is_internal_km_sidecar, list_principals, nhi_audit, policy_check,
    propose_offboard, propose_revoke, propose_rotation, refusal_explain,
};
use km_core::migrate_and_gen::{
    build_cyberark_import_proposal, migrate_from_cyberark, migrate_from_keeper_ss,
};
use km_core::{
    ChangeKind, LiveRecord, Plan, check_plan_against_locks, compute_any_family_plan,
    compute_vault_diff, enforce_apply_credential_policy, find_plaintext_credentials,
    ksm_apply_order, redact_str, redact_value, vault_record_apply_order,
};
use km_provider::{KprConnectConfig, KprProvider, MockProvider};
use km_schema::{
    FAMILY_DESCRIPTORS, KSM_FAMILY, KmError, KsmManifestV1, LockIntentMap, VAULT_FAMILY,
    VaultManifestV1, canonicalize_document, dict_merge, extract_lock_intents,
    find_family_descriptor, is_sealed_manifest, packaged_schema_families, parse_raw_manifest_text,
    read_manifest_text_safe, resolve_manifest_family, validate_manifest_document,
};

use crate::McpServerConfig;

/// Canonical names of all 17 MCP tools in registration order.
pub const CANONICAL_TOOL_NAMES: [&str; 17] = [
    "keeper-manifest.list_records",
    "keeper-manifest.inspect_record",
    "keeper-manifest.list_principals",
    "keeper-manifest.blast_radius",
    "keeper-manifest.refusal_explain",
    "keeper-manifest.propose_rotation",
    "keeper-manifest.propose_revoke",
    "keeper-manifest.propose_offboard",
    "keeper-manifest.policy_check",
    "keeper-manifest.validate_manifest",
    "keeper-manifest.plan_manifest",
    "keeper-manifest.apply_manifest_dry",
    "keeper-manifest.list_families",
    "keeper-manifest.describe_family",
    "keeper-manifest.propose_keeper_ss_migration",
    "keeper-manifest.propose_cyberark_import",
    "keeper-manifest.nhi_audit",
];

/// MCP read-only safety annotations advertised on every tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

impl Default for ToolAnnotations {
    fn default() -> Self {
        Self {
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        }
    }
}

/// MCP `tools/list` entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
}

fn schema_obj(props: Value, required: &[&str]) -> Value {
    let mut m = Map::new();
    m.insert("type".to_string(), Value::String("object".to_string()));
    m.insert("properties".to_string(), props);
    if !required.is_empty() {
        m.insert(
            "required".to_string(),
            Value::Array(required.iter().map(|s| Value::String((*s).to_string())).collect()),
        );
    }
    Value::Object(m)
}

/// Return all 17 canonical MCP tool definitions with exact names, descriptions, and JSON Schemas.
pub fn all_tool_definitions() -> Vec<ToolDefinition> {
    let manifest_props = || {
        json!({
            "manifest_path": { "type": "string", "description": "Path to a keeper-manifest YAML/JSON file." },
            "manifest_yaml": { "type": "string", "description": "Optional inline YAML/JSON manifest content." },
            "manifest_base64": { "type": "string", "description": "Optional base64-encoded manifest content." }
        })
    };
    let merge_props = |mut base: Value, extra: Value| -> Value {
        if let (Some(bm), Some(em)) = (base.as_object_mut(), extra.as_object()) {
            for (k, v) in em {
                bm.insert(k.clone(), v.clone());
            }
        }
        base
    };

    let specs: [(&str, &str, Value); 17] = [
        (
            "keeper-manifest.list_records",
            "List manifest records without exposing secret values.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "record_type": { "type": "string", "description": "Optional record/resource type filter." },
                        "folder_ref": { "type": "string", "description": "Optional folder UID or symbolic folder_ref filter." },
                        "query": { "type": "string", "description": "Optional case-insensitive title or uid_ref filter." },
                        "limit": { "type": "integer", "minimum": 1, "description": "Maximum records to return." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.inspect_record",
            "Inspect one manifest record with redacted fields.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "uid_ref": { "type": "string", "description": "Target record uid_ref, Keeper UID, or title." },
                        "uid": { "type": "string", "description": "Alias for target record UID." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.list_principals",
            "List principals and grant counts.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "kind": { "type": "string", "description": "Optional principal kind filter (user, role, team, ksm_app, nhi_agent)." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.blast_radius",
            "Show principals and records affected by one record.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "target": { "type": "string", "description": "Target record uid_ref, Keeper UID, or principal identifier." },
                        "uid_ref": { "type": "string", "description": "Alias for target uid_ref." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.refusal_explain",
            "Explain refusal-pack failures for a manifest.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "query": { "type": "string", "description": "Optional exit code, refusal code, or family ID filter." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.propose_rotation",
            "Return a rotation plan and unsigned receipt.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "target_uid_ref": { "type": "string", "description": "Record uid_ref or Keeper UID to rotate." },
                        "record_uid": { "type": "string", "description": "Alias for target_uid_ref." },
                        "schedule": { "type": "string", "description": "Proposed rotation cadence (e.g. '30d', '24h')." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.propose_revoke",
            "Return a revoke plan and unsigned receipt.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "principal_id": { "type": "string", "description": "Principal UID, email, or uid_ref whose access will be revoked." },
                        "target_uid_ref": { "type": "string", "description": "Optional specific record uid_ref to scope revocation." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.propose_offboard",
            "Return an offboard plan and unsigned receipt.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "email_or_principal": { "type": "string", "description": "Principal email or UID to offboard." },
                        "transfer_to": { "type": "string", "description": "Optional target principal email/UID for ownership transfer." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.policy_check",
            "Run aggregate offline policy checks.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "is_sealed": { "type": "boolean", "description": "Explicitly mark manifest as sealed for offline evaluation." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.validate_manifest",
            "Validate a keeper-manifest YAML file (read-only).",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "include_paths": { "type": "array", "items": { "type": "string" }, "description": "Optional overlay manifest paths." },
                        "emit_canonical": { "type": "boolean", "description": "Include redacted canonical YAML output." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.plan_manifest",
            "Run keeper-manifest plan against a YAML file (read-only).",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "allow_delete": { "type": "boolean", "description": "Include managed delete candidates in the read-only plan." },
                        "explain": { "type": "boolean", "description": "Include per-change explanations." },
                        "state_from": { "type": "string", "description": "Optional baseline manifest path to seed in-memory MockProvider state." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.apply_manifest_dry",
            "Dry-run apply - shows proposed changes, never mutates.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "allow_delete": { "type": "boolean", "description": "Preview managed delete actions." },
                        "allow_plaintext_credentials": { "type": "boolean", "description": "Allow unsealed plaintext credentials during dry-run evaluation." },
                        "ack_sealed": { "type": "boolean", "description": "Acknowledge sealed manifest policy during dry-run evaluation." },
                        "explain": { "type": "boolean", "description": "Include per-change explanations." },
                        "state_from": { "type": "string", "description": "Optional baseline manifest path to seed in-memory MockProvider state." }
                    }),
                ),
                &[],
            ),
        ),
        (
            "keeper-manifest.list_families",
            "List all 58 registered manifest family IDs.",
            schema_obj(
                json!({
                    "tier": { "type": "string", "description": "Optional public_tier filter (supported, preview, upstream-gap)." },
                    "lane": { "type": "string", "description": "Optional execution lane filter." },
                    "live_only": { "type": "boolean", "description": "If true, list only families supporting live plan/apply." }
                }),
                &[],
            ),
        ),
        (
            "keeper-manifest.describe_family",
            "Describe a manifest family: schema, example, description.",
            schema_obj(
                json!({
                    "family": { "type": "string", "description": "Manifest family ID (e.g. 'keeper-vault.v1')." }
                }),
                &["family"],
            ),
        ),
        (
            "keeper-manifest.propose_keeper_ss_migration",
            "Ingest Keeper Secrets Scanner (ss) SARIF/JSON into Vault + secret-scanner-bridge.v1 plan.",
            schema_obj(
                json!({
                    "sarif_path": { "type": "string", "description": "Path to Keeper Secrets Scanner SARIF 2.1.0 or JSON file." },
                    "sarif_json": { "type": "string", "description": "Inline Keeper Secrets Scanner SARIF/JSON string." },
                    "sarif_base64": { "type": "string", "description": "Base64-encoded SARIF/JSON payload." }
                }),
                &[],
            ),
        ),
        (
            "keeper-manifest.propose_cyberark_import",
            "Preview Commander 18.1.9 pam project cyberark-import plan and kwargs.",
            schema_obj(
                json!({
                    "pvwa_host": { "type": "string", "description": "CyberArk PVWA hostname or HTTPS origin." },
                    "username": { "type": "string", "description": "Optional CyberArk username." },
                    "safes": { "type": "string", "description": "Optional comma-separated CyberArk safe filter." },
                    "folder": { "type": "string", "description": "Optional shared folder parameter (validated against importer capabilities)." },
                    "folder_mode": { "type": "string", "description": "Folder mapping mode (safe, ksm, exact, flat)." },
                    "verify_ssl": { "type": "boolean", "description": "Verify TLS certificates (default true)." },
                    "timeout": { "type": "integer", "description": "Request timeout in seconds (default 30)." },
                    "export_path": { "type": "string", "description": "Optional CyberArk JSON/CSV export file path." },
                    "export_content": { "type": "string", "description": "Optional inline CyberArk JSON/CSV export text." }
                }),
                &[],
            ),
        ),
        (
            "keeper-manifest.nhi_audit",
            "Audit Non-Human Identities across live KSM/Vault state or workspace manifests; report counts, tier compliance, and license optimization.",
            schema_obj(
                merge_props(
                    manifest_props(),
                    json!({
                        "manifest_paths": { "type": "array", "items": { "type": "string" }, "description": "Optional list of workspace manifest paths to audit." }
                    }),
                ),
                &[],
            ),
        ),
    ];

    specs
        .into_iter()
        .map(|(name, desc, input_schema)| ToolDefinition {
            name: name.to_string(),
            description: desc.to_string(),
            input_schema,
            annotations: ToolAnnotations::default(),
        })
        .collect()
}

/// Normalize canonical, underscore (`keeper_manifest_<name>`), or bare (`<name>`) tool names.
pub fn canonicalize_tool_name(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if let Some(&exact) = CANONICAL_TOOL_NAMES.iter().find(|&&c| c == trimmed) {
        return Some(exact);
    }
    let stripped = trimmed
        .strip_prefix("keeper-manifest.")
        .or_else(|| trimmed.strip_prefix("keeper_manifest_"))
        .or_else(|| trimmed.strip_prefix("keeper-manifest_"))
        .or_else(|| trimmed.strip_prefix("keeper_manifest."))
        .unwrap_or(trimmed);
    let norm_tail = stripped.to_ascii_lowercase().replace('-', "_");
    CANONICAL_TOOL_NAMES.iter().copied().find(|cand| {
        cand.strip_prefix("keeper-manifest.") == Some(norm_tail.as_str())
    })
}

// ============================================================================
// Safe Read-Only File, Base64 & Manifest Context Helpers
// ============================================================================

fn arg_str<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    let obj = args.as_object()?;
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str).map(str::trim))
        .filter(|s| !s.is_empty())
}

fn arg_bool(args: &Value, keys: &[&str], default: bool) -> bool {
    let Some(obj) = args.as_object() else {
        return default;
    };
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_bool))
        .unwrap_or(default)
}

fn decode_b64_utf8(encoded: &str) -> Result<String, KmError> {
    let clean = encoded.trim();
    let bytes = BASE64
        .decode(clean)
        .or_else(|_| URL_SAFE_NO_PAD.decode(clean.trim_end_matches('=')))
        .map_err(|e| KmError::manifest(format!("invalid base64 payload: {e}")))?;
    String::from_utf8(bytes)
        .map_err(|e| KmError::manifest(format!("base64 payload is not valid UTF-8: {e}")))
}

fn resolve_safe_path(raw_path: &str, cfg: &McpServerConfig) -> Result<PathBuf, KmError> {
    if raw_path.contains('\0') {
        return Err(KmError::manifest("path contains forbidden NUL byte"));
    }
    let candidate = Path::new(raw_path);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else if let Some(ref root) = cfg.workspace_root {
        root.join(candidate)
    } else {
        candidate.to_path_buf()
    };

    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(KmError::manifest(format!(
                "path traversal ('..') is forbidden: {}",
                redact_str(raw_path)
            )));
        }
    }

    if let Some(ref root) = cfg.workspace_root {
        let canon_root = std::fs::canonicalize(root).map_err(|e| {
            KmError::manifest(format!("workspace_root is inaccessible: {e}"))
        })?;
        let meta = std::fs::symlink_metadata(&joined).map_err(|_| {
            KmError::manifest(format!("path does not exist: {}", redact_str(raw_path)))
        })?;
        if meta.file_type().is_symlink() {
            return Err(KmError::manifest(format!(
                "refusing symlinked path: {}",
                redact_str(raw_path)
            )));
        }
        let canon_target = std::fs::canonicalize(&joined).map_err(|e| {
            KmError::manifest(format!("failed resolving path: {e}"))
        })?;
        if !canon_target.starts_with(&canon_root) {
            return Err(KmError::manifest(format!(
                "path escapes configured workspace_root: {}",
                redact_str(raw_path)
            )));
        }
        return Ok(canon_target);
    }

    if let Ok(meta) = std::fs::symlink_metadata(&joined) {
        if meta.file_type().is_symlink() {
            return Err(KmError::manifest(format!(
                "refusing symlinked path: {}",
                redact_str(raw_path)
            )));
        }
    }

    Ok(joined)
}

#[derive(Debug, Clone)]
struct LoadedMcpManifest {
    source_label: String,
    base_path: PathBuf,
    manifest_name: String,
    raw_merged: Value,
    raw_stripped: Value,
    canonical_doc: Option<Value>,
    family: Option<String>,
    validation_error: Option<KmError>,
    lock_intents: LockIntentMap,
    is_sealed: bool,
}

fn strip_sealed_top_key(mut doc: Value) -> Value {
    if let Some(obj) = doc.as_object_mut() {
        obj.remove("sealed");
    }
    doc
}

fn load_optional_manifest(
    args: &Value,
    cfg: &McpServerConfig,
) -> Result<Option<LoadedMcpManifest>, KmError> {
    if let Some(doc_obj) = args.get("document").filter(|v| v.is_object()) {
        return build_loaded_manifest(doc_obj.clone(), "<inline-document>", None).map(Some);
    }
    if let Some(inline_text) = arg_str(args, &["manifest_yaml", "manifest_json", "yaml", "content"]) {
        if inline_text.len() > 2 * 1024 * 1024 {
            return Err(KmError::manifest("inline manifest exceeds 2 MiB size limit"));
        }
        let is_json = inline_text.trim_start().starts_with('{');
        let parsed = parse_raw_manifest_text(inline_text, is_json)?;
        return build_loaded_manifest(parsed, "<inline-manifest>", None).map(Some);
    }
    if let Some(b64_text) = arg_str(args, &["manifest_base64", "content_base64"]) {
        if b64_text.len() > 3 * 1024 * 1024 {
            return Err(KmError::manifest("inline base64 manifest exceeds 3 MiB size limit"));
        }
        let decoded = decode_b64_utf8(b64_text)?;
        if decoded.len() > 2 * 1024 * 1024 {
            return Err(KmError::manifest("decoded base64 manifest exceeds 2 MiB size limit"));
        }
        let is_json = decoded.trim_start().starts_with('{');
        let parsed = parse_raw_manifest_text(&decoded, is_json)?;
        return build_loaded_manifest(parsed, "<base64-manifest>", None).map(Some);
    }

    let raw_path_opt = arg_str(args, &["manifest_path", "path", "file", "manifest"])
        .map(ToOwned::to_owned)
        .or_else(|| {
            cfg.default_manifest_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
        });

    let Some(raw_path) = raw_path_opt else {
        return Ok(None);
    };

    let base_path = resolve_safe_path(&raw_path, cfg)?;
    let text = read_manifest_text_safe(&base_path)?;
    let is_json = base_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let mut merged = parse_raw_manifest_text(&text, is_json)?;

    if let Some(inc_arr) = args
        .get("include_paths")
        .or_else(|| args.get("includes"))
        .and_then(Value::as_array)
    {
        for inc_val in inc_arr {
            if let Some(inc_raw) = inc_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let inc_path = resolve_safe_path(inc_raw, cfg)?;
                let inc_text = read_manifest_text_safe(&inc_path)?;
                let inc_json = inc_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"));
                let overlay = parse_raw_manifest_text(&inc_text, inc_json)?;
                merged = dict_merge(&merged, &overlay);
            }
        }
    }

    let label = base_path.to_string_lossy().into_owned();
    build_loaded_manifest(merged, &label, Some(base_path)).map(Some)
}

fn load_required_manifest(
    args: &Value,
    cfg: &McpServerConfig,
) -> Result<LoadedMcpManifest, KmError> {
    load_optional_manifest(args, cfg)?.ok_or_else(|| KmError::Manifest {
        reason: "manifest_path or inline manifest_yaml is required".to_string(),
        next_action: Some("pass 'manifest_path' pointing to a YAML/JSON manifest".to_string()),
    })
}

fn build_loaded_manifest(
    merged: Value,
    source_label: &str,
    path_opt: Option<PathBuf>,
) -> Result<LoadedMcpManifest, KmError> {
    let base_path = path_opt
        .clone()
        .unwrap_or_else(|| PathBuf::from("inline-manifest.yaml"));
    let manifest_name = merged
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            base_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("manifest")
                .to_string()
        });
    let is_sealed = is_sealed_manifest(&merged, path_opt.as_deref());
    let (without_locks, lock_intents) = extract_lock_intents(&merged)?;
    let raw_stripped = strip_sealed_top_key(without_locks);

    let (canonical_doc, family, validation_error) = match canonicalize_document(&raw_stripped) {
        Ok(canon) => match validate_manifest_document(&canon) {
            Ok(fam) => (Some(canon), Some(fam), None),
            Err(err) => {
                let fallback_fam = resolve_manifest_family(&canon).ok().or_else(|| {
                    canon
                        .get("schema")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_string())
                });
                (Some(canon), fallback_fam, Some(err))
            }
        },
        Err(err) => (None, None, Some(err)),
    };

    Ok(LoadedMcpManifest {
        source_label: source_label.to_string(),
        base_path,
        manifest_name,
        raw_merged: merged,
        raw_stripped,
        canonical_doc,
        family,
        validation_error,
        lock_intents,
        is_sealed,
    })
}

fn is_live_provider_cfg(cfg: &McpServerConfig) -> bool {
    matches!(
        cfg.provider.trim().to_ascii_lowercase().as_str(),
        "kpr" | "commander"
    )
}

async fn connect_mcp_kpr(cfg: &McpServerConfig) -> Result<KprProvider, KmError> {
    let kpr_cfg = KprConnectConfig {
        kpr_config_path: cfg.kpr_config_path.clone(),
        commander_config_path: cfg.commander_config_path.clone(),
        folder_uid: cfg.folder_uid.clone(),
        ksm_creds_record_uid: cfg.ksm_creds_record_uid.clone(),
        ksm_config_path: cfg.ksm_config_path.clone(),
    };
    KprProvider::connect(&kpr_cfg).await
}

async fn discover_readonly_records(cfg: &McpServerConfig) -> Result<Vec<LiveRecord>, KmError> {
    let mut records: Vec<LiveRecord> = cfg
        .preloaded_records
        .iter()
        .filter(|r| !is_internal_km_sidecar(r))
        .cloned()
        .collect();
    if is_live_provider_cfg(cfg) {
        let kpr = connect_mcp_kpr(cfg).await?;
        let live = kpr.discover_vault_records().await?;
        records.extend(live.into_iter().filter(|r| !is_internal_km_sidecar(r)));
    }
    Ok(records)
}

async fn discover_live_principal_doc(kpr: &KprProvider) -> Value {
    let snap = kpr.discover_governance_snapshot(false).await;
    let ksm_val = if let Ok(empty_ksm) = KsmManifestV1::from_document(&json!({ "schema": KSM_FAMILY })) {
        kpr.discover_ksm_state(&empty_ksm, "mcp-principals")
            .await
            .ok()
            .and_then(|m| serde_json::to_value(m).ok())
            .unwrap_or_else(|| json!({}))
    } else {
        json!({})
    };

    let users: Vec<Value> = snap["users"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|u| {
                    json!({
                        "uid": u["email"],
                        "email": u["email"],
                        "name": u.get("full_name").filter(|v| !v.is_null()).unwrap_or(&u["email"]),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let roles: Vec<Value> = snap["roles"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|r| {
                    json!({
                        "uid": r["role_id"].to_string(),
                        "name": r["name"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let teams: Vec<Value> = snap["teams"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|t| {
                    json!({
                        "uid": t["team_uid"],
                        "name": t["name"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    json!({
        "users": users,
        "roles": roles,
        "teams": teams,
        "apps": ksm_val.get("apps").cloned().unwrap_or_else(|| json!([])),
        "record_shares": ksm_val.get("record_shares").cloned().unwrap_or_else(|| json!([])),
    })
}

fn finalize_tool_payload(
    canonical_name: &str,
    args: &Value,
    mut payload: Value,
    is_error: bool,
) -> (Value, bool) {
    let redacted_args = redact_value(args);
    if !payload.is_object() {
        payload = json!({ "data": payload });
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.entry("mutation".to_string())
            .or_insert(Value::Bool(false));
        obj.entry("applied".to_string())
            .or_insert(Value::Bool(false));
        obj.insert("redacted".to_string(), Value::Bool(true));
        obj.remove("receipt");
    }
    let scrubbed_body = redact_value(&payload);
    let receipt = build_receipt(canonical_name, &redacted_args, &scrubbed_body);
    let mut final_val = scrubbed_body;
    if let Some(obj) = final_val.as_object_mut() {
        obj.insert("receipt".to_string(), receipt);
    }
    (redact_value(&final_val), is_error)
}

fn error_tool_payload(canonical_name: &str, args: &Value, err: &KmError) -> (Value, bool) {
    let body = json!({
        "ok": false,
        "exit_code": err.exit_code(),
        "error": redact_str(&err.format_with_hint()),
        "mutation": false,
        "applied": false,
        "redacted": true,
    });
    finalize_tool_payload(canonical_name, args, body, true)
}

/// Dispatch one of the 17 canonical read/propose MCP tools and return `(redacted_payload, is_error)`.
pub async fn call_tool(
    canonical_name: &str,
    args: &Value,
    cfg: &McpServerConfig,
) -> (Value, bool) {
    if args.get("mutate") == Some(&Value::Bool(true))
        || args.get("apply") == Some(&Value::Bool(true))
        || args.get("live_write") == Some(&Value::Bool(true))
    {
        let err = KmError::capability(
            "MCP server enforces strict read/propose safety: live writes and mutations are forbidden",
            Some("omit apply/mutate flags and execute changes outside MCP via keeper-manifest CLI".to_string()),
        );
        return error_tool_payload(canonical_name, args, &err);
    }

    let result: Result<(Value, bool), KmError> = match canonical_name {
        "keeper-manifest.list_records" => tool_list_records(args, cfg).await.map(|v| (v, false)),
        "keeper-manifest.inspect_record" => tool_inspect_record(args, cfg).await,
        "keeper-manifest.list_principals" => tool_list_principals(args, cfg).await.map(|v| (v, false)),
        "keeper-manifest.blast_radius" => tool_blast_radius(args, cfg).await,
        "keeper-manifest.refusal_explain" => tool_refusal_explain(args, cfg).map(|v| (v, false)),
        "keeper-manifest.propose_rotation" => tool_propose_rotation(args, cfg),
        "keeper-manifest.propose_revoke" => tool_propose_revoke(args, cfg),
        "keeper-manifest.propose_offboard" => tool_propose_offboard(args, cfg),
        "keeper-manifest.policy_check" => tool_policy_check(args, cfg).map(|v| (v, false)),
        "keeper-manifest.validate_manifest" => tool_validate_manifest(args, cfg).map(|v| (v, false)),
        "keeper-manifest.plan_manifest" => tool_plan_manifest(args, cfg).await.map(|v| (v, false)),
        "keeper-manifest.apply_manifest_dry" => tool_apply_manifest_dry(args, cfg).await,
        "keeper-manifest.list_families" => Ok((tool_list_families(args), false)),
        "keeper-manifest.describe_family" => tool_describe_family(args),
        "keeper-manifest.propose_keeper_ss_migration" => {
            tool_propose_keeper_ss_migration(args, cfg).map(|v| (v, false))
        }
        "keeper-manifest.propose_cyberark_import" => {
            tool_propose_cyberark_import(args, cfg).map(|v| (v, false))
        }
        "keeper-manifest.nhi_audit" => tool_nhi_audit(args, cfg).await.map(|v| (v, false)),
        unknown => Err(KmError::manifest(format!("unsupported MCP tool '{unknown}'"))),
    };

    match result {
        Ok((payload, is_err)) => finalize_tool_payload(canonical_name, args, payload, is_err),
        Err(err) => error_tool_payload(canonical_name, args, &err),
    }
}

// ============================================================================
// Tool Implementations (1..9)
// ============================================================================

fn extract_manifest_record_items(doc: &Value) -> Vec<Map<String, Value>> {
    const SECTIONS: &[&str] = &[
        "records",
        "resources",
        "gateways",
        "pam_configurations",
        "users",
        "apps",
        "applications",
        "shared_folders",
        "folders",
        "profiles",
        "policies",
        "agents",
        "servers",
        "skills",
    ];
    let mut out = Vec::new();
    let Some(root) = doc.as_object() else {
        return out;
    };
    for &sec in SECTIONS {
        if let Some(arr) = root.get(sec).and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_object) {
                let mut cloned = item.clone();
                cloned
                    .entry("_section".to_string())
                    .or_insert_with(|| Value::String(sec.to_string()));
                out.push(cloned);
            }
        }
    }
    out
}

fn summarize_record_metadata(item: &Map<String, Value>) -> Value {
    let uid_ref = item.get("uid_ref").and_then(Value::as_str).map(redact_str);
    let uid = item
        .get("keeper_uid")
        .or_else(|| item.get("uid"))
        .and_then(Value::as_str)
        .map(redact_str);
    let title = item
        .get("title")
        .or_else(|| item.get("name"))
        .or_else(|| item.get("uid_ref"))
        .and_then(Value::as_str)
        .map(redact_str)
        .unwrap_or_default();
    let rtype = item
        .get("type")
        .or_else(|| item.get("record_type"))
        .or_else(|| item.get("resource_type"))
        .or_else(|| item.get("pam_type"))
        .or_else(|| item.get("_section"))
        .and_then(Value::as_str)
        .unwrap_or("record");
    let folder = item
        .get("folder_ref")
        .or_else(|| item.get("folder_uid"))
        .and_then(Value::as_str)
        .map(redact_str);
    let field_types: Vec<String> = item
        .get("fields")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|f| f.get("type").and_then(Value::as_str).map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();

    json!({
        "uid_ref": uid_ref,
        "uid": uid,
        "title": title,
        "type": rtype,
        "folder_ref": folder,
        "field_count": field_types.len(),
        "field_types": field_types,
    })
}

async fn tool_list_records(args: &Value, cfg: &McpServerConfig) -> Result<Value, KmError> {
    let live_records = discover_readonly_records(cfg).await?;
    let loaded_opt = load_optional_manifest(args, cfg)?;

    let type_filter = arg_str(args, &["record_type", "type", "kind"]);
    let folder_filter = arg_str(args, &["folder_ref", "folder_uid", "folder"]);
    let query_re = match arg_str(args, &["query", "filter"]) {
        Some(q) => Some(
            RegexBuilder::new(&regex::escape(q))
                .case_insensitive(true)
                .build()
                .map_err(|e| KmError::manifest(format!("invalid query pattern: {e}")))?,
        ),
        None => None,
    };
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize);

    let mut rows: Vec<Value> = Vec::new();
    for lr in &live_records {
        let marker_uref = lr
            .marker
            .as_ref()
            .and_then(|m| m.get("uid_ref"))
            .and_then(Value::as_str)
            .map(redact_str);
        rows.push(json!({
            "uid_ref": marker_uref,
            "uid": redact_str(&lr.keeper_uid),
            "title": redact_str(&lr.title),
            "type": lr.resource_type,
            "folder_ref": lr.folder_uid.as_deref().map(redact_str),
            "managed": lr.marker.is_some(),
            "source": "live_or_preloaded",
        }));
    }

    let mut family = None;
    if let Some(ref m) = loaded_opt {
        family = m.family.clone();
        let doc = m.canonical_doc.as_ref().unwrap_or(&m.raw_stripped);
        for item in extract_manifest_record_items(doc) {
            rows.push(summarize_record_metadata(&item));
        }
    }

    rows.retain(|r| {
        if let Some(tf) = type_filter {
            if !r["type"]
                .as_str()
                .is_some_and(|t| t.eq_ignore_ascii_case(tf))
            {
                return false;
            }
        }
        if let Some(ff) = folder_filter {
            if !r["folder_ref"].as_str().is_some_and(|f| f.contains(ff)) {
                return false;
            }
        }
        if let Some(ref re) = query_re {
            let hay_title = r["title"].as_str().unwrap_or("");
            let hay_uref = r["uid_ref"].as_str().unwrap_or("");
            let hay_uid = r["uid"].as_str().unwrap_or("");
            if !re.is_match(hay_title) && !re.is_match(hay_uref) && !re.is_match(hay_uid) {
                return false;
            }
        }
        true
    });

    let total = rows.len();
    if let Some(lim) = limit {
        rows.truncate(lim);
    }

    Ok(json!({
        "records": rows,
        "count": rows.len(),
        "total": total,
        "family": family,
        "redacted": true,
    }))
}

async fn tool_inspect_record(
    args: &Value,
    cfg: &McpServerConfig,
) -> Result<(Value, bool), KmError> {
    let Some(target) = arg_str(args, &["uid_ref", "uid", "record_uid", "target", "title"]) else {
        return Err(KmError::manifest(
            "inspect_record requires 'uid_ref' (or 'uid' / 'record_uid' / 'title')",
        ));
    };

    let live_records = discover_readonly_records(cfg).await?;
    for lr in &live_records {
        let marker_uref = lr
            .marker
            .as_ref()
            .and_then(|m| m.get("uid_ref"))
            .and_then(Value::as_str);
        if lr.keeper_uid == target
            || marker_uref == Some(target)
            || lr.title.eq_ignore_ascii_case(target)
        {
            let scrubbed = redact_value(&serde_json::to_value(lr).unwrap_or(Value::Null));
            return Ok((
                json!({
                    "found": true,
                    "uid_ref": marker_uref.map(redact_str),
                    "keeper_uid": redact_str(&lr.keeper_uid),
                    "record": scrubbed,
                    "redacted": true,
                }),
                false,
            ));
        }
    }

    if let Some(m) = load_optional_manifest(args, cfg)? {
        let doc = m.canonical_doc.as_ref().unwrap_or(&m.raw_stripped);
        for mut item in extract_manifest_record_items(doc) {
            item.remove("_section");
            let uref = item
                .get("uid_ref")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let matched = uref.as_deref() == Some(target)
                || item.get("uid").and_then(Value::as_str) == Some(target)
                || item
                    .get("title")
                    .or_else(|| item.get("name"))
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.eq_ignore_ascii_case(target));
            if matched {
                let scrubbed = redact_value(&Value::Object(item));
                return Ok((
                    json!({
                        "found": true,
                        "uid_ref": uref.as_deref().map(redact_str),
                        "family": m.family,
                        "record": scrubbed,
                        "redacted": true,
                    }),
                    false,
                ));
            }
        }
    }

    Ok((
        json!({
            "found": false,
            "target": redact_str(target),
            "record": Value::Null,
            "redacted": true,
        }),
        false,
    ))
}

async fn tool_list_principals(args: &Value, cfg: &McpServerConfig) -> Result<Value, KmError> {
    let mut docs = Vec::new();
    let live_records = if is_live_provider_cfg(cfg) {
        let kpr = connect_mcp_kpr(cfg).await?;
        let mut recs: Vec<LiveRecord> = cfg
            .preloaded_records
            .iter()
            .filter(|r| !is_internal_km_sidecar(r))
            .cloned()
            .collect();
        let live = kpr.discover_vault_records().await?;
        recs.extend(live.into_iter().filter(|r| !is_internal_km_sidecar(r)));
        docs.push(discover_live_principal_doc(&kpr).await);
        recs
    } else {
        discover_readonly_records(cfg).await?
    };
    if let Some(m) = load_optional_manifest(args, cfg)? {
        docs.push(m.canonical_doc.unwrap_or(m.raw_stripped));
    }
    let kind_filter = arg_str(args, &["kind", "kind_filter", "type"]);
    Ok(list_principals(&live_records, &docs, kind_filter))
}

async fn tool_blast_radius(
    args: &Value,
    cfg: &McpServerConfig,
) -> Result<(Value, bool), KmError> {
    let Some(target) = arg_str(args, &["target", "uid_ref", "uid", "record_uid", "principal"])
    else {
        return Err(KmError::manifest(
            "blast_radius requires 'target' (or 'uid_ref' / 'uid' / 'record_uid')",
        ));
    };
    let mut docs = Vec::new();
    let live_records = if is_live_provider_cfg(cfg) {
        let kpr = connect_mcp_kpr(cfg).await?;
        let mut recs: Vec<LiveRecord> = cfg
            .preloaded_records
            .iter()
            .filter(|r| !is_internal_km_sidecar(r))
            .cloned()
            .collect();
        let live = kpr.discover_vault_records().await?;
        recs.extend(live.into_iter().filter(|r| !is_internal_km_sidecar(r)));
        docs.push(discover_live_principal_doc(&kpr).await);
        recs
    } else {
        discover_readonly_records(cfg).await?
    };
    if let Some(m) = load_optional_manifest(args, cfg)? {
        docs.push(m.canonical_doc.unwrap_or(m.raw_stripped));
    }
    Ok((blast_radius(&live_records, &docs, target), false))
}

fn tool_refusal_explain(args: &Value, cfg: &McpServerConfig) -> Result<Value, KmError> {
    let query_owned = arg_str(args, &["query", "code", "family"])
        .map(ToOwned::to_owned)
        .or_else(|| {
            args.get("exit_code")
                .and_then(Value::as_i64)
                .map(|n| n.to_string())
        });
    let mut base = refusal_explain(query_owned.as_deref());
    if let Some(m) = load_optional_manifest(args, cfg)? {
        let doc = m.canonical_doc.as_ref().unwrap_or(&m.raw_stripped);
        let fam = m.family.as_deref().unwrap_or("");
        let pol = policy_check(doc, fam, m.is_sealed);
        if let Some(obj) = base.as_object_mut() {
            obj.insert("manifest_policy".to_string(), pol);
        }
    }
    Ok(base)
}

fn tool_propose_rotation(args: &Value, cfg: &McpServerConfig) -> Result<(Value, bool), KmError> {
    let Some(target) = arg_str(args, &["target_uid_ref", "record_uid", "uid_ref", "uid", "target"])
    else {
        return Err(KmError::manifest(
            "propose_rotation requires 'target_uid_ref' (or 'record_uid' / 'uid_ref')",
        ));
    };
    let schedule = arg_str(args, &["schedule", "cadence", "interval"]);
    let doc_opt = load_optional_manifest(args, cfg)?
        .map(|m| m.canonical_doc.unwrap_or(m.raw_stripped));
    Ok((propose_rotation(target, schedule, doc_opt.as_ref()), false))
}

fn tool_propose_revoke(args: &Value, cfg: &McpServerConfig) -> Result<(Value, bool), KmError> {
    let Some(principal) = arg_str(
        args,
        &["principal_id", "principal", "principal_uid", "email", "user"],
    ) else {
        return Err(KmError::manifest(
            "propose_revoke requires 'principal_id' (or 'principal' / 'email')",
        ));
    };
    let target = arg_str(args, &["target_uid_ref", "record_uid", "uid_ref", "uid"]);
    let doc_opt = load_optional_manifest(args, cfg)?
        .map(|m| m.canonical_doc.unwrap_or(m.raw_stripped));
    Ok((propose_revoke(principal, target, doc_opt.as_ref()), false))
}

fn tool_propose_offboard(args: &Value, cfg: &McpServerConfig) -> Result<(Value, bool), KmError> {
    let Some(principal) = arg_str(
        args,
        &["email_or_principal", "principal", "principal_id", "email", "user"],
    ) else {
        return Err(KmError::manifest(
            "propose_offboard requires 'email_or_principal' (or 'principal' / 'email')",
        ));
    };
    let transfer_to = arg_str(args, &["transfer_to", "new_owner", "delegate"]);
    let doc_opt = load_optional_manifest(args, cfg)?
        .map(|m| m.canonical_doc.unwrap_or(m.raw_stripped));
    Ok((
        propose_offboard(principal, transfer_to, doc_opt.as_ref()),
        false,
    ))
}

fn tool_policy_check(args: &Value, cfg: &McpServerConfig) -> Result<Value, KmError> {
    let m = load_required_manifest(args, cfg)?;
    let is_sealed = arg_bool(args, &["is_sealed", "sealed"], m.is_sealed);
    let doc = m.canonical_doc.as_ref().unwrap_or(&m.raw_stripped);
    let fam = m.family.as_deref().unwrap_or("");
    Ok(policy_check(doc, fam, is_sealed))
}

// ============================================================================
// Tool Implementations (10..17)
// ============================================================================

fn tool_validate_manifest(args: &Value, cfg: &McpServerConfig) -> Result<Value, KmError> {
    let m = load_required_manifest(args, cfg)?;
    let emit_canonical = arg_bool(args, &["emit_canonical"], false);
    let plaintext_warnings = if m.is_sealed {
        0
    } else {
        find_plaintext_credentials(&m.raw_merged).len()
    };

    if let Some(ref err) = m.validation_error {
        return Ok(json!({
            "ok": false,
            "valid": false,
            "exit_code": err.exit_code(),
            "family": m.family,
            "manifest_path": redact_str(&m.source_label),
            "is_sealed": m.is_sealed,
            "plaintext_credential_warnings": plaintext_warnings,
            "error": redact_str(&err.format_with_hint()),
        }));
    }

    let doc = m.canonical_doc.as_ref().unwrap_or(&m.raw_stripped);
    let family = m.family.clone().unwrap_or_default();
    let mut stages = vec!["json_schema", "semantic_rules"];
    let uid_ref_count: usize;

    if family == VAULT_FAMILY {
        match VaultManifestV1::from_document(doc) {
            Ok(vm) => match vault_record_apply_order(&vm) {
                Ok(_) => {
                    stages.extend(["typed_model", "uid_ref_graph"]);
                    uid_ref_count = vm.iter_uid_refs().len();
                }
                Err(err) => {
                    return Ok(json!({
                        "ok": false,
                        "valid": false,
                        "exit_code": err.exit_code(),
                        "family": family,
                        "manifest_path": redact_str(&m.source_label),
                        "error": redact_str(&err.format_with_hint()),
                    }));
                }
            },
            Err(err) => {
                return Ok(json!({
                    "ok": false,
                    "valid": false,
                    "exit_code": err.exit_code(),
                    "family": family,
                    "manifest_path": redact_str(&m.source_label),
                    "error": redact_str(&err.format_with_hint()),
                }));
            }
        }
    } else if family == KSM_FAMILY {
        match KsmManifestV1::from_document(doc) {
            Ok(km) => match ksm_apply_order(&km) {
                Ok(_) => {
                    stages.extend(["typed_model", "uid_ref_graph"]);
                    uid_ref_count = km.iter_uid_refs().len();
                }
                Err(err) => {
                    return Ok(json!({
                        "ok": false,
                        "valid": false,
                        "exit_code": err.exit_code(),
                        "family": family,
                        "manifest_path": redact_str(&m.source_label),
                        "error": redact_str(&err.format_with_hint()),
                    }));
                }
            },
            Err(err) => {
                return Ok(json!({
                    "ok": false,
                    "valid": false,
                    "exit_code": err.exit_code(),
                    "family": family,
                    "manifest_path": redact_str(&m.source_label),
                    "error": redact_str(&err.format_with_hint()),
                }));
            }
        }
    } else {
        stages.push("typed_model");
        uid_ref_count = extract_manifest_record_items(doc).len();
    }

    let mut out = json!({
        "ok": true,
        "valid": true,
        "exit_code": 0,
        "family": family,
        "manifest_path": redact_str(&m.source_label),
        "is_sealed": m.is_sealed,
        "uid_ref_count": uid_ref_count,
        "plaintext_credential_warnings": plaintext_warnings,
        "stages_completed": stages,
    });
    if emit_canonical {
        let scrubbed_doc = redact_value(doc);
        if let Ok(yaml_str) = serde_yaml::to_string(&scrubbed_doc) {
            if let Some(obj) = out.as_object_mut() {
                obj.insert("canonical_yaml".to_string(), Value::String(yaml_str));
            }
        }
    }
    Ok(out)
}

fn build_readonly_mock_live_state(
    family: &str,
    state_from_raw: Option<&str>,
    target_manifest_name: &str,
    cfg: &McpServerConfig,
) -> Result<(Value, MockProvider), KmError> {
    let mut mock = MockProvider::new(Some(target_manifest_name));
    mock.fail_after_mutations = None;

    if let Some(seed_raw) = state_from_raw {
        let seed_path = resolve_safe_path(seed_raw, cfg)?;
        let seed_text = read_manifest_text_safe(&seed_path)?;
        let seed_is_json = seed_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let seed_parsed = parse_raw_manifest_text(&seed_text, seed_is_json)?;
        let seed_label = seed_path.to_string_lossy().into_owned();
        let seed_loaded = build_loaded_manifest(
            seed_parsed,
            &seed_label,
            Some(seed_path),
        )?;
        if let Some(err) = seed_loaded.validation_error {
            return Err(err);
        }
        if seed_loaded.family.as_deref() != Some(VAULT_FAMILY) {
            return Err(KmError::capability(
                "state_from seeding supports keeper-vault.v1 manifests only",
                Some("provide a keeper-vault.v1 baseline manifest or omit state_from".to_string()),
            ));
        }
        let seed_doc = seed_loaded
            .canonical_doc
            .as_ref()
            .unwrap_or(&seed_loaded.raw_stripped);
        let seed_vm = VaultManifestV1::from_document(seed_doc)?;
        let seed_order = vault_record_apply_order(&seed_vm)?;
        let seed_changes = compute_vault_diff(
            &seed_vm,
            &mock.discover(),
            &seed_loaded.manifest_name,
            true,
            false,
        )?;
        let mut seed_plan = Plan::new(seed_loaded.manifest_name, seed_changes, seed_order);
        seed_plan.allow_delete = true;
        let _ = mock.apply_vault_plan(&seed_plan, false, None)?;
        mock.restamp_managed_manifest_name(target_manifest_name);
        let state_val = serde_json::to_value(mock.discover()).unwrap_or(Value::Null);
        return Ok((state_val, mock));
    }

    if family == KSM_FAMILY && !cfg.preloaded_ksm_state.is_null() {
        return Ok((cfg.preloaded_ksm_state.clone(), mock));
    }
    if !cfg.preloaded_records.is_empty() {
        for r in &cfg.preloaded_records {
            mock.records.insert(r.keeper_uid.clone(), r.clone());
        }
        let state_val = serde_json::to_value(&cfg.preloaded_records).unwrap_or(Value::Null);
        return Ok((state_val, mock));
    }

    Ok((Value::Null, mock))
}

async fn tool_plan_manifest(args: &Value, cfg: &McpServerConfig) -> Result<Value, KmError> {
    let m = load_required_manifest(args, cfg)?;
    if let Some(err) = m.validation_error {
        return Err(err);
    }
    let family = m.family.clone().unwrap_or_default();
    let doc = m.canonical_doc.as_ref().unwrap_or(&m.raw_stripped);
    let allow_delete = arg_bool(args, &["allow_delete"], false);
    let explain = arg_bool(args, &["explain"], true);
    let state_from = arg_str(args, &["state_from"]);
    let use_live = state_from.is_none() && is_live_provider_cfg(cfg);
    let workdir = m.base_path.parent().unwrap_or_else(|| Path::new("."));

    let live_state = if use_live {
        let kpr = connect_mcp_kpr(cfg).await?;
        kpr.discover_any_family(&family, doc, &m.manifest_name, workdir)
            .await?
    } else {
        let (st, _mock) =
            build_readonly_mock_live_state(&family, state_from, &m.manifest_name, cfg)?;
        st
    };

    let plan = compute_any_family_plan(
        &family,
        doc,
        &live_state,
        &m.manifest_name,
        allow_delete,
        use_live,
    )?;

    let lock_warnings = if m.lock_intents.is_empty() {
        Vec::new()
    } else {
        check_plan_against_locks(&plan, &m.lock_intents, &m.base_path, true)?
            .into_iter()
            .map(|w| redact_str(&w))
            .collect()
    };

    let mut out = plan.to_json_value(explain);
    if let Some(obj) = out.as_object_mut() {
        obj.insert("ok".to_string(), Value::Bool(true));
        obj.insert("family".to_string(), Value::String(family.clone()));
        obj.insert(
            "provider".to_string(),
            Value::String(if use_live {
                cfg.provider.trim().to_ascii_lowercase()
            } else {
                "mock".to_string()
            }),
        );
        obj.insert(
            "manifest_path".to_string(),
            Value::String(redact_str(&m.source_label)),
        );
        obj.insert("exit_code".to_string(), json!(plan.exit_code()));
        obj.insert("lock_warnings".to_string(), json!(lock_warnings));
        obj.insert("applied".to_string(), Value::Bool(false));
        obj.insert("mutation".to_string(), Value::Bool(false));
        if family == APPLY_ENVELOPE_FAMILY {
            if let Ok(env_json) = render_apply_envelope_plan_json(
                doc,
                &live_state,
                &m.manifest_name,
                allow_delete,
                use_live,
                explain,
            ) {
                obj.insert("envelope_plan".to_string(), redact_value(&env_json));
            }
        }
    }
    Ok(out)
}

async fn tool_apply_manifest_dry(
    args: &Value,
    cfg: &McpServerConfig,
) -> Result<(Value, bool), KmError> {
    if args.get("dry_run") == Some(&Value::Bool(false)) {
        return Err(KmError::capability(
            "apply_manifest_dry refuses dry_run=false: MCP server never mutates live or persistent state",
            Some("omit dry_run=false; execute approved applies via keeper-manifest CLI".to_string()),
        ));
    }

    let m = load_required_manifest(args, cfg)?;
    if let Some(err) = m.validation_error {
        return Err(err);
    }
    let allow_delete = arg_bool(args, &["allow_delete"], false);
    let allow_plaintext = arg_bool(args, &["allow_plaintext_credentials"], false);
    let ack_sealed = arg_bool(args, &["ack_sealed"], false);
    let explain = arg_bool(args, &["explain"], true);
    let state_from = arg_str(args, &["state_from"]);
    let use_live = state_from.is_none() && is_live_provider_cfg(cfg);
    let workdir = m.base_path.parent().unwrap_or_else(|| Path::new("."));

    let _ = enforce_apply_credential_policy(
        &m.raw_stripped,
        m.is_sealed,
        allow_plaintext,
        ack_sealed,
        true,
    )?;

    let family = m.family.clone().unwrap_or_default();
    let doc = m.canonical_doc.as_ref().unwrap_or(&m.raw_stripped);
    let (live_state, mut mock) = if use_live {
        let kpr = connect_mcp_kpr(cfg).await?;
        let st = kpr
            .discover_any_family(&family, doc, &m.manifest_name, workdir)
            .await?;
        (st, MockProvider::new(Some(&m.manifest_name)))
    } else {
        build_readonly_mock_live_state(&family, state_from, &m.manifest_name, cfg)?
    };

    let plan = compute_any_family_plan(
        &family,
        doc,
        &live_state,
        &m.manifest_name,
        allow_delete,
        use_live,
    )?;

    if !m.lock_intents.is_empty() {
        let _ = check_plan_against_locks(&plan, &m.lock_intents, &m.base_path, false)?;
    }

    let proposed_outcomes: Value = match family.as_str() {
        VAULT_FAMILY if !use_live => {
            let outs = mock.apply_vault_plan(&plan, true, None)?;
            serde_json::to_value(outs).unwrap_or_else(|_| json!([]))
        }
        KSM_FAMILY if !use_live => {
            let outs = mock.apply_ksm_plan(&plan, true, None)?;
            serde_json::to_value(outs).unwrap_or_else(|_| json!([]))
        }
        _ => {
            let rows: Vec<Value> = plan
                .changes
                .iter()
                .filter(|c| !matches!(c.kind, ChangeKind::Skip))
                .map(|c| {
                    json!({
                        "uid_ref": c.uid_ref.as_deref().map(redact_str).unwrap_or_default(),
                        "keeper_uid": c.keeper_uid.as_deref().map(redact_str).unwrap_or_default(),
                        "action": c.kind.as_str(),
                        "details": { "dry_run": true }
                    })
                })
                .collect();
            Value::Array(rows)
        }
    };

    Ok((
        json!({
            "ok": true,
            "dry_run": true,
            "applied": false,
            "mutation": false,
            "provider": if use_live {
                cfg.provider.trim().to_ascii_lowercase()
            } else {
                "mock".to_string()
            },
            "family": family,
            "manifest_path": redact_str(&m.source_label),
            "exit_code": plan.exit_code(),
            "summary": {
                "create": plan.creates().len(),
                "update": plan.updates().len(),
                "delete": plan.deletes().len(),
                "conflict": plan.conflicts().len(),
                "noop": plan.noops().len() + if use_live { 0 } else { plan.skips().len() },
                "skip": plan.skips().len(),
            },
            "plan": plan.to_json_value(explain),
            "proposed_outcomes": redact_value(&proposed_outcomes),
        }),
        false,
    ))
}

fn tool_list_families(args: &Value) -> Value {
    let tier_filter = arg_str(args, &["tier", "public_tier"]);
    let lane_filter = arg_str(args, &["lane"]);
    let live_only = arg_bool(args, &["live_only"], false);

    let filtered: Vec<_> = FAMILY_DESCRIPTORS
        .iter()
        .filter(|d| {
            tier_filter.map_or(true, |tf| d.public_tier.eq_ignore_ascii_case(tf))
                && lane_filter.map_or(true, |lf| d.lane.eq_ignore_ascii_case(lf))
                && (!live_only || d.live_plan_apply_supported)
        })
        .collect();

    let families: Vec<&str> = filtered.iter().map(|d| d.family_id).collect();
    let descriptors: Vec<Value> = filtered
        .iter()
        .map(|d| {
            json!({
                "family_id": d.family_id,
                "schema_resource": d.schema_resource,
                "lane": d.lane,
                "schema_status": d.schema_status,
                "public_tier": d.public_tier,
                "live_plan_apply_supported": d.live_plan_apply_supported,
                "refusal_reason": d.refusal_reason,
                "refusal_next_action": d.refusal_next_action,
            })
        })
        .collect();

    json!({
        "families": families,
        "descriptors": descriptors,
        "count": families.len(),
        "total_registered": FAMILY_DESCRIPTORS.len(),
    })
}

fn synthesize_family_example(family_id: &str, schema_val: &Value) -> Value {
    let mut example = BTreeMap::new();
    example.insert("schema".to_string(), Value::String(family_id.to_string()));

    if let Some(props) = schema_val.get("properties").and_then(Value::as_object) {
        let req_keys: Vec<&str> = schema_val
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        for rk in req_keys {
            if rk == "schema" {
                continue;
            }
            let ptype = props
                .get(rk)
                .and_then(|p| p.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("string");
            let val = match ptype {
                "array" => json!([]),
                "object" => json!({}),
                "boolean" => json!(false),
                "integer" | "number" => json!(1),
                _ if rk == "version" => json!("1"),
                _ => json!(format!("example-{rk}")),
            };
            example.insert(rk.to_string(), val);
        }

        for (pk, pdef) in props {
            if example.contains_key(pk) || pk == "lock" {
                continue;
            }
            if pdef.get("type").and_then(Value::as_str) == Some("array") {
                example.insert(pk.clone(), json!([]));
                break;
            }
        }
    }

    serde_json::to_value(example).unwrap_or_else(|_| json!({ "schema": family_id }))
}

fn tool_describe_family(args: &Value) -> Result<(Value, bool), KmError> {
    let Some(raw_fam) = arg_str(args, &["family", "family_id", "schema", "name"]) else {
        return Err(KmError::schema("describe_family requires 'family'"));
    };
    let with_v1 = format!("{raw_fam}.v1");
    let desc = find_family_descriptor(raw_fam)
        .or_else(|| find_family_descriptor(&with_v1))
        .ok_or_else(|| KmError::Schema {
            reason: format!(
                "unknown manifest family {:?} (58 registered; call keeper-manifest.list_families)",
                redact_str(raw_fam)
            ),
            next_action: Some(
                format!(
                    "choose one of: {}",
                    packaged_schema_families()[..5].join(", ")
                ),
            ),
        })?;

    let schema_val: Value = serde_json::from_str(desc.schema_json)
        .map_err(|e| KmError::schema(format!("failed parsing embedded schema: {e}")))?;
    let schema_sha256 = hex::encode(Sha256::digest(desc.schema_json.as_bytes()));
    let title = schema_val
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or(desc.family_id);
    let description = schema_val
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("Canonical Keeper Manifest declarative schema family.");
    let top_properties: Vec<String> = schema_val
        .get("properties")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let example = synthesize_family_example(desc.family_id, &schema_val);
    let example_yaml = serde_yaml::to_string(&example).unwrap_or_default();

    Ok((
        json!({
            "family_id": desc.family_id,
            "title": title,
            "description": description,
            "lane": desc.lane,
            "schema_status": desc.schema_status,
            "public_tier": desc.public_tier,
            "live_plan_apply_supported": desc.live_plan_apply_supported,
            "refusal_reason": desc.refusal_reason,
            "refusal_next_action": desc.refusal_next_action,
            "schema_resource": desc.schema_resource,
            "schema_sha256": schema_sha256,
            "properties": top_properties,
            "example": example,
            "example_yaml": example_yaml,
            "schema": schema_val,
        }),
        false,
    ))
}

fn is_ss_entry_liveness_verified(props: &Map<String, Value>) -> bool {
    for k in ["liveness_verified", "verified", "live"] {
        if let Some(b) = props.get(k).and_then(Value::as_bool) {
            return b;
        }
    }
    if let Some(s) = props.get("liveness").and_then(Value::as_str) {
        return matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "live" | "active" | "verified" | "true"
        );
    }
    false
}

fn filter_ss_raw_text_for_liveness(raw_text: &str) -> Result<String, KmError> {
    let mut root: Value = serde_json::from_str(raw_text)
        .map_err(|e| KmError::manifest(format!("invalid Keeper Secrets Scanner SARIF/JSON: {e}")))?;

    if let Some(runs) = root.get_mut("runs").and_then(Value::as_array_mut) {
        for run in runs {
            if let Some(results) = run.get_mut("results").and_then(Value::as_array_mut) {
                results.retain(|res| {
                    res.get("properties")
                        .and_then(Value::as_object)
                        .is_some_and(is_ss_entry_liveness_verified)
                });
            }
        }
    } else if let Some(arr) = root.as_array_mut() {
        arr.retain(|item| item.as_object().is_some_and(is_ss_entry_liveness_verified));
    } else if let Some(obj) = root.as_object_mut() {
        for list_key in ["findings", "results", "secrets", "items"] {
            if let Some(arr) = obj.get_mut(list_key).and_then(Value::as_array_mut) {
                arr.retain(|item| item.as_object().is_some_and(is_ss_entry_liveness_verified));
                break;
            }
        }
    }

    serde_json::to_string(&root)
        .map_err(|e| KmError::manifest(format!("failed serializing filtered SARIF/JSON: {e}")))
}

fn tool_propose_keeper_ss_migration(
    args: &Value,
    cfg: &McpServerConfig,
) -> Result<Value, KmError> {
    let raw_text = if let Some(inline) = arg_str(args, &["sarif_json", "sarif", "json", "content"])
    {
        inline.to_string()
    } else if let Some(b64) = arg_str(args, &["sarif_base64", "content_base64"]) {
        decode_b64_utf8(b64)?
    } else if let Some(raw_path) = arg_str(args, &["sarif_path", "input_path", "path", "file"]) {
        let safe_path = resolve_safe_path(raw_path, cfg)?;
        read_manifest_text_safe(&safe_path)?
    } else if let Some(obj_val) = args.get("findings").or_else(|| args.get("runs")) {
        let _ = obj_val;
        serde_json::to_string(args)
            .map_err(|e| KmError::manifest(format!("failed serializing SARIF args: {e}")))?
    } else {
        return Err(KmError::manifest(
            "propose_keeper_ss_migration requires 'sarif_path', 'sarif_json', or 'sarif_base64'",
        ));
    };

    let require_liveness = args
        .get("require_liveness_verified")
        .and_then(Value::as_bool);
    let effective_text = if require_liveness == Some(true) {
        filter_ss_raw_text_for_liveness(&raw_text)?
    } else {
        raw_text
    };

    let (vault_yaml, mut proposal) = migrate_from_keeper_ss(&effective_text)?;
    if let Some(obj) = proposal.as_object_mut() {
        obj.insert("vault_yaml".to_string(), Value::String(vault_yaml));
        obj.insert("mutation".to_string(), Value::Bool(false));
        if let Some(req_flag) = require_liveness {
            obj.insert(
                "require_liveness_verified".to_string(),
                Value::Bool(req_flag),
            );
        }
    }
    Ok(proposal)
}

fn tool_propose_cyberark_import(args: &Value, cfg: &McpServerConfig) -> Result<Value, KmError> {
    if let Some(host) = arg_str(args, &["pvwa_host", "server", "host"]) {
        let username = arg_str(args, &["username", "user"]);
        let folder = arg_str(args, &["folder", "shared_folder"]);
        let safes = arg_str(args, &["safes", "safe_filter"]);
        let folder_mode = arg_str(args, &["folder_mode"]);
        let verify_ssl = arg_bool(args, &["verify_ssl"], true);
        let timeout = args.get("timeout").and_then(Value::as_i64).unwrap_or(30);
        let (stub_yaml, mut proposal) = build_cyberark_import_proposal(
            host,
            username,
            folder,
            safes,
            folder_mode,
            true,
            verify_ssl,
            timeout,
        )?;
        if let Some(obj) = proposal.as_object_mut() {
            obj.insert("manifest_yaml".to_string(), Value::String(stub_yaml));
            obj.insert("mutation".to_string(), Value::Bool(false));
        }
        return Ok(proposal);
    }

    let export_text = if let Some(inline) = arg_str(args, &["export_content", "json_or_csv", "content"])
    {
        inline.to_string()
    } else if let Some(b64) = arg_str(args, &["export_base64", "content_base64"]) {
        decode_b64_utf8(b64)?
    } else if let Some(raw_path) =
        arg_str(args, &["export_path", "input_path", "csv_path", "path", "file"])
    {
        let safe_path = resolve_safe_path(raw_path, cfg)?;
        read_manifest_text_safe(&safe_path)?
    } else {
        return Err(KmError::manifest(
            "propose_cyberark_import requires 'pvwa_host' (for Commander preview) or 'export_path' / 'export_content'",
        ));
    };

    let (raw_manifest_yaml, mut summary) = migrate_from_cyberark(&export_text)?;
    let safe_manifest_yaml = match serde_yaml::from_str::<Value>(&raw_manifest_yaml) {
        Ok(val) => serde_yaml::to_string(&redact_value(&val))
            .unwrap_or_else(|_| redact_str(&raw_manifest_yaml)),
        Err(_) => redact_str(&raw_manifest_yaml),
    };
    if let Some(obj) = summary.as_object_mut() {
        obj.insert("manifest_yaml".to_string(), Value::String(safe_manifest_yaml));
        obj.insert("applied".to_string(), Value::Bool(false));
        obj.insert("mutation".to_string(), Value::Bool(false));
    }
    Ok(summary)
}

fn collect_nhi_manifests_from_dir(dir: &Path, out: &mut Vec<Value>) -> Result<(), KmError> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| KmError::manifest(format!("failed reading manifest directory: {e}")))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = entry.file_name();
            if matches!(
                name.to_str(),
                Some(".git" | "target" | "node_modules" | "__pycache__")
            ) {
                continue;
            }
            collect_nhi_manifests_from_dir(&p, out)?;
        } else if meta.is_file() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "yaml" | "yml" | "json") {
                continue;
            }
            if let Ok(text) = read_manifest_text_safe(&p) {
                if let Ok(parsed) = parse_raw_manifest_text(&text, ext == "json") {
                    if parsed.get("schema").is_some() {
                        let stripped = extract_lock_intents(&parsed)
                            .map(|(d, _)| strip_sealed_top_key(d))
                            .unwrap_or(parsed);
                        let doc = canonicalize_document(&stripped).unwrap_or(stripped);
                        out.push(doc);
                    }
                }
            }
        }
    }
    Ok(())
}

async fn tool_nhi_audit(args: &Value, cfg: &McpServerConfig) -> Result<Value, KmError> {
    let mut docs: Vec<Value> = Vec::new();
    let mut audited_label: Option<String> = None;

    if let Some(arr) = args.get("manifest_paths").and_then(Value::as_array) {
        for v in arr.iter().filter_map(Value::as_str) {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = resolve_safe_path(trimmed, cfg)?;
            if audited_label.is_none() {
                audited_label = Some(p.to_string_lossy().into_owned());
            }
            let meta = std::fs::symlink_metadata(&p)
                .map_err(|_| KmError::manifest(format!("manifest path not found: {}", redact_str(trimmed))))?;
            if meta.file_type().is_symlink() {
                return Err(KmError::manifest("refusing symlinked manifest path"));
            }
            if meta.is_dir() {
                collect_nhi_manifests_from_dir(&p, &mut docs)?;
            } else {
                let text = read_manifest_text_safe(&p)?;
                let is_json = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"));
                let parsed = parse_raw_manifest_text(&text, is_json)?;
                let p_label = p.to_string_lossy().into_owned();
                let loaded = build_loaded_manifest(parsed, &p_label, Some(p))?;
                docs.push(loaded.canonical_doc.unwrap_or(loaded.raw_stripped));
            }
        }
    } else if let Some(raw_path) = arg_str(args, &["manifest_path", "path", "file"]) {
        let p = resolve_safe_path(raw_path, cfg)?;
        audited_label = Some(p.to_string_lossy().into_owned());
        let meta = std::fs::symlink_metadata(&p)
            .map_err(|_| KmError::manifest(format!("manifest_path not found: {}", redact_str(raw_path))))?;
        if meta.file_type().is_symlink() {
            return Err(KmError::manifest("refusing symlinked manifest_path"));
        }
        if meta.is_dir() {
            collect_nhi_manifests_from_dir(&p, &mut docs)?;
        } else {
            let text = read_manifest_text_safe(&p)?;
            let is_json = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"));
            let parsed = parse_raw_manifest_text(&text, is_json)?;
            let p_label = p.to_string_lossy().into_owned();
            let loaded = build_loaded_manifest(parsed, &p_label, Some(p))?;
            docs.push(loaded.canonical_doc.unwrap_or(loaded.raw_stripped));
        }
    } else if let Some(m) = load_optional_manifest(args, cfg)? {
        audited_label = Some(m.source_label.clone());
        docs.push(m.canonical_doc.unwrap_or(m.raw_stripped));
    }

    let is_live = is_live_provider_cfg(cfg);

    let (records, ksm_state, ent_nhi) = if is_live {
        let mut recs: Vec<LiveRecord> = cfg
            .preloaded_records
            .iter()
            .filter(|r| !is_internal_km_sidecar(r))
            .cloned()
            .collect();
        let kpr = connect_mcp_kpr(cfg).await?;
        recs.extend(
            kpr.discover_vault_records()
                .await?
                .into_iter()
                .filter(|r| !is_internal_km_sidecar(r)),
        );
        let ksm_val = if cfg.preloaded_ksm_state.is_null() {
            let empty_ksm = KsmManifestV1::from_document(&json!({ "schema": KSM_FAMILY }))?;
            let ksm_map = kpr.discover_ksm_state(&empty_ksm, "mcp-nhi-audit").await?;
            serde_json::to_value(ksm_map).unwrap_or(Value::Null)
        } else {
            cfg.preloaded_ksm_state.clone()
        };
        let ent = kpr.enterprise_nhi_inventory().await?;
        (recs, ksm_val, Some(ent))
    } else {
        if docs.is_empty() && cfg.preloaded_records.is_empty() && cfg.preloaded_ksm_state.is_null()
        {
            return Err(KmError::Manifest {
                reason: "nhi_audit requires an explicit workspace 'manifest_path' (or inline 'manifest_yaml')".to_string(),
                next_action: Some("pass 'manifest_path' pointing to a manifest file or directory".to_string()),
            });
        }
        (
            cfg.preloaded_records.clone(),
            cfg.preloaded_ksm_state.clone(),
            None,
        )
    };

    let mut report = nhi_audit(&records, &ksm_state, &docs);
    if let Some(obj) = report.as_object_mut() {
        obj.insert(
            "manifest_path".to_string(),
            audited_label
                .as_deref()
                .map(|s| Value::String(redact_str(s)))
                .unwrap_or(Value::Null),
        );
        obj.insert("manifests_evaluated".to_string(), json!(docs.len()));
        obj.insert("offline".to_string(), Value::Bool(!is_live));
        if let Some(ent) = ent_nhi {
            obj.insert("enterprise_nhi".to_string(), ent);
        }
        if let Some(limit) = args.get("tier_limit").and_then(Value::as_u64) {
            let total = obj
                .get("summary")
                .and_then(|s| s.get("total_nhis"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            obj.insert("tier_limit".to_string(), json!(limit));
            obj.insert("within_tier_limit".to_string(), Value::Bool(total <= limit));
            let cap = limit as usize;
            if let Some(nhis) = obj.get_mut("nhis").and_then(Value::as_array_mut) {
                nhis.truncate(cap);
            }
            if let Some(findings) = obj
                .get_mut("tier_compliance")
                .and_then(Value::as_object_mut)
                .and_then(|tc| tc.get_mut("findings"))
                .and_then(Value::as_array_mut)
            {
                findings.truncate(cap);
            }
            if let Some(reclaimable) = obj
                .get_mut("tier_optimization")
                .and_then(Value::as_object_mut)
                .and_then(|to| to.get_mut("reclaimable_targets"))
                .and_then(Value::as_array_mut)
            {
                reclaimable.truncate(cap);
            }
        }
    }
    Ok(report)
}
