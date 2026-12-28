//! Governance, tamper-evident receipts, blast-radius & principal analysis,
//! refusal/policy engine, offline proposals, NHI & hygiene reports, secret scanning,
//! SSRF webhook validation, and HMAC-SHA256 audit log chains.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::path::Path;
use std::sync::OnceLock;

use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use url::{Host, Url};

use km_schema::{
    find_family_descriptor, is_sealed_manifest, FamilyDescriptor, KmError, FAMILY_DESCRIPTORS,
};

use crate::{
    find_plaintext_credentials, parse_credential_ref, redact_str, redact_value, stable_uid,
    utc_timestamp, CredentialRef, LiveRecord, REDACTED_SENTINEL,
};

type HmacSha256 = Hmac<Sha256>;

const GENESIS_ZERO_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const DEFAULT_MAX_SCAN_FILE_BYTES: u64 = 20 * 1024 * 1024;
const DEFAULT_MAX_AUDIT_LOG_BYTES: u64 = 100 * 1024 * 1024;

// ============================================================================
// Canonical JSON & Cryptographic Helpers (`sha2::Sha256` + `hmac::Hmac`)
// ============================================================================

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(Sha256::digest(bytes))
}

fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> Result<String, KmError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| KmError::manifest(format!("invalid HMAC key: {e}")))?;
    mac.update(data);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn hmac_sha256_verify(key: &[u8], data: &[u8], expected_hex: &str) -> Result<bool, KmError> {
    let Ok(sig_bytes) = hex::decode(expected_hex.trim()) else {
        return Ok(false);
    };
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| KmError::manifest(format!("invalid HMAC key: {e}")))?;
    mac.update(data);
    Ok(mac.verify_slice(&sig_bytes).is_ok())
}

fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()));
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push('{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
    }
}

/// Deterministic compact JSON serializer with lexicographically sorted object keys.
pub fn canonical_json_string(value: &Value) -> String {
    let mut buf = String::new();
    write_canonical_json(value, &mut buf);
    buf
}

/// Compute lowercase hex SHA-256 over canonical sorted compact JSON.
pub fn canonical_sha256(value: &Value) -> String {
    sha256_hex(canonical_json_string(value).as_bytes())
}

fn receipt_timestamp() -> String {
    std::env::var("KEEPER_MANIFEST_MCP_TIMESTAMP")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(utc_timestamp)
}

fn compact_receipt_value(val: &Value, depth: usize) -> Value {
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
        Value::String(s) => {
            if s.len() <= 256 {
                Value::String(s.clone())
            } else {
                json!({
                    "bytes": s.len(),
                    "sha256": canonical_sha256(val),
                })
            }
        }
        Value::Array(arr) => json!({
            "count": arr.len(),
            "sha256": canonical_sha256(val),
        }),
        Value::Object(map) => {
            if depth >= 2 || map.len() > 24 {
                return json!({
                    "keys": map.len(),
                    "sha256": canonical_sha256(val),
                });
            }
            let mut out = Map::new();
            for (k, v) in map {
                if k == "receipt" {
                    continue;
                }
                #[allow(clippy::if_same_then_else)]
                if k == "summary" && v.is_object() {
                    out.insert(k.clone(), compact_receipt_value(v, depth + 1));
                } else {
                    out.insert(k.clone(), compact_receipt_value(v, depth + 1));
                }
            }
            Value::Object(out)
        }
    }
}

/// Return `true` when `rec` is an internal Keeper Manifest state/marker sidecar record
/// rather than a user/operator business record.
pub fn is_internal_km_sidecar(rec: &LiveRecord) -> bool {
    let t = rec.title.trim();
    if t.starts_with("__km_") || t.starts_with("Keeper Manifest sharing marker:") {
        return true;
    }
    if let Some(m) = &rec.marker {
        if let Some(rt) = m.get("resource_type").and_then(Value::as_str) {
            if matches!(
                rt,
                "msp_mc_ownership" | "sharing_marker" | "drive_state" | "spec_sidecar"
            ) {
                return true;
            }
        }
    }
    false
}

/// Build a SCITT-style tamper-evident receipt with canonical sorted JSON SHA-256
/// (and optional `KEEPER_MANIFEST_MCP_SECRET` HMAC-SHA256 server signature).
pub fn build_receipt(tool_name: &str, args: &Value, result_summary: &Value) -> Value {
    let ts = receipt_timestamp();
    let redacted_args = redact_value(args);
    let redacted_result = redact_value(result_summary);
    let compact_summary = compact_receipt_value(&redacted_result, 0);
    let result_sha256 = canonical_sha256(&compact_summary);

    let core = json!({
        "inputs": &redacted_args,
        "plan_sha256": &result_sha256,
        "timestamp": &ts,
        "tool": tool_name,
    });
    let sha = canonical_sha256(&core);

    let mut receipt = Map::new();
    receipt.insert("sha256".to_string(), Value::String(sha.clone()));
    receipt.insert("timestamp".to_string(), Value::String(ts));
    receipt.insert("tool".to_string(), Value::String(tool_name.to_string()));
    receipt.insert("inputs".to_string(), redacted_args);
    receipt.insert("result_summary".to_string(), compact_summary);
    receipt.insert("plan_sha256".to_string(), Value::String(result_sha256.clone()));
    receipt.insert("result_sha256".to_string(), Value::String(result_sha256));

    if let Ok(sec) = std::env::var("KEEPER_MANIFEST_MCP_SECRET") {
        if !sec.is_empty() {
            if let Ok(sig) = hmac_sha256_hex(sec.as_bytes(), sha.as_bytes()) {
                receipt.insert("signed_by_server".to_string(), Value::Bool(true));
                receipt.insert("signature".to_string(), Value::String(sig));
                return Value::Object(receipt);
            }
        }
    }
    receipt.insert("signed_by_server".to_string(), Value::Bool(false));
    Value::Object(receipt)
}

// ============================================================================
// Entity, Principal & Dependency Graph Extraction (`blast_radius`, `list_principals`)
// ============================================================================

#[derive(Debug, Clone)]
struct GraphNode {
    uid: String,
    uid_ref: Option<String>,
    title: String,
    kind: String,
    principals: BTreeSet<String>,
    refs_out: BTreeSet<String>,
}

fn first_str<'a>(map: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| map.get(*k).and_then(Value::as_str).map(str::trim))
        .filter(|s| !s.is_empty())
}

fn collect_grants_from_map(map: &Map<String, Value>) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    if let Some(grants) = map.get("grants").and_then(Value::as_object) {
        for (field, kind) in [("users", "user"), ("roles", "role"), ("teams", "team")] {
            match grants.get(field) {
                Some(Value::Array(arr)) => {
                    for v in arr.iter().filter_map(Value::as_str) {
                        if !v.trim().is_empty() {
                            out.push((v.trim().to_string(), kind));
                        }
                    }
                }
                Some(Value::String(s)) if !s.trim().is_empty() => {
                    out.push((s.trim().to_string(), kind));
                }
                _ => {}
            }
        }
    }
    for (field, kind) in [
        ("users", "user"),
        ("user_permissions", "user"),
        ("shares", "user"),
        ("roles", "role"),
        ("teams", "team"),
    ] {
        if let Some(arr) = map.get(field).and_then(Value::as_array) {
            for item in arr {
                match item {
                    Value::String(s) if !s.trim().is_empty() => {
                        out.push((s.trim().to_string(), kind));
                    }
                    Value::Object(m) => {
                        if let Some(id) =
                            first_str(m, &["uid_ref", "uid", "username", "email", "name"])
                        {
                            out.push((id.to_string(), kind));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if let Some(owner) = first_str(map, &["owner", "owner_email", "owner_user_uid_ref", "approved_by"])
    {
        out.push((owner.to_string(), "user"));
    }
    out
}

fn collect_refs_from_map(map: &Map<String, Value>) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    for (k, v) in map {
        if k == "uid_ref" || k == "uid" || k == "keeper_uid" {
            continue;
        }
        let is_ref_key = k.ends_with("_uid_ref")
            || k.ends_with("_ref")
            || matches!(
                k.as_str(),
                "folder_uid" | "shared_folder_uid" | "gateway_uid" | "app_uid" | "record_uid"
            );
        if is_ref_key && !k.ends_with("_env_ref") && !k.ends_with("_ksm_ref") {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                refs.insert(s.to_string());
                if let Ok(parsed) = crate::canonical_ref::parse_domain_canonical_ref(s) {
                    if parsed.key != s && !parsed.key.is_empty() {
                        refs.insert(parsed.key);
                    }
                }
            }
        }
    }
    refs
}

fn iter_doc_object_lists<'a>(
    doc: &'a Map<String, Value>,
    keys: &[&'a str],
) -> Vec<(&'a str, &'a Map<String, Value>)> {
    let mut out = Vec::new();
    for &key in keys {
        match doc.get(key) {
            Some(Value::Array(arr)) => {
                for item in arr.iter().filter_map(Value::as_object) {
                    out.push((key, item));
                }
            }
            Some(Value::Object(map)) => {
                for item in map.values().filter_map(Value::as_object) {
                    out.push((key, item));
                }
            }
            _ => {}
        }
    }
    out
}

fn build_graph_nodes(records: &[LiveRecord], manifest_docs: &[Value]) -> Vec<GraphNode> {
    let mut by_uid: BTreeMap<String, GraphNode> = BTreeMap::new();

    for rec in records {
        let marker_uid_ref = rec
            .marker
            .as_ref()
            .and_then(|m| m.get("uid_ref"))
            .and_then(Value::as_str)
            .or_else(|| rec.payload.get("uid_ref").and_then(Value::as_str))
            .map(ToOwned::to_owned);
        let mut principals = BTreeSet::new();
        for (p, _) in collect_grants_from_map(&rec.payload) {
            principals.insert(p);
        }
        let mut refs_out = collect_refs_from_map(&rec.payload);
        if let Some(f) = rec.folder_uid.as_deref().filter(|s| !s.is_empty()) {
            refs_out.insert(f.to_string());
        }
        by_uid.insert(
            rec.keeper_uid.clone(),
            GraphNode {
                uid: rec.keeper_uid.clone(),
                uid_ref: marker_uid_ref,
                title: if rec.title.is_empty() {
                    rec.keeper_uid.clone()
                } else {
                    rec.title.clone()
                },
                kind: rec.resource_type.clone(),
                principals,
                refs_out,
            },
        );
    }

    const SECTION_KEYS: &[&str] = &[
        "records",
        "resources",
        "gateways",
        "folders",
        "shared_folders",
        "apps",
        "applications",
        "shares",
        "record_shares",
        "agents",
        "servers",
        "skills",
        "profiles",
        "policies",
    ];
    for doc in manifest_docs {
        let Some(root) = doc.as_object() else {
            continue;
        };
        for (section, item) in iter_doc_object_lists(root, SECTION_KEYS) {
            let Some(uid) = first_str(item, &["uid", "uid_ref", "keeper_uid", "name", "title"])
            else {
                continue;
            };
            let uid_ref = first_str(item, &["uid_ref"]).map(ToOwned::to_owned);
            let title = first_str(item, &["title", "name"]).unwrap_or(uid).to_string();
            let kind = first_str(item, &["kind", "record_type", "resource_type", "type"])
                .unwrap_or_else(|| section.trim_end_matches('s'))
                .to_string();
            let entry = by_uid.entry(uid.to_string()).or_insert_with(|| GraphNode {
                uid: uid.to_string(),
                uid_ref: uid_ref.clone(),
                title,
                kind,
                principals: BTreeSet::new(),
                refs_out: BTreeSet::new(),
            });
            if entry.uid_ref.is_none() {
                entry.uid_ref = uid_ref;
            }
            for (p, _) in collect_grants_from_map(item) {
                entry.principals.insert(p);
            }
            entry.refs_out.extend(collect_refs_from_map(item));
        }
    }

    by_uid.into_values().collect()
}

/// Compute downstream principals, dependent/shared records, and dependency graph for `target`.
pub fn blast_radius(records: &[LiveRecord], manifest_docs: &[Value], target: &str) -> Value {
    let needle = target.trim();
    let nodes = build_graph_nodes(records, manifest_docs);

    let matched = match crate::identity::select_unique_matching(
        &nodes,
        |n| {
            n.uid == needle
                || n.uid_ref.as_deref() == Some(needle)
                || n.title.eq_ignore_ascii_case(needle)
        },
        "blast_radius target",
        needle,
        "pin an explicit keeper_uid or uid_ref",
    ) {
        Ok(hit) => hit,
        Err(err) => {
            return json!({
                "target": redact_str(needle),
                "found": false,
                "status": "ambiguous",
                "error": redact_str(&err.to_string()),
                "redacted": true,
            });
        }
    };

    let mut downstream_principals = BTreeSet::new();
    let mut downstream_records = BTreeSet::new();
    let mut edges = Vec::new();

    if let Some(root) = matched {
        downstream_principals.extend(root.principals.iter().cloned());
        for p in &root.principals {
            edges.push(json!({ "from": root.uid, "to": p, "kind": "grant" }));
        }
        for r in &root.refs_out {
            downstream_records.insert(r.clone());
            edges.push(json!({ "from": root.uid, "to": r, "kind": "reference" }));
        }
        for other in &nodes {
            if other.uid == root.uid {
                continue;
            }
            let refs_target = other.refs_out.contains(&root.uid)
                || root
                    .uid_ref
                    .as_deref()
                    .is_some_and(|ur| other.refs_out.contains(ur));
            if refs_target {
                downstream_records.insert(other.uid.clone());
                edges.push(json!({ "from": root.uid, "to": other.uid, "kind": "dependent" }));
            }
            for shared_p in root.principals.intersection(&other.principals) {
                downstream_records.insert(other.uid.clone());
                edges.push(json!({ "from": shared_p, "to": other.uid, "kind": "access" }));
            }
        }
    } else {
        // Fallback: treat `target` as a principal identifier and list all granted resources.
        for node in &nodes {
            if node.principals.contains(needle) {
                downstream_records.insert(node.uid.clone());
                edges.push(json!({ "from": needle, "to": node.uid, "kind": "access" }));
            }
        }
        if !downstream_records.is_empty() {
            downstream_principals.insert(needle.to_string());
        }
    }

    let found = matched.is_some() || !downstream_records.is_empty();
    let root_uid = matched.map(|m| m.uid.as_str()).unwrap_or(needle);
    let mut graph_nodes = vec![redact_str(root_uid)];
    graph_nodes.extend(downstream_principals.iter().map(|s| redact_str(s)));
    graph_nodes.extend(downstream_records.iter().map(|s| redact_str(s)));

    let impact_count = downstream_principals.len() + downstream_records.len();
    let risk_level = match impact_count {
        0 => "low",
        1..=3 => "medium",
        4..=8 => "high",
        _ => "critical",
    };

    let record_obj = matched
        .map(|m| {
            json!({
                "uid": redact_str(&m.uid),
                "uid_ref": m.uid_ref.as_deref().map(redact_str),
                "title": redact_str(&m.title),
                "kind": m.kind,
            })
        })
        .unwrap_or_else(|| json!({ "uid": redact_str(needle), "title": redact_str(needle), "kind": "principal_or_unknown" }));

    json!({
        "target": redact_str(needle),
        "found": found,
        "record": record_obj,
        "downstream_principals": downstream_principals.into_iter().map(|s| redact_str(&s)).collect::<Vec<_>>(),
        "downstream_records": downstream_records.into_iter().map(|s| redact_str(&s)).collect::<Vec<_>>(),
        "impact_count": impact_count,
        "risk_level": risk_level,
        "dependency_graph": {
            "nodes": graph_nodes,
            "edges": edges,
        },
        "redacted": true,
    })
}

/// Inventory all human and non-human principals across live records and manifest documents.
pub fn list_principals(
    records: &[LiveRecord],
    manifest_docs: &[Value],
    kind_filter: Option<&str>,
) -> Value {
    #[derive(Default)]
    struct PrincipalEntry {
        name: String,
        kind: String,
        grants: BTreeSet<String>,
    }

    let mut principals: BTreeMap<String, PrincipalEntry> = BTreeMap::new();
    let mut upsert = |uid: &str, name: &str, kind: &str, grant_target: Option<&str>| {
        let uid_trim = uid.trim();
        if uid_trim.is_empty() {
            return;
        }
        let entry = principals.entry(uid_trim.to_string()).or_default();
        if entry.name.is_empty() || entry.name == uid_trim {
            entry.name = if name.trim().is_empty() {
                uid_trim.to_string()
            } else {
                name.trim().to_string()
            };
        }
        if entry.kind.is_empty() || entry.kind == "unknown" {
            entry.kind = kind.to_string();
        }
        if let Some(gt) = grant_target.filter(|s| !s.is_empty()) {
            entry.grants.insert(gt.to_string());
        }
    };

    for rec in records {
        let rlow = rec.resource_type.to_ascii_lowercase();
        if matches!(
            rlow.as_str(),
            "user" | "enterprise_user" | "pamuser" | "role" | "enterprise_role" | "team" | "enterprise_team" | "ksm_app"
        ) {
            let mapped_kind = if rlow.contains("role") {
                "role"
            } else if rlow.contains("team") {
                "team"
            } else if rlow.contains("ksm") {
                "ksm_app"
            } else {
                "user"
            };
            upsert(&rec.keeper_uid, &rec.title, mapped_kind, None);
        }
        for (p_id, p_kind) in collect_grants_from_map(&rec.payload) {
            upsert(&p_id, &p_id, p_kind, Some(&rec.keeper_uid));
        }
    }

    for doc in manifest_docs {
        let Some(root) = doc.as_object() else {
            continue;
        };
        for (_, p) in iter_doc_object_lists(root, &["principals"]) {
            if let Some(uid) = first_str(p, &["uid", "uid_ref", "email", "name"]) {
                let name = first_str(p, &["name", "email"]).unwrap_or(uid);
                let kind = first_str(p, &["kind", "type"]).unwrap_or("user");
                upsert(uid, name, kind, None);
            }
        }
        for (sec, default_kind) in [
            ("users", "user"),
            ("roles", "role"),
            ("teams", "team"),
            ("apps", "ksm_app"),
            ("applications", "ksm_app"),
            ("agents", "nhi_agent"),
        ] {
            for (_, item) in iter_doc_object_lists(root, &[sec]) {
                if let Some(uid) = first_str(item, &["uid", "uid_ref", "email", "username", "name"])
                {
                    let name = first_str(item, &["name", "title", "email"]).unwrap_or(uid);
                    upsert(uid, name, default_kind, None);
                }
            }
        }
        for (_, rec) in iter_doc_object_lists(
            root,
            &["records", "resources", "shared_folders", "folders", "shares", "record_shares"],
        ) {
            let target_id = first_str(rec, &["uid", "uid_ref", "record_uid_ref", "title"])
                .unwrap_or("resource");
            for (p_id, p_kind) in collect_grants_from_map(rec) {
                upsert(&p_id, &p_id, p_kind, Some(target_id));
            }
        }
    }

    let filter_norm = kind_filter.map(str::trim).filter(|s| !s.is_empty());
    let rows: Vec<Value> = principals
        .into_iter()
        .filter(|(_, e)| {
            filter_norm.is_none_or(|kf| e.kind.eq_ignore_ascii_case(kf))
        })
        .map(|(uid, e)| {
            json!({
                "uid": redact_str(&uid),
                "name": redact_str(&e.name),
                "kind": e.kind,
                "grants_count": e.grants.len(),
            })
        })
        .collect();
    let total_principals = rows.len();

    json!({
        "principals": rows,
        "total_principals": total_principals,
        "kind_filter": filter_norm,
        "redacted": true,
    })
}

// ============================================================================
// Refusal Catalog, `refusal_explain` & `policy_check`
// ============================================================================

struct ExitCodeEntry {
    code: i32,
    name: &'static str,
    summary: &'static str,
    remediation: &'static str,
}

struct RefusalCodeEntry {
    code: &'static str,
    predicate: &'static str,
    severity: &'static str,
    exit_code: i32,
    reason: &'static str,
    remediation: &'static str,
}

const EXIT_CODE_CATALOG: &[ExitCodeEntry] = &[
    ExitCodeEntry {
        code: 0,
        name: "EXIT_OK",
        summary: "Validation passed, policy clean, or plan detected zero drift.",
        remediation: "No operator action required.",
    },
    ExitCodeEntry {
        code: 1,
        name: "EXIT_GENERIC",
        summary: "Manifest I/O or resource-limit failure, UID collision, or warning-level refusal.",
        remediation: "Inspect path, UTF-8/YAML syntax, byte/depth limits, or warning violations.",
    },
    ExitCodeEntry {
        code: 2,
        name: "EXIT_SCHEMA_OR_CHANGES",
        summary: "JSON Schema / semantic validation failed, error-level policy refusal, or plan has pending changes.",
        remediation: "Fix reported schema/policy errors or review planned changes before apply.",
    },
    ExitCodeEntry {
        code: 3,
        name: "EXIT_REF",
        summary: "Unresolved, malformed, duplicate, or cyclic symbolic uid_ref dependency.",
        remediation: "Ensure every referenced uid_ref exists and break any dependency cycle.",
    },
    ExitCodeEntry {
        code: 4,
        name: "EXIT_CONFLICT",
        summary: "Live state conflict with an unmanaged or differently-owned resource.",
        remediation: "Adopt or rename the conflicting resource before applying.",
    },
    ExitCodeEntry {
        code: 5,
        name: "EXIT_CAPABILITY",
        summary: "Provider capability refusal: upstream-gap family, enforced lock, or unsealed plaintext credentials.",
        remediation: "Use --provider mock for upstream-gap families, unlock via GitOps/KEEPER_MANIFEST_UNLOCK, or seal credentials.",
    },
];

const REFUSAL_CODE_CATALOG: &[RefusalCodeEntry] = &[
    RefusalCodeEntry {
        code: "REFUSE.SHARED_CREDENTIAL",
        predicate: "refuse_shared_credential",
        severity: "error",
        exit_code: 2,
        reason: "A pamUser uid_ref is shared across multiple resources or >3 principals share one credential.",
        remediation: "Create a dedicated pamUser per resource and scope grants to least privilege.",
    },
    RefusalCodeEntry {
        code: "REFUSE.WILDCARD_SCOPE",
        predicate: "refuse_wildcard_scope",
        severity: "error",
        exit_code: 2,
        reason: "Resource OTP or pam_settings.options.scope uses wildcard '*' or 'all'.",
        remediation: "Replace wildcard scope with explicit resource/tool permissions.",
    },
    RefusalCodeEntry {
        code: "REFUSE.UNROTATED_AGE",
        predicate: "refuse_unrotated_age",
        severity: "warning",
        exit_code: 1,
        reason: "pamUser lacks enabled rotation_settings within maximum credential age.",
        remediation: "Enable rotation_settings with an explicit schedule (<= 90 days).",
    },
    RefusalCodeEntry {
        code: "REFUSE.PRE_COMPROMISED",
        predicate: "refuse_pre_compromised",
        severity: "error",
        exit_code: 2,
        reason: "Resource or user notes/metadata contain breach or compromise indicators.",
        remediation: "Rotate credential immediately and clear breach markers after remediation.",
    },
    RefusalCodeEntry {
        code: "REFUSE.ENV_VAR_SECRET",
        predicate: "refuse_env_var_secret",
        severity: "warning",
        exit_code: 1,
        reason: "Inline shell environment placeholder (${VAR} or $VAR) embedded in manifest fields.",
        remediation: "Use KSM credential references (value_ksm_ref / password_ksm_ref) instead.",
    },
    RefusalCodeEntry {
        code: "REFUSE.PLAINTEXT_CREDENTIALS",
        predicate: "enforce_apply_credential_policy",
        severity: "error",
        exit_code: 5,
        reason: "Unsealed manifest contains raw plaintext credential material.",
        remediation: "Use generate: true, KSM/env refs, or seal the manifest before apply.",
    },
    RefusalCodeEntry {
        code: "REFUSE.LOCK_ENFORCED",
        predicate: "check_plan_against_locks",
        severity: "error",
        exit_code: 5,
        reason: "Planned mutation targets a resource protected by lock.mode=enforce.",
        remediation: "Update lock intent via GitOps PR or set scoped KEEPER_MANIFEST_UNLOCK=<manifest-path>.",
    },
    RefusalCodeEntry {
        code: "REFUSE.LIVE_FAMILY_UNSUPPORTED",
        predicate: "check_live_family_supported",
        severity: "error",
        exit_code: 5,
        reason: "Manifest family has no live provider lifecycle/readback API (upstream_gap or static refusal).",
        remediation: "Use --provider mock for offline validation, planning, and dry-run rehearsal.",
    },
];

fn family_descriptor_json(d: &FamilyDescriptor) -> Value {
    json!({
        "family_id": d.family_id,
        "lane": d.lane,
        "schema_status": d.schema_status,
        "public_tier": d.public_tier,
        "live_plan_apply_supported": d.live_plan_apply_supported,
        "refusal_reason": d.refusal_reason,
        "refusal_next_action": d.refusal_next_action,
    })
}

/// Explain standard CLI/MCP exit codes, policy refusal predicates, and canonical family live refusals.
pub fn refusal_explain(query: Option<&str>) -> Value {
    let q = query.map(str::trim).filter(|s| !s.is_empty());
    let q_low = q.map(str::to_ascii_lowercase);

    let exit_codes: Vec<Value> = EXIT_CODE_CATALOG
        .iter()
        .filter(|e| match q_low.as_deref() {
            None => true,
            Some(needle) => {
                e.code.to_string() == needle
                    || e.name.to_ascii_lowercase().contains(needle)
                    || e.summary.to_ascii_lowercase().contains(needle)
            }
        })
        .map(|e| {
            json!({
                "exit_code": e.code,
                "name": e.name,
                "summary": e.summary,
                "remediation": e.remediation,
            })
        })
        .collect();

    let refusal_codes: Vec<Value> = REFUSAL_CODE_CATALOG
        .iter()
        .filter(|r| match q_low.as_deref() {
            None => true,
            Some(needle) => {
                r.code.to_ascii_lowercase().contains(needle)
                    || r.predicate.to_ascii_lowercase().contains(needle)
                    || r.reason.to_ascii_lowercase().contains(needle)
                    || r.exit_code.to_string() == needle
            }
        })
        .map(|r| {
            json!({
                "code": r.code,
                "predicate": r.predicate,
                "severity": r.severity,
                "exit_code": r.exit_code,
                "reason": r.reason,
                "remediation": r.remediation,
            })
        })
        .collect();

    let families: Vec<Value> = FAMILY_DESCRIPTORS
        .iter()
        .filter(|d| match q_low.as_deref() {
            None => !d.live_plan_apply_supported,
            Some(needle) => {
                d.family_id.to_ascii_lowercase().contains(needle)
                    || d.lane.to_ascii_lowercase().contains(needle)
                    || d.public_tier.to_ascii_lowercase().contains(needle)
                    || d.refusal_reason
                        .is_some_and(|rr| rr.to_ascii_lowercase().contains(needle))
            }
        })
        .map(family_descriptor_json)
        .collect();

    let live_supported = FAMILY_DESCRIPTORS
        .iter()
        .filter(|d| d.live_plan_apply_supported)
        .count();
    let matched_count = exit_codes.len() + refusal_codes.len() + families.len();

    json!({
        "query": q,
        "matched_count": matched_count,
        "exit_codes": exit_codes,
        "refusal_codes": refusal_codes,
        "families": families,
        "summary": {
            "total_families": FAMILY_DESCRIPTORS.len(),
            "live_supported_families": live_supported,
            "live_refused_families": FAMILY_DESCRIPTORS.len() - live_supported,
        },
        "redacted": true,
    })
}

/// Evaluate offline refusal & security policy checks (`baseline-2026`) on a manifest document.
pub fn policy_check(doc: &Value, family: &str, is_sealed: bool) -> Value {
    static BREACH_RE: OnceLock<Regex> = OnceLock::new();
    static ENV_PLACEHOLDER_RE: OnceLock<Regex> = OnceLock::new();
    let breach_re = BREACH_RE
        .get_or_init(|| Regex::new(r"(?i)breached|compromised|leaked|pwned").unwrap());
    let env_re =
        ENV_PLACEHOLDER_RE.get_or_init(|| Regex::new(r"\$\{[A-Z_]+\}|\$[A-Z_]{4,}").unwrap());

    let mut refusals: Vec<Value> = Vec::new();
    let mut push_violation =
        |code: &str, predicate: &str, severity: &str, uid_ref: &str, reason: String, remediation: &str| {
            refusals.push(json!({
                "code": code,
                "predicate": predicate,
                "severity": severity,
                "uid_ref": redact_str(uid_ref),
                "path": redact_str(uid_ref),
                "reason": redact_str(&reason),
                "remediation": remediation,
            }));
        };

    if let Some(root) = doc.as_object() {
        let resources = iter_doc_object_lists(root, &["resources"]);
        let top_users = iter_doc_object_lists(root, &["users"]);
        let records = iter_doc_object_lists(root, &["records"]);

        // 1. Shared pamUser credentials across multiple resources
        let mut user_to_resources: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (_, res) in &resources {
            let res_uid = first_str(res, &["uid_ref", "uid"]).unwrap_or("<unknown-resource>");
            for (_, u) in iter_doc_object_lists(res, &["users"]) {
                if let Some(u_uid) = first_str(u, &["uid_ref", "uid"]) {
                    user_to_resources
                        .entry(u_uid.to_string())
                        .or_default()
                        .push(res_uid.to_string());
                }
            }
        }
        for (u_uid, res_list) in user_to_resources {
            if res_list.len() > 1 {
                push_violation(
                    "REFUSE.SHARED_CREDENTIAL",
                    "refuse_shared_credential",
                    "error",
                    &u_uid,
                    format!("pamUser uid_ref '{}' is referenced by {} resources.", u_uid, res_list.len()),
                    "Create a dedicated pamUser per resource.",
                );
            }
        }

        // Fallback shared-credential check (>3 principals granted on one record)
        for (idx, (_, rec)) in records.iter().enumerate() {
            let grants = collect_grants_from_map(rec);
            let unique_principals: BTreeSet<&str> = grants.iter().map(|(p, _)| p.as_str()).collect();
            if unique_principals.len() > 3 {
                let r_uid = first_str(rec, &["uid_ref", "uid"])
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("records[{idx}]"));
                push_violation(
                    "REFUSE.SHARED_CREDENTIAL",
                    "refuse_shared_credential",
                    "error",
                    &r_uid,
                    "more than three principals granted".to_string(),
                    "Split shared credentials or restrict grants to <= 3 principals.",
                );
            }
        }

        // 2. Wildcard scope check
        for (_, res) in &resources {
            let res_uid = first_str(res, &["uid_ref", "uid"]).unwrap_or("");
            let mut reasons = Vec::new();
            if res.get("otp").and_then(Value::as_str) == Some("*") {
                reasons.push("otp is wildcard '*'");
            }
            let scope = res
                .get("pam_settings")
                .and_then(Value::as_object)
                .and_then(|ps| ps.get("options"))
                .and_then(Value::as_object)
                .and_then(|opt| opt.get("scope"))
                .and_then(Value::as_str);
            if scope.is_some_and(|s| s == "*" || s.eq_ignore_ascii_case("all")) {
                reasons.push("pam_settings.options.scope is wildcard");
            }
            if !reasons.is_empty() {
                push_violation(
                    "REFUSE.WILDCARD_SCOPE",
                    "refuse_wildcard_scope",
                    "error",
                    res_uid,
                    reasons.join("; "),
                    "Replace wildcard scope with explicit permissions.",
                );
            }
        }

        // Collect all user & resource records for rotation, breach, and env-var checks
        let mut all_users: Vec<&Map<String, Value>> = top_users.iter().map(|(_, u)| *u).collect();
        for (_, res) in &resources {
            for (_, u) in iter_doc_object_lists(res, &["users"]) {
                all_users.push(u);
            }
        }

        // 3. Unrotated pamUser age check
        for u in &all_users {
            let u_uid = first_str(u, &["uid_ref", "uid"]).unwrap_or("");
            match u.get("rotation_settings") {
                None | Some(Value::Null) => push_violation(
                    "REFUSE.UNROTATED_AGE",
                    "refuse_unrotated_age",
                    "warning",
                    u_uid,
                    "pamUser has no rotation_settings; max age is 90 days.".to_string(),
                    "Enable rotation_settings with an appropriate schedule.",
                ),
                Some(Value::Object(rs)) => {
                    let disabled = rs.get("enabled").is_some_and(|v| {
                        v == &Value::Bool(false)
                            || v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("off"))
                    });
                    if disabled {
                        push_violation(
                            "REFUSE.UNROTATED_AGE",
                            "refuse_unrotated_age",
                            "warning",
                            u_uid,
                            "pamUser rotation_settings.enabled is off; max age is 90 days.".to_string(),
                            "Enable rotation_settings with an appropriate schedule.",
                        );
                    }
                }
                _ => {}
            }
        }

        // 4 & 5. Pre-compromised markers and inline env-var placeholders
        let mut inspect_items: Vec<&Map<String, Value>> =
            resources.iter().map(|(_, r)| *r).chain(all_users).chain(records.iter().map(|(_, r)| *r)).collect();
        inspect_items.dedup_by(|a, b| std::ptr::eq(*a, *b));

        for item in inspect_items {
            let item_uid = first_str(item, &["uid_ref", "uid", "title"]).unwrap_or("");
            if item
                .get("notes")
                .and_then(Value::as_str)
                .is_some_and(|n| breach_re.is_match(n))
            {
                push_violation(
                    "REFUSE.PRE_COMPROMISED",
                    "refuse_pre_compromised",
                    "error",
                    item_uid,
                    "notes contain breach marker".to_string(),
                    "Rotate immediately and remove breach indicators from notes.",
                );
            }
            let env_fields: Vec<&str> = ["notes", "title", "otp"]
                .into_iter()
                .filter(|f| item.get(*f).and_then(Value::as_str).is_some_and(|s| env_re.is_match(s)))
                .collect();
            if !env_fields.is_empty() {
                push_violation(
                    "REFUSE.ENV_VAR_SECRET",
                    "refuse_env_var_secret",
                    "warning",
                    item_uid,
                    format!("field(s) reference environment variables: {}", env_fields.join(", ")),
                    "Use KSM record references instead of environment variable placeholders.",
                );
            }
        }
    }

    // 6. Unsealed plaintext credential check
    let cred_findings = find_plaintext_credentials(doc);
    if !cred_findings.is_empty() && !is_sealed {
        for cf in &cred_findings {
            push_violation(
                "REFUSE.PLAINTEXT_CREDENTIALS",
                "enforce_apply_credential_policy",
                "error",
                &cf.path,
                format!("unsealed manifest contains plaintext credential field ({})", cf.field_type),
                "Seal the manifest, enable generate: true, or switch to KSM/env credential references.",
            );
        }
    }

    let family_desc = find_family_descriptor(family);
    let live_supported = family_desc.is_some_and(|d| d.live_plan_apply_supported);
    if family_desc.is_none() && !family.trim().is_empty() {
        push_violation(
            "REFUSE.UNKNOWN_FAMILY",
            "resolve_manifest_family",
            "error",
            "<root>",
            format!("unknown manifest family '{family}'"),
            "Set schema: to one of the 58 canonical packaged families.",
        );
    }

    let _ = push_violation;

    let errors = refusals.iter().filter(|v| v["severity"] == "error").count();
    let warnings = refusals.iter().filter(|v| v["severity"] == "warning").count();
    let info = refusals.iter().filter(|v| v["severity"] == "info").count();
    let total = refusals.len();
    let status = if total == 0 { "ok" } else { "refused" };
    let violations = refusals.clone();

    json!({
        "status": status,
        "compliant": errors == 0 && warnings == 0,
        "family": family,
        "is_sealed": is_sealed,
        "live_plan_apply_supported": live_supported,
        "pack": "baseline-2026",
        "summary": {
            "errors": errors,
            "warnings": warnings,
            "info": info,
            "total": total,
        },
        "refusals": refusals,
        "violations": violations,
        "mutation": false,
        "redacted": true,
    })
}

// ============================================================================
// Offline Proposal Builders (`propose_rotation`, `propose_revoke`, `propose_offboard`)
// ============================================================================

fn wrap_proposal_response(tool: &str, inputs: Value, plan_obj: Value, cascading: bool) -> Value {
    let redacted_plan = redact_value(&plan_obj);
    let yaml_text = serde_yaml::to_string(&redacted_plan).unwrap_or_default();
    let receipt = build_receipt(tool, &inputs, &redacted_plan);
    let mut out = Map::new();
    out.insert("plan".to_string(), Value::String(yaml_text.clone()));
    if cascading {
        out.insert("cascading_plan".to_string(), Value::String(yaml_text));
    }
    out.insert("plan_object".to_string(), redacted_plan);
    out.insert("receipt".to_string(), receipt);
    out.insert("mock_provider_only".to_string(), Value::Bool(true));
    out.insert("applied".to_string(), Value::Bool(false));
    out.insert("redacted".to_string(), Value::Bool(true));
    Value::Object(out)
}

/// Propose a non-mutating credential rotation plan and tamper-evident receipt.
pub fn propose_rotation(
    target_uid_ref: &str,
    schedule: Option<&str>,
    doc: Option<&Value>,
) -> Value {
    let target = target_uid_ref.trim();
    let sched = schedule
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("30d");
    let docs_slice: Vec<Value> = doc.cloned().into_iter().collect();
    let nodes = build_graph_nodes(&[], &docs_slice);
    let matched = nodes
        .iter()
        .find(|n| n.uid == target || n.uid_ref.as_deref() == Some(target));

    let plan_obj = json!({
        "kind": "keeper-manifest.proposal.rotation.v1",
        "provider": "MockProvider",
        "applied": false,
        "record_uid": redact_str(target),
        "target_uid_ref": redact_str(target),
        "found_in_manifest": matched.is_some(),
        "schedule": sched,
        "affected_principals": matched.map(|m| m.principals.iter().cloned().collect::<Vec<_>>()).unwrap_or_default(),
        "changes": [{
            "op": "rotate_record",
            "record_uid": redact_str(target),
            "schedule": sched,
            "reason": format!("scheduled/proposed rotation ({sched})"),
        }],
        "next_action": "Review plan, then execute rotation with keeper-manifest outside MCP if approved.",
    });
    let inputs = json!({ "target_uid_ref": target, "schedule": schedule });
    wrap_proposal_response("keeper-manifest.propose_rotation", inputs, plan_obj, false)
}

/// Propose a non-mutating access revocation plan and tamper-evident receipt.
pub fn propose_revoke(
    principal_id: &str,
    target_uid_ref: Option<&str>,
    doc: Option<&Value>,
) -> Value {
    let principal = principal_id.trim();
    let target_filter = target_uid_ref.map(str::trim).filter(|s| !s.is_empty());
    let docs_slice: Vec<Value> = doc.cloned().into_iter().collect();
    let nodes = build_graph_nodes(&[], &docs_slice);

    let mut changes: Vec<Value> = nodes
        .iter()
        .filter(|n| {
            let matches_target = target_filter
                .is_none_or(|tf| n.uid == tf || n.uid_ref.as_deref() == Some(tf));
            matches_target && (target_filter.is_some() || n.principals.contains(principal))
        })
        .map(|n| {
            json!({
                "op": "revoke_record_access",
                "record_uid": redact_str(&n.uid),
                "principal_uid": redact_str(principal),
                "reason": "revoke",
            })
        })
        .collect();

    if changes.is_empty() {
        if let Some(tf) = target_filter {
            changes.push(json!({
                "op": "revoke_record_access",
                "record_uid": redact_str(tf),
                "principal_uid": redact_str(principal),
                "reason": "revoke",
            }));
        }
    }

    let plan_obj = json!({
        "kind": "keeper-manifest.proposal.revoke.v1",
        "provider": "MockProvider",
        "applied": false,
        "principal_uid": redact_str(principal),
        "target_uid_ref": target_filter.map(redact_str),
        "changes": changes,
        "receipt_required": true,
        "next_action": "Collect approval receipt and remove grants with keeper-manifest outside MCP.",
    });
    let inputs = json!({ "principal_id": principal, "target_uid_ref": target_filter });
    wrap_proposal_response("keeper-manifest.propose_revoke", inputs, plan_obj, false)
}

/// Propose a cascading principal offboarding plan (grant revocations, optional ownership transfer, disable).
pub fn propose_offboard(
    email_or_principal: &str,
    transfer_to: Option<&str>,
    doc: Option<&Value>,
) -> Value {
    let principal = email_or_principal.trim();
    let transfer_target = transfer_to.map(str::trim).filter(|s| !s.is_empty());
    let docs_slice: Vec<Value> = doc.cloned().into_iter().collect();
    let nodes = build_graph_nodes(&[], &docs_slice);

    let mut cascading_changes: Vec<Value> = nodes
        .iter()
        .filter(|n| n.principals.contains(principal))
        .map(|n| {
            json!({
                "op": "revoke_record_access",
                "record_uid": redact_str(&n.uid),
                "principal_uid": redact_str(principal),
                "reason": format!("offboard {}", redact_str(principal)),
            })
        })
        .collect();

    if let Some(dest) = transfer_target {
        cascading_changes.push(json!({
            "op": "transfer_ownership",
            "from_principal": redact_str(principal),
            "to_principal": redact_str(dest),
            "two_pass_revoke_prior_owner": true,
        }));
    }
    cascading_changes.push(json!({
        "op": "disable_principal",
        "principal_uid": redact_str(principal),
    }));

    let plan_obj = json!({
        "kind": "keeper-manifest.offboard-plan.v1",
        "provider": "MockProvider",
        "applied": false,
        "principal_uid": redact_str(principal),
        "transfer_to": transfer_target.map(redact_str),
        "cascading_changes": cascading_changes,
        "next_action": "Review and counter-sign receipt before any separate keeper-manifest apply command.",
    });
    let inputs = json!({ "email_or_principal": principal, "transfer_to": transfer_target });
    wrap_proposal_response("keeper-manifest.propose_offboard", inputs, plan_obj, true)
}

// ============================================================================
// Timestamp Helper & Unified NHI Audit (`nhi_audit`)
// ============================================================================

fn parse_utc_datetime(raw: &Value) -> Option<DateTime<Utc>> {
    match raw {
        Value::Number(n) => {
            let val = n.as_i64().or_else(|| n.as_f64().map(|f| f as i64))?;
            let secs = if val > 10_000_000_000 { val / 1000 } else { val };
            Utc.timestamp_opt(secs, 0).single()
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
                return Some(dt.with_timezone(&Utc));
            }
            if let Ok(ndt) = NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S") {
                return Some(Utc.from_utc_datetime(&ndt));
            }
            if let Ok(nd) = NaiveDate::parse_from_str(t, "%Y-%m-%d") {
                return nd
                    .and_hms_opt(0, 0, 0)
                    .map(|ndt| Utc.from_utc_datetime(&ndt));
            }
            if let Ok(epoch) = t.parse::<i64>() {
                let secs = if epoch > 10_000_000_000 { epoch / 1000 } else { epoch };
                return Utc.timestamp_opt(secs, 0).single();
            }
            None
        }
        _ => None,
    }
}

fn is_timestamp_expired(raw: Option<&str>) -> bool {
    raw.and_then(|s| parse_utc_datetime(&Value::String(s.to_string())))
        .is_some_and(|dt| dt < Utc::now())
}

fn normalize_nhi_access_tier(raw: Option<&str>, editable: Option<bool>) -> &'static str {
    let norm = raw
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_");
    match norm.as_str() {
        "high_risk" | "critical" | "high" | "admin" | "privileged" => "high_risk",
        "modifies" | "write" | "read_write" | "medium" | "editable" => "modifies",
        _ if editable == Some(true) => "modifies",
        "read_only" | "readonly" | "read" | "low" => "read_only",
        _ if editable == Some(false) => "read_only",
        _ => "read_only",
    }
}

#[derive(Debug, Clone)]
struct NhiRow {
    nhi_id: String,
    name: String,
    category: &'static str,
    nhi_type: String,
    access_tier: &'static str,
    owner: String,
    status: String,
    active: bool,
    rotation_schedule_days: Option<u64>,
    requires_human_approval: bool,
    expires_at: Option<String>,
    pinned: bool,
    editable: bool,
    key_count: usize,
    share_fingerprint: String,
    source: String,
}

fn infer_nhi_tier(count: usize) -> (&'static str, usize) {
    for (name, limit) in [
        ("starter", 25usize),
        ("standard", 100),
        ("enterprise", 500),
        ("enterprise_plus", 2500),
    ] {
        if count <= limit {
            return (name, limit);
        }
    }
    ("custom_capacity", count)
}

/// Audit Non-Human Identities across live records, KSM state, and declarative manifests.
pub fn nhi_audit(records: &[LiveRecord], ksm_state: &Value, manifest_docs: &[Value]) -> Value {
    let mut raw_rows: Vec<NhiRow> = Vec::new();

    // 1. Live records
    for rec in records {
        let rt_low = rec.resource_type.to_ascii_lowercase();
        let (cat, default_tier) = if rt_low.contains("gateway") {
            ("pam_gateways", "high_risk")
        } else if rt_low.contains("pamuser") || rt_low.contains("directory") {
            ("pam_users", "modifies")
        } else if rt_low.contains("pam") {
            ("pam_resources", "high_risk")
        } else if rt_low.contains("scim") || rt_low.contains("api_key") {
            ("scim_and_api_keys", "high_risk")
        } else if rt_low.contains("ksm") {
            ("ksm_applications", "read_only")
        } else if rt_low.contains("nhi") || rt_low.contains("agent") || rt_low.contains("mcp") {
            ("ai_and_mcp_agents", "read_only")
        } else {
            continue;
        };
        let owner = first_str(&rec.payload, &["owner", "owner_email", "approved_by"])
            .unwrap_or("")
            .to_string();
        let rot_days = rec
            .payload
            .get("rotation_schedule_days")
            .and_then(Value::as_u64)
            .or_else(|| rec.payload.get("rotation_settings").map(|_| 30));
        let editable = rec.payload.get("editable") == Some(&Value::Bool(true));
        let tier = normalize_nhi_access_tier(
            first_str(&rec.payload, &["access_tier", "permission_tier", "risk_level"]),
            Some(editable),
        );
        let final_tier = if first_str(&rec.payload, &["access_tier", "permission_tier"]).is_some()
            || editable
        {
            tier
        } else {
            default_tier
        };
        let expires_at =
            first_str(&rec.payload, &["expires_at", "expiration"]).map(ToOwned::to_owned);
        let active = rec.payload.get("active").and_then(Value::as_bool).unwrap_or(true)
            && !is_timestamp_expired(expires_at.as_deref());
        raw_rows.push(NhiRow {
            nhi_id: rec.keeper_uid.clone(),
            name: if rec.title.is_empty() {
                rec.keeper_uid.clone()
            } else {
                rec.title.clone()
            },
            category: cat,
            nhi_type: rec.resource_type.clone(),
            access_tier: final_tier,
            owner,
            status: if active { "active" } else { "dormant" }.to_string(),
            active,
            rotation_schedule_days: rot_days,
            requires_human_approval: rec.payload.get("requires_human_approval")
                == Some(&Value::Bool(true)),
            expires_at,
            pinned: rec
                .payload
                .get("pinned")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            editable,
            key_count: 1,
            share_fingerprint: String::new(),
            source: "live_records".to_string(),
        });
    }

    // 2. KSM state (`{"apps": [...], "shares": [...], "clients": [...]}` or `[...]`)
    let (ksm_apps, ksm_shares, ksm_clients) = match ksm_state {
        Value::Object(m) => (
            m.get("apps")
                .or_else(|| m.get("applications"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            m.get("shares")
                .or_else(|| m.get("record_shares"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            m.get("clients")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        ),
        Value::Array(arr) => (arr.clone(), Vec::new(), Vec::new()),
        _ => (Vec::new(), Vec::new(), Vec::new()),
    };
    for app_val in &ksm_apps {
        let Some(app) = app_val.as_object() else {
            continue;
        };
        let Some(uid) = first_str(app, &["app_uid", "uid", "uid_ref", "title", "name"]) else {
            continue;
        };
        let matching_shares: Vec<&Map<String, Value>> = ksm_shares
            .iter()
            .filter_map(Value::as_object)
            .filter(|s| {
                first_str(s, &["app_uid", "app_uid_ref"])
                    .is_some_and(|a| a == uid || a.ends_with(&format!(":{uid}")))
            })
            .collect();
        let client_count = ksm_clients
            .iter()
            .filter_map(Value::as_object)
            .filter(|c| first_str(c, &["app_uid", "app_uid_ref"]) == Some(uid))
            .count();
        let editable = app.get("editable") == Some(&Value::Bool(true))
            || matching_shares
                .iter()
                .any(|s| s.get("editable") == Some(&Value::Bool(true)));
        let mut fp_targets: Vec<String> = matching_shares
            .iter()
            .filter_map(|s| first_str(s, &["secret_uid", "record_uid", "record_uid_ref", "folder_uid_ref"]))
            .map(ToOwned::to_owned)
            .collect();
        fp_targets.sort();
        fp_targets.dedup();
        let key_count = matching_shares.len()
            + client_count
            + app.get("client_count").and_then(Value::as_u64).unwrap_or(0) as usize;
        let active = key_count > 0;
        raw_rows.push(NhiRow {
            nhi_id: uid.to_string(),
            name: first_str(app, &["title", "name"]).unwrap_or(uid).to_string(),
            category: "ksm_applications",
            nhi_type: "ksm_application".to_string(),
            access_tier: normalize_nhi_access_tier(first_str(app, &["access_tier"]), Some(editable)),
            owner: first_str(app, &["owner", "owner_email"]).unwrap_or("").to_string(),
            status: if active { "active" } else { "dormant" }.to_string(),
            active,
            rotation_schedule_days: app.get("rotation_schedule_days").and_then(Value::as_u64).or(Some(90)),
            requires_human_approval: app.get("requires_human_approval") == Some(&Value::Bool(true)),
            expires_at: first_str(app, &["expires_at"]).map(ToOwned::to_owned),
            pinned: true,
            editable,
            key_count,
            share_fingerprint: fp_targets.join(","),
            source: "ksm_state".to_string(),
        });
    }

    // 3. Declarative manifests
    for (idx, doc) in manifest_docs.iter().enumerate() {
        let Some(root) = doc.as_object() else {
            continue;
        };
        let schema = first_str(root, &["schema"]).unwrap_or("");
        let src = format!("manifest:{idx}");
        match schema {
            "nhi-agent.v1" | "ai-agent.v1" | "keeper-ai-agent.v1" => {
                for (_, a) in iter_doc_object_lists(root, &["resources", "agents"]) {
                    let Some(uid) = first_str(a, &["uid_ref", "uid", "name"]) else {
                        continue;
                    };
                    let exp = first_str(a, &["expires_at", "expiration"]).map(ToOwned::to_owned);
                    let status = first_str(a, &["status"]).unwrap_or("active").to_ascii_lowercase();
                    let active = status == "active" && !is_timestamp_expired(exp.as_deref());
                    raw_rows.push(NhiRow {
                        nhi_id: uid.to_string(),
                        name: first_str(a, &["name", "title"]).unwrap_or(uid).to_string(),
                        category: "ai_and_mcp_agents",
                        nhi_type: first_str(a, &["type", "agent_type"]).unwrap_or("nhi_agent").to_string(),
                        access_tier: normalize_nhi_access_tier(
                            first_str(a, &["permission_tier", "access_tier", "risk_level"]),
                            None,
                        ),
                        owner: first_str(a, &["owner_email", "owner"]).unwrap_or("").to_string(),
                        status,
                        active,
                        rotation_schedule_days: a.get("rotation_schedule_days").and_then(Value::as_u64),
                        requires_human_approval: a.get("requires_human_approval") == Some(&Value::Bool(true))
                            || first_str(a, &["approval_channel"]).is_some(),
                        expires_at: exp,
                        pinned: true,
                        editable: false,
                        key_count: 1,
                        share_fingerprint: String::new(),
                        source: src.clone(),
                    });
                }
            }
            "mcp-server-allowlist.v1" | "agentic-skill-policy.v1" => {
                let is_mcp = schema == "mcp-server-allowlist.v1";
                for (_, s) in iter_doc_object_lists(root, &[if is_mcp { "servers" } else { "skills" }]) {
                    let Some(uid) = first_str(s, &["uid_ref", "skill_id", "name"]) else {
                        continue;
                    };
                    let pinned = first_str(s, &["sha256_pin", "version_constraint"]).is_some();
                    raw_rows.push(NhiRow {
                        nhi_id: uid.to_string(),
                        name: first_str(s, &["name", "title"]).unwrap_or(uid).to_string(),
                        category: "ai_and_mcp_agents",
                        nhi_type: if is_mcp { "mcp_server" } else { "agentic_skill" }.to_string(),
                        access_tier: normalize_nhi_access_tier(
                            first_str(s, &["permission_tier", "access_tier", "risk_level"]),
                            None,
                        ),
                        owner: first_str(s, &["approved_by", "owner"]).unwrap_or("").to_string(),
                        status: "active".to_string(),
                        active: true,
                        rotation_schedule_days: s.get("rotation_schedule_days").and_then(Value::as_u64).or(Some(90)),
                        requires_human_approval: s.get("requires_human_approval") == Some(&Value::Bool(true))
                            || first_str(s, &["approval_channel", "kepm_policy_ref"]).is_some(),
                        expires_at: first_str(s, &["expires_at"]).map(ToOwned::to_owned),
                        pinned,
                        editable: false,
                        key_count: 1,
                        share_fingerprint: String::new(),
                        source: src.clone(),
                    });
                }
            }
            "keeper-ksm.v1" | "ksm.v1" => {
                let shares = iter_doc_object_lists(root, &["shares", "record_shares"]);
                for (_, app) in iter_doc_object_lists(root, &["apps", "applications"]) {
                    let Some(uid) = first_str(app, &["uid_ref", "name"]) else {
                        continue;
                    };
                    let app_shares: Vec<&Map<String, Value>> = shares
                        .iter()
                        .map(|(_, s)| *s)
                        .filter(|s| {
                            first_str(s, &["app_uid_ref"])
                                .is_some_and(|r| r == uid || r.ends_with(&format!(":{uid}")))
                        })
                        .collect();
                    let editable = app.get("editable") == Some(&Value::Bool(true))
                        || app_shares.iter().any(|s| s.get("editable") == Some(&Value::Bool(true)));
                    let mut fp: Vec<String> = app_shares
                        .iter()
                        .filter_map(|s| first_str(s, &["record_uid_ref", "shared_folder_uid_ref", "folder_uid_ref"]))
                        .map(ToOwned::to_owned)
                        .collect();
                    fp.sort();
                    fp.dedup();
                    let kc = app_shares.len();
                    raw_rows.push(NhiRow {
                        nhi_id: uid.to_string(),
                        name: first_str(app, &["name", "title"]).unwrap_or(uid).to_string(),
                        category: "ksm_applications",
                        nhi_type: "ksm_application".to_string(),
                        access_tier: normalize_nhi_access_tier(first_str(app, &["access_tier"]), Some(editable)),
                        owner: first_str(app, &["owner"]).or_else(|| first_str(root, &["manager"])).unwrap_or("").to_string(),
                        status: if kc > 0 { "active" } else { "dormant" }.to_string(),
                        active: kc > 0,
                        rotation_schedule_days: app.get("rotation_schedule_days").and_then(Value::as_u64).or(Some(90)),
                        requires_human_approval: app.get("requires_human_approval") == Some(&Value::Bool(true)),
                        expires_at: first_str(app, &["expires_at"]).map(ToOwned::to_owned),
                        pinned: true,
                        editable,
                        key_count: kc,
                        share_fingerprint: fp.join(","),
                        source: src.clone(),
                    });
                }
            }
            "enterprise-api-key.v1" | "scim.v1" => {
                let is_scim = schema == "scim.v1";
                for (_, item) in iter_doc_object_lists(root, &["api_keys", "keys", "endpoints", "scim_configs"]) {
                    let Some(uid) = first_str(item, &["uid_ref", "name"]) else {
                        continue;
                    };
                    let exp = first_str(item, &["expires_at"]).map(ToOwned::to_owned);
                    let active = !is_timestamp_expired(exp.as_deref());
                    raw_rows.push(NhiRow {
                        nhi_id: uid.to_string(),
                        name: first_str(item, &["name", "title"]).unwrap_or(uid).to_string(),
                        category: "scim_and_api_keys",
                        nhi_type: if is_scim { "scim_endpoint" } else { "enterprise_api_key" }.to_string(),
                        access_tier: normalize_nhi_access_tier(
                            first_str(item, &["access_tier"]).or(Some("high_risk")),
                            None,
                        ),
                        owner: first_str(item, &["owner"]).or_else(|| first_str(root, &["manager"])).unwrap_or("").to_string(),
                        status: if active { "active" } else { "dormant" }.to_string(),
                        active,
                        rotation_schedule_days: item.get("rotation_schedule_days").and_then(Value::as_u64),
                        requires_human_approval: item.get("requires_human_approval").and_then(Value::as_bool).unwrap_or(true),
                        expires_at: exp,
                        pinned: true,
                        editable: false,
                        key_count: 1,
                        share_fingerprint: String::new(),
                        source: src.clone(),
                    });
                }
            }
            _ => {}
        }
    }

    // Deduplicate by `(category, nhi_id)`
    let mut deduped: BTreeMap<(String, String), NhiRow> = BTreeMap::new();
    for row in raw_rows {
        deduped
            .entry((row.category.to_string(), row.nhi_id.clone()))
            .and_modify(|existing| {
                if existing.owner.is_empty() && !row.owner.is_empty() {
                    existing.owner = row.owner.clone();
                }
                if row.editable {
                    existing.editable = true;
                    existing.access_tier = "modifies";
                }
            })
            .or_insert(row);
    }
    let rows: Vec<NhiRow> = deduped.into_values().collect();

    // Evaluate rules NHI-001 .. NHI-006
    let mut findings: Vec<Value> = Vec::new();
    let mut non_compliant_ids: HashSet<String> = HashSet::new();
    let mut rule_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut add_finding = |rule: &str, code: &str, sev: &str, r: &NhiRow, msg: String| {
        non_compliant_ids.insert(r.nhi_id.clone());
        *rule_counts.entry(rule.to_string()).or_insert(0) += 1;
        findings.push(json!({
            "rule_id": rule,
            "code": code,
            "severity": sev,
            "nhi_id": redact_str(&r.nhi_id),
            "category": r.category,
            "access_tier": r.access_tier,
            "message": redact_str(&msg),
        }));
    };

    for r in &rows {
        if r.owner.trim().is_empty() {
            let sev = if matches!(r.access_tier, "modifies" | "high_risk") { "high" } else { "medium" };
            add_finding("NHI-001", "missing_owner", sev, r, format!("NHI '{}' has no assigned human owner.", r.nhi_id));
        }
        if r.access_tier == "high_risk" && !r.requires_human_approval {
            add_finding("NHI-002", "high_risk_without_approval", "critical", r, format!("High-risk NHI '{}' lacks human-in-the-loop approval gating.", r.nhi_id));
        }
        if matches!(r.access_tier, "modifies" | "high_risk")
            && r.rotation_schedule_days.is_none_or(|d| d == 0 || d > 90)
        {
            add_finding("NHI-003", "missing_or_weak_rotation_policy", "high", r, format!("NHI '{}' requires rotation <= 90 days.", r.nhi_id));
        }
        if r.category == "ksm_applications" && r.editable {
            add_finding("NHI-004", "overprivileged_write_access", "medium", r, format!("KSM application '{}' has editable=true write access.", r.nhi_id));
        }
        if matches!(r.nhi_type.as_str(), "mcp_server" | "agentic_skill") && !r.pinned {
            add_finding("NHI-005", "unpinned_mcp_or_skill", "high", r, format!("MCP server/skill '{}' lacks sha256_pin or version_constraint.", r.nhi_id));
        }
        if !r.active || is_timestamp_expired(r.expires_at.as_deref()) {
            add_finding("NHI-006", "stale_or_expired_nhi", "medium", r, format!("NHI '{}' is dormant or expired.", r.nhi_id));
        }
    }
    let _ = add_finding;

    let mut by_category: BTreeMap<&str, usize> = [
        ("pam_users", 0),
        ("pam_resources", 0),
        ("pam_gateways", 0),
        ("ksm_applications", 0),
        ("ai_and_mcp_agents", 0),
        ("scim_and_api_keys", 0),
    ]
    .into_iter()
    .collect();
    let mut by_tier: BTreeMap<&str, usize> =
        [("read_only", 0), ("modifies", 0), ("high_risk", 0)].into_iter().collect();

    let mut share_groups: HashMap<String, Vec<String>> = HashMap::new();
    let mut reclaimable_ids: BTreeSet<String> = BTreeSet::new();

    for r in &rows {
        *by_category.entry(r.category).or_insert(0) += 1;
        *by_tier.entry(r.access_tier).or_insert(0) += 1;
        if !r.active || is_timestamp_expired(r.expires_at.as_deref()) {
            reclaimable_ids.insert(r.nhi_id.clone());
        }
        if r.category == "ksm_applications" && !r.share_fingerprint.is_empty() {
            share_groups
                .entry(r.share_fingerprint.clone())
                .or_default()
                .push(r.nhi_id.clone());
        }
    }
    for ids in share_groups.values() {
        for dup in ids.iter().skip(1) {
            reclaimable_ids.insert(dup.clone());
        }
    }

    let total = rows.len();
    let active_count = rows.iter().filter(|r| r.active).count();
    let dormant_count = total - active_count;
    let non_compliant = non_compliant_ids.len();
    let compliant = total.saturating_sub(non_compliant);
    let score = if total == 0 {
        100.0
    } else {
        ((compliant as f64 / total as f64) * 1000.0).round() / 10.0
    };
    let reclaimable_count = reclaimable_ids.len();
    let optimized_count = total.saturating_sub(reclaimable_count);
    let (rec_tier, rec_limit) = infer_nhi_tier(optimized_count.max(1));

    let nhis_json: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "nhi_id": redact_str(&r.nhi_id),
                "name": redact_str(&r.name),
                "category": r.category,
                "nhi_type": r.nhi_type,
                "access_tier": r.access_tier,
                "owner": redact_str(&r.owner),
                "status": r.status,
                "active": r.active,
                "rotation_schedule_days": r.rotation_schedule_days,
                "requires_human_approval": r.requires_human_approval,
                "pinned": r.pinned,
                "editable": r.editable,
                "key_count": r.key_count,
                "source": r.source,
            })
        })
        .collect();

    json!({
        "keeper_manifest_report_version": 1,
        "command": "nhi-audit",
        "summary": {
            "total_nhis": total,
            "active_nhis": active_count,
            "dormant_or_orphan_nhis": dormant_count,
            "by_category": by_category,
            "by_tier": by_tier,
        },
        "tier_compliance": {
            "total_evaluated": total,
            "compliant_nhis": compliant,
            "non_compliant_nhis": non_compliant,
            "compliance_score_pct": score,
            "violations_by_rule": rule_counts,
            "findings": findings,
        },
        "tier_optimization": {
            "provisioned_nhis": total,
            "active_nhis": active_count,
            "reclaimable_nhis_count": reclaimable_count,
            "optimized_nhi_count": optimized_count,
            "recommended_tier": rec_tier,
            "recommended_tier_limit": rec_limit,
            "reclaimable_targets": reclaimable_ids,
        },
        "nhis": nhis_json,
        "redacted": true,
    })
}

// ============================================================================
// Fleet & Manifest Hygiene Reports (`orphan_detect`, `staleness_report`, `rotation_coverage_report`, `audit_refs_report`)
// ============================================================================

fn collect_doc_ref_tokens(node: &Value, refs: &mut HashSet<String>) {
    const REF_KEYS: &[&str] = &[
        "uid_ref",
        "uid_refs",
        "keeper_uid",
        "keeper_uids",
        "keeper_uid_ref",
        "record_uid",
        "resource_uid",
        "app_uid",
        "folder_uid",
        "shared_folder_uid",
    ];
    match node {
        Value::Object(map) => {
            for (k, v) in map {
                if REF_KEYS.contains(&k.as_str()) {
                    match v {
                        Value::String(s) if !s.trim().is_empty() => {
                            refs.insert(s.trim().to_string());
                        }
                        Value::Array(arr) => {
                            for s in arr.iter().filter_map(Value::as_str) {
                                if !s.trim().is_empty() {
                                    refs.insert(s.trim().to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                collect_doc_ref_tokens(v, refs);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_doc_ref_tokens(item, refs);
            }
        }
        _ => {}
    }
}

fn classify_resource_family(raw_type: &str) -> String {
    let low = raw_type.to_ascii_lowercase();
    if low.contains("pam") || matches!(low.as_str(), "gateway" | "project" | "database" | "machine")
    {
        "pam".to_string()
    } else if low.contains("enterprise") {
        "enterprise".to_string()
    } else if low.contains("ksm") {
        "ksm".to_string()
    } else if matches!(low.as_str(), "record" | "vault" | "login" | "shared_folder" | "") {
        "vault".to_string()
    } else {
        low
    }
}

/// Detect live resources not referenced by any supplied `(label, manifest_doc)` entry.
pub fn orphan_detect(records: &[LiveRecord], manifest_docs: &[(String, Value)]) -> Value {
    let mut raw_tokens = HashSet::new();
    let mut derived_uids = HashSet::new();
    let mut declared_items = HashSet::new();

    for (label, doc) in manifest_docs {
        collect_doc_ref_tokens(doc, &mut raw_tokens);
        if let Some(root) = doc.as_object() {
            let mname = first_str(root, &["name"]).unwrap_or(label.as_str());
            for (_, item) in
                iter_doc_object_lists(root, &["records", "resources", "apps", "gateways"])
            {
                if let Some(ur) = first_str(item, &["uid_ref"]) {
                    declared_items.insert(ur.to_string());
                    derived_uids.insert(stable_uid(&format!("{mname}:{ur}")));
                }
                if let Some(ku) = first_str(item, &["keeper_uid", "uid", "record_uid"]) {
                    declared_items.insert(ku.to_string());
                    raw_tokens.insert(ku.to_string());
                }
            }
        }
    }

    let mut items: Vec<(String, String, String, Value)> = Vec::new();
    for rec in records {
        if is_internal_km_sidecar(rec) {
            continue;
        }
        let marker_uid_ref = rec
            .marker
            .as_ref()
            .and_then(|m| m.get("uid_ref"))
            .and_then(Value::as_str)
            .or_else(|| rec.payload.get("uid_ref").and_then(Value::as_str));
        if raw_tokens.contains(&rec.keeper_uid)
            || derived_uids.contains(&rec.keeper_uid)
            || marker_uid_ref.is_some_and(|ur| {
                raw_tokens.contains(ur)
                    || declared_items.contains(ur)
                    || crate::canonical_ref::parse_domain_canonical_ref(ur)
                        .is_ok_and(|parsed| declared_items.contains(&parsed.key))
            })
        {
            continue;
        }
        let rtype = classify_resource_family(&rec.resource_type);
        let name = if rec.title.is_empty() {
            rec.keeper_uid.clone()
        } else {
            rec.title.clone()
        };
        let active_sessions = rec.payload.get("active_sessions") == Some(&Value::Bool(true))
            || rec.payload.get("activeSessions") == Some(&Value::Bool(true));
        let rlow = rec.resource_type.to_ascii_lowercase();
        let is_protected_surface = rlow.contains("remotebrowser")
            || rlow.contains("gateway")
            || name.to_ascii_lowercase().contains("do not touch");
        let is_managed = rec.marker.is_some();
        let (safe_to_delete, safety_reason) = if active_sessions {
            ("NO", "active_sessions")
        } else if !is_managed {
            ("NO", "unmanaged_brownfield_record")
        } else if is_protected_surface {
            ("NO", "protected_infrastructure_resource")
        } else {
            ("YES", "managed_orphan_absent_from_manifests")
        };
        let row = json!({
            "uid": redact_str(&rec.keeper_uid),
            "name": redact_str(&name),
            "resource_type": rtype,
            "safe_to_delete": safe_to_delete,
            "reason": safety_reason,
            "managed_marker_present": is_managed,
        });
        items.push((rtype, name, rec.keeper_uid.clone(), row));
    }

    items.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
    let mut grouped: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut flat = Vec::with_capacity(items.len());
    for (rtype, _, _, row) in items {
        grouped.entry(rtype).or_default().push(row.clone());
        flat.push(row);
    }

    let orphan_count = flat.len();
    let ref_count = if !declared_items.is_empty() {
        declared_items.len()
    } else {
        raw_tokens.len()
    };

    json!({
        "count": orphan_count,
        "manifests_scanned": manifest_docs.len(),
        "referenced_count": ref_count,
        "orphans": grouped,
        "items": flat,
        "redacted": true,
    })
}

/// Report credential rotation age and overdue status across live records.
pub fn staleness_report(records: &[LiveRecord], max_age_days: u64) -> Value {
    const TIME_KEYS: &[&str] = &[
        "last_rotation",
        "lastRotated",
        "last_rotated",
        "rotated_at",
        "last_modified",
        "client_modified_time",
        "updated_at",
        "timestamp",
        "created_at",
        "created",
    ];
    let now = Utc::now();
    let mut keyed_rows: Vec<(bool, u64, String, Value)> = Vec::with_capacity(records.len());

    for rec in records {
        if is_internal_km_sidecar(rec) {
            continue;
        }
        let dt_opt = TIME_KEYS
            .iter()
            .find_map(|k| rec.payload.get(*k).and_then(parse_utc_datetime))
            .or_else(|| {
                rec.marker.as_ref().and_then(|m| {
                    m.get("last_applied_at")
                        .or_else(|| m.get("first_applied_at"))
                        .and_then(parse_utc_datetime)
                })
            });

        let name = if rec.title.is_empty() {
            rec.keeper_uid.clone()
        } else {
            rec.title.clone()
        };
        if let Some(dt) = dt_opt {
            let age_days = now.signed_duration_since(dt).num_days().max(0) as u64;
            let status = if age_days > max_age_days {
                "OVERDUE"
            } else if age_days >= 30 {
                "WARN"
            } else {
                "OK"
            };
            keyed_rows.push((
                false,
                age_days,
                rec.keeper_uid.clone(),
                json!({
                    "resource_uid": redact_str(&rec.keeper_uid),
                    "resource_name": redact_str(&name),
                    "resource_type": rec.resource_type,
                    "last_rotated": dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                    "age_days": age_days,
                    "status": status,
                }),
            ));
        } else {
            keyed_rows.push((
                true,
                0,
                rec.keeper_uid.clone(),
                json!({
                    "resource_uid": redact_str(&rec.keeper_uid),
                    "resource_name": redact_str(&name),
                    "resource_type": rec.resource_type,
                    "last_rotated": Value::Null,
                    "age_days": Value::Null,
                    "status": "UNKNOWN",
                }),
            ));
        }
    }

    keyed_rows.sort_by(|a, b| (b.0, b.1, &a.2).cmp(&(a.0, a.1, &b.2)));
    let rows: Vec<Value> = keyed_rows.into_iter().map(|(_, _, _, r)| r).collect();
    let overdue: Vec<Value> = rows
        .iter()
        .filter(|r| r["status"] == "OVERDUE")
        .cloned()
        .collect();
    let warn_count = rows.iter().filter(|r| r["status"] == "WARN").count();
    let ok_count = rows.iter().filter(|r| r["status"] == "OK").count();
    let unknown_count = rows.iter().filter(|r| r["status"] == "UNKNOWN").count();

    let total_rows = rows.len();
    let overdue_count = overdue.len();

    json!({
        "max_age_days": max_age_days,
        "summary": {
            "total": total_rows,
            "overdue": overdue_count,
            "warn": warn_count,
            "ok": ok_count,
            "unknown": unknown_count,
        },
        "rows": rows,
        "stale_records": overdue,
        "redacted": true,
    })
}

fn map_rotation_enabled(map: &Map<String, Value>) -> (bool, String) {
    let schedule = first_str(map, &["schedule", "rotation_schedule", "cron"])
        .or_else(|| {
            map.get("rotation_settings")
                .and_then(Value::as_object)
                .and_then(|rs| first_str(rs, &["schedule", "cron"]))
        })
        .unwrap_or("")
        .to_string();

    if let Some(b) = map.get("rotation_enabled").or_else(|| map.get("enabled")).and_then(Value::as_bool) {
        return (b, schedule);
    }
    if let Some(rs) = map.get("rotation_settings").and_then(Value::as_object) {
        let disabled = rs.get("enabled").is_some_and(|v| {
            v == &Value::Bool(false)
                || v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("off"))
        });
        return (!disabled, schedule);
    }
    let status = first_str(map, &["status", "rotation_status"])
        .unwrap_or("")
        .to_ascii_lowercase();
    let enabled = matches!(status.as_str(), "enabled" | "active" | "on")
        || !schedule.is_empty()
        || first_str(map, &["policy_uid"]).is_some()
        || map.contains_key("rotation");
    (enabled, schedule)
}

/// Compute rotation coverage across live PAM/Vault records and manifest declarations.
pub fn rotation_coverage_report(records: &[LiveRecord], manifest_docs: &[Value]) -> Value {
    struct CovItem {
        uid: String,
        resource: String,
        gateway: String,
        enabled: bool,
        last_rotation: String,
        schedule: String,
        resource_type: String,
    }

    let mut by_id: BTreeMap<String, CovItem> = BTreeMap::new();
    let mut alias_to_id: HashMap<String, String> = HashMap::new();
    let mut title_to_id: HashMap<(String, String), String> = HashMap::new();

    for rec in records {
        if is_internal_km_sidecar(rec) {
            continue;
        }
        let (enabled, schedule) = map_rotation_enabled(&rec.payload);
        let gateway = first_str(&rec.payload, &["gateway", "gateway_name", "gateway_uid", "gateway_uid_ref"])
            .unwrap_or("")
            .to_string();
        let last_rot = first_str(&rec.payload, &["last_rotation", "last_rotated", "lastRotated"])
            .unwrap_or("")
            .to_string();
        let rtype = if rec.resource_type.is_empty() {
            "unknown".to_string()
        } else {
            rec.resource_type.clone()
        };
        let title_str = if rec.title.is_empty() {
            rec.keeper_uid.clone()
        } else {
            rec.title.clone()
        };
        if let Some(mur) = rec
            .marker
            .as_ref()
            .and_then(|m| m.get("uid_ref"))
            .and_then(Value::as_str)
        {
            alias_to_id.insert(mur.to_string(), rec.keeper_uid.clone());
        }
        title_to_id.insert(
            (rtype.to_ascii_lowercase(), title_str.to_ascii_lowercase()),
            rec.keeper_uid.clone(),
        );
        by_id.insert(
            rec.keeper_uid.clone(),
            CovItem {
                uid: rec.keeper_uid.clone(),
                resource: title_str,
                gateway,
                enabled,
                last_rotation: last_rot,
                schedule,
                resource_type: rtype,
            },
        );
    }

    for doc in manifest_docs {
        let Some(root) = doc.as_object() else {
            continue;
        };
        for (sec, item) in iter_doc_object_lists(root, &["resources", "records", "users", "policies"]) {
            let Some(uid) = first_str(item, &["keeper_uid", "resource_uid", "uid", "uid_ref", "name", "title"])
            else {
                continue;
            };
            let title_cand = first_str(item, &["resource", "resource_name", "title", "name"])
                .unwrap_or(uid);
            let rtype_cand = first_str(item, &["resource_type", "record_type", "type"])
                .unwrap_or_else(|| sec.trim_end_matches('s'));
            let canon_key = if by_id.contains_key(uid) {
                uid.to_string()
            } else if let Some(mapped) = alias_to_id.get(uid) {
                mapped.clone()
            } else if let Some(ur) = first_str(item, &["uid_ref"]).and_then(|u| alias_to_id.get(u)) {
                ur.clone()
            } else if let Some(mapped_title) = title_to_id.get(&(
                rtype_cand.to_ascii_lowercase(),
                title_cand.to_ascii_lowercase(),
            )) {
                mapped_title.clone()
            } else {
                uid.to_string()
            };

            let (enabled, schedule) = map_rotation_enabled(item);
            let enabled = enabled || sec == "policies";
            let entry = by_id.entry(canon_key.clone()).or_insert_with(|| CovItem {
                uid: canon_key,
                resource: title_cand.to_string(),
                gateway: first_str(item, &["gateway", "gateway_uid_ref"]).unwrap_or("").to_string(),
                enabled,
                last_rotation: first_str(item, &["last_rotation", "last_rotated"])
                    .unwrap_or("")
                    .to_string(),
                schedule: schedule.clone(),
                resource_type: rtype_cand.to_string(),
            });
            if enabled {
                entry.enabled = true;
            }
            if entry.schedule.is_empty() && !schedule.is_empty() {
                entry.schedule = schedule;
            }
        }
    }

    let mut list: Vec<CovItem> = by_id.into_values().collect();
    list.sort_by(|a, b| (!a.enabled, &a.resource_type, &a.resource).cmp(&(!b.enabled, &b.resource_type, &b.resource)));

    let total = list.len();
    let covered = list.iter().filter(|i| i.enabled).count();
    let pct = if total == 0 {
        0
    } else {
        ((covered as f64 / total as f64) * 100.0).round() as u64
    };

    let rows: Vec<Value> = list
        .iter()
        .map(|i| {
            json!({
                "resource_uid": redact_str(&i.uid),
                "resource": redact_str(&i.resource),
                "gateway": redact_str(&i.gateway),
                "rotation_enabled": i.enabled,
                "last_rotation": i.last_rotation,
                "schedule": i.schedule,
                "resource_type": i.resource_type,
            })
        })
        .collect();
    let uncovered: Vec<Value> = rows
        .iter()
        .filter(|r| r["rotation_enabled"] == false)
        .cloned()
        .collect();

    json!({
        "coverage_percent": pct,
        "covered": covered,
        "total": total,
        "uncovered_count": total - covered,
        "summary": {
            "covered": covered,
            "total": total,
            "uncovered": total - covered,
            "coverage_percent": pct,
        },
        "rows": rows,
        "uncovered": uncovered,
        "redacted": true,
    })
}

/// Audit Tier-2 credential references (`*_ksm_ref`, `*_env_ref`, `ksm://`) and symbolic `uid_ref` links in `doc`.
pub fn audit_refs_report(doc: &Value) -> Value {
    static KSM_URI_RE: OnceLock<Regex> = OnceLock::new();
    let ksm_uri_re =
        KSM_URI_RE.get_or_init(|| Regex::new(r"ksm://([A-Za-z0-9_\-]{8,}):([A-Za-z0-9_\-]+)").unwrap());

    let mut declared = HashSet::new();
    fn collect_declared(v: &Value, out: &mut HashSet<String>) {
        match v {
            Value::Object(m) => {
                if let Some(u) = m.get("uid_ref").and_then(Value::as_str).map(str::trim) {
                    if !u.is_empty() {
                        out.insert(u.to_string());
                    }
                }
                for child in m.values() {
                    collect_declared(child, out);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    collect_declared(item, out);
                }
            }
            _ => {}
        }
    }
    collect_declared(doc, &mut declared);

    let mut refs = Vec::new();
    fn walk_refs(
        node: &Value,
        path: &str,
        declared: &HashSet<String>,
        ksm_uri_re: &Regex,
        out: &mut Vec<Value>,
    ) {
        match node {
            Value::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    walk_refs(item, &format!("{path}[{i}]"), declared, ksm_uri_re, out);
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    let child_path = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    if matches!(
                        k.as_str(),
                        "password_ksm_ref"
                            | "value_ksm_ref"
                            | "otp_ksm_ref"
                            | "private_key_ksm_ref"
                            | "passphrase_ksm_ref"
                            | "password_env_ref"
                            | "value_env_ref"
                            | "otp_env_ref"
                            | "private_key_env_ref"
                            | "passphrase_env_ref"
                    ) {
                        let raw = v.as_str().unwrap_or("");
                        let status = if k.ends_with("_env_ref") {
                            let var = raw.trim().strip_prefix("env:").or_else(|| raw.trim().strip_prefix("ENV:")).unwrap_or(raw.trim());
                            if var.is_empty() {
                                "BROKEN"
                            } else if std::env::var_os(var).is_some() {
                                "VALID"
                            } else {
                                "MISSING_ENV"
                            }
                        } else {
                            match parse_credential_ref(raw) {
                                Ok(CredentialRef::Env(var)) => {
                                    if std::env::var_os(&var).is_some() { "VALID" } else { "MISSING_ENV" }
                                }
                                Ok(CredentialRef::Ksm { uid, .. }) => {
                                    if uid.len() >= 8 { "UNKNOWN" } else { "BROKEN" }
                                }
                                Err(_) => "BROKEN",
                            }
                        };
                        out.push(json!({
                            "path": child_path,
                            "kind": "credential_ref",
                            "field": k,
                            "target": redact_str(raw),
                            "status": status,
                        }));
                    } else if k != "uid_ref" && (k.ends_with("_uid_ref") || k == "folder_ref") {
                        if let Some(raw) = v.as_str().map(str::trim) {
                            let status = if raw.is_empty() {
                                "BROKEN"
                            } else if raw.contains(':') {
                                match crate::canonical_ref::parse_domain_canonical_ref(raw) {
                                    Ok(parsed) if declared.contains(&parsed.key) => "VALID",
                                    Ok(_) => "EXTERNAL",
                                    Err(err)
                                        if err.kind
                                            == crate::canonical_ref::CanonicalRefErrorKind::UnknownPrefix =>
                                    {
                                        "EXTERNAL"
                                    }
                                    Err(_) => "BROKEN",
                                }
                            } else if declared.contains(raw) {
                                "VALID"
                            } else {
                                "BROKEN"
                            };
                            out.push(json!({
                                "path": child_path,
                                "kind": "symbolic_ref",
                                "field": k,
                                "target": redact_str(raw),
                                "status": status,
                            }));
                        }
                    } else {
                        if let Some(s) = v.as_str() {
                            for caps in ksm_uri_re.captures_iter(s) {
                                out.push(json!({
                                    "path": child_path,
                                    "kind": "credential_ref",
                                    "field": k,
                                    "target": format!("ksm://{}:{}", &caps[1], &caps[2]),
                                    "status": "UNKNOWN",
                                }));
                            }
                        }
                        walk_refs(v, &child_path, declared, ksm_uri_re, out);
                    }
                }
            }
            _ => {}
        }
    }
    walk_refs(doc, "", &declared, ksm_uri_re, &mut refs);

    let broken: Vec<Value> = refs
        .iter()
        .filter(|r| r["status"] == "BROKEN" || r["status"] == "MISSING_ENV")
        .cloned()
        .collect();
    let cred_refs = refs.iter().filter(|r| r["kind"] == "credential_ref").count();
    let sym_refs = refs.iter().filter(|r| r["kind"] == "symbolic_ref").count();
    let valid_count = refs.iter().filter(|r| r["status"] == "VALID").count();

    let total_refs = refs.len();
    let broken_count = broken.len();
    let status = if broken_count == 0 { "ok" } else { "broken" };

    json!({
        "status": status,
        "summary": {
            "total_refs": total_refs,
            "credential_refs": cred_refs,
            "symbolic_refs": sym_refs,
            "valid": valid_count,
            "broken": broken_count,
        },
        "refs": refs,
        "broken_refs": broken,
        "redacted": true,
    })
}

// ============================================================================
// Plaintext Secret Scanner, Webhook SSRF Guard & HMAC-SHA256 Audit Chain
// ============================================================================

struct ScanRule {
    name: &'static str,
    kind: &'static str,
    regex: Regex,
}

fn secret_scan_rules() -> &'static [ScanRule] {
    static RULES: OnceLock<Vec<ScanRule>> = OnceLock::new();
    RULES
        .get_or_init(|| {
            vec![
                ScanRule {
                    name: "private_key_pem",
                    kind: "private_key",
                    regex: Regex::new(r"-----BEGIN (?:[A-Z0-9 ]* )?(?:PRIVATE|ENCRYPTED) KEY-----").unwrap(),
                },
                ScanRule {
                    name: "aws_access_key",
                    kind: "api_key",
                    regex: Regex::new(r"\b(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b").unwrap(),
                },
                ScanRule {
                    name: "github_pat",
                    kind: "auth_material",
                    regex: Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b").unwrap(),
                },
                ScanRule {
                    name: "slack_webhook_or_bot",
                    kind: "auth_material",
                    regex: Regex::new(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b").unwrap(),
                },
                ScanRule {
                    name: "jwt_compact",
                    kind: "auth_material",
                    regex: Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap(),
                },
                ScanRule {
                    name: "keeper_device_binding",
                    kind: "auth_material",
                    regex: Regex::new(r"\b(?:US|EU|AU|JP|CA|GOV):[A-Za-z0-9_-]{20,}\b").unwrap(),
                },
                ScanRule {
                    name: "generic_credential_assignment",
                    kind: "credential",
                    regex: Regex::new(r##"(?i)\b(?:password|passwd|api[_-]?key|client[_-]?secret|private[_-]?key)\s*[=:]\s*['"]?([^\s'"#;,\}\]]{8,})['"]?"##).unwrap(),
                },
            ]
        })
        .as_slice()
}

fn is_benign_placeholder(val: &str) -> bool {
    let t = val.trim().trim_matches(|c| c == '"' || c == '\'');
    t.is_empty()
        || t == REDACTED_SENTINEL
        || t.eq_ignore_ascii_case("[REDACTED]")
        || t.eq_ignore_ascii_case("<REDACTED>")
        || t.starts_with("${")
        || t.starts_with('$')
        || t.starts_with("env:")
        || t.starts_with("ksm://")
        || (t.starts_with('<') && t.ends_with('>'))
        || matches!(t.to_ascii_lowercase().as_str(), "true" | "false" | "null" | "none")
}

#[allow(clippy::disallowed_methods)] // ALLOWED_IO_CRATE: km-core symlink-safe scanner
fn collect_scan_files(root: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), KmError> {
    const SKIP_DIRS: &[&str] = &[
        ".git", ".hg", ".svn", "target", "node_modules", "__pycache__", ".pytest_cache",
    ];
    let meta = std::fs::symlink_metadata(root).map_err(|e| {
        KmError::manifest(format!("failed inspecting scan path {}: {e}", root.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        if meta.len() <= DEFAULT_MAX_SCAN_FILE_BYTES {
            out.push(root.to_path_buf());
        }
        return Ok(());
    }
    if meta.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(root)
            .map_err(|e| KmError::manifest(format!("failed reading directory {}: {e}", root.display())))?
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            if SKIP_DIRS.iter().any(|d| name == *d) {
                continue;
            }
            collect_scan_files(&entry.path(), out)?;
        }
    }
    Ok(())
}

/// Scan a file or directory tree for plaintext credentials without echoing secret values.
#[allow(clippy::disallowed_methods)] // ALLOWED_IO_CRATE: km-core symlink-safe scanner
pub fn scan_for_plaintext_secrets(path: &Path) -> Result<Value, KmError> {
    let top_meta = std::fs::symlink_metadata(path).map_err(|_| {
        KmError::manifest(format!("scan path does not exist: {}", path.display()))
    })?;
    if top_meta.file_type().is_symlink() {
        return Err(KmError::manifest(format!(
            "refusing symlinked scan target: {}",
            path.display()
        )));
    }

    let mut files = Vec::new();
    collect_scan_files(path, &mut files)?;
    let rules = secret_scan_rules();
    let mut findings = Vec::new();
    let mut scanned_files = 0usize;

    static SECRET_REF_LINE_RE: OnceLock<Regex> = OnceLock::new();
    let ref_line_re = SECRET_REF_LINE_RE.get_or_init(|| {
        Regex::new(
            r#"^(?:-\s+)?["']?[A-Za-z0-9_.-]+_(?:ksm|env)_ref["']?\s*:\s*(?:"[^"\\,\r\n]+"|'[^'\\,\r\n]+'|[A-Za-z0-9_.:/+=-]+)\s*,?\s*$"#,
        )
        .expect("valid secret ref line regex")
    });

    for file_path in &files {
        let Ok(text) = km_schema::read_file_nofollow_bounded(
            file_path,
            DEFAULT_MAX_SCAN_FILE_BYTES as usize,
            "scan file",
        ) else {
            continue;
        };
        scanned_files += 1;
        let file_label = file_path.display().to_string();

        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || ref_line_re.is_match(trimmed) {
                continue;
            }
            for rule in rules {
                if let Some(caps) = rule.regex.captures(line) {
                    let captured = caps.get(1).or_else(|| caps.get(0)).map(|m| m.as_str()).unwrap_or("");
                    if is_benign_placeholder(captured) {
                        continue;
                    }
                    findings.push(json!({
                        "file": file_label,
                        "line": idx + 1,
                        "rule": rule.name,
                        "kind": rule.kind,
                        "preview": REDACTED_SENTINEL,
                    }));
                    break;
                }
            }
        }

        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "yaml" | "yml" | "json") {
            let parsed = if ext == "json" {
                km_schema::check_json_nesting_depth(&text, km_schema::DEFAULT_MAX_PARSE_DEPTH)
                    .ok()
                    .and_then(|()| serde_json::from_str::<Value>(&text).ok())
            } else {
                km_schema::check_yaml_alias_budget(&text)
                    .ok()
                    .and_then(|()| serde_yaml::from_str::<Value>(&text).ok())
                    .filter(|v| {
                        km_schema::check_value_nesting_depth(v, km_schema::DEFAULT_MAX_PARSE_DEPTH)
                            .is_ok()
                    })
            };
            if let Some(doc) = parsed {
                if doc.is_object() && !is_sealed_manifest(&doc, Some(file_path)) {
                    for cf in find_plaintext_credentials(&doc) {
                        findings.push(json!({
                            "file": file_label,
                            "line": 1,
                            "rule": "manifest_plaintext_credential",
                            "kind": cf.field_type,
                            "field_path": cf.path,
                            "preview": REDACTED_SENTINEL,
                        }));
                    }
                }
            }
        }
    }

    let finding_count = findings.len();
    let clean = finding_count == 0;

    Ok(json!({
        "clean": clean,
        "scanned_files": scanned_files,
        "count": finding_count,
        "findings": findings,
        "redacted": true,
    }))
}

fn unwrap_mapped_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let seg = v6.segments();
                if seg[..6] == [0, 0, 0, 0, 0, 0xffff] {
                    IpAddr::V4(Ipv4Addr::new(
                        (seg[6] >> 8) as u8,
                        seg[6] as u8,
                        (seg[7] >> 8) as u8,
                        seg[7] as u8,
                    ))
                } else {
                    IpAddr::V6(v6)
                }
            }
        }
    }
}

fn is_imds_ip(ip: IpAddr) -> bool {
    match unwrap_mapped_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (o[0] == 169 && o[1] == 254) || o == [100, 100, 100, 200]
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] == 0xfd00 && s[1] == 0x0ec2) || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_non_global_ip(ip: IpAddr) -> bool {
    if is_imds_ip(ip) {
        return true;
    }
    match unwrap_mapped_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // RFC 6598 CGNAT 100.64.0.0/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF Protocol Assignments
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Benchmarking 198.18.0.0/15
                || o[0] >= 240 // Reserved class E
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // Unique local fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
                || (s[0] == 0x2001 && s[1] == 0x0db8) // Documentation 2001:db8::/32
        }
    }
}

/// Validate an outbound webhook URL (HTTP/HTTPS + SSRF loopback/private/IMDS guard unless
/// `KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK=1`).
pub fn validate_webhook_url(raw: &str) -> Result<Url, KmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(KmError::manifest("webhook URL must not be empty"));
    }
    if trimmed
        .chars()
        .any(|c| c < '\x20' || c == '\x7f' || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}'))
    {
        return Err(KmError::manifest("webhook URL contains invalid control characters"));
    }

    if trimmed.contains('#') {
        return Err(KmError::manifest(
            "webhook URL must not contain a fragment ('#')",
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|e| KmError::manifest(format!("invalid webhook URL: {e}")))?;

    if parsed.fragment().is_some() {
        return Err(KmError::manifest(
            "webhook URL must not contain a fragment ('#')",
        ));
    }

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(KmError::manifest(format!(
            "webhook URL scheme '{}' is not permitted; only http and https are allowed (SSRF guard)",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(KmError::manifest(
            "webhook URL must not contain embedded userinfo credentials",
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(KmError::manifest("webhook URL is missing a host component"));
    };

    let allow_local = std::env::var("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK")
        .ok()
        .as_deref()
        == Some("1");

    match host {
        Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            if is_imds_ip(ip) {
                return Err(KmError::manifest(
                    "webhook URL targets a blocked cloud IMDS / link-local endpoint (SSRF guard)",
                ));
            }
            if !allow_local && is_non_global_ip(ip) {
                return Err(KmError::manifest(format!(
                    "webhook URL host '{v4}' is loopback/private/reserved (set KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK=1 only in local tests)"
                )));
            }
        }
        Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            if is_imds_ip(ip) {
                return Err(KmError::manifest(
                    "webhook URL targets a blocked cloud IMDS / link-local endpoint (SSRF guard)",
                ));
            }
            if !allow_local && is_non_global_ip(ip) {
                return Err(KmError::manifest(format!(
                    "webhook URL host '[{v6}]' is loopback/private/reserved (set KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK=1 only in local tests)"
                )));
            }
        }
        Host::Domain(dom) => {
            let bare = dom.trim_end_matches('.').to_ascii_lowercase();
            if bare.is_empty() {
                return Err(KmError::manifest("webhook URL has an empty domain host"));
            }
            if matches!(
                bare.as_str(),
                "metadata"
                    | "metadata.google.internal"
                    | "metadata.internal"
                    | "metadata.azure.com"
            ) {
                return Err(KmError::manifest(format!(
                    "webhook URL host '{dom}' is a blocked cloud metadata endpoint (SSRF guard)"
                )));
            }
            if !allow_local
                && (bare == "localhost"
                    || bare == "localhost.localdomain"
                    || bare.ends_with(".localhost"))
            {
                return Err(KmError::manifest(format!(
                    "webhook URL host '{dom}' is loopback (set KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK=1 only in local tests)"
                )));
            }
            let port = parsed.port_or_known_default().unwrap_or(443);
            let addrs: Vec<_> = (bare.as_str(), port)
                .to_socket_addrs()
                .map_err(|e| {
                    KmError::manifest(format!(
                        "webhook URL host '{dom}' failed DNS resolution (failing closed): {e}"
                    ))
                })?
                .collect();
            if addrs.is_empty() {
                return Err(KmError::manifest(format!(
                    "webhook URL host '{dom}' resolved to no addresses (failing closed)"
                )));
            }
            for sock in addrs {
                let ip = sock.ip();
                if is_imds_ip(ip) {
                    return Err(KmError::manifest(format!(
                        "webhook URL host '{dom}' resolves to a blocked IMDS/link-local IP (SSRF guard)"
                    )));
                }
                if !allow_local && is_non_global_ip(ip) {
                    return Err(KmError::manifest(format!(
                        "webhook URL host '{dom}' resolves to loopback/private/reserved IP {ip} (SSRF guard)"
                    )));
                }
            }
        }
    }

    Ok(parsed)
}

fn read_audit_log_checked(log_path: &Path) -> Result<String, KmError> {
    km_schema::read_file_nofollow_bounded(log_path, DEFAULT_MAX_AUDIT_LOG_BYTES as usize, "audit log")
}

/// Append a redacted JSONL audit entry chained by `prev_hash` and signed with `Hmac<Sha256>`.
///
/// Holds an exclusive cross-process lock on the opened non-symlink regular file descriptor across
/// path/inode identity verification, tail read, predecessor validation, signing, append, flush, and
/// sync so concurrent writers cannot fork the hash chain.
pub fn append_audit_chain_entry(
    log_path: &Path,
    event: &Value,
    hmac_key: &[u8],
) -> Result<Value, KmError> {
    use std::io::{Read, Seek, SeekFrom, Write};

    const MAX_AUDIT_LOCK_ATTEMPTS: usize = 32;

    if hmac_key.is_empty() {
        return Err(KmError::manifest("audit chain HMAC key must not be empty"));
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = std::fs::symlink_metadata(log_path) {
            if meta.file_type().is_symlink() {
                return Err(KmError::manifest(format!(
                    "refusing symlinked audit log: {}",
                    log_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(KmError::manifest(format!(
                    "audit log is not a regular file: {}",
                    log_path.display()
                )));
            }
        }
        if let Some(parent) = log_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                KmError::manifest(format!("failed creating audit log parent dir: {e}"))
            })?;
        }
    }

    let (mut fh, fd_meta) = {
        let mut locked = None;
        for _ in 0..MAX_AUDIT_LOCK_ATTEMPTS {
            #[cfg(unix)]
            let (parent_dir, leaf_name, fh) =
                km_schema::open_file_nofollow_rw_append_0600_pinned(log_path, "audit log", true)?;
            #[cfg(not(unix))]
            let fh = km_schema::open_file_nofollow_rw_append_0600(log_path, "audit log")?;
            let open_meta = fh.metadata().map_err(|e| {
                KmError::manifest(format!(
                    "failed inspecting audit log '{}': {e}",
                    log_path.display()
                ))
            })?;
            if !open_meta.is_file() {
                return Err(KmError::manifest(format!(
                    "audit log is not a regular file: {}",
                    log_path.display()
                )));
            }
            fh.lock().map_err(|e| {
                KmError::manifest(format!(
                    "failed locking audit log '{}': {e}",
                    log_path.display()
                ))
            })?;

            let fd_meta = fh.metadata().map_err(|e| {
                KmError::manifest(format!(
                    "failed inspecting audit log '{}': {e}",
                    log_path.display()
                ))
            })?;
            if !fd_meta.is_file() {
                return Err(KmError::manifest(format!(
                    "audit log is not a regular file: {}",
                    log_path.display()
                )));
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let entry_stat = match km_schema::stat_entry_nofollow_in_dir(&parent_dir, &leaf_name)
                {
                    Ok(Some(s)) => s,
                    Ok(None) => {
                        // File was unlinked/rotated while waiting for the lock; reopen the current path.
                        continue;
                    }
                    Err(e) => {
                        return Err(KmError::manifest(format!(
                            "failed inspecting audit log '{}': {e}",
                            log_path.display()
                        )));
                    }
                };
                if entry_stat.is_symlink {
                    return Err(KmError::manifest(format!(
                        "refusing symlinked audit log: {}",
                        log_path.display()
                    )));
                }
                if !entry_stat.is_file {
                    return Err(KmError::manifest(format!(
                        "audit log is not a regular file: {}",
                        log_path.display()
                    )));
                }
                if entry_stat.dev != fd_meta.dev() || entry_stat.ino != fd_meta.ino() {
                    // Log was rotated/replaced while waiting for the lock; reopen the current path.
                    continue;
                }
            }
            #[cfg(not(unix))]
            {
                let path_meta = match std::fs::symlink_metadata(log_path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        continue;
                    }
                    Err(e) => {
                        return Err(KmError::manifest(format!(
                            "failed inspecting audit log '{}': {e}",
                            log_path.display()
                        )));
                    }
                };
                if path_meta.file_type().is_symlink() {
                    return Err(KmError::manifest(format!(
                        "refusing symlinked audit log: {}",
                        log_path.display()
                    )));
                }
                if !path_meta.is_file() {
                    return Err(KmError::manifest(format!(
                        "audit log is not a regular file: {}",
                        log_path.display()
                    )));
                }
            }
            locked = Some((fh, fd_meta));
            break;
        }
        locked.ok_or_else(|| {
            KmError::manifest(format!(
                "audit log '{}' changed repeatedly while acquiring lock",
                log_path.display()
            ))
        })?
    };

    let max_bytes = DEFAULT_MAX_AUDIT_LOG_BYTES as usize;
    if fd_meta.len() > DEFAULT_MAX_AUDIT_LOG_BYTES {
        return Err(KmError::manifest(format!(
            "audit log exceeds byte limit ({} > {max_bytes} bytes)",
            fd_meta.len()
        )));
    }
    fh.seek(SeekFrom::Start(0))
        .map_err(|e| KmError::manifest(format!("failed seeking audit log: {e}")))?;
    let mut buf = Vec::new();
    (&fh)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| KmError::manifest(format!("failed reading audit log: {e}")))?;
    if buf.len() > max_bytes {
        return Err(KmError::manifest(format!(
            "audit log exceeds byte limit (> {max_bytes} bytes)"
        )));
    }
    let existing = String::from_utf8(buf)
        .map_err(|e| KmError::manifest(format!("audit log is not valid UTF-8: {e}")))?;

    let prev_hash = if let Some(last_line) = existing.lines().map(str::trim).rfind(|l| !l.is_empty())
    {
        km_schema::check_json_nesting_depth(last_line, km_schema::DEFAULT_MAX_PARSE_DEPTH)
            .map_err(|e| KmError::manifest(format!("corrupt tail in audit log: {e}")))?;
        let last_obj: Value = serde_json::from_str(last_line)
            .map_err(|e| KmError::manifest(format!("corrupt tail in audit log: {e}")))?;
        last_obj
            .get("signature")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .ok_or_else(|| KmError::manifest("corrupt tail in audit log: missing signature"))?
    } else {
        GENESIS_ZERO_HASH.to_string()
    };

    let redacted = redact_value(event);
    let mut entry_map = match redacted {
        Value::Object(mut m) => {
            m.remove("signature");
            m
        }
        other => {
            let mut m = Map::new();
            m.insert("event".to_string(), other);
            m
        }
    };
    if !entry_map.contains_key("timestamp") {
        entry_map.insert("timestamp".to_string(), Value::String(utc_timestamp()));
    }
    entry_map.insert("prev_hash".to_string(), Value::String(prev_hash));

    let unsigned_canonical = canonical_json_string(&Value::Object(entry_map.clone()));
    let signature = hmac_sha256_hex(hmac_key, unsigned_canonical.as_bytes())?;
    entry_map.insert("signature".to_string(), Value::String(signature));

    let signed_val = Value::Object(entry_map);
    let mut line = canonical_json_string(&signed_val);
    line.push('\n');

    fh.seek(SeekFrom::End(0))
        .map_err(|e| KmError::manifest(format!("failed seeking audit log end: {e}")))?;
    fh.write_all(line.as_bytes())
        .map_err(|e| KmError::manifest(format!("failed writing audit log: {e}")))?;
    fh.flush()
        .map_err(|e| KmError::manifest(format!("failed flushing audit log: {e}")))?;
    fh.sync_all()
        .map_err(|e| KmError::manifest(format!("failed syncing audit log: {e}")))?;
    let _ = fh.unlock();

    Ok(signed_val)
}

/// Verify an HMAC-SHA256 chained JSONL audit log payload end-to-end in constant time,
/// returning `(summary_report, parsed_entries)` from the same verified bytes.
pub fn verify_audit_chain_text(text: &str, hmac_key: &[u8]) -> Result<(Value, Vec<Value>), KmError> {
    if hmac_key.is_empty() {
        return Err(KmError::manifest("audit chain HMAC key must not be empty"));
    }

    let mut entry_count = 0usize;
    let mut head_sig = String::new();
    let mut prev_sig = String::new();
    let mut prev_line_hash = String::new();
    let mut op_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut entries: Vec<Value> = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        km_schema::check_json_nesting_depth(line, km_schema::DEFAULT_MAX_PARSE_DEPTH)
            .map_err(|e| KmError::manifest(format!("audit log line {line_no}: {e}")))?;
        let parsed: Value = serde_json::from_str(line).map_err(|e| {
            KmError::manifest(format!("audit log line {line_no}: malformed JSON ({e})"))
        })?;
        let Some(obj) = parsed.as_object() else {
            return Err(KmError::manifest(format!(
                "audit log line {line_no}: entry must be a JSON object"
            )));
        };

        let sig = obj
            .get("signature")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                KmError::manifest(format!("audit log line {line_no}: missing signature field"))
            })?;
        let prev_val = obj.get("prev_hash").and_then(Value::as_str).unwrap_or("");

        let chain_ok = if entry_count == 0 {
            prev_val.is_empty() || prev_val == GENESIS_ZERO_HASH
        } else {
            prev_val == prev_sig || prev_val == prev_line_hash
        };
        if !chain_ok {
            return Err(KmError::manifest(format!(
                "audit log line {line_no}: prev_hash chain break (got '{prev_val}')"
            )));
        }

        let mut unsigned_obj = obj.clone();
        unsigned_obj.remove("signature");
        let unsigned_canonical = canonical_json_string(&Value::Object(unsigned_obj));
        if !hmac_sha256_verify(hmac_key, unsigned_canonical.as_bytes(), sig)? {
            return Err(KmError::manifest(format!(
                "audit log line {line_no}: HMAC-SHA256 signature verification failed"
            )));
        }

        let op = first_str(obj, &["event", "operation", "subcommand", "command", "action"])
            .unwrap_or("unknown")
            .to_string();
        *op_counts.entry(op).or_insert(0) += 1;

        if entry_count == 0 {
            head_sig = sig.to_string();
        }
        prev_sig = sig.to_string();
        prev_line_hash = sha256_hex(line.as_bytes());
        entries.push(parsed);
        entry_count += 1;
    }

    if entry_count == 0 {
        return Err(KmError::manifest("audit log contains no verifiable entries"));
    }

    let summary = json!({
        "ok": true,
        "verified": true,
        "entries": entry_count,
        "head_signature": head_sig,
        "tail_signature": prev_sig,
        "operation_counts": op_counts,
    });
    Ok((summary, entries))
}

/// Verify an HMAC-SHA256 chained JSONL audit log end-to-end in constant time.
pub fn verify_audit_chain(log_path: &Path, hmac_key: &[u8]) -> Result<Value, KmError> {
    if hmac_key.is_empty() {
        return Err(KmError::manifest("audit chain HMAC key must not be empty"));
    }
    let text = read_audit_log_checked(log_path)?;
    verify_audit_chain_text(&text, hmac_key).map(|(summary, _)| summary)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn canonical_receipt_and_proposals_redact_and_hash_deterministically() {
        let a = json!({"b": 1, "a": {"y": 2, "x": 3}});
        let b = json!({"a": {"x": 3, "y": 2}, "b": 1});
        assert_eq!(canonical_sha256(&a), canonical_sha256(&b));

        let r = build_receipt("test.tool", &json!({"password": "raw-pw", "uid": "u1"}), &a);
        assert_eq!(r["inputs"]["password"], REDACTED_SENTINEL);
        assert_eq!(r["sha256"].as_str().unwrap().len(), 64);

        let doc = json!({
            "records": [{"uid": "rec-1", "title": "DB", "grants": {"users": ["alice@example.com"]}}]
        });
        let rot = propose_rotation("rec-1", Some("14d"), Some(&doc));
        assert_eq!(rot["applied"], false);
        assert_eq!(rot["plan_object"]["schedule"], "14d");

        let rev = propose_revoke("alice@example.com", None, Some(&doc));
        assert_eq!(rev["plan_object"]["changes"].as_array().unwrap().len(), 1);

        let off = propose_offboard("alice@example.com", Some("bob@example.com"), Some(&doc));
        assert_eq!(off["plan_object"]["cascading_changes"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn blast_radius_principals_refusal_and_policy_work() {
        let doc = json!({
            "schema": "pam-environment.v1",
            "resources": [
                {"uid_ref": "db-1", "otp": "*", "users": [{"uid_ref": "shared-u"}]},
                {"uid_ref": "db-2", "users": [{"uid_ref": "shared-u"}]}
            ],
            "records": [
                {"uid_ref": "r1", "grants": {"users": ["alice"], "roles": ["dba"]}},
                {"uid_ref": "r2", "grants": {"users": ["alice"]}}
            ]
        });
        let br = blast_radius(&[], std::slice::from_ref(&doc), "r1");
        assert!(br["found"].as_bool().unwrap());
        assert!(br["downstream_records"].as_array().unwrap().contains(&json!("r2")));

        let pr = list_principals(&[], std::slice::from_ref(&doc), Some("role"));
        assert_eq!(pr["total_principals"], 1);

        let rx = refusal_explain(Some("jit-access.v1"));
        assert_eq!(rx["families"][0]["live_plan_apply_supported"], false);

        let pc = policy_check(&doc, "pam-environment.v1", false);
        assert_eq!(pc["status"], "refused");
        assert!(pc["summary"]["errors"].as_u64().unwrap() >= 2);
    }

    #[test]
    fn nhi_hygiene_reports_and_audit_refs_work() {
        let rec = LiveRecord {
            keeper_uid: "KUID_ORPHAN_1".to_string(),
            title: "Legacy DB".to_string(),
            resource_type: "pamDatabase".to_string(),
            folder_uid: None,
            payload: serde_json::from_value(json!({"last_rotated": "2020-01-01T00:00:00Z"})).unwrap(),
            marker: None,
            owned: false,
        };
        let ksm = json!({"apps": [{"app_uid": "APP1", "title": "CI App", "editable": true}], "shares": [{"app_uid": "APP1", "secret_uid": "S1", "editable": true}]});
        let nhi = nhi_audit(std::slice::from_ref(&rec), &ksm, &[]);
        assert_eq!(nhi["summary"]["total_nhis"], 2);
        assert!(nhi["tier_compliance"]["non_compliant_nhis"].as_u64().unwrap() >= 1);

        let orph = orphan_detect(std::slice::from_ref(&rec), &[("m.yaml".to_string(), json!({"schema": "keeper-vault.v1"}))]);
        assert_eq!(orph["count"], 1);

        let stale = staleness_report(std::slice::from_ref(&rec), 90);
        assert_eq!(stale["summary"]["overdue"], 1);

        let cov = rotation_coverage_report(std::slice::from_ref(&rec), &[]);
        assert_eq!(cov["summary"]["uncovered"], 1);

        let refs_doc = json!({"records": [{"uid_ref": "a", "launch_credentials_uid_ref": "missing"}]});
        let ar = audit_refs_report(&refs_doc);
        assert_eq!(ar["status"], "broken");
    }

    #[test]
    fn secret_scan_webhook_ssrf_and_hmac_audit_chain_work() {
        let dir = tempdir().unwrap();
        let leak_file = dir.path().join("leak.env");
        std::fs::write(&leak_file, "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n").unwrap();
        let scan = scan_for_plaintext_secrets(dir.path()).unwrap();
        assert!(!scan["clean"].as_bool().unwrap());
        assert!(!scan.to_string().contains("AKIAIOSFODNN7EXAMPLE"));

        assert!(validate_webhook_url("ftp://hooks.example.com/hook").is_err());
        assert!(validate_webhook_url("http://127.0.0.1:8080/hook").is_err());
        assert!(validate_webhook_url("http://10.1.2.3/hook").is_err());
        assert!(validate_webhook_url("http://[::ffff:169.254.169.254]/latest/meta-data").is_err());
        assert!(validate_webhook_url("https://hooks.slack.com/services/T00/B00/XX").is_ok());

        let log_path = dir.path().join("audit.log");
        let key = b"unit-test-hmac-key-32-bytes-long!";
        append_audit_chain_entry(&log_path, &json!({"event": "plan", "secret": "raw"}), key).unwrap();
        append_audit_chain_entry(&log_path, &json!({"event": "apply"}), key).unwrap();

        let verified = verify_audit_chain(&log_path, key).unwrap();
        assert_eq!(verified["entries"], 2);
        assert!(verify_audit_chain(&log_path, b"wrong-key").is_err());

        // Tamper detection
        let raw = std::fs::read_to_string(&log_path).unwrap().replace("apply", "tampered");
        std::fs::write(&log_path, raw).unwrap();
        assert!(verify_audit_chain(&log_path, key).is_err());
    }

    #[test]
    fn rt56_scan_skips_deep_json_and_symlinked_files() {
        let dir = tempdir().unwrap();
        let deep = format!(
            "{}1{}",
            "[".repeat(km_schema::DEFAULT_MAX_PARSE_DEPTH + 10),
            "]".repeat(km_schema::DEFAULT_MAX_PARSE_DEPTH + 10)
        );
        std::fs::write(dir.path().join("deep.json"), deep).unwrap();
        let scan = scan_for_plaintext_secrets(dir.path()).unwrap();
        assert_eq!(scan["scanned_files"], 1);
        assert!(scan["clean"].as_bool().unwrap());

        #[cfg(unix)]
        {
            let outside = dir.path().join("outside_secret.env");
            std::fs::write(&outside, "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n").unwrap();
            let sub = dir.path().join("sub");
            std::fs::create_dir_all(&sub).unwrap();
            std::os::unix::fs::symlink(&outside, sub.join("linked.env")).unwrap();
            let scan_sub = scan_for_plaintext_secrets(&sub).unwrap();
            assert_eq!(scan_sub["scanned_files"], 0);
            assert!(scan_sub["clean"].as_bool().unwrap());
        }
    }

    fn assert_strictly_linear_audit_chain(log_path: &Path, key: &[u8], expected_entries: usize) -> Vec<Value> {
        let verified = verify_audit_chain(log_path, key).unwrap();
        assert_eq!(verified["verified"], true);
        assert_eq!(verified["entries"], expected_entries);

        let raw = std::fs::read_to_string(log_path).unwrap();
        let rows: Vec<Value> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), expected_entries);

        let mut expected_prev = GENESIS_ZERO_HASH.to_string();
        for (idx, row) in rows.iter().enumerate() {
            let prev = row["prev_hash"].as_str().unwrap();
            assert_eq!(prev, expected_prev, "row {idx} must chain strictly to its single predecessor");
            let sig = row["signature"].as_str().unwrap();
            assert!(!sig.is_empty());
            expected_prev = sig.to_string();
        }
        rows
    }

    #[test]
    fn audit_chain_concurrent_24_threads_remains_linear() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("audit.log");
        let key = b"synthetic-audit-key";

        append_audit_chain_entry(&log_path, &json!({"event": "seed"}), key).unwrap();

        let thread_count = 24usize;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(thread_count));
        let mut handles = Vec::with_capacity(thread_count);
        for tid in 0..thread_count {
            let barrier = std::sync::Arc::clone(&barrier);
            let path = log_path.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                append_audit_chain_entry(
                    &path,
                    &json!({"event": "concurrent", "thread_id": tid}),
                    key,
                )
            }));
        }

        for handle in handles {
            handle.join().unwrap().unwrap();
        }

        let rows = assert_strictly_linear_audit_chain(&log_path, key, 1 + thread_count);
        let seen_ids: BTreeSet<u64> = rows
            .iter()
            .skip(1)
            .map(|r| r["thread_id"].as_u64().unwrap())
            .collect();
        assert_eq!(seen_ids.len(), thread_count);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn audit_chain_multiprocess_child_helper() {
        let Ok(log_path) = std::env::var("KM_AUDIT_MP_LOG") else {
            return;
        };
        let ready_path = std::env::var("KM_AUDIT_MP_READY").unwrap();
        let go_path = std::env::var("KM_AUDIT_MP_GO").unwrap();
        let proc_id: u64 = std::env::var("KM_AUDIT_MP_ID").unwrap().parse().unwrap();
        let iters: u64 = std::env::var("KM_AUDIT_MP_ITERS").unwrap().parse().unwrap();
        let key = b"synthetic-audit-key";

        std::fs::write(&ready_path, b"ready").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while !Path::new(&go_path).exists() {
            assert!(std::time::Instant::now() < deadline, "timed out waiting for go gate");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        for seq in 0..iters {
            append_audit_chain_entry(
                Path::new(&log_path),
                &json!({"event": "mp", "proc_id": proc_id, "seq": seq}),
                key,
            )
            .unwrap();
        }
    }

    #[test]
    fn audit_chain_concurrent_processes_remain_linear() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("audit.log");
        let ready_dir = dir.path().join("ready");
        let go_path = dir.path().join("go");
        std::fs::create_dir_all(&ready_dir).unwrap();
        let key = b"synthetic-audit-key";

        append_audit_chain_entry(&log_path, &json!({"event": "seed"}), key).unwrap();

        let proc_count = 8usize;
        let iters = 4usize;
        let exe = std::env::current_exe().unwrap();
        let mut children = Vec::with_capacity(proc_count);

        for proc_id in 0..proc_count {
            let ready_file = ready_dir.join(format!("p{proc_id}"));
            let child = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "governance::tests::audit_chain_multiprocess_child_helper",
                    "--nocapture",
                ])
                .env("KM_AUDIT_MP_LOG", &log_path)
                .env("KM_AUDIT_MP_READY", &ready_file)
                .env("KM_AUDIT_MP_GO", &go_path)
                .env("KM_AUDIT_MP_ID", proc_id.to_string())
                .env("KM_AUDIT_MP_ITERS", iters.to_string())
                .spawn()
                .unwrap();
            children.push(child);
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let ready = (0..proc_count)
                .filter(|id| ready_dir.join(format!("p{id}")).exists())
                .count();
            if ready == proc_count {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "only {ready}/{proc_count} child processes reached ready gate"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        std::fs::write(&go_path, b"go").unwrap();

        for mut child in children {
            let status = child.wait().unwrap();
            assert!(status.success(), "child process failed: {status}");
        }

        let expected = 1 + proc_count * iters;
        let rows = assert_strictly_linear_audit_chain(&log_path, key, expected);
        let seen_pairs: BTreeSet<(u64, u64)> = rows
            .iter()
            .skip(1)
            .map(|r| (r["proc_id"].as_u64().unwrap(), r["seq"].as_u64().unwrap()))
            .collect();
        assert_eq!(seen_pairs.len(), proc_count * iters);
    }

    #[cfg(unix)]
    #[test]
    fn audit_chain_reopens_after_concurrent_rotation() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("audit.log");
        let rotated_path = dir.path().join("audit.log.rotated");
        let key = b"synthetic-audit-key";

        append_audit_chain_entry(&log_path, &json!({"event": "old-seed"}), key).unwrap();

        // Hold an exclusive lock on the original inode so the writer blocks until rotation completes.
        let old_fh = km_schema::open_file_nofollow_rw_append_0600(&log_path, "audit log").unwrap();
        old_fh.lock().unwrap();

        let writer_path = log_path.clone();
        let handle = std::thread::spawn(move || {
            append_audit_chain_entry(&writer_path, &json!({"event": "after-rotate"}), key)
        });

        // Give the writer thread a moment to open the old inode and block on its lock.
        std::thread::sleep(std::time::Duration::from_millis(100));

        // Rotate the locked inode away and seed a fresh inode at log_path.
        std::fs::rename(&log_path, &rotated_path).unwrap();
        append_audit_chain_entry(&log_path, &json!({"event": "new-seed"}), key).unwrap();

        // Release the lock on the rotated inode; writer must detect the inode change and reopen log_path.
        old_fh.unlock().unwrap();
        drop(old_fh);

        handle.join().unwrap().unwrap();

        let old_rows = assert_strictly_linear_audit_chain(&rotated_path, key, 1);
        assert_eq!(old_rows[0]["event"], "old-seed");

        let new_rows = assert_strictly_linear_audit_chain(&log_path, key, 2);
        assert_eq!(new_rows[0]["event"], "new-seed");
        assert_eq!(new_rows[1]["event"], "after-rotate");
    }

    #[cfg(unix)]
    #[test]
    fn append_audit_chain_entry_refuses_symlinked_ancestor_without_creating_target() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&outside, &alias).unwrap();

        let err = append_audit_chain_entry(
            &alias.join("nested").join("audit.jsonl"),
            &json!({"event": "synthetic"}),
            b"synthetic-audit-key",
        )
        .expect_err("symlinked ancestor must fail closed");
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error: {err}"
        );
        assert!(!outside.join("nested").exists());
        assert!(!outside.join("nested").join("audit.jsonl").exists());

        // Missing nested subdirectory under a regular private parent still succeeds.
        let nested_ok = dir.path().join("priv_a").join("priv_b").join("audit.jsonl");
        append_audit_chain_entry(&nested_ok, &json!({"event": "ok"}), b"synthetic-audit-key")
            .expect("nested private audit sink should succeed");
        assert_strictly_linear_audit_chain(&nested_ok, b"synthetic-audit-key", 1);
    }
}
