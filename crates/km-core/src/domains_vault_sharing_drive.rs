//! Domain Slice 1: Vault Sharing, Keeper Drive, Manifest Specs in Vault,
//! Agentic Skill Policy, MCP Server Allowlist, Secret Scanner Bridge, and
//! MCP Secrets Binding (7 canonical manifest families), plus `keeper-vault.v1`
//! `shared_folders[]` change classification.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use km_schema::{check_live_family_supported, KmError};

use crate::domains_common::{
    canonical_json_str, is_empty_live, non_empty_str, strip_nulls_map, value_as_string_id,
};
use crate::{
    decode_marker, encode_marker, extract_field_label_from_map, is_ownership_marker_label,
    is_supported_marker_manager_name, marker_owned_by_manifest, row_owned_by_manifest, Change,
    ChangeKind, Plan, MANAGER_NAME, MARKER_FIELD_LABEL, MARKER_VERSION,
};

const SLICE1_FAMILIES: &[&str] = &[
    "keeper-vault-sharing.v1",
    "keeper-drive.v1",
    "keeper-manifest-spec.v1",
    "agentic-skill-policy.v1",
    "mcp-server-allowlist.v1",
    "secret-scanner-bridge.v1",
    "mcp-secrets-binding.v1",
];

const KC1361_OWNER_SHARE_REASON: &str =
    "cannot grant share to folder/record owner (KC-1361); Commander rejects owner-targeted shares";

/// Compute a declarative `Plan` for any of the 7 Slice 1 Vault Sharing / Drive / Policy families.
/// Returns `Ok(None)` when `family` does not belong to Slice 1.
pub fn compute_slice1_family_plan(
    family: &str,
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Option<Plan>, KmError> {
    if !SLICE1_FAMILIES.contains(&family) {
        return Ok(None);
    }
    if is_live_provider {
        check_live_family_supported(family)?;
    }

    let mut plan = match family {
        "keeper-vault-sharing.v1" => {
            plan_vault_sharing(doc, live_state, file_stem, allow_delete)?
        }
        "keeper-drive.v1" => {
            plan_keeper_drive(doc, live_state, file_stem, allow_delete, is_live_provider)?
        }
        "keeper-manifest-spec.v1" => {
            plan_manifest_spec(doc, live_state, file_stem, allow_delete)?
        }
        "agentic-skill-policy.v1" => {
            plan_agentic_skill_policy(doc, live_state, file_stem, allow_delete)?
        }
        "mcp-server-allowlist.v1" => {
            plan_mcp_server_allowlist(doc, live_state, file_stem, allow_delete)?
        }
        "secret-scanner-bridge.v1" => {
            plan_secret_scanner_bridge(doc, live_state, file_stem, allow_delete)?
        }
        "mcp-secrets-binding.v1" => {
            plan_mcp_secrets_binding(doc, live_state, file_stem, allow_delete)?
        }
        _ => return Ok(None),
    };
    plan.allow_delete = allow_delete;
    Ok(Some(plan))
}

// ============================================================================
// Shared Low-Level & Table-Driven Diff Helpers
// ============================================================================

fn effective_stem<'a>(file_stem: &'a str, doc: &'a Value, fallback: &'a str) -> &'a str {
    let trimmed = file_stem.trim();
    if !trimmed.is_empty() {
        return trimmed;
    }
    non_empty_str(doc.get("name"))
        .or_else(|| doc.get("metadata").and_then(|m| non_empty_str(m.get("name"))))
        .unwrap_or(fallback)
}

fn explicit_doc_manifest_name(doc: &Value) -> Option<&str> {
    non_empty_str(doc.get("name"))
        .or_else(|| doc.get("metadata").and_then(|m| non_empty_str(m.get("name"))))
}

fn manifest_name_prefer_doc(doc: &Value, file_stem: &str, fallback: &str) -> String {
    explicit_doc_manifest_name(doc)
        .unwrap_or_else(|| effective_stem(file_stem, doc, fallback))
        .to_string()
}

/// Directed dependency graph topological sort matching Python `execution_order`.
fn insertion_order_execution_order(
    nodes_in_order: &[String],
    dependent_to_prereq_edges: &[(String, String)],
) -> Result<Vec<String>, KmError> {
    let mut unique_nodes = Vec::with_capacity(nodes_in_order.len());
    let mut seen_nodes = HashSet::with_capacity(nodes_in_order.len());
    for n in nodes_in_order {
        if seen_nodes.insert(n.clone()) {
            unique_nodes.push(n.clone());
        }
    }

    let mut in_degree: HashMap<String, usize> =
        unique_nodes.iter().map(|n| (n.clone(), 0)).collect();
    let mut dependents: HashMap<String, Vec<String>> = HashMap::with_capacity(unique_nodes.len());
    let mut seen_edges: HashSet<(String, String)> = HashSet::new();

    for (dependent, prereq) in dependent_to_prereq_edges {
        if seen_nodes.contains(dependent)
            && seen_nodes.contains(prereq)
            && seen_edges.insert((prereq.clone(), dependent.clone()))
        {
            *in_degree.entry(dependent.clone()).or_insert(0) += 1;
            dependents
                .entry(prereq.clone())
                .or_default()
                .push(dependent.clone());
        }
    }

    let mut zero_indegree: Vec<String> = unique_nodes
        .iter()
        .filter(|n| in_degree.get(*n).copied().unwrap_or(0) == 0)
        .cloned()
        .collect();

    let mut order = Vec::with_capacity(unique_nodes.len());
    while !zero_indegree.is_empty() {
        let generation = std::mem::take(&mut zero_indegree);
        for node in generation {
            order.push(node.clone());
            if let Some(children) = dependents.get(&node) {
                for child in children {
                    if let Some(deg) = in_degree.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            zero_indegree.push(child.clone());
                        }
                    }
                }
            }
        }
    }

    if order.len() != unique_nodes.len() {
        return Err(KmError::Ref {
            reason: "dependency cycle detected in manifest uid_ref graph".to_string(),
            uid_ref: None,
            next_action: Some("break the cycle by removing a reference".to_string()),
        });
    }
    Ok(order)
}

fn extract_keeper_uid(row: &Map<String, Value>, extra_keys: &[&str]) -> Option<String> {
    for k in std::iter::once(&"keeper_uid")
        .chain(extra_keys.iter())
        .chain(["record_uid", "app_uid", "share_uid", "uid"].iter())
    {
        if let Some(id) = row.get(*k).and_then(value_as_string_id) {
            return Some(id);
        }
    }
    None
}

#[allow(clippy::type_complexity)]
fn extract_live_collection(
    live: &Value,
    allowed_keys: &[&str],
    manifest_name: &str,
    error_message: &str,
) -> Result<(HashMap<String, Map<String, Value>>, Vec<(String, String, Map<String, Value>)>), KmError>
{
    if is_empty_live(live) {
        return Ok((HashMap::new(), Vec::new()));
    }
    let Some(live_map) = live.as_object() else {
        return Err(KmError::capability(error_message, None));
    };

    let has_allowed = allowed_keys.iter().any(|k| live_map.contains_key(*k));
    let mut indexed: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_rows: Vec<(String, String, Map<String, Value>)> = Vec::new();

    if !has_allowed {
        if live_map.values().all(Value::is_object) {
            for (k, v) in live_map {
                if let Some(obj) = v.as_object() {
                    indexed.insert(k.clone(), obj.clone());
                    raw_rows.push((String::new(), k.clone(), obj.clone()));
                }
            }
            return Ok((indexed, raw_rows));
        }
        return Err(KmError::capability(error_message, None));
    }

    const ID_KEYS: &[&str] = &[
        "uid_ref",
        "name",
        "role_name",
        "server_name",
        "mcp_server_id",
        "repo",
        "uid",
        "record_uid",
    ];

    for &key in allowed_keys {
        let Some(raw) = live_map.get(key) else {
            continue;
        };
        match raw {
            Value::Object(raw_obj) => {
                if raw_obj.values().any(Value::is_object)
                    && !["uid_ref", "name"].iter().any(|k| raw_obj.contains_key(*k))
                {
                    for (k, v) in raw_obj {
                        if let Some(sub) = v.as_object() {
                            indexed.insert(k.clone(), sub.clone());
                            raw_rows.push((key.to_string(), k.clone(), sub.clone()));
                        }
                    }
                } else {
                    indexed.insert(key.to_string(), raw_obj.clone());
                    raw_rows.push((key.to_string(), key.to_string(), raw_obj.clone()));
                }
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    if let Some(row) = item.as_object() {
                        let synth_uid = format!("{manifest_name}.{key}.{idx}");
                        let mut primary: Option<String> = None;
                        for &id_key in ID_KEYS {
                            if let Some(id_val) = row.get(id_key).and_then(value_as_string_id) {
                                if primary.is_none() {
                                    primary = Some(id_val.clone());
                                }
                                indexed.insert(id_val, row.clone());
                            }
                        }
                        indexed.entry(synth_uid.clone()).or_insert_with(|| row.clone());
                        raw_rows.push((
                            key.to_string(),
                            primary.unwrap_or(synth_uid),
                            row.clone(),
                        ));
                    } else if let Some(s) = item.as_str().filter(|s| !s.is_empty()) {
                        let mut synth = Map::new();
                        synth.insert("value".to_string(), Value::String(s.to_string()));
                        synth.insert("repo".to_string(), Value::String(s.to_string()));
                        indexed.insert(s.to_string(), synth.clone());
                        raw_rows.push((key.to_string(), s.to_string(), synth));
                    }
                }
            }
            _ => {}
        }
    }
    Ok((indexed, raw_rows))
}

fn classify_live_item_change(
    uid_ref: &str,
    resource_type: &str,
    title: &str,
    payload: &Map<String, Value>,
    manifest_name: &str,
    live_index: &HashMap<String, Map<String, Value>>,
    match_keys: &[&str],
) -> (Change, Option<Map<String, Value>>) {
    let mut matched = live_index.get(uid_ref);
    if matched.is_none() {
        for &mk in match_keys.iter().chain(std::iter::once(&title)) {
            if !mk.is_empty() {
                if let Some(r) = live_index.get(mk) {
                    matched = Some(r);
                    break;
                }
            }
        }
    }

    let Some(live_row) = matched else {
        let mut ch = Change::new(
            ChangeKind::Create,
            Some(uid_ref.to_string()),
            resource_type,
            title,
        );
        ch.after = payload.clone();
        ch.manifest_name = Some(manifest_name.to_string());
        return (ch, None);
    };

    let keeper_uid = extract_keeper_uid(live_row, &[]);
    let is_match = payload
        .iter()
        .filter(|(k, _)| k.as_str() != "uid_ref" && k.as_str() != "mode")
        .all(|(k, v)| live_row.get(k) == Some(v));

    let mut ch = Change::new(
        if is_match {
            ChangeKind::Noop
        } else {
            ChangeKind::Update
        },
        Some(uid_ref.to_string()),
        resource_type,
        title,
    );
    ch.keeper_uid = keeper_uid;
    ch.before = live_row.clone();
    ch.after = payload.clone();
    if is_match {
        ch.reason = Some("no drift".to_string());
    }
    ch.manifest_name = Some(manifest_name.to_string());
    (ch, Some(live_row.clone()))
}

fn emit_collection_orphan_changes(
    changes: &mut Vec<Change>,
    raw_rows: &[(String, String, Map<String, Value>)],
    matched_rows: &[Map<String, Value>],
    section_resource_types: &[(&str, &str)],
    default_resource_type: &str,
    manifest_name: &str,
    allow_delete: bool,
) {
    let desired_refs: HashSet<String> = changes
        .iter()
        .filter_map(|c| c.uid_ref.clone())
        .collect();
    let desired_titles: HashSet<String> = changes.iter().map(|c| c.title.clone()).collect();
    let matched_sigs: HashSet<String> = matched_rows
        .iter()
        .map(|m| canonical_json_str(&Value::Object(m.clone())))
        .collect();
    let mut emitted_uids: HashSet<String> = HashSet::new();

    for (section, fallback_key, row) in raw_rows {
        let sig = canonical_json_str(&Value::Object(row.clone()));
        if matched_sigs.contains(&sig) {
            continue;
        }

        let uid_ref = row
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| fallback_key.clone());
        let title = row
            .get("name")
            .or_else(|| row.get("role_name"))
            .or_else(|| row.get("server_name"))
            .or_else(|| row.get("repo"))
            .or_else(|| row.get("title"))
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        if desired_refs.contains(&uid_ref) || desired_titles.contains(&title) {
            continue;
        }
        if !emitted_uids.insert(uid_ref.clone()) {
            continue;
        }

        let rtype = row
            .get("_artifact_resource_type")
            .or_else(|| row.get("resource_type"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| {
                section_resource_types
                    .iter()
                    .find(|(sec, _)| *sec == section.as_str())
                    .map(|(_, rt)| *rt)
                    .unwrap_or(default_resource_type)
            });

        let owned = row_owned_by_manifest(row, manifest_name);
        let (kind, reason) = if !owned {
            (
                ChangeKind::Skip,
                Some(format!(
                    "unmanaged {rtype} (skipped; no matching manifest ownership marker)"
                )),
            )
        } else if allow_delete {
            (ChangeKind::Delete, None)
        } else {
            (
                ChangeKind::Skip,
                Some(
                    "owned policy artifact absent from desired state; allow-delete required"
                        .to_string(),
                ),
            )
        };
        let mut ch = Change::new(kind, Some(uid_ref), rtype, title);
        ch.keeper_uid = extract_keeper_uid(row, &[]);
        ch.before = row.clone();
        ch.manifest_name = Some(manifest_name.to_string());
        ch.reason = reason;
        changes.push(ch);
    }
}


// ============================================================================
// `keeper-vault.v1` `shared_folders[]` Helper (`compute_vault_shared_folders_changes`)
// ============================================================================

fn normalize_vault_sf_members(raw: Option<&Value>) -> Vec<Value> {
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(obj) = item.as_object() {
            let email = obj.get("email").and_then(Value::as_str).unwrap_or("").to_string();
            let role = obj.get("role").and_then(Value::as_str).unwrap_or("read").to_string();
            out.push(json!({ "email": email, "role": role }));
        }
    }
    out
}

fn sorted_vault_sf_members(members: &[Value]) -> Vec<Value> {
    let mut sorted = members.to_vec();
    sorted.sort_by_key(|m| {
        m.get("email")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase()
    });
    sorted
}

fn normalize_vault_sf_desired(item: &Map<String, Value>) -> Option<(String, String, Map<String, Value>)> {
    let uid_ref = non_empty_str(item.get("uid_ref"))?.to_string();
    let title = non_empty_str(item.get("title"))
        .unwrap_or(&uid_ref)
        .to_string();
    let manager = non_empty_str(item.get("manager"))
        .unwrap_or(MANAGER_NAME)
        .to_string();
    let members = normalize_vault_sf_members(item.get("members"));
    let perms_obj = item.get("permissions").and_then(Value::as_object);
    let manage_records = perms_obj
        .and_then(|p| p.get("manage_records"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let manage_users = perms_obj
        .and_then(|p| p.get("manage_users"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut payload = Map::new();
    payload.insert("uid_ref".to_string(), Value::String(uid_ref.clone()));
    payload.insert("title".to_string(), Value::String(title.clone()));
    payload.insert("manager".to_string(), Value::String(manager));
    payload.insert("members".to_string(), Value::Array(members));
    payload.insert(
        "permissions".to_string(),
        json!({
            "manage_records": manage_records,
            "manage_users": manage_users,
        }),
    );
    Some((uid_ref, title, payload))
}

struct LiveVaultSharedFolder {
    keeper_uid: Option<String>,
    uid_ref: Option<String>,
    title: String,
    payload: Map<String, Value>,
    marker: Option<Map<String, Value>>,
}

fn extract_live_vault_shared_folders(live_state: &Value) -> Vec<LiveVaultSharedFolder> {
    let mut raw_items: Vec<Map<String, Value>> = Vec::new();
    match live_state {
        Value::Array(arr) => {
            for v in arr {
                if let Some(obj) = v.as_object() {
                    let rtype = obj.get("resource_type").and_then(Value::as_str);
                    if rtype == Some("shared_folder")
                        || (rtype.is_none()
                            && (obj.contains_key("shared_folder_uid")
                                || obj.contains_key("members")
                                || obj.contains_key("permissions")))
                    {
                        raw_items.push(obj.clone());
                    }
                }
            }
        }
        Value::Object(map) => {
            if let Some(sf_val) = map.get("shared_folders") {
                match sf_val {
                    Value::Array(arr) => {
                        for v in arr {
                            if let Some(obj) = v.as_object() {
                                raw_items.push(obj.clone());
                            }
                        }
                    }
                    Value::Object(sf_map) => {
                        for (k, v) in sf_map {
                            if let Some(obj) = v.as_object() {
                                let mut cloned = obj.clone();
                                cloned
                                    .entry("uid_ref".to_string())
                                    .or_insert_with(|| Value::String(k.clone()));
                                raw_items.push(cloned);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(Value::Array(recs)) = map.get("records") {
                for v in recs {
                    if let Some(obj) = v.as_object() {
                        if obj.get("resource_type").and_then(Value::as_str)
                            == Some("shared_folder")
                        {
                            raw_items.push(obj.clone());
                        }
                    }
                }
            }
        }
        _ => {}
    }

    let mut out = Vec::with_capacity(raw_items.len());
    for row in raw_items {
        let marker = extract_sharing_marker(&row);
        let keeper_uid = extract_keeper_uid(&row, &["shared_folder_uid", "folder_uid"]);
        let mut payload = if let Some(nested) = row.get("payload").and_then(Value::as_object) {
            nested.clone()
        } else {
            unwrap_sharing_payload(&row, &[])
        };
        if !payload.contains_key("title") {
            if let Some(t) = non_empty_str(row.get("title")).or_else(|| non_empty_str(row.get("name")))
            {
                payload.insert("title".to_string(), Value::String(t.to_string()));
            }
        }
        let uid_ref = non_empty_str(payload.get("uid_ref"))
            .or_else(|| non_empty_str(row.get("uid_ref")))
            .or_else(|| marker.as_ref().and_then(|m| non_empty_str(m.get("uid_ref"))))
            .map(ToOwned::to_owned);
        let title = non_empty_str(payload.get("title"))
            .or_else(|| non_empty_str(row.get("title")))
            .or(uid_ref.as_deref())
            .unwrap_or("")
            .to_string();
        out.push(LiveVaultSharedFolder {
            keeper_uid,
            uid_ref,
            title,
            payload,
            marker,
        });
    }
    out
}

/// Compute `Change` items for `shared_folders[]` inside a `keeper-vault.v1` document.
pub fn compute_vault_shared_folders_changes(
    doc: &Value,
    live_state: &Value,
    manifest_name: &str,
    allow_delete: bool,
) -> Vec<Change> {
    let desired_raw = doc
        .get("shared_folders")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let live_rows = extract_live_vault_shared_folders(live_state);
    if desired_raw.is_empty() && live_rows.is_empty() {
        return Vec::new();
    }

    let mut changes = Vec::new();
    let mut matched_indices: HashSet<usize> = HashSet::new();

    for item in &desired_raw {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some((uid_ref, title, desired_payload)) = normalize_vault_sf_desired(obj) else {
            continue;
        };

        let found_idx = live_rows
            .iter()
            .position(|r| r.uid_ref.as_deref() == Some(uid_ref.as_str()))
            .or_else(|| {
                live_rows
                    .iter()
                    .enumerate()
                    .find(|(idx, r)| {
                        !matched_indices.contains(idx) && r.uid_ref.is_none() && r.title == title
                    })
                    .map(|(idx, _)| idx)
            })
            .or_else(|| {
                live_rows
                    .iter()
                    .enumerate()
                    .find(|(idx, r)| !matched_indices.contains(idx) && r.title == title)
                    .map(|(idx, _)| idx)
            });

        let Some(idx) = found_idx else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(uid_ref),
                "shared_folder",
                title,
            );
            ch.after = desired_payload;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        };

        matched_indices.insert(idx);
        let live = &live_rows[idx];

        if let Some(marker) = &live.marker {
            let mgr = marker.get("manager").and_then(Value::as_str).unwrap_or("");
            let mf = marker.get("manifest").and_then(Value::as_str).unwrap_or("");
            if (!mgr.is_empty() && !is_supported_marker_manager_name(mgr))
                || (!mf.is_empty() && mf != manifest_name)
            {
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(uid_ref),
                    "shared_folder",
                    title,
                );
                ch.keeper_uid = live.keeper_uid.clone();
                ch.before = live.payload.clone();
                ch.after = desired_payload;
                ch.reason = Some(format!(
                    "shared_folder owned by manager={mgr:?} manifest={mf:?}"
                ));
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
                continue;
            }
        }

        let live_members_sorted =
            sorted_vault_sf_members(&normalize_vault_sf_members(live.payload.get("members")));
        let desired_members_sorted =
            sorted_vault_sf_members(&normalize_vault_sf_members(desired_payload.get("members")));

        let mut before_diff = Map::new();
        let mut after_diff = Map::new();
        for key in ["title", "manager", "permissions"] {
            let lv = live.payload.get(key);
            let dv = desired_payload.get(key);
            if key == "manager" {
                let live_mgr = lv
                    .and_then(Value::as_str)
                    .or_else(|| {
                        live.marker
                            .as_ref()
                            .and_then(|m| m.get("manager"))
                            .and_then(Value::as_str)
                    })
                    .unwrap_or("");
                let des_mgr = dv.and_then(Value::as_str).unwrap_or("");
                if is_supported_marker_manager_name(live_mgr)
                    && is_supported_marker_manager_name(des_mgr)
                {
                    continue;
                }
            }
            if lv != dv {
                before_diff.insert(key.to_string(), lv.cloned().unwrap_or(Value::Null));
                if let Some(d) = dv {
                    after_diff.insert(key.to_string(), d.clone());
                }
            }
        }
        if live_members_sorted != desired_members_sorted {
            before_diff.insert("members".to_string(), Value::Array(live_members_sorted));
            after_diff.insert("members".to_string(), Value::Array(desired_members_sorted));
        }

        if after_diff.is_empty() {
            let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref), "shared_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.after = desired_payload;
            ch.reason = Some("no drift".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Update, Some(uid_ref), "shared_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = before_diff;
            ch.after = after_diff;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    for (idx, live) in live_rows.iter().enumerate() {
        if matched_indices.contains(&idx) {
            continue;
        }
        let owned = if let Some(marker) = &live.marker {
            marker_owned_by_manifest(marker, manifest_name)
        } else if row_owned_by_manifest(&live.payload, manifest_name) {
            true
        } else {
            let exp = manifest_name.trim();
            !exp.is_empty()
                && live
                    .payload
                    .get("manager")
                    .and_then(Value::as_str)
                    .is_some_and(is_supported_marker_manager_name)
                && non_empty_str(live.payload.get("manifest")) == Some(exp)
        };
        if !owned {
            continue;
        }

        let orphan_uid = live
            .uid_ref
            .clone()
            .or_else(|| (!live.title.is_empty()).then(|| live.title.clone()));
        let kind = if allow_delete {
            ChangeKind::Delete
        } else {
            ChangeKind::Conflict
        };
        let mut ch = Change::new(kind, orphan_uid, "shared_folder", live.title.clone());
        ch.keeper_uid = live.keeper_uid.clone();
        ch.before = live.payload.clone();
        if !allow_delete {
            ch.reason = Some(
                "managed record missing from manifest; pass --allow-delete to remove".to_string(),
            );
        }
        ch.manifest_name = Some(manifest_name.to_string());
        changes.push(ch);
    }

    changes
}

// ============================================================================
// Family 1: `keeper-vault-sharing.v1` (`sharing_diff.py` + `sharing_graph.py`)
// ============================================================================

const SHARING_WRAPPER_KEYS: &[&str] = &[
    "keeper_uid",
    "folder_uid",
    "shared_folder_uid",
    "share_uid",
    "record_uid",
    "uid",
    "resource_type",
    "title",
    "payload",
    "marker",
    "custom",
    "custom_fields",
];

fn marker_from_value(val: Option<&Value>) -> Option<Map<String, Value>> {
    match val? {
        Value::Object(m) if !m.is_empty() => Some(m.clone()),
        Value::String(s) => decode_marker(s),
        _ => None,
    }
}

fn extract_sharing_marker(row: &Map<String, Value>) -> Option<Map<String, Value>> {
    if let Some(m) = marker_from_value(row.get("marker")) {
        return Some(m);
    }
    let custom = row
        .get("custom")
        .filter(|v| !v.is_null())
        .or_else(|| row.get("custom_fields"));
    match custom {
        Some(Value::Object(cm)) => {
            if cm.contains_key("manager") || cm.contains_key("uid_ref") {
                return Some(cm.clone());
            }
            if let Some(m) = marker_from_value(cm.get(MARKER_FIELD_LABEL)) {
                return Some(m);
            }
            for (k, v) in cm {
                if is_ownership_marker_label(k) {
                    if let Some(m) = marker_from_value(Some(v)) {
                        return Some(m);
                    }
                }
            }
            None
        }
        Some(Value::Array(arr)) => {
            for entry in arr {
                if let Some(em) = entry.as_object() {
                    let lbl = extract_field_label_from_map(em).unwrap_or("");
                    let ft = em.get("type").and_then(Value::as_str).unwrap_or("");
                    if is_ownership_marker_label(lbl) || is_ownership_marker_label(ft) {
                        if let Some(m) = marker_from_value(em.get("value")) {
                            return Some(m);
                        }
                    }
                }
            }
            None
        }
        _ => None,
    }
}

const SHARING_CANONICAL_DEFAULT_MANIFEST: &str = "vault-sharing";

fn managed_by_sharing_manifest(
    marker: Option<&Map<String, Value>>,
    uid_ref: Option<&str>,
    manifest_name: &str,
    allow_default_alias: bool,
) -> Result<bool, KmError> {
    let Some(m) = marker else {
        return Ok(false);
    };
    let Some(mgr) = m.get("manager").and_then(Value::as_str) else {
        return Ok(false);
    };
    if !is_supported_marker_manager_name(mgr) {
        return Ok(false);
    }
    if let Some(ver) = m.get("version").filter(|v| !v.is_null()) {
        if ver.as_str() != Some(MARKER_VERSION) {
            return Err(KmError::Ownership {
                reason: format!(
                    "marker version {} not supported by core v{MARKER_VERSION}",
                    ver
                ),
                uid_ref: uid_ref.map(ToOwned::to_owned),
                next_action: Some(
                    "upgrade the declarative core or rewrite the marker".to_string(),
                ),
            });
        }
    }
    Ok(marker_owned_by_manifest(m, manifest_name)
        || (allow_default_alias
            && marker_owned_by_manifest(m, SHARING_CANONICAL_DEFAULT_MANIFEST)))
}

fn unwrap_sharing_payload(row: &Map<String, Value>, promoted_keys: &[&str]) -> Map<String, Value> {
    if let Some(nested) = row.get("payload").and_then(Value::as_object) {
        let mut out = nested.clone();
        for &k in promoted_keys {
            if !out.contains_key(k) {
                if let Some(v) = row.get(k) {
                    out.insert(k.to_string(), v.clone());
                }
            }
        }
        return out;
    }
    let mut out = row.clone();
    for &wk in SHARING_WRAPPER_KEYS {
        out.remove(wk);
    }
    out
}

fn with_sharing_marker(
    payload: &Map<String, Value>,
    uid_ref: &str,
    manifest_name: &str,
    resource_type: &str,
    parent_uid_ref: Option<&str>,
) -> Map<String, Value> {
    let mut out = payload.clone();
    if !uid_ref.is_empty() {
        let mut marker = encode_marker(uid_ref, manifest_name, resource_type, None);
        if let Some(p) = parent_uid_ref {
            marker.insert("parent_uid_ref".to_string(), Value::String(p.to_string()));
        }
        out.insert("marker".to_string(), Value::Object(marker));
    }
    out
}

fn normalize_expires_at(val: Option<&Value>) -> Option<String> {
    let v = val?;
    match v {
        Value::Null => None,
        Value::String(s) => {
            let text = s.trim();
            if text.is_empty() || text.eq_ignore_ascii_case("never") {
                return None;
            }
            if text.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(ms) = text.parse::<i64>() {
                    return epoch_to_iso_utc(ms);
                }
            }
            let iso_candidate = if let Some(stripped) = text.strip_suffix('Z') {
                format!("{stripped}+00:00")
            } else {
                text.to_string()
            };
            if let Ok(dt) = DateTime::parse_from_rfc3339(&iso_candidate) {
                return Some(dt.with_timezone(&Utc).format("%Y-%m-%dT%H:%M:%SZ").to_string());
            }
            if let Ok(ndt) = NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S")
                .or_else(|_| NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S"))
            {
                return Some(Utc.from_utc_datetime(&ndt).format("%Y-%m-%dT%H:%M:%SZ").to_string());
            }
            Some(text.to_string())
        }
        Value::Number(n) => {
            let ms = n.as_i64().or_else(|| n.as_f64().map(|f| f as i64))?;
            epoch_to_iso_utc(ms)
        }
        _ => None,
    }
}

fn epoch_to_iso_utc(mut ms: i64) -> Option<String> {
    if ms <= 0 {
        return None;
    }
    if ms < 1_000_000_000_000 {
        ms *= 1000;
    }
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}


fn lift_expires_at(payload: &mut Map<String, Value>) {
    let has_expires = payload.get("expires_at").filter(|v| !v.is_null()).is_some();
    if !has_expires {
        if let Some(exp) = payload.get("expiration").filter(|v| !v.is_null()) {
            let norm = normalize_expires_at(Some(exp));
            payload.insert(
                "expires_at".to_string(),
                norm.map(Value::String).unwrap_or(Value::Null),
            );
            return;
        }
    }
    if payload.contains_key("expires_at") {
        let norm = normalize_expires_at(payload.get("expires_at"));
        payload.insert(
            "expires_at".to_string(),
            norm.map(Value::String).unwrap_or(Value::Null),
        );
    }
}

fn sharing_grantee_parts(payload: &Map<String, Value>) -> (Option<&'static str>, Option<String>) {
    if let Some(g) = payload.get("grantee").and_then(Value::as_object) {
        match g.get("kind").and_then(Value::as_str) {
            Some("user") => {
                if let Some(email) = non_empty_str(g.get("user_email")) {
                    return (Some("user"), Some(email.to_lowercase()));
                }
            }
            Some("team") => {
                if let Some(team) = non_empty_str(g.get("team_uid_ref")) {
                    return (Some("team"), Some(team.to_string()));
                }
            }
            _ => {}
        }
    }
    if let Some(email) = non_empty_str(payload.get("user_email")) {
        return (Some("user"), Some(email.to_lowercase()));
    }
    if let Some(team) = non_empty_str(payload.get("team_uid_ref")) {
        return (Some("team"), Some(team.to_string()));
    }
    (None, None)
}

fn owner_share_conflict_reason(
    grantee_kind: Option<&str>,
    grantee_id: Option<&str>,
    owner_email: Option<&str>,
) -> Option<&'static str> {
    let owner = owner_email?;
    if grantee_kind != Some("user") {
        return None;
    }
    let gid = grantee_id?.trim();
    if !gid.is_empty() && gid.eq_ignore_ascii_case(owner.trim()) {
        Some(KC1361_OWNER_SHARE_REASON)
    } else {
        None
    }
}

fn sharing_diff_fields(
    live_payload: &Map<String, Value>,
    desired_payload: &Map<String, Value>,
    fields: &[&str],
) -> Vec<String> {
    let mut changed = Vec::new();
    for &f in fields {
        if !live_payload.contains_key(f) && !desired_payload.contains_key(f) {
            continue;
        }
        if f == "expires_at" {
            if normalize_expires_at(live_payload.get(f))
                != normalize_expires_at(desired_payload.get(f))
            {
                changed.push(f.to_string());
            }
        } else if live_payload.get(f) != desired_payload.get(f) {
            changed.push(f.to_string());
        }
    }
    changed
}

fn slice_map_fields(payload: &Map<String, Value>, fields: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    for f in fields {
        out.insert(
            f.clone(),
            payload.get(f).cloned().unwrap_or(Value::Null),
        );
    }
    out
}

fn normalize_sharing_sf_payload(raw: &Map<String, Value>) -> Map<String, Value> {
    let mut payload = raw.clone();
    if let Some(name) = non_empty_str(payload.get("name"))
        .or_else(|| non_empty_str(payload.get("path")))
        .or_else(|| non_empty_str(payload.get("title")))
        .map(ToOwned::to_owned)
    {
        payload.insert("name".to_string(), Value::String(name));
    }
    if let Some(defaults) = payload.get("defaults").and_then(Value::as_object).cloned() {
        for (flat, nested) in [
            ("default_manage_records", "manage_records"),
            ("default_manage_users", "manage_users"),
            ("default_can_edit", "can_edit"),
            ("default_can_share", "can_share"),
        ] {
            if !payload.contains_key(flat) {
                if let Some(v) = defaults.get(nested) {
                    payload.insert(flat.to_string(), v.clone());
                }
            }
        }
    }
    payload
}

fn normalize_sharing_record_share_payload(
    raw: &Map<String, Value>,
    apply_defaults: bool,
) -> Map<String, Value> {
    let mut payload = raw.clone();
    if apply_defaults {
        payload
            .entry("contacts_only".to_string())
            .or_insert(Value::Bool(false));
        payload
            .entry("recursive".to_string())
            .or_insert(Value::Bool(false));
    }
    let perms = payload.get("permissions").and_then(Value::as_object).cloned();
    if let Some(ref p) = perms {
        for f in ["can_edit", "can_share"] {
            if !payload.contains_key(f) {
                if let Some(v) = p.get(f) {
                    payload.insert(f.to_string(), v.clone());
                }
            }
        }
        if payload.get("expires_at").filter(|v| !v.is_null()).is_none() {
            payload.insert(
                "expires_at".to_string(),
                p.get("expires_at").cloned().unwrap_or(Value::Null),
            );
        }
    } else if apply_defaults && !payload.contains_key("expires_at") {
        payload.insert("expires_at".to_string(), Value::Null);
    }
    lift_expires_at(&mut payload);

    let (g_kind, g_id) = sharing_grantee_parts(&payload);
    if g_kind == Some("user") {
        if let Some(id) = g_id {
            payload.insert("user_email".to_string(), Value::String(id));
        }
    } else if g_kind == Some("team") {
        if let Some(id) = g_id {
            payload
                .entry("team_uid_ref".to_string())
                .or_insert_with(|| Value::String(id));
        }
    }
    payload
}

fn normalize_sharing_share_folder_payload(
    raw: &Map<String, Value>,
    apply_defaults: bool,
) -> Map<String, Value> {
    let mut payload = raw.clone();
    let perms = payload.get("permissions").and_then(Value::as_object).cloned();
    if let Some(ref p) = perms {
        for f in ["manage_records", "manage_users", "can_edit", "can_share"] {
            if !payload.contains_key(f) {
                if let Some(v) = p.get(f) {
                    payload.insert(f.to_string(), v.clone());
                }
            }
        }
        if payload.get("expires_at").filter(|v| !v.is_null()).is_none() {
            payload.insert(
                "expires_at".to_string(),
                p.get("expires_at").cloned().unwrap_or(Value::Null),
            );
        }
    } else if apply_defaults && !payload.contains_key("expires_at") {
        payload.insert("expires_at".to_string(), Value::Null);
    }
    lift_expires_at(&mut payload);

    let (g_kind, g_id) = sharing_grantee_parts(&payload);
    if g_kind == Some("user") {
        if let Some(id) = g_id {
            if let Some(Value::Object(gm)) = payload.get_mut("grantee") {
                gm.insert("user_email".to_string(), Value::String(id.clone()));
            }
            payload.insert("user_email".to_string(), Value::String(id));
        }
    } else if g_kind == Some("team") {
        if let Some(id) = g_id {
            payload
                .entry("team_uid_ref".to_string())
                .or_insert_with(|| Value::String(id));
        }
    }
    payload
}

fn share_folder_identifier(payload: &Map<String, Value>) -> Option<String> {
    match non_empty_str(payload.get("kind"))? {
        "grantee" => sharing_grantee_parts(payload).1,
        "record" => non_empty_str(payload.get("record_uid_ref")).map(ToOwned::to_owned),
        "default" => Some("default".to_string()),
        _ => None,
    }
}

struct SharingLiveBuckets {
    folders: Vec<Map<String, Value>>,
    shared_folders: Vec<Map<String, Value>>,
    share_records: Vec<Map<String, Value>>,
    share_folders: Vec<Map<String, Value>>,
    record_owner_emails: HashMap<String, String>,
    sf_owner_emails: HashMap<String, String>,
}

fn parse_sharing_live_buckets(live_state: &Value) -> Result<SharingLiveBuckets, KmError> {
    let mut out = SharingLiveBuckets {
        folders: Vec::new(),
        shared_folders: Vec::new(),
        share_records: Vec::new(),
        share_folders: Vec::new(),
        record_owner_emails: HashMap::new(),
        sf_owner_emails: HashMap::new(),
    };
    if is_empty_live(live_state) {
        return Ok(out);
    }
    match live_state {
        Value::Array(arr) => {
            for item in arr {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                match obj.get("resource_type").and_then(Value::as_str) {
                    Some("sharing_folder") => out.folders.push(obj.clone()),
                    Some("sharing_shared_folder") => out.shared_folders.push(obj.clone()),
                    Some("sharing_record_share") => out.share_records.push(obj.clone()),
                    Some("sharing_share_folder") => out.share_folders.push(obj.clone()),
                    _ => {}
                }
            }
        }
        Value::Object(map) => {
            let push_arr = |keys: &[&str], target: &mut Vec<Map<String, Value>>| {
                for &k in keys {
                    if let Some(Value::Array(items)) = map.get(k) {
                        for it in items {
                            if let Some(o) = it.as_object() {
                                target.push(o.clone());
                            }
                        }
                    }
                }
            };
            push_arr(&["folders", "sharing_folder"], &mut out.folders);
            push_arr(
                &["shared_folders", "sharing_shared_folder"],
                &mut out.shared_folders,
            );
            push_arr(
                &["share_records", "sharing_record_share"],
                &mut out.share_records,
            );
            push_arr(
                &["share_folders", "sharing_share_folder"],
                &mut out.share_folders,
            );
            if let Some(Value::Array(records)) = map.get("records") {
                for it in records {
                    if let Some(obj) = it.as_object() {
                        match obj.get("resource_type").and_then(Value::as_str) {
                            Some("sharing_folder") => out.folders.push(obj.clone()),
                            Some("sharing_shared_folder") => out.shared_folders.push(obj.clone()),
                            Some("sharing_record_share") => out.share_records.push(obj.clone()),
                            Some("sharing_share_folder") => out.share_folders.push(obj.clone()),
                            _ => {}
                        }
                    }
                }
            }
            if let Some(Value::Object(ro)) = map.get("record_owner_emails") {
                for (k, v) in ro {
                    if let Some(s) = non_empty_str(Some(v)) {
                        out.record_owner_emails.insert(k.clone(), s.to_lowercase());
                    }
                }
            }
            if let Some(Value::Object(sfo)) = map.get("shared_folder_owner_emails") {
                for (k, v) in sfo {
                    if let Some(s) = non_empty_str(Some(v)) {
                        out.sf_owner_emails.insert(k.clone(), s.to_lowercase());
                    }
                }
            }
        }
        _ => {
            return Err(KmError::capability(
                "keeper-vault-sharing.v1 live state must be a record list or section mapping",
                None,
            ));
        }
    }

    for sf in &out.shared_folders {
        let uid = non_empty_str(sf.get("uid_ref")).or_else(|| {
            sf.get("payload")
                .and_then(Value::as_object)
                .and_then(|p| non_empty_str(p.get("uid_ref")))
        });
        let owner = non_empty_str(sf.get("owner_user_email")).or_else(|| {
            sf.get("payload")
                .and_then(Value::as_object)
                .and_then(|p| non_empty_str(p.get("owner_user_email")))
        });
        if let (Some(u), Some(o)) = (uid, owner) {
            out.sf_owner_emails
                .entry(u.to_string())
                .or_insert_with(|| o.to_lowercase());
        }
    }
    Ok(out)
}

fn sharing_graph_order(doc: &Value) -> Result<Vec<String>, KmError> {
    static SHARING_REF_RE: OnceLock<Regex> = OnceLock::new();
    static RECORD_REF_RE: OnceLock<Regex> = OnceLock::new();
    let sharing_re = SHARING_REF_RE.get_or_init(|| {
        Regex::new(r"^keeper-vault-sharing:(folders|shared_folders):([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$")
            .unwrap()
    });
    let record_re = RECORD_REF_RE.get_or_init(|| {
        Regex::new(r"^keeper-vault:records:([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$").unwrap()
    });

    let arr = |k: &str| {
        doc.get(k)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    };
    let folders = arr("folders");
    let shared_folders = arr("shared_folders");
    let share_records = arr("share_records");
    let share_folders = arr("share_folders");

    let mut nodes: Vec<String> = Vec::new();
    let mut owners: HashMap<String, &'static str> = HashMap::new();
    let mut dups: BTreeSet<String> = BTreeSet::new();

    for (items, kind) in [
        (folders, "sharing_folder"),
        (shared_folders, "sharing_shared_folder"),
        (share_records, "sharing_record_share"),
        (share_folders, "sharing_share_folder"),
    ] {
        for item in items {
            let Some(uid) = item.get("uid_ref").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
                return Err(KmError::schema(format!("{kind} entry missing uid_ref")));
            };
            if owners.contains_key(uid) {
                dups.insert(uid.to_string());
            } else {
                nodes.push(uid.to_string());
            }
            owners.insert(uid.to_string(), kind);
        }
    }
    if !dups.is_empty() {
        let dup_list: Vec<String> = dups.into_iter().collect();
        return Err(KmError::Ref {
            reason: format!("duplicate uid_ref values: {dup_list:?}"),
            uid_ref: None,
            next_action: Some("rename duplicates so every uid_ref is unique".to_string()),
        });
    }

    let parse_sharing_ref = |raw_ref: &str, owner: &str| -> Result<String, KmError> {
        let Some(caps) = sharing_re.captures(raw_ref) else {
            return Err(KmError::Ref {
                reason: format!("malformed keeper-vault-sharing reference {raw_ref:?}"),
                uid_ref: Some(owner.to_string()),
                next_action: Some(
                    "use keeper-vault-sharing:(folders|shared_folders):<uid_ref>".to_string(),
                ),
            });
        };
        Ok(caps[2].to_string())
    };

    let mut edges: Vec<(String, String)> = Vec::new();
    for folder in folders {
        let uid = folder["uid_ref"].as_str().unwrap_or("").trim();
        if let Some(parent_ref) = non_empty_str(folder.get("parent_folder_uid_ref")) {
            let target = parse_sharing_ref(parent_ref, uid)?;
            if owners.contains_key(&target) {
                edges.push((uid.to_string(), target));
            }
        }
    }
    for sr in share_records {
        let rref = non_empty_str(sr.get("record_uid_ref")).unwrap_or("");
        if !record_re.is_match(rref) {
            return Err(KmError::schema(
                "record_uid_ref must match keeper-vault:records:<uid_ref>",
            ));
        }
    }
    for sf in share_folders {
        let uid = sf["uid_ref"].as_str().unwrap_or("").trim();
        let sf_ref = non_empty_str(sf.get("shared_folder_uid_ref")).ok_or_else(|| {
            KmError::schema("share_folder missing shared_folder_uid_ref")
        })?;
        let target = parse_sharing_ref(sf_ref, uid)?;
        if owners.get(&target).copied() != Some("sharing_shared_folder") {
            return Err(KmError::Ref {
                reason: format!(
                    "reference to unknown shared_folder uid_ref '{target}' from '{uid}'"
                ),
                uid_ref: Some(uid.to_string()),
                next_action: Some(
                    "add the target shared_folders[] row or fix shared_folder_uid_ref".to_string(),
                ),
            });
        }
        if non_empty_str(sf.get("kind")) == Some("record") {
            let rref = non_empty_str(sf.get("record_uid_ref")).unwrap_or("");
            if !record_re.is_match(rref) {
                return Err(KmError::schema(
                    "record_uid_ref must match keeper-vault:records:<uid_ref>",
                ));
            }
        }
        edges.push((uid.to_string(), target));
    }

    insertion_order_execution_order(&nodes, &edges)
}


fn marker_native_owner_unverified(raw: &Map<String, Value>, marker: Option<&Map<String, Value>>) -> bool {
    raw.get("_native_owner_verified").and_then(Value::as_bool) == Some(false)
        || marker
            .and_then(|m| m.get("_native_owner_verified"))
            .and_then(Value::as_bool)
            == Some(false)
}

fn plan_vault_sharing(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let has_explicit_name = explicit_doc_manifest_name(doc).is_some();
    let trimmed_stem = file_stem.trim();
    let manifest_name = manifest_name_prefer_doc(doc, trimmed_stem, SHARING_CANONICAL_DEFAULT_MANIFEST);
    // Isolate unnamed manifests by file stem so two separate unnamed files never share
    // the global `"vault-sharing"` namespace and delete each other's folders.
    let allow_default_alias = !has_explicit_name
        && (trimmed_stem.is_empty() || trimmed_stem == SHARING_CANONICAL_DEFAULT_MANIFEST);
    let order = sharing_graph_order(doc)?;
    let buckets = parse_sharing_live_buckets(live_state)?;
    let mut changes: Vec<Change> = Vec::new();

    // 1. `folders[]` -> `sharing_folder`
    diff_sharing_folders(
        doc,
        &buckets.folders,
        &manifest_name,
        allow_default_alias,
        allow_delete,
        &mut changes,
    )?;
    // 2. `shared_folders[]` -> `sharing_shared_folder`
    diff_sharing_shared_folders(
        doc,
        &buckets.shared_folders,
        &manifest_name,
        allow_default_alias,
        allow_delete,
        &mut changes,
    )?;
    // 3. `share_records[]` -> `sharing_record_share`
    diff_sharing_record_shares(
        doc,
        &buckets.share_records,
        &buckets.record_owner_emails,
        &manifest_name,
        allow_default_alias,
        allow_delete,
        &mut changes,
    )?;
    // 4. `share_folders[]` -> `sharing_share_folder`
    diff_sharing_share_folders(
        doc,
        &buckets.share_folders,
        &buckets.sf_owner_emails,
        &manifest_name,
        allow_default_alias,
        allow_delete,
        &mut changes,
    )?;

    Ok(Plan::new(manifest_name, changes, order))
}

fn diff_sharing_folders(
    doc: &Value,
    live_folders: &[Map<String, Value>],
    manifest_name: &str,
    allow_default_alias: bool,
    allow_delete: bool,
    changes: &mut Vec<Change>,
) -> Result<(), KmError> {
    struct LiveRow {
        payload: Map<String, Value>,
        marker: Option<Map<String, Value>>,
        keeper_uid: Option<String>,
        uid_ref: Option<String>,
        path: Option<String>,
        native_owner_unverified: bool,
    }
    let mut live_rows = Vec::with_capacity(live_folders.len());
    let mut by_uid: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, raw) in live_folders.iter().enumerate() {
        let payload = unwrap_sharing_payload(
            raw,
            &["uid_ref", "path", "parent_folder_uid_ref", "color"],
        );
        let marker = extract_sharing_marker(raw);
        let native_owner_unverified = marker_native_owner_unverified(raw, marker.as_ref());
        let uid_ref = non_empty_str(payload.get("uid_ref"))
            .or_else(|| marker.as_ref().and_then(|m| non_empty_str(m.get("uid_ref"))))
            .map(ToOwned::to_owned);
        let path = non_empty_str(payload.get("path")).map(ToOwned::to_owned);
        if let Some(ref u) = uid_ref {
            by_uid.entry(u.clone()).or_default().push(idx);
        }
        if let Some(ref p) = path {
            by_path.entry(p.clone()).or_default().push(idx);
        }
        live_rows.push(LiveRow {
            payload,
            marker,
            keeper_uid: extract_keeper_uid(raw, &["folder_uid"]),
            uid_ref,
            path,
            native_owner_unverified,
        });
    }

    let mut matched: HashSet<usize> = HashSet::new();
    let empty = Vec::new();
    for item in doc.get("folders").and_then(Value::as_array).unwrap_or(&empty) {
        let Some(obj) = item.as_object() else { continue };
        let desired = strip_nulls_map(obj);
        let uid_ref = desired.get("uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let path = non_empty_str(desired.get("path"));
        let title = path
            .or_else(|| non_empty_str(desired.get("title")))
            .unwrap_or(&uid_ref)
            .to_string();
        let mut found: Option<usize> = None;
        if !uid_ref.is_empty() {
            if let Some(cands) = by_uid.get(&uid_ref) {
                if cands.len() > 1 {
                    for &ci in cands {
                        matched.insert(ci);
                    }
                    let mut ch = Change::new(
                        ChangeKind::Conflict,
                        Some(uid_ref.clone()),
                        "sharing_folder",
                        title,
                    );
                    ch.after = desired.clone();
                    ch.reason = Some(format!(
                        "duplicate live folder ownership marker for uid_ref '{uid_ref}' ({} candidates)",
                        cands.len()
                    ));
                    ch.manifest_name = Some(manifest_name.to_string());
                    changes.push(ch);
                    continue;
                }
                found = cands.first().copied();
            }
        }
        if found.is_none() {
            if let Some(p) = path {
                let cands: Vec<usize> = by_path
                    .get(p)
                    .map(|v| {
                        v.iter()
                            .copied()
                            .filter(|&ci| {
                                uid_ref.is_empty()
                                    || live_rows[ci].uid_ref.is_none()
                                    || live_rows[ci].uid_ref.as_deref() == Some(uid_ref.as_str())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if cands.len() > 1 {
                    for &ci in &cands {
                        matched.insert(ci);
                    }
                    let mut ch = Change::new(
                        ChangeKind::Conflict,
                        Some(uid_ref.clone()),
                        "sharing_folder",
                        title,
                    );
                    ch.after = desired.clone();
                    ch.reason = Some(format!(
                        "ambiguous live folder path match for '{p}' ({} candidates)",
                        cands.len()
                    ));
                    ch.manifest_name = Some(manifest_name.to_string());
                    changes.push(ch);
                    continue;
                }
                found = cands.first().copied();
            }
        }

        let Some(idx) = found else {
            let parent_ref = non_empty_str(desired.get("parent_folder_uid_ref"));
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref.clone()), "sharing_folder", title);
            ch.after = with_sharing_marker(&desired, &uid_ref, manifest_name, "sharing_folder", parent_ref);
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        };

        matched.insert(idx);
        let live = &live_rows[idx];
        if !managed_by_sharing_manifest(
            live.marker.as_ref(),
            live.uid_ref.as_deref(),
            manifest_name,
            allow_default_alias,
        )? {
            let mut ch = Change::new(ChangeKind::Skip, Some(uid_ref), "sharing_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some("unmanaged folder".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }
        if live.native_owner_unverified {
            let mut ch = Change::new(ChangeKind::Conflict, Some(uid_ref), "sharing_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some(
                "refusing update: native ownership verification failed (_native_owner_verified=false)"
                    .to_string(),
            );
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }

        let mut diff_keys = Vec::new();
        for f in ["path", "parent_folder_uid_ref", "color"] {
            if live.payload.get(f) != desired.get(f) {
                diff_keys.push(f.to_string());
            }
        }
        if !diff_keys.is_empty() {
            let mut ch = Change::new(ChangeKind::Update, Some(uid_ref), "sharing_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = slice_map_fields(&live.payload, &diff_keys);
            ch.after = slice_map_fields(&desired, &diff_keys);
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref), "sharing_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.after = desired;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    for (idx, live) in live_rows.iter().enumerate() {
        if matched.contains(&idx) {
            continue;
        }
        let orphan_uid = live.uid_ref.clone().or_else(|| live.path.clone());
        let title = live
            .path
            .as_deref()
            .or_else(|| non_empty_str(live.payload.get("title")))
            .or(orphan_uid.as_deref())
            .unwrap_or("")
            .to_string();
        if !managed_by_sharing_manifest(
            live.marker.as_ref(),
            orphan_uid.as_deref(),
            manifest_name,
            allow_default_alias,
        )? {
            let mut ch = Change::new(ChangeKind::Skip, orphan_uid, "sharing_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some("unmanaged folder".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }
        let dup_marker_count = live
            .uid_ref
            .as_deref()
            .and_then(|u| by_uid.get(u))
            .map_or(0, Vec::len);
        if dup_marker_count > 1 || live.native_owner_unverified {
            let mut ch = Change::new(ChangeKind::Conflict, orphan_uid, "sharing_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some(if dup_marker_count > 1 {
                format!(
                    "refusing delete: duplicate live folder ownership marker ({dup_marker_count} copies)"
                )
            } else {
                "refusing delete: native ownership verification failed (_native_owner_verified=false)"
                    .to_string()
            });
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }
        let kind = if allow_delete { ChangeKind::Delete } else { ChangeKind::Skip };
        let mut ch = Change::new(kind, orphan_uid, "sharing_folder", title);
        ch.keeper_uid = live.keeper_uid.clone();
        ch.before = live.payload.clone();
        if !allow_delete {
            ch.reason = Some("managed folder missing from manifest; pass --allow-delete to remove".to_string());
        }
        ch.manifest_name = Some(manifest_name.to_string());
        changes.push(ch);
    }
    Ok(())
}

fn diff_sharing_shared_folders(
    doc: &Value,
    live_sfs: &[Map<String, Value>],
    manifest_name: &str,
    allow_default_alias: bool,
    allow_delete: bool,
    changes: &mut Vec<Change>,
) -> Result<(), KmError> {
    struct LiveRow {
        payload: Map<String, Value>,
        marker: Option<Map<String, Value>>,
        keeper_uid: Option<String>,
        uid_ref: Option<String>,
        name: Option<String>,
        native_owner_unverified: bool,
    }
    let mut live_rows = Vec::with_capacity(live_sfs.len());
    let mut by_uid: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, raw) in live_sfs.iter().enumerate() {
        let unwrapped = unwrap_sharing_payload(
            raw,
            &[
                "uid_ref",
                "path",
                "name",
                "defaults",
                "default_manage_records",
                "default_manage_users",
                "default_can_edit",
                "default_can_share",
            ],
        );
        let payload = normalize_sharing_sf_payload(&unwrapped);
        let marker = extract_sharing_marker(raw);
        let native_owner_unverified = marker_native_owner_unverified(raw, marker.as_ref());
        let uid_ref = non_empty_str(payload.get("uid_ref"))
            .or_else(|| marker.as_ref().and_then(|m| non_empty_str(m.get("uid_ref"))))
            .map(ToOwned::to_owned);
        let name = non_empty_str(payload.get("name"))
            .or_else(|| non_empty_str(payload.get("path")))
            .map(ToOwned::to_owned);
        if let Some(ref u) = uid_ref {
            by_uid.entry(u.clone()).or_default().push(idx);
        }
        if let Some(ref n) = name {
            by_name.entry(n.clone()).or_default().push(idx);
        }
        live_rows.push(LiveRow {
            payload,
            marker,
            keeper_uid: extract_keeper_uid(raw, &["shared_folder_uid", "folder_uid"]),
            uid_ref,
            name,
            native_owner_unverified,
        });
    }

    let mut matched: HashSet<usize> = HashSet::new();
    let empty = Vec::new();
    for item in doc.get("shared_folders").and_then(Value::as_array).unwrap_or(&empty) {
        let Some(obj) = item.as_object() else { continue };
        let desired = normalize_sharing_sf_payload(&strip_nulls_map(obj));
        let uid_ref = desired.get("uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let name = non_empty_str(desired.get("name")).or_else(|| non_empty_str(desired.get("path")));
        let title = name
            .or_else(|| non_empty_str(desired.get("title")))
            .unwrap_or(&uid_ref)
            .to_string();
        let mut found: Option<usize> = None;
        if let Some(cands) = by_uid.get(&uid_ref) {
            if cands.len() > 1 {
                for &ci in cands {
                    matched.insert(ci);
                }
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(uid_ref.clone()),
                    "sharing_shared_folder",
                    title,
                );
                ch.after = desired.clone();
                ch.reason = Some(format!(
                    "ambiguous live shared_folder uid_ref match for '{uid_ref}' ({} candidates)",
                    cands.len()
                ));
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
                continue;
            }
            found = cands.first().copied();
        }
        if found.is_none() {
            if let Some(n) = name {
                if let Some(raw_cands) = by_name.get(n) {
                    let cands: Vec<usize> = raw_cands
                        .iter()
                        .copied()
                        .filter(|&ci| {
                            uid_ref.is_empty()
                                || live_rows[ci].uid_ref.is_none()
                                || live_rows[ci].uid_ref.as_deref() == Some(uid_ref.as_str())
                        })
                        .collect();
                    if cands.len() > 1 {
                        for &ci in &cands {
                            matched.insert(ci);
                        }
                        let mut ch = Change::new(
                            ChangeKind::Conflict,
                            Some(uid_ref.clone()),
                            "sharing_shared_folder",
                            title,
                        );
                        ch.after = desired.clone();
                        ch.reason = Some(format!(
                            "ambiguous live shared_folder name match for '{n}' ({} candidates)",
                            cands.len()
                        ));
                        ch.manifest_name = Some(manifest_name.to_string());
                        changes.push(ch);
                        continue;
                    }
                    found = cands.first().copied();
                }
            }
        }

        let Some(idx) = found else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(uid_ref.clone()),
                "sharing_shared_folder",
                title,
            );
            ch.after = with_sharing_marker(
                &desired,
                &uid_ref,
                manifest_name,
                "sharing_shared_folder",
                None,
            );
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        };

        matched.insert(idx);
        let live = &live_rows[idx];
        if !managed_by_sharing_manifest(
            live.marker.as_ref(),
            live.uid_ref.as_deref(),
            manifest_name,
            allow_default_alias,
        )? {
            let mut ch = Change::new(ChangeKind::Skip, Some(uid_ref), "sharing_shared_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some("unmanaged shared_folder".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }
        if live.native_owner_unverified {
            let mut ch = Change::new(ChangeKind::Conflict, Some(uid_ref), "sharing_shared_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some(
                "refusing update: native ownership verification failed (_native_owner_verified=false)"
                    .to_string(),
            );
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }

        let mut diff_keys = Vec::new();
        for f in [
            "name",
            "default_manage_records",
            "default_manage_users",
            "default_can_edit",
            "default_can_share",
        ] {
            if f.starts_with("default_") && !desired.contains_key(f) {
                continue;
            }
            if !live.payload.contains_key(f) && !desired.contains_key(f) {
                continue;
            }
            if live.payload.get(f) != desired.get(f) {
                diff_keys.push(f.to_string());
            }
        }
        if !diff_keys.is_empty() {
            let mut ch = Change::new(ChangeKind::Update, Some(uid_ref), "sharing_shared_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = slice_map_fields(&live.payload, &diff_keys);
            ch.after = slice_map_fields(&desired, &diff_keys);
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref), "sharing_shared_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.after = desired;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    for (idx, live) in live_rows.iter().enumerate() {
        if matched.contains(&idx) {
            continue;
        }
        let orphan_uid = live.uid_ref.clone().or_else(|| live.name.clone());
        let title = live
            .name
            .as_deref()
            .or_else(|| non_empty_str(live.payload.get("title")))
            .or(orphan_uid.as_deref())
            .unwrap_or("")
            .to_string();
        if !managed_by_sharing_manifest(
            live.marker.as_ref(),
            orphan_uid.as_deref(),
            manifest_name,
            allow_default_alias,
        )? {
            let mut ch = Change::new(ChangeKind::Skip, orphan_uid, "sharing_shared_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some("unmanaged shared_folder".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }
        let dup_marker_count = live
            .uid_ref
            .as_deref()
            .and_then(|u| by_uid.get(u))
            .map_or(0, Vec::len);
        if dup_marker_count > 1 || live.native_owner_unverified {
            let mut ch = Change::new(ChangeKind::Conflict, orphan_uid, "sharing_shared_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some(if dup_marker_count > 1 {
                format!(
                    "refusing delete: duplicate live shared_folder ownership marker ({dup_marker_count} copies)"
                )
            } else {
                "refusing delete: native ownership verification failed (_native_owner_verified=false)"
                    .to_string()
            });
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }
        let kind = if allow_delete { ChangeKind::Delete } else { ChangeKind::Skip };
        let mut ch = Change::new(kind, orphan_uid, "sharing_shared_folder", title);
        ch.keeper_uid = live.keeper_uid.clone();
        ch.before = live.payload.clone();
        if !allow_delete {
            ch.reason = Some("managed shared_folder missing from manifest".to_string());
        }
        ch.manifest_name = Some(manifest_name.to_string());
        changes.push(ch);
    }
    Ok(())
}

fn diff_sharing_record_shares(
    doc: &Value,
    live_rs: &[Map<String, Value>],
    record_owner_emails: &HashMap<String, String>,
    manifest_name: &str,
    allow_default_alias: bool,
    allow_delete: bool,
    changes: &mut Vec<Change>,
) -> Result<(), KmError> {
    struct LiveRow {
        payload: Map<String, Value>,
        marker: Option<Map<String, Value>>,
        keeper_uid: Option<String>,
        uid_ref: Option<String>,
        record_uid_ref: String,
        grantee_kind: Option<&'static str>,
        grantee_id: String,
    }
    let mut live_rows = Vec::with_capacity(live_rs.len());
    let mut by_key: HashMap<(String, String), usize> = HashMap::new();
    let mut by_uid: HashMap<String, usize> = HashMap::new();
    for raw in live_rs {
        let unwrapped = unwrap_sharing_payload(
            raw,
            &[
                "uid_ref",
                "record_uid_ref",
                "user_email",
                "team_uid_ref",
                "grantee",
                "permissions",
                "can_edit",
                "can_share",
                "expires_at",
            ],
        );
        let payload = normalize_sharing_record_share_payload(&unwrapped, false);
        let marker = extract_sharing_marker(raw);
        let uid_ref = non_empty_str(payload.get("uid_ref"))
            .or_else(|| marker.as_ref().and_then(|m| non_empty_str(m.get("uid_ref"))))
            .map(ToOwned::to_owned);
        let record_uid_ref = non_empty_str(payload.get("record_uid_ref"))
            .ok_or_else(|| KmError::schema("record_share missing record_uid_ref"))?
            .to_string();
        let (grantee_kind, grantee_opt) = sharing_grantee_parts(&payload);
        let grantee_id =
            grantee_opt.ok_or_else(|| KmError::schema("record_share missing grantee"))?;
        let idx = live_rows.len();
        by_key
            .entry((record_uid_ref.clone(), grantee_id.clone()))
            .or_insert(idx);
        if let Some(ref u) = uid_ref {
            by_uid.entry(u.clone()).or_insert(idx);
        }
        live_rows.push(LiveRow {
            payload,
            marker,
            keeper_uid: extract_keeper_uid(raw, &[]),
            uid_ref,
            record_uid_ref,
            grantee_kind,
            grantee_id,
        });
    }

    let mut seen_keys: HashSet<(String, String)> = HashSet::new();
    let mut matched: HashSet<usize> = HashSet::new();
    let empty = Vec::new();
    for item in doc.get("share_records").and_then(Value::as_array).unwrap_or(&empty) {
        let Some(obj) = item.as_object() else { continue };
        let desired = normalize_sharing_record_share_payload(&strip_nulls_map(obj), true);
        let uid_ref = desired.get("uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let rec_ref = non_empty_str(desired.get("record_uid_ref"))
            .ok_or_else(|| KmError::schema("record_share missing record_uid_ref"))?
            .to_string();
        let (g_kind, g_opt) = sharing_grantee_parts(&desired);
        let g_id = g_opt.ok_or_else(|| KmError::schema("record_share missing grantee"))?;
        let key = (rec_ref.clone(), g_id.clone());
        if !seen_keys.insert(key.clone()) {
            return Err(KmError::schema(format!("duplicate manifest record_share key: {key:?}")));
        }
        let title = format!("{rec_ref}:{g_id}");

        let Some(&idx) = by_key.get(&key) else {
            if let Some(&uid_idx) = by_uid.get(&uid_ref) {
                matched.insert(uid_idx);
                let um = &live_rows[uid_idx];
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(uid_ref.clone()),
                    "sharing_record_share",
                    title,
                );
                ch.keeper_uid = um.keeper_uid.clone();
                ch.before = um.payload.clone();
                ch.after = with_sharing_marker(
                    &desired,
                    &uid_ref,
                    manifest_name,
                    "sharing_record_share",
                    Some(&rec_ref),
                );
                ch.reason = Some(format!(
                    "record_share grantee changed ({}:{} -> {}:{})",
                    um.grantee_kind.unwrap_or("None"),
                    um.grantee_id,
                    g_kind.unwrap_or("None"),
                    g_id
                ));
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
                continue;
            }

            let owner_email = record_owner_emails.get(&rec_ref).map(String::as_str);
            if let Some(conflict) = owner_share_conflict_reason(g_kind, Some(&g_id), owner_email) {
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(uid_ref.clone()),
                    "sharing_record_share",
                    title,
                );
                ch.after = with_sharing_marker(
                    &desired,
                    &uid_ref,
                    manifest_name,
                    "sharing_record_share",
                    Some(&rec_ref),
                );
                ch.reason = Some(conflict.to_string());
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
                continue;
            }

            let mut ch = Change::new(
                ChangeKind::Create,
                Some(uid_ref.clone()),
                "sharing_record_share",
                title,
            );
            ch.after = with_sharing_marker(
                &desired,
                &uid_ref,
                manifest_name,
                "sharing_record_share",
                Some(&rec_ref),
            );
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        };

        matched.insert(idx);
        let live = &live_rows[idx];
        if !managed_by_sharing_manifest(
            live.marker.as_ref(),
            live.uid_ref.as_deref(),
            manifest_name,
            allow_default_alias,
        )? {
            let mut ch = Change::new(ChangeKind::Skip, Some(uid_ref), "sharing_record_share", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some("unmanaged record_share".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }

        let diff_keys = sharing_diff_fields(
            &live.payload,
            &desired,
            &["can_edit", "can_share", "expires_at"],
        );
        if !diff_keys.is_empty() {
            let mut ch = Change::new(ChangeKind::Update, Some(uid_ref), "sharing_record_share", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = slice_map_fields(&live.payload, &diff_keys);
            ch.after = slice_map_fields(&desired, &diff_keys);
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref), "sharing_record_share", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.after = desired;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    for (idx, live) in live_rows.iter().enumerate() {
        if matched.contains(&idx) {
            continue;
        }
        let orphan_uid = live.uid_ref.clone().or_else(|| Some(live.grantee_id.clone()));
        let title = format!("{}:{}", live.record_uid_ref, live.grantee_id);
        if !managed_by_sharing_manifest(
            live.marker.as_ref(),
            orphan_uid.as_deref(),
            manifest_name,
            allow_default_alias,
        )? {
            let mut ch = Change::new(ChangeKind::Skip, orphan_uid, "sharing_record_share", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some("unmanaged record_share".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }
        let kind = if allow_delete { ChangeKind::Delete } else { ChangeKind::Skip };
        let mut ch = Change::new(kind, orphan_uid, "sharing_record_share", title);
        ch.keeper_uid = live.keeper_uid.clone();
        ch.before = live.payload.clone();
        if !allow_delete {
            ch.reason = Some("managed record_share missing from manifest".to_string());
        }
        ch.manifest_name = Some(manifest_name.to_string());
        changes.push(ch);
    }
    Ok(())
}


fn diff_sharing_share_folders(
    doc: &Value,
    live_sfs: &[Map<String, Value>],
    sf_owner_emails: &HashMap<String, String>,
    manifest_name: &str,
    allow_default_alias: bool,
    allow_delete: bool,
    changes: &mut Vec<Change>,
) -> Result<(), KmError> {
    struct LiveRow {
        payload: Map<String, Value>,
        marker: Option<Map<String, Value>>,
        keeper_uid: Option<String>,
        uid_ref: Option<String>,
        sf_uid_ref: String,
        kind: String,
        identifier: String,
    }
    let mut live_rows = Vec::with_capacity(live_sfs.len());
    let mut by_key: HashMap<(String, String, String), usize> = HashMap::new();
    for raw in live_sfs {
        let unwrapped = unwrap_sharing_payload(
            raw,
            &[
                "kind",
                "uid_ref",
                "shared_folder_uid_ref",
                "record_uid_ref",
                "grantee",
                "user_email",
                "team_uid_ref",
                "target",
                "permissions",
                "manage_records",
                "manage_users",
                "can_edit",
                "can_share",
                "expires_at",
            ],
        );
        let payload = normalize_sharing_share_folder_payload(&unwrapped, false);
        let marker = extract_sharing_marker(raw);
        let uid_ref = non_empty_str(payload.get("uid_ref"))
            .or_else(|| marker.as_ref().and_then(|m| non_empty_str(m.get("uid_ref"))))
            .map(ToOwned::to_owned);
        let sf_uid_ref = non_empty_str(payload.get("shared_folder_uid_ref"))
            .ok_or_else(|| KmError::schema("share_folder missing shared_folder_uid_ref"))?
            .to_string();
        let kind = non_empty_str(payload.get("kind"))
            .ok_or_else(|| KmError::schema("share_folder missing kind"))?
            .to_string();
        let identifier = share_folder_identifier(&payload)
            .ok_or_else(|| KmError::schema("share_folder missing grantee_or_record_identifier"))?;
        let idx = live_rows.len();
        by_key
            .entry((sf_uid_ref.clone(), kind.clone(), identifier.clone()))
            .or_insert(idx);
        live_rows.push(LiveRow {
            payload,
            marker,
            keeper_uid: extract_keeper_uid(raw, &[]),
            uid_ref,
            sf_uid_ref,
            kind,
            identifier,
        });
    }

    let mut seen_keys: HashSet<(String, String, String)> = HashSet::new();
    let mut matched: HashSet<usize> = HashSet::new();
    let empty = Vec::new();
    for item in doc.get("share_folders").and_then(Value::as_array).unwrap_or(&empty) {
        let Some(obj) = item.as_object() else { continue };
        let desired = normalize_sharing_share_folder_payload(&strip_nulls_map(obj), true);
        let uid_ref = desired.get("uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let sf_ref = non_empty_str(desired.get("shared_folder_uid_ref"))
            .ok_or_else(|| KmError::schema("share_folder missing shared_folder_uid_ref"))?
            .to_string();
        let kind = non_empty_str(desired.get("kind"))
            .ok_or_else(|| KmError::schema("share_folder missing kind"))?
            .to_string();
        let identifier = share_folder_identifier(&desired)
            .ok_or_else(|| KmError::schema("share_folder missing grantee_or_record_identifier"))?;
        let key = (sf_ref.clone(), kind.clone(), identifier.clone());
        if !seen_keys.insert(key.clone()) {
            return Err(KmError::schema(format!("duplicate manifest share_folder key: {key:?}")));
        }
        let title = format!("{sf_ref}:{kind}:{identifier}");

        let Some(&idx) = by_key.get(&key) else {
            let owner_email = sf_owner_emails.get(&sf_ref).map(String::as_str);
            let (g_kind, g_id) = sharing_grantee_parts(&desired);
            if let Some(conflict) = owner_share_conflict_reason(g_kind, g_id.as_deref(), owner_email) {
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(uid_ref.clone()),
                    "sharing_share_folder",
                    title,
                );
                ch.after = with_sharing_marker(
                    &desired,
                    &uid_ref,
                    manifest_name,
                    "sharing_share_folder",
                    Some(&sf_ref),
                );
                ch.reason = Some(conflict.to_string());
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
                continue;
            }

            let mut ch = Change::new(
                ChangeKind::Create,
                Some(uid_ref.clone()),
                "sharing_share_folder",
                title,
            );
            ch.after = with_sharing_marker(
                &desired,
                &uid_ref,
                manifest_name,
                "sharing_share_folder",
                Some(&sf_ref),
            );
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        };

        matched.insert(idx);
        let live = &live_rows[idx];
        if !managed_by_sharing_manifest(
            live.marker.as_ref(),
            live.uid_ref.as_deref(),
            manifest_name,
            allow_default_alias,
        )? {
            let mut ch = Change::new(ChangeKind::Skip, Some(uid_ref), "sharing_share_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some("unmanaged share_folder".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }

        let diff_keys = sharing_diff_fields(
            &live.payload,
            &desired,
            &[
                "target",
                "manage_records",
                "manage_users",
                "can_edit",
                "can_share",
                "expires_at",
            ],
        );
        if !diff_keys.is_empty() {
            let mut ch = Change::new(ChangeKind::Update, Some(uid_ref), "sharing_share_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = slice_map_fields(&live.payload, &diff_keys);
            ch.after = slice_map_fields(&desired, &diff_keys);
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref), "sharing_share_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.after = desired;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    for (idx, live) in live_rows.iter().enumerate() {
        if matched.contains(&idx) {
            continue;
        }
        let orphan_uid = live
            .uid_ref
            .clone()
            .or_else(|| Some(live.identifier.clone()));
        let title = format!("{}:{}:{}", live.sf_uid_ref, live.kind, live.identifier);
        if !managed_by_sharing_manifest(
            live.marker.as_ref(),
            orphan_uid.as_deref(),
            manifest_name,
            allow_default_alias,
        )? {
            let mut ch = Change::new(ChangeKind::Skip, orphan_uid, "sharing_share_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.reason = Some("unmanaged share_folder".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }
        if allow_delete {
            let mut ch = Change::new(ChangeKind::Delete, orphan_uid, "sharing_share_folder", title);
            ch.keeper_uid = live.keeper_uid.clone();
            ch.before = live.payload.clone();
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }
        let is_record = live.kind == "record";
        let mut ch = Change::new(
            if is_record { ChangeKind::Conflict } else { ChangeKind::Skip },
            orphan_uid,
            "sharing_share_folder",
            title,
        );
        ch.keeper_uid = live.keeper_uid.clone();
        ch.before = live.payload.clone();
        ch.reason = Some(if is_record {
            "managed share_folder record member missing from manifest; pass --allow-delete to remove"
                .to_string()
        } else {
            "managed share_folder missing from manifest".to_string()
        });
        ch.manifest_name = Some(manifest_name.to_string());
        changes.push(ch);
    }
    Ok(())
}

// ============================================================================
// Family 2: `keeper-drive.v1` (`keeper_drive_diff.py` + `models_keeper_drive.py`)
// ============================================================================

const DRIVE_REF_PREFIXES: &[&str] = &[
    "keeper-drive:folders:",
    "keeper-drive:files:",
    "keeper-drive:shares:",
];

/// Strip only known `keeper-drive:{folders,files,shares}:` prefixes while
/// preserving full canonical `uid_ref` identity (including embedded colons).
pub fn drive_leaf_uid(raw_ref: &str) -> &str {
    let (prefix, rest) = crate::canonical_ref::split_known_prefix(raw_ref, DRIVE_REF_PREFIXES);
    if !prefix.is_empty() && !rest.is_empty() {
        rest
    } else {
        raw_ref
    }
}

/// Trailing colon-delimited segment used solely for bare-leaf ambiguity detection.
/// Never replaces canonical identity.
fn trailing_bare_leaf(canonical: &str) -> &str {
    let mut tail = canonical;
    while let Some((_, next)) = tail.split_once(':') {
        tail = next;
    }
    tail
}

/// Index mapping canonical `keeper-drive` `uid_ref`s (with only known
/// `keeper-drive:{folders,files,shares}:` prefixes stripped) to values.
/// Bare short leaves (without `:`) resolve only when unambiguous.
#[derive(Debug, Clone)]
pub struct DriveRefIndex<V> {
    exact: HashMap<String, V>,
    short_to_canonicals: HashMap<String, Vec<String>>,
}

impl<V> Default for DriveRefIndex<V> {
    fn default() -> Self {
        Self {
            exact: HashMap::new(),
            short_to_canonicals: HashMap::new(),
        }
    }
}

impl<V> DriveRefIndex<V> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, raw_ref: &str, value: V) {
        let canonical = drive_leaf_uid(raw_ref).to_string();
        let short = trailing_bare_leaf(&canonical).to_string();
        if !self.exact.contains_key(&canonical) {
            let entry = self.short_to_canonicals.entry(short).or_default();
            if !entry.contains(&canonical) {
                entry.push(canonical.clone());
                entry.sort();
            }
        }
        self.exact.insert(canonical, value);
    }

    pub fn contains_exact(&self, raw_ref: &str) -> bool {
        self.exact.contains_key(drive_leaf_uid(raw_ref))
    }

    pub fn resolve(&self, raw_ref: &str) -> Result<Option<&V>, Vec<String>> {
        let canonical = drive_leaf_uid(raw_ref);
        if let Some(v) = self.exact.get(canonical) {
            return Ok(Some(v));
        }
        if !canonical.contains(':') {
            if let Some(cands) = self.short_to_canonicals.get(canonical) {
                if cands.len() == 1 {
                    return Ok(self.exact.get(&cands[0]));
                }
                if cands.len() > 1 {
                    return Err(cands.clone());
                }
            }
        }
        Ok(None)
    }

    pub fn resolve_or_err(&self, raw_ref: &str, kind: &str) -> Result<Option<&V>, KmError> {
        self.resolve(raw_ref).map_err(|cands| {
            KmError::schema(format!(
                "ambiguous KeeperDrive {kind} ref '{raw_ref}': matches {cands:?}"
            ))
        })
    }
}

fn drive_refs_equal(index: &DriveRefIndex<String>, bv: &str, dv: &str) -> bool {
    match (index.resolve(bv), index.resolve(dv)) {
        (Ok(Some(b_full)), Ok(Some(d_full))) => drive_leaf_uid(b_full) == drive_leaf_uid(d_full),
        (Ok(_), Ok(_)) => drive_leaf_uid(bv) == drive_leaf_uid(dv),
        _ => false,
    }
}

fn find_live_drive_row<'a>(
    rows: &'a [Map<String, Value>],
    uid_ref: &str,
    name: &str,
    index: &DriveRefIndex<String>,
) -> Option<(usize, &'a Map<String, Value>)> {
    let canonical = drive_leaf_uid(uid_ref);
    for (idx, row) in rows.iter().enumerate() {
        if let Some(ru) = non_empty_str(row.get("uid_ref")) {
            let ru_canonical = drive_leaf_uid(ru);
            if ru == uid_ref
                || ru_canonical == canonical
                || matches!(
                    index.resolve(ru),
                    Ok(Some(full)) if drive_leaf_uid(full) == canonical
                )
            {
                return Some((idx, row));
            }
        }
    }
    for (idx, row) in rows.iter().enumerate() {
        if let Some(ru) = non_empty_str(row.get("uid_ref")) {
            let ru_canonical = drive_leaf_uid(ru);
            if ru_canonical != canonical
                && (index.contains_exact(ru) || index.resolve(ru).is_err())
            {
                continue;
            }
        }
        let rname = non_empty_str(row.get("name"))
            .or_else(|| non_empty_str(row.get("title")))
            .unwrap_or("");
        if !rname.is_empty() && rname.eq_ignore_ascii_case(name) {
            return Some((idx, row));
        }
    }
    None
}

fn is_drive_row_managed_by_manifest(row: &Map<String, Value>, manifest_name: &str) -> Result<bool, KmError> {
    if row.contains_key("marker") || row.contains_key("_marker") || row.contains_key("_ownership") {
        let marker = crate::extract_row_marker_map(row);
        let uid_opt = non_empty_str(row.get("uid_ref"));
        return managed_by_sharing_manifest(marker.as_ref(), uid_opt, manifest_name, false);
    }
    if let Some(mgr) = non_empty_str(row.get("managed_by")).or_else(|| non_empty_str(row.get("manager"))) {
        let exp = manifest_name.trim();
        if is_supported_marker_manager_name(mgr) && !exp.is_empty() {
            if let Some(mname) = non_empty_str(row.get("manifest")) {
                return Ok(mname == exp);
            }
        }
        return Ok(false);
    }
    Ok(false)
}

fn compute_keeper_drive_order(
    folders: &[Value],
    files: &[Value],
    shares: &[Value],
) -> Result<Vec<String>, KmError> {
    let mut nodes = Vec::new();
    let mut folder_index: DriveRefIndex<String> = DriveRefIndex::new();
    let mut edges = Vec::new();

    for f in folders {
        if let Some(u) = non_empty_str(f.get("uid_ref")) {
            nodes.push(u.to_string());
            folder_index.insert(u, u.to_string());
        }
    }
    for f in folders {
        if let (Some(u), Some(pref)) = (
            non_empty_str(f.get("uid_ref")),
            non_empty_str(f.get("parent_folder_uid_ref")),
        ) {
            if let Some(parent_full) = folder_index.resolve_or_err(pref, "folder")? {
                edges.push((u.to_string(), parent_full.clone()));
            }
        }
    }
    let mut file_index: DriveRefIndex<String> = DriveRefIndex::new();
    for fl in files {
        if let Some(u) = non_empty_str(fl.get("uid_ref")) {
            nodes.push(u.to_string());
            file_index.insert(u, u.to_string());
            if let Some(fref) = non_empty_str(fl.get("folder_uid_ref")) {
                if let Some(parent_full) = folder_index.resolve_or_err(fref, "folder")? {
                    edges.push((u.to_string(), parent_full.clone()));
                }
            }
        }
    }
    for sh in shares {
        if let Some(u) = non_empty_str(sh.get("uid_ref")) {
            nodes.push(u.to_string());
            if let Some(fref) = non_empty_str(sh.get("file_uid_ref")) {
                if let Some(file_full) = file_index.resolve_or_err(fref, "file")? {
                    edges.push((u.to_string(), file_full.clone()));
                }
            }
        }
    }
    insertion_order_execution_order(&nodes, &edges)
}

fn plan_keeper_drive(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Plan, KmError> {
    let manifest_name = manifest_name_prefer_doc(doc, file_stem, "keeper-drive");
    let empty = Vec::new();
    let folders = doc.get("folders").and_then(Value::as_array).unwrap_or(&empty);
    let files = doc.get("files").and_then(Value::as_array).unwrap_or(&empty);
    let shares = doc.get("shares").and_then(Value::as_array).unwrap_or(&empty);

    // Semantic uniqueness & cross-reference checks (`KeeperDriveManifestV1._refs_are_consistent`)
    let mut seen_uids: HashSet<String> = HashSet::new();
    let mut seen_section_canonicals: [HashSet<String>; 3] = Default::default();
    let mut dup_uids: BTreeSet<String> = BTreeSet::new();
    let mut folder_index: DriveRefIndex<String> = DriveRefIndex::new();
    let mut file_index: DriveRefIndex<String> = DriveRefIndex::new();

    for (sec_idx, (sec, is_folder, is_file)) in [
        (folders, true, false),
        (files, false, true),
        (shares, false, false),
    ]
    .into_iter()
    .enumerate()
    {
        for item in sec {
            let Some(u) = non_empty_str(item.get("uid_ref")) else {
                return Err(KmError::schema("keeper-drive.v1 entry missing uid_ref"));
            };
            let canonical = drive_leaf_uid(u);
            if !seen_uids.insert(u.to_string())
                || !seen_section_canonicals[sec_idx].insert(canonical.to_string())
            {
                dup_uids.insert(u.to_string());
            }
            if is_folder {
                folder_index.insert(u, u.to_string());
            } else if is_file {
                file_index.insert(u, u.to_string());
            }
        }
    }
    if !dup_uids.is_empty() {
        let list: Vec<String> = dup_uids.into_iter().collect();
        return Err(KmError::schema(format!("duplicate uid_ref values: {list:?}")));
    }

    let mut missing_folders: BTreeSet<String> = BTreeSet::new();
    for f in folders {
        if let Some(pref) = non_empty_str(f.get("parent_folder_uid_ref")) {
            if folder_index.resolve_or_err(pref, "folder")?.is_none() {
                missing_folders.insert(drive_leaf_uid(pref).to_string());
            }
        }
    }
    for fl in files {
        let Some(fref) = non_empty_str(fl.get("folder_uid_ref")) else {
            return Err(KmError::schema("keeper-drive.v1 file missing folder_uid_ref"));
        };
        if folder_index.resolve_or_err(fref, "folder")?.is_none() {
            missing_folders.insert(drive_leaf_uid(fref).to_string());
        }
    }
    if !missing_folders.is_empty() {
        let list: Vec<String> = missing_folders.into_iter().collect();
        return Err(KmError::schema(format!("unknown KeeperDrive folder refs: {list:?}")));
    }

    let mut missing_files: BTreeSet<String> = BTreeSet::new();
    for sh in shares {
        let Some(fref) = non_empty_str(sh.get("file_uid_ref")) else {
            return Err(KmError::schema("keeper-drive.v1 share missing file_uid_ref"));
        };
        if file_index.resolve_or_err(fref, "file")?.is_none() {
            missing_files.insert(drive_leaf_uid(fref).to_string());
        }
    }
    if !missing_files.is_empty() {
        let list: Vec<String> = missing_files.into_iter().collect();
        return Err(KmError::schema(format!("unknown KeeperDrive file refs: {list:?}")));
    }

    let (live_folders, live_files, live_shares) = if is_empty_live(live_state) {
        (Vec::new(), Vec::new(), Vec::new())
    } else {
        let Some(lmap) = live_state.as_object() else {
            return Err(KmError::capability(
                "keeper-drive.v1 live readback requires Commander Drive list-folders, list-files, or share snapshot keys",
                None,
            ));
        };
        if !["folders", "files", "shares"].iter().any(|k| lmap.contains_key(*k)) {
            return Err(KmError::capability(
                "keeper-drive.v1 live readback requires Commander Drive list-folders, list-files, or share snapshot keys",
                None,
            ));
        }
        let rows_of = |key: &str| -> Vec<Map<String, Value>> {
            lmap.get(key)
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_object).cloned().collect())
                .unwrap_or_default()
        };
        (rows_of("folders"), rows_of("files"), rows_of("shares"))
    };

    let mut changes: Vec<Change> = Vec::new();
    let mut matched_folders: HashSet<usize> = HashSet::new();
    let mut matched_files: HashSet<usize> = HashSet::new();
    let mut matched_shares: HashSet<usize> = HashSet::new();

    for f in folders {
        let Some(obj) = f.as_object() else { continue };
        let payload = strip_nulls_map(obj);
        let uid_ref = payload.get("uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let name = payload.get("name").and_then(Value::as_str).unwrap_or(&uid_ref).to_string();
        if let Some((idx, row)) = find_live_drive_row(&live_folders, &uid_ref, &name, &folder_index) {
            matched_folders.insert(idx);
            let mut before = Map::new();
            before.insert(
                "uid_ref".to_string(),
                Value::String(
                    non_empty_str(row.get("uid_ref"))
                        .unwrap_or(&uid_ref)
                        .to_string(),
                ),
            );
            before.insert(
                "name".to_string(),
                Value::String(
                    non_empty_str(row.get("name"))
                        .or_else(|| non_empty_str(row.get("title")))
                        .unwrap_or(&name)
                        .to_string(),
                ),
            );
            if let Some(p) = non_empty_str(row.get("parent_folder_uid_ref"))
                .or_else(|| non_empty_str(payload.get("parent_folder_uid_ref")))
            {
                before.insert(
                    "parent_folder_uid_ref".to_string(),
                    Value::String(p.to_string()),
                );
            }
            let same = payload.iter().all(|(k, v)| match (before.get(k), v) {
                (Some(Value::String(bv)), Value::String(dv))
                    if matches!(k.as_str(), "uid_ref" | "parent_folder_uid_ref") =>
                {
                    drive_refs_equal(&folder_index, bv, dv)
                }
                (bv, dv) => bv == Some(dv),
            });
            let kind = if same { ChangeKind::Noop } else { ChangeKind::Conflict };
            let mut ch = Change::new(kind, Some(uid_ref), "keeper_drive_folder", name);
            ch.keeper_uid = extract_keeper_uid(row, &["folder_uid"]);
            ch.before = before;
            ch.after = payload;
            if kind == ChangeKind::Noop {
                ch.reason = Some("keeper-drive folder exists".to_string());
            }
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "keeper_drive_folder", name);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    }

    for fl in files {
        let Some(obj) = fl.as_object() else { continue };
        let payload = strip_nulls_map(obj);
        let uid_ref = payload.get("uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let name = payload.get("name").and_then(Value::as_str).unwrap_or(&uid_ref).to_string();
        let folder_ref = payload
            .get("folder_uid_ref")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if let Some((idx, row)) = find_live_drive_row(&live_files, &uid_ref, &name, &file_index) {
            matched_files.insert(idx);
            let mut before = Map::new();
            before.insert(
                "uid_ref".to_string(),
                Value::String(
                    non_empty_str(row.get("uid_ref"))
                        .unwrap_or(&uid_ref)
                        .to_string(),
                ),
            );
            before.insert(
                "name".to_string(),
                Value::String(
                    non_empty_str(row.get("name"))
                        .or_else(|| non_empty_str(row.get("title")))
                        .unwrap_or(&name)
                        .to_string(),
                ),
            );
            before.insert(
                "folder_uid_ref".to_string(),
                Value::String(
                    non_empty_str(row.get("folder_uid_ref"))
                        .unwrap_or(&folder_ref)
                        .to_string(),
                ),
            );
            let same = payload
                .iter()
                .filter(|(k, _)| k.as_str() != "source_path" && k.as_str() != "content_hash")
                .all(|(k, v)| match (before.get(k), v) {
                    (Some(Value::String(bv)), Value::String(dv)) if k == "uid_ref" => {
                        drive_refs_equal(&file_index, bv, dv)
                    }
                    (Some(Value::String(bv)), Value::String(dv)) if k == "folder_uid_ref" => {
                        drive_refs_equal(&folder_index, bv, dv)
                    }
                    (bv, dv) => bv == Some(dv),
                });
            let kind = if same { ChangeKind::Noop } else { ChangeKind::Conflict };
            let mut ch = Change::new(kind, Some(uid_ref), "keeper_drive_file", name);
            ch.keeper_uid = extract_keeper_uid(row, &["folder_uid"]);
            ch.before = before;
            ch.after = payload;
            if kind == ChangeKind::Noop {
                ch.reason = Some("keeper-drive file record exists".to_string());
            }
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "keeper_drive_file", name);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    }

    for sh in shares {
        let Some(obj) = sh.as_object() else { continue };
        let mut payload = strip_nulls_map(obj);
        payload
            .entry("permission".to_string())
            .or_insert_with(|| Value::String("read".to_string()));
        let uid_ref = payload.get("uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let file_ref = payload.get("file_uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let grantee = payload.get("grantee").and_then(Value::as_str).unwrap_or("").to_string();
        let perm = payload.get("permission").and_then(Value::as_str).unwrap_or("read").to_string();

        let target_file_canonical = file_index
            .resolve_or_err(&file_ref, "file")?
            .map(|s| drive_leaf_uid(s))
            .unwrap_or_else(|| drive_leaf_uid(&file_ref));
        let share_canonical = drive_leaf_uid(&uid_ref);
        let found = live_shares
            .iter()
            .enumerate()
            .find(|(_, r)| {
                non_empty_str(r.get("uid_ref")).map(drive_leaf_uid) == Some(share_canonical)
            })
            .or_else(|| {
                live_shares.iter().enumerate().find(|(_, r)| {
                    let rf_match = non_empty_str(r.get("file_uid_ref"))
                        .map(|rf| match file_index.resolve(rf) {
                            Ok(Some(full)) => drive_leaf_uid(full) == target_file_canonical,
                            Ok(None) => drive_leaf_uid(rf) == target_file_canonical,
                            Err(_) => false,
                        })
                        .unwrap_or(false);
                    let rg = non_empty_str(r.get("grantee"))
                        .or_else(|| non_empty_str(r.get("accessor_name")))
                        .unwrap_or("");
                    rf_match && rg.eq_ignore_ascii_case(&grantee)
                })
            });

        if let Some((idx, row)) = found {
            matched_shares.insert(idx);
            let live_perm = non_empty_str(row.get("permission")).unwrap_or(&perm);
            let mut before = Map::new();
            before.insert(
                "uid_ref".to_string(),
                Value::String(
                    non_empty_str(row.get("uid_ref"))
                        .unwrap_or(&uid_ref)
                        .to_string(),
                ),
            );
            before.insert(
                "file_uid_ref".to_string(),
                Value::String(
                    non_empty_str(row.get("file_uid_ref"))
                        .unwrap_or(&file_ref)
                        .to_string(),
                ),
            );
            before.insert(
                "grantee".to_string(),
                Value::String(
                    non_empty_str(row.get("grantee"))
                        .or_else(|| non_empty_str(row.get("accessor_name")))
                        .unwrap_or(&grantee)
                        .to_string(),
                ),
            );
            before.insert("permission".to_string(), Value::String(live_perm.to_string()));

            let kind = if live_perm == perm {
                ChangeKind::Noop
            } else {
                ChangeKind::Update
            };
            let mut ch = Change::new(kind, Some(uid_ref.clone()), "keeper_drive_share", uid_ref);
            ch.keeper_uid = extract_keeper_uid(row, &["folder_uid"]);
            ch.before = before;
            ch.after = payload;
            if kind == ChangeKind::Noop {
                ch.reason = Some("keeper-drive share permission exists".to_string());
            }
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        } else {
            let mut ch =
                Change::new(ChangeKind::Create, Some(uid_ref.clone()), "keeper_drive_share", uid_ref);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    }

    for (rows, matched, rtype) in [
        (&live_folders, &matched_folders, "keeper_drive_folder"),
        (&live_files, &matched_files, "keeper_drive_file"),
        (&live_shares, &matched_shares, "keeper_drive_share"),
    ] {
        for (idx, row) in rows.iter().enumerate() {
            if matched.contains(&idx) {
                continue;
            }
            let uid_opt = non_empty_str(row.get("uid_ref")).map(ToOwned::to_owned);
            let title = non_empty_str(row.get("name"))
                .or_else(|| non_empty_str(row.get("title")))
                .or(uid_opt.as_deref())
                .unwrap_or(rtype)
                .to_string();
            let owned = is_drive_row_managed_by_manifest(row, &manifest_name)?;
            if !owned {
                let mut ch = Change::new(ChangeKind::Skip, uid_opt, rtype, title);
                ch.keeper_uid = extract_keeper_uid(row, &["folder_uid", "record_uid"]);
                ch.before = row.clone();
                ch.reason = Some("unmanaged keeper-drive object (skipped; out of manifest scope)".to_string());
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
                continue;
            }
            if allow_delete {
                let mut ch = Change::new(ChangeKind::Delete, uid_opt, rtype, title);
                ch.keeper_uid = extract_keeper_uid(row, &["folder_uid", "record_uid"]);
                ch.before = row.clone();
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            } else {
                let mut ch = Change::new(ChangeKind::Conflict, uid_opt, rtype, title);
                ch.keeper_uid = extract_keeper_uid(row, &["folder_uid", "record_uid"]);
                ch.before = row.clone();
                ch.reason = Some(
                    "managed keeper-drive resource missing from manifest; pass --allow-delete to remove"
                        .to_string(),
                );
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            }
        }
    }

    let order = if is_live_provider {
        let mut ord = compute_keeper_drive_order(folders, files, shares)?;
        let del_folders: Vec<Value> = changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Delete && c.resource_type == "keeper_drive_folder")
            .map(|c| Value::Object(c.before.clone()))
            .collect();
        let del_files: Vec<Value> = changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Delete && c.resource_type == "keeper_drive_file")
            .map(|c| Value::Object(c.before.clone()))
            .collect();
        let del_shares: Vec<Value> = changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Delete && c.resource_type == "keeper_drive_share")
            .map(|c| Value::Object(c.before.clone()))
            .collect();
        if !del_folders.is_empty() || !del_files.is_empty() || !del_shares.is_empty() {
            let mut del_ord = compute_keeper_drive_order(&del_folders, &del_files, &del_shares)?;
            del_ord.reverse();
            for u in del_ord {
                if !ord.contains(&u) {
                    ord.push(u);
                }
            }
        }
        ord
    } else {
        Vec::new()
    };

    Ok(Plan::new(manifest_name, changes, order))
}


// ============================================================================
// Family 3: `keeper-manifest-spec.v1` (`models_keeper_manifest_spec.py`)
// ============================================================================

fn canonical_sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

fn plan_manifest_spec(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let has_explicit_name = non_empty_str(doc.get("name")).is_some();
    let manifest_name = non_empty_str(doc.get("name"))
        .unwrap_or("keeper-manifest-spec.v1")
        .to_string();
    let specs = doc
        .get("specs")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            KmError::schema("keeper-manifest-spec.v1 must declare at least one spec entry")
        })?;
    if specs.is_empty() {
        return Err(KmError::schema(
            "keeper-manifest-spec.v1 must declare at least one spec entry",
        ));
    }

    let mut order: Vec<String> = Vec::with_capacity(specs.len());
    let mut seen_uids: HashSet<String> = HashSet::new();
    let mut normalized_specs: Vec<(String, String, Map<String, Value>)> =
        Vec::with_capacity(specs.len());

    for entry in specs {
        let Some(obj) = entry.as_object() else {
            return Err(KmError::schema("spec entry must be a mapping"));
        };
        let uid_ref = non_empty_str(obj.get("uid_ref"))
            .ok_or_else(|| KmError::schema("spec entry missing uid_ref"))?
            .to_string();
        if !seen_uids.insert(uid_ref.clone()) {
            return Err(KmError::schema(format!(
                "duplicate uid_ref in specs: {uid_ref:?}"
            )));
        }
        let title = non_empty_str(obj.get("title"))
            .ok_or_else(|| KmError::schema("spec entry missing title"))?
            .to_string();
        let manifest_yaml = obj
            .get("manifest_yaml")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| KmError::schema("spec entry missing manifest_yaml"))?;

        let sha_hex = if let Some(raw_sha) = non_empty_str(obj.get("sha256")) {
            if raw_sha.len() != 64 || !raw_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(KmError::schema("sha256 must be 64 hex chars"));
            }
            raw_sha.to_ascii_lowercase()
        } else {
            canonical_sha256_hex(manifest_yaml)
        };

        let mut payload = strip_nulls_map(obj);
        let rtype = non_empty_str(payload.get("record_type"))
            .unwrap_or("generalNote")
            .to_string();
        payload.insert("record_type".to_string(), Value::String(rtype));
        payload.insert("sha256".to_string(), Value::String(sha_hex));

        order.push(uid_ref.clone());
        normalized_specs.push((uid_ref, title, payload));
    }

    let mut live_by_uid: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut live_lookup: HashMap<String, usize> = HashMap::new();
    if !is_empty_live(live_state) {
        let Some(lmap) = live_state.as_object() else {
            return Err(KmError::capability(
                "keeper-manifest-spec.v1 live state must be a mapping containing specs",
                None,
            ));
        };
        if let Some(Value::Array(rows)) = lmap.get("specs") {
            for row in rows {
                if let Some(ro) = row.as_object() {
                    if let Some(u) = non_empty_str(ro.get("uid_ref")) {
                        let idx = live_by_uid.len();
                        live_lookup.insert(u.to_string(), idx);
                        live_by_uid.push((u.to_string(), ro.clone()));
                    }
                }
            }
        } else if lmap.values().all(Value::is_object) {
            for (k, v) in lmap {
                if let Some(ro) = v.as_object() {
                    let u = non_empty_str(ro.get("uid_ref")).unwrap_or(k).to_string();
                    let idx = live_by_uid.len();
                    live_lookup.insert(u.clone(), idx);
                    live_by_uid.push((u, ro.clone()));
                }
            }
        }
    }

    let mut changes: Vec<Change> = Vec::new();
    for (uid_ref, title, payload) in normalized_specs {
        let Some(&idx) = live_lookup.get(&uid_ref) else {
            let mut ch =
                Change::new(ChangeKind::Create, Some(uid_ref), "keeper_manifest_spec", title);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        };

        let (_, live_row) = &live_by_uid[idx];
        let live_sha = non_empty_str(live_row.get("sha256"))
            .map(|s| s.to_ascii_lowercase())
            .or_else(|| {
                live_row
                    .get("manifest_yaml")
                    .and_then(Value::as_str)
                    .map(canonical_sha256_hex)
            })
            .unwrap_or_default();
        let wanted_sha = payload
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let keeper_uid = extract_keeper_uid(live_row, &[]);

        if live_sha == wanted_sha {
            let mut ch =
                Change::new(ChangeKind::Noop, Some(uid_ref), "keeper_manifest_spec", title);
            ch.keeper_uid = keeper_uid;
            ch.before = live_row.clone();
            ch.after = payload;
            ch.reason = Some("sha256 matches live record".to_string());
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        } else {
            let mut ch =
                Change::new(ChangeKind::Update, Some(uid_ref), "keeper_manifest_spec", title);
            ch.keeper_uid = keeper_uid;
            ch.before = live_row.clone();
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    }

    for (live_uid, live_row) in live_by_uid {
        if seen_uids.contains(&live_uid) {
            continue;
        }
        let title = non_empty_str(live_row.get("title"))
            .unwrap_or(&live_uid)
            .to_string();
        let owned = row_owned_by_manifest(&live_row, &manifest_name)
            || (!has_explicit_name && row_owned_by_manifest(&live_row, file_stem));
        let (kind, reason) = if !owned {
            (
                ChangeKind::Skip,
                Some(
                    "unmanaged keeper_manifest_spec (skipped; no matching manifest ownership marker)"
                        .to_string(),
                ),
            )
        } else if allow_delete {
            (ChangeKind::Delete, None)
        } else {
            (
                ChangeKind::Skip,
                Some("omitted from manifest; rerun with --allow-delete to remove".to_string()),
            )
        };
        let mut ch = Change::new(kind, Some(live_uid), "keeper_manifest_spec", title);
        ch.keeper_uid = extract_keeper_uid(&live_row, &[]);
        ch.before = live_row;
        ch.reason = reason;
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// Family 4: `agentic-skill-policy.v1` (`agentic_skill_policy_diff.py`)
// ============================================================================

fn apply_map_defaults(map: &mut Map<String, Value>, defaults: &[(&str, Value)]) {
    for (k, v) in defaults {
        map.entry((*k).to_string()).or_insert_with(|| v.clone());
    }
}

fn plan_agentic_skill_policy(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = manifest_name_prefer_doc(doc, file_stem, "agentic-skill-policy");
    let empty = Vec::new();
    let skills = doc.get("skills").and_then(Value::as_array).unwrap_or(&empty);
    let roles = doc
        .get("role_policies")
        .and_then(Value::as_array)
        .unwrap_or(&empty);

    let mut order: Vec<String> = Vec::with_capacity(skills.len() + roles.len());
    let mut seen_uids: HashSet<String> = HashSet::new();
    let mut dup_uids: BTreeSet<String> = BTreeSet::new();
    let mut skill_uids: HashSet<String> = HashSet::new();

    for sk in skills {
        let Some(u) = non_empty_str(sk.get("uid_ref")) else {
            return Err(KmError::schema("skill entry missing uid_ref"));
        };
        if !seen_uids.insert(u.to_string()) {
            dup_uids.insert(u.to_string());
        } else {
            order.push(u.to_string());
        }
        skill_uids.insert(u.to_string());
    }
    for rl in roles {
        let Some(u) = non_empty_str(rl.get("uid_ref")) else {
            return Err(KmError::schema("role_policy entry missing uid_ref"));
        };
        if !seen_uids.insert(u.to_string()) {
            dup_uids.insert(u.to_string());
        } else {
            order.push(u.to_string());
        }
    }
    if !dup_uids.is_empty() {
        let list: Vec<String> = dup_uids.into_iter().collect();
        return Err(KmError::schema(format!("duplicate uid_ref values: {list:?}")));
    }
    for rl in roles {
        let ruid = non_empty_str(rl.get("uid_ref")).unwrap_or("");
        if let Some(refs) = rl.get("allowed_skill_refs").and_then(Value::as_array) {
            for r in refs {
                let sref = r.as_str().map(str::trim).unwrap_or("");
                if !skill_uids.contains(sref) {
                    return Err(KmError::schema(format!(
                        "role {ruid:?} allowed_skill_refs references unknown skill uid_ref {sref:?}"
                    )));
                }
            }
        }
    }

    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["skills", "role_policies"],
        &manifest_name,
        "agentic-skill-policy.v1 live readback requires a Keeper skill-governance allowlist API - pass live=None",
    )?;

    let skill_defaults = [
        ("risk_level", json!("medium")),
        ("permission_tier", json!("read_only")),
        ("tool_tiers", json!({})),
        ("allowed_operations", json!([])),
        ("denied_operations", json!([])),
        ("requires_human_approval", json!(false)),
        ("audit_log_enabled", json!(true)),
        ("tags", json!({})),
    ];
    let kepm_defaults = [
        ("require_jit_elevation", json!(false)),
        ("elevation_mfa_required", json!(false)),
        ("session_recording", json!(false)),
    ];
    let role_defaults = [("allowed_skill_refs", json!([])), ("deny_unlisted", json!(true))];

    let mut changes: Vec<Change> = Vec::new();
    let mut matched_rows: Vec<Map<String, Value>> = Vec::new();

    for sk in skills {
        let Some(obj) = sk.as_object() else { continue };
        let mut payload = strip_nulls_map(obj);
        apply_map_defaults(&mut payload, &skill_defaults);
        if let Some(Value::Object(km)) = payload.get_mut("kepm_privilege_policy") {
            apply_map_defaults(km, &kepm_defaults);
        }
        let uid_ref = payload.get("uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let title = payload.get("name").and_then(Value::as_str).unwrap_or(&uid_ref).to_string();
        let (ch, mr) = classify_live_item_change(
            &uid_ref,
            "agentic_skill",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[],
        );
        if let Some(m) = mr {
            matched_rows.push(m);
        }
        changes.push(ch);
    }

    for rl in roles {
        let Some(obj) = rl.as_object() else { continue };
        let mut payload = strip_nulls_map(obj);
        apply_map_defaults(&mut payload, &role_defaults);
        let uid_ref = payload.get("uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let title = payload
            .get("role_name")
            .and_then(Value::as_str)
            .unwrap_or(&uid_ref)
            .to_string();
        let (ch, mr) = classify_live_item_change(
            &uid_ref,
            "agentic_skill_role_policy",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[],
        );
        if let Some(m) = mr {
            matched_rows.push(m);
        }
        changes.push(ch);
    }

    emit_collection_orphan_changes(
        &mut changes,
        &raw_rows,
        &matched_rows,
        &[
            ("skills", "agentic_skill"),
            ("role_policies", "agentic_skill_role_policy"),
        ],
        "agentic_skill",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// Family 5: `mcp-server-allowlist.v1` (`mcp_allowlist_diff.py`)
// ============================================================================

fn plan_mcp_server_allowlist(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = manifest_name_prefer_doc(doc, file_stem, "mcp-server-allowlist");
    let empty = Vec::new();
    let servers = doc.get("servers").and_then(Value::as_array).unwrap_or(&empty);

    let mut order: Vec<String> = Vec::with_capacity(servers.len());
    let mut seen_uids: HashSet<String> = HashSet::new();
    let mut dup_uids: BTreeSet<String> = BTreeSet::new();
    for sv in servers {
        let Some(u) = non_empty_str(sv.get("uid_ref")) else {
            return Err(KmError::schema("mcp server entry missing uid_ref"));
        };
        if !seen_uids.insert(u.to_string()) {
            dup_uids.insert(u.to_string());
        } else {
            order.push(u.to_string());
        }
    }
    if !dup_uids.is_empty() {
        let list: Vec<String> = dup_uids.into_iter().collect();
        return Err(KmError::schema(format!("duplicate uid_ref values: {list:?}")));
    }

    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["servers"],
        &manifest_name,
        "mcp-server-allowlist.v1 live readback requires a Keeper MCP server registry/allowlist governance API - pass live=None",
    )?;

    let server_defaults = [
        ("allowed_agents", json!([])),
        ("allowed_tools", json!([])),
        ("risk_level", json!("medium")),
        ("permission_tier", json!("read_only")),
        ("tool_tiers", json!({})),
        ("requires_per_call_approval", json!(false)),
        ("tags", json!({})),
    ];

    let mut changes: Vec<Change> = Vec::new();
    let mut matched_rows: Vec<Map<String, Value>> = Vec::new();
    for sv in servers {
        let Some(obj) = sv.as_object() else { continue };
        let mut payload = strip_nulls_map(obj);
        apply_map_defaults(&mut payload, &server_defaults);
        let uid_ref = payload.get("uid_ref").and_then(Value::as_str).unwrap_or("").to_string();
        let title = payload.get("name").and_then(Value::as_str).unwrap_or(&uid_ref).to_string();
        let (ch, mr) = classify_live_item_change(
            &uid_ref,
            "mcp_server_allowlist",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[],
        );
        if let Some(m) = mr {
            matched_rows.push(m);
        }
        changes.push(ch);
    }

    emit_collection_orphan_changes(
        &mut changes,
        &raw_rows,
        &matched_rows,
        &[("servers", "mcp_server_allowlist")],
        "mcp_server_allowlist",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// Family 6: `secret-scanner-bridge.v1` (`secret_scanner_diff.py`)
// ============================================================================

fn plan_secret_scanner_bridge(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let ai_triage_min_confidence: Option<f64> = match doc.get("ai_triage_min_confidence") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let Some(score) = v.as_f64().filter(|n| n.is_finite() && (0.0..=1.0).contains(n))
            else {
                return Err(KmError::Schema {
                    reason: "secret-scanner-bridge.v1 ai_triage_min_confidence must be a finite number between 0.0 and 1.0".to_string(),
                    next_action: Some("set ai_triage_min_confidence within [0.0, 1.0]".to_string()),
                });
            };
            Some(score)
        }
    };
    let dry_run_mode: Option<bool> = match doc.get("dry_run_mode") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return Err(KmError::Schema {
                reason: "secret-scanner-bridge.v1 dry_run_mode must be a boolean".to_string(),
                next_action: Some("set dry_run_mode to true or false".to_string()),
            });
        }
    };
    let manifest_name = effective_stem(file_stem, doc, "secret-scanner-bridge").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["repos", "mappings"],
        &manifest_name,
        "secret-scanner-bridge.v1 live readback requires a Keeper scanner-to-rotation bridge API - pass live=None",
    )?;

    let empty = Vec::new();
    let repos = doc.get("repos").and_then(Value::as_array).unwrap_or(&empty);
    let mappings = doc.get("mappings").and_then(Value::as_array).unwrap_or(&empty);
    let mapping_defaults = [("severity", json!("critical")), ("auto_rotate", json!(true))];

    let mut changes: Vec<Change> = Vec::new();
    let mut matched_rows: Vec<Map<String, Value>> = Vec::new();

    for (idx, repo_val) in repos.iter().enumerate() {
        let Some(repo) = non_empty_str(Some(repo_val)) else {
            continue;
        };
        let uid_ref = format!("{manifest_name}.repos.{idx}");
        let mut payload = Map::new();
        payload.insert("repo".to_string(), Value::String(repo.to_string()));
        if dry_run_mode == Some(true) {
            payload.insert("dry_run_mode".to_string(), Value::Bool(true));
        }
        let (ch, mr) = classify_live_item_change(
            &uid_ref,
            "secret_scanner_repo",
            repo,
            &payload,
            &manifest_name,
            &live_index,
            &[],
        );
        if let Some(m) = mr {
            matched_rows.push(m);
        }
        changes.push(ch);
    }

    for (idx, map_val) in mappings.iter().enumerate() {
        let Some(obj) = map_val.as_object() else { continue };
        let uid_ref = format!("{manifest_name}.mappings.{idx}");
        let mut payload = strip_nulls_map(obj);
        apply_map_defaults(&mut payload, &mapping_defaults);
        if let Some(score) = ai_triage_min_confidence {
            payload.insert("ai_triage_min_confidence".to_string(), json!(score));
        }
        if dry_run_mode == Some(true) {
            payload.insert("dry_run_mode".to_string(), Value::Bool(true));
        }
        let title = non_empty_str(payload.get("name"))
            .or_else(|| non_empty_str(payload.get("repo")))
            .unwrap_or(&uid_ref)
            .to_string();
        let (ch, mr) = classify_live_item_change(
            &uid_ref,
            "secret_scanner_mapping",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[],
        );
        if let Some(m) = mr {
            matched_rows.push(m);
        }
        changes.push(ch);
    }

    emit_collection_orphan_changes(
        &mut changes,
        &raw_rows,
        &matched_rows,
        &[
            ("repos", "secret_scanner_repo"),
            ("mappings", "secret_scanner_mapping"),
        ],
        "secret_scanner_mapping",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// Family 7: `mcp-secrets-binding.v1` (`mcp_diff.py`)
// ============================================================================

fn plan_mcp_secrets_binding(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "mcp-secrets-binding").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["servers"],
        &manifest_name,
        "mcp-secrets-binding.v1 live readback requires Keeper MCP credential-binding policy APIs - pass live=None",
    )?;

    let empty = Vec::new();
    let servers = doc.get("servers").and_then(Value::as_array).unwrap_or(&empty);
    let cred_defaults = [
        ("slot", json!("api_key")),
        ("source", json!("ksm")),
        ("field_name", json!("password")),
    ];
    let server_defaults = [
        ("credentials", json!([])),
        ("audit_log", json!(true)),
        ("alert_on_hardcoded", json!(true)),
    ];

    let mut changes: Vec<Change> = Vec::new();
    let mut matched_rows: Vec<Map<String, Value>> = Vec::new();

    for (idx, sv_val) in servers.iter().enumerate() {
        let Some(obj) = sv_val.as_object() else { continue };
        let mut payload = strip_nulls_map(obj);
        if let Some(Value::Array(creds)) = payload.get_mut("credentials") {
            for c in creds.iter_mut() {
                if let Some(cm) = c.as_object_mut() {
                    apply_map_defaults(cm, &cred_defaults);
                }
            }
        }
        apply_map_defaults(&mut payload, &server_defaults);

        let uid_ref = non_empty_str(payload.get("uid_ref"))
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("{manifest_name}.servers.{idx}"));
        let title = non_empty_str(payload.get("server_name"))
            .or_else(|| non_empty_str(payload.get("name")))
            .unwrap_or(&uid_ref)
            .to_string();
        let server_id = non_empty_str(payload.get("mcp_server_id"))
            .unwrap_or("")
            .to_string();
        let mk_slice = [server_id.as_str()];
        let mk: &[&str] = if server_id.is_empty() {
            &[]
        } else {
            &mk_slice
        };

        let (ch, mr) = classify_live_item_change(
            &uid_ref,
            "mcp_server_binding",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            mk,
        );
        if let Some(m) = mr {
            matched_rows.push(m);
        }
        changes.push(ch);
    }

    emit_collection_orphan_changes(
        &mut changes,
        &raw_rows,
        &matched_rows,
        &[("servers", "mcp_server_binding")],
        "mcp_server_binding",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_slice1_family_returns_none() {
        let res = compute_slice1_family_plan(
            "pam-environment.v1",
            &json!({}),
            &Value::Null,
            "example",
            false,
            false,
        )
        .unwrap();
        assert!(res.is_none());
    }

    #[test]
    fn vault_shared_folders_lifecycle_create_noop_update_delete() {
        let doc = json!({
            "schema": "keeper-vault.v1",
            "shared_folders": [{
                "uid_ref": "sf.ops",
                "title": "Ops Shared",
                "members": [
                    { "email": "Bob@Acme.com", "role": "edit" },
                    { "email": "alice@acme.com", "role": "read" }
                ],
                "permissions": { "manage_records": true, "manage_users": false }
            }]
        });

        let created = compute_vault_shared_folders_changes(&doc, &Value::Null, "acme-vault", false);
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].kind, ChangeKind::Create);
        assert_eq!(created[0].resource_type, "shared_folder");

        // Reordered case-insensitive members -> NOOP
        let live_converged = json!({
            "shared_folders": [{
                "keeper_uid": "SFUID1",
                "uid_ref": "sf.ops",
                "title": "Ops Shared",
                "manager": MANAGER_NAME,
                "manifest": "acme-vault",
                "members": [
                    { "email": "alice@acme.com", "role": "read" },
                    { "email": "Bob@Acme.com", "role": "edit" }
                ],
                "permissions": { "manage_records": true, "manage_users": false }
            }]
        });
        let noops =
            compute_vault_shared_folders_changes(&doc, &live_converged, "acme-vault", false);
        assert_eq!(noops.len(), 1);
        assert_eq!(noops[0].kind, ChangeKind::Noop);

        // Permission drift -> UPDATE with only changed keys
        let live_drifted = json!({
            "shared_folders": [{
                "keeper_uid": "SFUID1",
                "uid_ref": "sf.ops",
                "title": "Ops Shared",
                "manager": MANAGER_NAME,
                "manifest": "acme-vault",
                "members": [
                    { "email": "alice@acme.com", "role": "read" },
                    { "email": "Bob@Acme.com", "role": "edit" }
                ],
                "permissions": { "manage_records": false, "manage_users": false }
            }]
        });
        let updates =
            compute_vault_shared_folders_changes(&doc, &live_drifted, "acme-vault", false);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].kind, ChangeKind::Update);
        assert_eq!(updates[0].after.len(), 1);
        assert!(updates[0].after.contains_key("permissions"));

        // Orphan -> Conflict without allow_delete, Delete with allow_delete (only when owned!)
        let empty_doc = json!({ "schema": "keeper-vault.v1", "shared_folders": [] });
        let conflicts =
            compute_vault_shared_folders_changes(&empty_doc, &live_converged, "acme-vault", false);
        assert_eq!(conflicts[0].kind, ChangeKind::Conflict);
        let deletes =
            compute_vault_shared_folders_changes(&empty_doc, &live_converged, "acme-vault", true);
        assert_eq!(deletes[0].kind, ChangeKind::Delete);

        // Unmarked shared_folder without manifest ownership is never deleted
        let unmarked_sf = json!({
            "shared_folders": [{
                "keeper_uid": "SFUID_UNMARKED",
                "uid_ref": "sf.unmarked",
                "title": "Unmarked Shared",
                "manager": MANAGER_NAME,
                "members": [],
                "permissions": { "manage_records": true, "manage_users": false }
            }]
        });
        let unmarked_changes =
            compute_vault_shared_folders_changes(&empty_doc, &unmarked_sf, "acme-vault", true);
        assert!(unmarked_changes.is_empty());
    }

    #[test]
    fn vault_sharing_graph_kc1361_and_lifecycle() {
        let doc = json!({
            "schema": "keeper-vault-sharing.v1",
            "folders": [
                {
                    "uid_ref": "fld.child",
                    "path": "/Ops/Child",
                    "parent_folder_uid_ref": "keeper-vault-sharing:folders:fld.root"
                },
                { "uid_ref": "fld.root", "path": "/Ops" }
            ],
            "shared_folders": [
                {
                    "uid_ref": "sf.eng",
                    "path": "/Eng",
                    "defaults": { "manage_records": true, "can_edit": false }
                }
            ],
            "share_records": [
                {
                    "uid_ref": "sr.db",
                    "record_uid_ref": "keeper-vault:records:rec.db",
                    "user_email": "Alice@Acme.com",
                    "permissions": { "can_edit": false, "can_share": false }
                }
            ],
            "share_folders": [
                {
                    "kind": "grantee",
                    "uid_ref": "sf_acl.bob",
                    "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf.eng",
                    "grantee": { "kind": "user", "user_email": "Bob@Acme.com" },
                    "permissions": { "manage_records": false, "manage_users": false }
                }
            ]
        });

        let plan = compute_slice1_family_plan(
            "keeper-vault-sharing.v1",
            &doc,
            &Value::Null,
            "sharing-demo",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan.manifest_name, "sharing-demo");
        assert_eq!(plan.creates().len(), 5);
        // Parent folder `fld.root` must precede `fld.child`
        let root_pos = plan.order.iter().position(|u| u == "fld.root").unwrap();
        let child_pos = plan.order.iter().position(|u| u == "fld.child").unwrap();
        assert!(root_pos < child_pos);

        // KC-1361 owner conflict check
        let owner_live = json!({
            "record_owner_emails": { "keeper-vault:records:rec.db": "alice@acme.com" }
        });
        let conflict_plan = compute_slice1_family_plan(
            "keeper-vault-sharing.v1",
            &doc,
            &owner_live,
            "sharing-demo",
            false,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(conflict_plan.conflicts().len(), 1);
        assert_eq!(
            conflict_plan.conflicts()[0].reason.as_deref(),
            Some(KC1361_OWNER_SHARE_REASON)
        );
    }

    #[test]
    fn keeper_drive_and_manifest_spec_parity() {
        let drive_doc = json!({
            "schema": "keeper-drive.v1",
            "folders": [{ "uid_ref": "keeper-drive:folders:eng", "name": "Engineering" }],
            "files": [{
                "uid_ref": "keeper-drive:files:rb",
                "name": "runbook.pdf",
                "folder_uid_ref": "keeper-drive:folders:eng"
            }],
            "shares": [{
                "uid_ref": "sh.rb",
                "file_uid_ref": "keeper-drive:files:rb",
                "grantee": "sec@acme.com",
                "permission": "write"
            }]
        });
        let drive_plan = compute_slice1_family_plan(
            "keeper-drive.v1",
            &drive_doc,
            &json!({
                "folders": [{ "uid_ref": "eng", "name": "Engineering" }],
                "files": [{ "uid_ref": "rb", "name": "runbook.pdf", "folder_uid_ref": "keeper-drive:folders:eng" }],
                "shares": [{ "uid_ref": "sh.rb", "file_uid_ref": "keeper-drive:files:rb", "grantee": "sec@acme.com", "permission": "read" }]
            }),
            "acme-drive",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(drive_plan.noops().len(), 2);
        assert_eq!(drive_plan.updates().len(), 1);

        let spec_doc = json!({
            "schema": "keeper-manifest-spec.v1",
            "name": "spec-bundle",
            "specs": [{
                "uid_ref": "spec.one",
                "title": "Spec One",
                "manifest_yaml": "schema: ai-token.v1\n"
            }]
        });
        let spec_plan = compute_slice1_family_plan(
            "keeper-manifest-spec.v1",
            &spec_doc,
            &Value::Null,
            "manifest-spec",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(spec_plan.manifest_name, "spec-bundle");
        assert_eq!(spec_plan.order, vec!["spec.one"]);
        assert_eq!(spec_plan.creates().len(), 1);
        assert_eq!(
            spec_plan.changes[0].after.get("record_type"),
            Some(&json!("generalNote"))
        );
    }

    #[test]
    fn keeper_drive_preserves_embedded_colons_and_fails_closed_on_ambiguity() {
        // 1. Canonical stripping preserves embedded colons and handles all 3 prefixes
        assert_eq!(drive_leaf_uid("keeper-drive:folders:eng"), "eng");
        assert_eq!(
            drive_leaf_uid("keeper-drive:folders:alpha:shared"),
            "alpha:shared"
        );
        assert_eq!(
            drive_leaf_uid("keeper-drive:files:beta:shared"),
            "beta:shared"
        );
        assert_eq!(
            drive_leaf_uid("keeper-drive:shares:alpha:sh1"),
            "alpha:sh1"
        );
        assert_eq!(drive_leaf_uid("alpha:shared"), "alpha:shared");

        // 2. alpha:shared and beta:shared folders/files/shares must not collide in planning or diffing
        let drive_doc = json!({
            "schema": "keeper-drive.v1",
            "folders": [
                { "uid_ref": "alpha:shared", "name": "Alpha Shared" },
                { "uid_ref": "beta:shared", "name": "Beta Shared" }
            ],
            "files": [
                {
                    "uid_ref": "alpha:doc",
                    "name": "doc-a.txt",
                    "folder_uid_ref": "keeper-drive:folders:alpha:shared"
                },
                {
                    "uid_ref": "beta:doc",
                    "name": "doc-b.txt",
                    "folder_uid_ref": "keeper-drive:folders:beta:shared"
                }
            ],
            "shares": [
                {
                    "uid_ref": "alpha:sh",
                    "file_uid_ref": "keeper-drive:files:alpha:doc",
                    "grantee": "a@example.com",
                    "permission": "read"
                },
                {
                    "uid_ref": "beta:sh",
                    "file_uid_ref": "keeper-drive:files:beta:doc",
                    "grantee": "a@example.com",
                    "permission": "write"
                }
            ]
        });
        let live_state = json!({
            "folders": [
                { "uid_ref": "keeper-drive:folders:alpha:shared", "name": "Alpha Shared", "folder_uid": "F_A" },
                { "uid_ref": "keeper-drive:folders:beta:shared", "name": "Beta Shared", "folder_uid": "F_B" }
            ],
            "files": [
                { "uid_ref": "keeper-drive:files:alpha:doc", "name": "doc-a.txt", "folder_uid_ref": "keeper-drive:folders:alpha:shared", "record_uid": "R_A" },
                { "uid_ref": "keeper-drive:files:beta:doc", "name": "doc-b.txt", "folder_uid_ref": "keeper-drive:folders:beta:shared", "record_uid": "R_B" }
            ],
            "shares": [
                { "uid_ref": "alpha:sh", "file_uid_ref": "keeper-drive:files:alpha:doc", "grantee": "a@example.com", "permission": "read" },
                { "uid_ref": "beta:sh", "file_uid_ref": "keeper-drive:files:beta:doc", "grantee": "a@example.com", "permission": "read" }
            ]
        });
        let plan = compute_slice1_family_plan(
            "keeper-drive.v1",
            &drive_doc,
            &live_state,
            "colon-drive",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan.noops().len(), 5);
        assert_eq!(plan.updates().len(), 1);
        assert_eq!(plan.updates()[0].uid_ref.as_deref(), Some("beta:sh"));

        // Mismatched namespace (alpha:shared vs beta:shared) must Conflict, never Noop
        let swapped_live = json!({
            "folders": [
                { "uid_ref": "alpha:shared", "name": "Alpha Shared", "folder_uid": "F_A" },
                { "uid_ref": "beta:shared", "name": "Beta Shared", "folder_uid": "F_B" }
            ],
            "files": [
                { "uid_ref": "alpha:doc", "name": "doc-a.txt", "folder_uid_ref": "keeper-drive:folders:beta:shared", "record_uid": "R_A" },
                { "uid_ref": "beta:doc", "name": "doc-b.txt", "folder_uid_ref": "keeper-drive:folders:alpha:shared", "record_uid": "R_B" }
            ],
            "shares": []
        });
        let swapped_plan = compute_slice1_family_plan(
            "keeper-drive.v1",
            &drive_doc,
            &swapped_live,
            "colon-drive",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(swapped_plan.conflicts().len(), 2);

        // 3. Ambiguous bare short leaf "shared" must fail closed
        let ambiguous_doc = json!({
            "schema": "keeper-drive.v1",
            "folders": [
                { "uid_ref": "alpha:shared", "name": "Alpha Shared" },
                { "uid_ref": "beta:shared", "name": "Beta Shared" }
            ],
            "files": [
                {
                    "uid_ref": "doc1",
                    "name": "doc1.txt",
                    "folder_uid_ref": "keeper-drive:folders:shared"
                }
            ]
        });
        let err = compute_slice1_family_plan(
            "keeper-drive.v1",
            &ambiguous_doc,
            &json!({ "folders": [], "files": [] }),
            "ambig-drive",
            false,
            true,
        )
        .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("ambiguous"),
            "expected ambiguous error, got: {err}"
        );

        // 4. Unambiguous bare short leaf "only" resolves to "alpha:only"
        let unambig_doc = json!({
            "schema": "keeper-drive.v1",
            "folders": [
                { "uid_ref": "alpha:only", "name": "Only Alpha" }
            ],
            "files": [
                {
                    "uid_ref": "doc1",
                    "name": "doc1.txt",
                    "folder_uid_ref": "keeper-drive:folders:only"
                }
            ]
        });
        let unambig_plan = compute_slice1_family_plan(
            "keeper-drive.v1",
            &unambig_doc,
            &json!({ "folders": [], "files": [] }),
            "unambig-drive",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            unambig_plan.order,
            vec!["alpha:only".to_string(), "doc1".to_string()]
        );

        // 5. Prefixed non-leaf ref "keeper-drive:folders:gamma:shared" must NOT fall back to "alpha:shared"
        let wrong_ns_doc = json!({
            "schema": "keeper-drive.v1",
            "folders": [
                { "uid_ref": "alpha:shared", "name": "Alpha Shared" }
            ],
            "files": [
                {
                    "uid_ref": "doc1",
                    "name": "doc1.txt",
                    "folder_uid_ref": "keeper-drive:folders:gamma:shared"
                }
            ]
        });
        let err2 = compute_slice1_family_plan(
            "keeper-drive.v1",
            &wrong_ns_doc,
            &json!({ "folders": [], "files": [] }),
            "wrong-ns-drive",
            false,
            true,
        )
        .unwrap_err();
        assert!(
            err2.to_string().contains("gamma:shared"),
            "expected unknown gamma:shared error, got: {err2}"
        );

        // 6. Duplicate canonical uid_ref within same section ("keeper-drive:folders:alpha:shared" vs "alpha:shared") fails closed
        let dup_canon_doc = json!({
            "schema": "keeper-drive.v1",
            "folders": [
                { "uid_ref": "alpha:shared", "name": "Alpha One" },
                { "uid_ref": "keeper-drive:folders:alpha:shared", "name": "Alpha Two" }
            ]
        });
        let err_dup = compute_slice1_family_plan(
            "keeper-drive.v1",
            &dup_canon_doc,
            &json!({ "folders": [], "files": [] }),
            "dup-canon-drive",
            false,
            true,
        )
        .unwrap_err();
        assert!(
            err_dup.to_string().to_lowercase().contains("duplicate"),
            "expected duplicate uid_ref error, got: {err_dup}"
        );
    }

    #[test]
    fn policy_allowlist_scanner_and_mcp_binding_parity() {
        let skill_doc = json!({
            "schema": "agentic-skill-policy.v1",
            "name": "acme-skill-policy",
            "skills": [{
                "uid_ref": "skill.s1",
                "name": "Skill 1",
                "skill_id": "@keeper/s1",
                "platform": "cursor"
            }],
            "role_policies": [{
                "uid_ref": "role.dev",
                "role_name": "dev",
                "allowed_skill_refs": ["skill.s1"]
            }]
        });
        let skill_plan = compute_slice1_family_plan(
            "agentic-skill-policy.v1",
            &skill_doc,
            &Value::Null,
            "fallback",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(skill_plan.manifest_name, "acme-skill-policy");
        assert_eq!(skill_plan.order, vec!["skill.s1", "role.dev"]);
        assert_eq!(skill_plan.creates().len(), 2);

        let allow_doc = json!({
            "schema": "mcp-server-allowlist.v1",
            "name": "acme-mcp-allowlist",
            "servers": [{
                "uid_ref": "mcp.s1",
                "name": "MCP 1",
                "server_uri": "npx @keeper/mcp",
                "transport": "stdio"
            }]
        });
        let allow_plan = compute_slice1_family_plan(
            "mcp-server-allowlist.v1",
            &allow_doc,
            &Value::Null,
            "fallback",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(allow_plan.order, vec!["mcp.s1"]);
        assert_eq!(allow_plan.creates().len(), 1);

        let scanner_doc = json!({
            "schema": "secret-scanner-bridge.v1",
            "name": "internal-doc-name",
            "repos": ["acme/backend"],
            "mappings": [{ "secret_type": "aws_key", "keeper_uid_ref": "res.aws" }]
        });
        let scanner_plan = compute_slice1_family_plan(
            "secret-scanner-bridge.v1",
            &scanner_doc,
            &Value::Null,
            "acme-secret-scanner-bridge",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(scanner_plan.manifest_name, "acme-secret-scanner-bridge");
        assert_eq!(
            scanner_plan.changes[0].uid_ref.as_deref(),
            Some("acme-secret-scanner-bridge.repos.0")
        );

        let mcp_doc = json!({
            "schema": "mcp-secrets-binding.v1",
            "name": "doc-mcp",
            "servers": [{
                "name": "cursor-mcp-openai",
                "mcp_server_id": "openai",
                "credentials": [{ "label": "k", "uid_ref": "rec.k" }]
            }]
        });
        let mcp_plan = compute_slice1_family_plan(
            "mcp-secrets-binding.v1",
            &mcp_doc,
            &Value::Null,
            "acme-mcp-secrets",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(mcp_plan.manifest_name, "acme-mcp-secrets");
        assert_eq!(
            mcp_plan.changes[0].uid_ref.as_deref(),
            Some("acme-mcp-secrets.servers.0")
        );
    }

    #[test]
    fn vault_sharing_cross_runtime_default_alias_legacy_and_isolation() {
        let unnamed_doc = json!({
            "schema": "keeper-vault-sharing.v1",
            "folders": [
                { "uid_ref": "tfnew02-py-folder", "path": "/reval-tfnew02-py-folder" }
            ],
            "shared_folders": [
                {
                    "uid_ref": "tfnew02-py-sf",
                    "path": "/reval-tfnew02-py-sf",
                    "defaults": {
                        "manage_users": false,
                        "manage_records": true,
                        "can_edit": true,
                        "can_share": false
                    }
                }
            ]
        });
        let py_live = json!({
            "folders": [{
                "keeper_uid": "FLD_PY_1",
                "uid_ref": "tfnew02-py-folder",
                "path": "/reval-tfnew02-py-folder",
                "marker": {
                    "manager": "keeper-manifest",
                    "version": "1",
                    "manifest": "vault-sharing",
                    "uid_ref": "tfnew02-py-folder",
                    "resource_type": "sharing_folder"
                }
            }],
            "shared_folders": [{
                "keeper_uid": "SF_PY_1",
                "uid_ref": "tfnew02-py-sf",
                "path": "/reval-tfnew02-py-sf",
                "default_manage_users": false,
                "default_manage_records": true,
                "default_can_edit": true,
                "default_can_share": false,
                "marker": {
                    "manager": "keeper-pam-declarative",
                    "version": "1",
                    "manifest": "vault-sharing",
                    "uid_ref": "tfnew02-py-sf",
                    "resource_type": "sharing_shared_folder"
                }
            }]
        });

        // Unnamed manifest with distinct file stem is isolated from "vault-sharing" markers.
        let plan_other_stem = compute_slice1_family_plan(
            "keeper-vault-sharing.v1",
            &unnamed_doc,
            &py_live,
            "sharing_py",
            true,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan_other_stem.manifest_name, "sharing_py");
        assert_eq!(plan_other_stem.deletes().len(), 0);
        assert_eq!(plan_other_stem.noops().len(), 0);
        assert_eq!(plan_other_stem.skips().len(), 2);

        // Unnamed manifest whose file stem IS "vault-sharing" matches legacy canonical markers.
        let plan_same = compute_slice1_family_plan(
            "keeper-vault-sharing.v1",
            &unnamed_doc,
            &py_live,
            "vault-sharing",
            true,
            true,
        )
        .unwrap()
        .unwrap();
        assert!(plan_same.is_clean());
        assert_eq!(plan_same.noops().len(), 2);
        assert_eq!(plan_same.skips().len(), 0);
        assert_eq!(plan_same.creates().len(), 0);
        assert_eq!(plan_same.updates().len(), 0);
        assert_eq!(plan_same.deletes().len(), 0);

        // Empty unnamed manifest with another stem MUST NOT delete "vault-sharing"-owned folders.
        let empty_doc = json!({
            "schema": "keeper-vault-sharing.v1",
            "folders": [],
            "shared_folders": []
        });
        let plan_del = compute_slice1_family_plan(
            "keeper-vault-sharing.v1",
            &empty_doc,
            &py_live,
            "sharing_empty",
            true,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan_del.deletes().len(), 0);
        assert_eq!(plan_del.skips().len(), 2);

        // Explicitly named manifest MUST NOT claim "vault-sharing" markers
        let named_doc = json!({
            "schema": "keeper-vault-sharing.v1",
            "name": "team-alpha",
            "folders": [
                { "uid_ref": "tfnew02-py-folder", "path": "/reval-tfnew02-py-folder" }
            ]
        });
        let plan_isolated = compute_slice1_family_plan(
            "keeper-vault-sharing.v1",
            &named_doc,
            &py_live,
            "sharing_py",
            true,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan_isolated.manifest_name, "team-alpha");
        assert_eq!(plan_isolated.deletes().len(), 0);
        assert_eq!(plan_isolated.noops().len(), 0);
        assert!(!plan_isolated.skips().is_empty());
    }

    #[test]
    fn sharing_folder_dup_marker_and_unverified_native_owner_conflict() {
        let dup_live = json!({
            "folders": [
                {
                    "keeper_uid": "FLD_1",
                    "uid_ref": "dup-f",
                    "path": "/dup",
                    "marker": {
                        "manager": "keeper-manifest",
                        "version": "1",
                        "manifest": "team-dup",
                        "uid_ref": "dup-f",
                        "resource_type": "sharing_folder"
                    }
                },
                {
                    "keeper_uid": "FLD_2",
                    "uid_ref": "dup-f",
                    "path": "/dup",
                    "marker": {
                        "manager": "keeper-manifest",
                        "version": "1",
                        "manifest": "team-dup",
                        "uid_ref": "dup-f",
                        "resource_type": "sharing_folder"
                    }
                }
            ],
            "shared_folders": []
        });
        let doc_present = json!({
            "schema": "keeper-vault-sharing.v1",
            "name": "team-dup",
            "folders": [{ "uid_ref": "dup-f", "path": "/dup" }],
            "shared_folders": []
        });
        let plan_present = compute_slice1_family_plan(
            "keeper-vault-sharing.v1",
            &doc_present,
            &dup_live,
            "team-dup",
            true,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan_present.exit_code(), 4);
        assert_eq!(plan_present.deletes().len(), 0);
        assert!(!plan_present.conflicts().is_empty());

        let doc_empty = json!({
            "schema": "keeper-vault-sharing.v1",
            "name": "team-dup",
            "folders": [],
            "shared_folders": []
        });
        let plan_empty = compute_slice1_family_plan(
            "keeper-vault-sharing.v1",
            &doc_empty,
            &dup_live,
            "team-dup",
            true,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan_empty.exit_code(), 4);
        assert_eq!(plan_empty.deletes().len(), 0);

        let unverified_live = json!({
            "folders": [{
                "keeper_uid": "FLD_U",
                "uid_ref": "unv-f",
                "path": "/unv",
                "_native_owner_verified": false,
                "marker": {
                    "manager": "keeper-manifest",
                    "version": "1",
                    "manifest": "team-unv",
                    "uid_ref": "unv-f",
                    "resource_type": "sharing_folder"
                }
            }],
            "shared_folders": []
        });
        let doc_unv = json!({
            "schema": "keeper-vault-sharing.v1",
            "name": "team-unv",
            "folders": [{ "uid_ref": "unv-f", "path": "/unv" }],
            "shared_folders": []
        });
        let plan_unv = compute_slice1_family_plan(
            "keeper-vault-sharing.v1",
            &doc_unv,
            &unverified_live,
            "team-unv",
            true,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan_unv.exit_code(), 4);
        assert!(!plan_unv.conflicts().is_empty());
    }
}
