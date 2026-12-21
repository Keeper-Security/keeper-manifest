//! Domain Slice 3: PAM core, PAM extensions, connection/tunnel/DB/HA policies,
//! rotation policies, secrets sync, CSPM remediation, and workflow approval gates
//! (13 canonical manifest families).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use km_schema::{check_live_family_supported, KmError};

use crate::{
    is_supported_marker_manager_name, marker_owned_by_manifest, row_owned_by_manifest, Change,
    ChangeKind, LiveRecord, Plan, MANAGER_NAME, MARKER_VERSION,
};

const SLICE3_FAMILIES: &[&str] = &[
    "pam-environment.v1",
    "keeper-pam-extended.v1",
    "pam-connection-profile.v1",
    "keeper-tunnel.v1",
    "db-access-policy.v1",
    "gateway-ha.v1",
    "rotation-policy.v1",
    "keeper-secrets-sync.v1",
    "cspm-remediation.v1",
    "keeper-workflow.v1",
    "workflow-gate.v1",
    "itsm-approval-gate.v1",
    "slack-approval-gate.v1",
];

/// Compute a declarative `Plan` for any of the 13 Slice 3 PAM & Workflow families.
/// Returns `Ok(None)` when `family` does not belong to Slice 3.
pub fn compute_slice3_family_plan(
    family: &str,
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Option<Plan>, KmError> {
    if !SLICE3_FAMILIES.contains(&family) {
        return Ok(None);
    }
    if is_live_provider {
        check_live_family_supported(family)?;
    }

    let mut plan = match family {
        "pam-environment.v1" => {
            plan_pam_environment(doc, live_state, file_stem, allow_delete)?
        }
        "keeper-pam-extended.v1" => plan_pam_extended(doc, live_state, allow_delete)?,
        "pam-connection-profile.v1" => {
            plan_pam_connection_profile(doc, live_state, file_stem, allow_delete)?
        }
        "keeper-tunnel.v1" => plan_keeper_tunnel(doc, live_state, file_stem, allow_delete)?,
        "db-access-policy.v1" => plan_db_access_policy(doc, live_state, file_stem, allow_delete)?,
        "gateway-ha.v1" => {
            plan_gateway_ha(doc, live_state, file_stem, allow_delete, is_live_provider)?
        }
        "rotation-policy.v1" => plan_rotation_policy(doc, live_state, file_stem, allow_delete)?,
        "keeper-secrets-sync.v1" => plan_secrets_sync(doc, live_state, allow_delete)?,
        "cspm-remediation.v1" => plan_cspm_remediation(doc, live_state, file_stem, allow_delete)?,
        "keeper-workflow.v1" => plan_keeper_workflow(doc, live_state, allow_delete)?,
        "workflow-gate.v1" => {
            plan_workflow_gate(doc, live_state, file_stem, allow_delete, is_live_provider)?
        }
        "itsm-approval-gate.v1" => plan_itsm_gate(doc, live_state, file_stem, allow_delete)?,
        "slack-approval-gate.v1" => plan_slack_gate(doc, live_state, file_stem, allow_delete)?,
        _ => return Ok(None),
    };
    plan.allow_delete = allow_delete;
    Ok(Some(plan))
}

// ============================================================================
// Shared Low-Level Helpers
// ============================================================================

fn non_empty_str<'a>(val: Option<&'a Value>) -> Option<&'a str> {
    val.and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn effective_stem<'a>(file_stem: &'a str, doc: &'a Value, fallback: &'a str) -> &'a str {
    let trimmed = file_stem.trim();
    if !trimmed.is_empty() {
        return trimmed;
    }
    non_empty_str(doc.get("name")).unwrap_or(fallback)
}

fn manifest_name_or_stem(doc: &Value, file_stem: &str, fallback: &str) -> String {
    non_empty_str(doc.get("name"))
        .unwrap_or_else(|| {
            let s = file_stem.trim();
            if s.is_empty() {
                fallback
            } else {
                s
            }
        })
        .to_string()
}

fn is_empty_live(live_state: &Value) -> bool {
    match live_state {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        _ => false,
    }
}

fn strip_nulls_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => Value::Object(strip_nulls_map(map)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .filter(|v| !v.is_null())
                .map(strip_nulls_value)
                .collect(),
        ),
        other => other.clone(),
    }
}

fn strip_nulls_map(map: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in map {
        if !v.is_null() {
            out.insert(k.clone(), strip_nulls_value(v));
        }
    }
    out
}

fn canonical_json_str(val: &Value) -> String {
    fn sort_val(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut b: BTreeMap<String, Value> = BTreeMap::new();
                for (k, child) in m {
                    b.insert(k.clone(), sort_val(child));
                }
                let mut out = Map::new();
                for (k, child) in b {
                    out.insert(k, child);
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort_val).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort_val(val)).unwrap_or_default()
}

fn normalise_value(val: &Value) -> Value {
    match val {
        Value::Array(items) => {
            let mut norm: Vec<Value> = items.iter().map(normalise_value).collect();
            let all_scalars = norm.iter().all(|v| !v.is_object() && !v.is_array());
            if all_scalars {
                norm.sort_by(|a, b| scalar_sort_string(a).cmp(&scalar_sort_string(b)));
            } else {
                norm.sort_by_key(canonical_json_str);
            }
            Value::Array(norm)
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), normalise_value(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn scalar_sort_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Number(n) => n.to_string(),
        Value::Null => "None".to_string(),
        other => canonical_json_str(other),
    }
}

fn field_delta(
    live_payload: &Map<String, Value>,
    desired_payload: &Map<String, Value>,
    key_field: &str,
) -> (Map<String, Value>, Map<String, Value>) {
    let mut keys: BTreeSet<&String> = BTreeSet::new();
    keys.extend(live_payload.keys());
    keys.extend(desired_payload.keys());
    let mut before = Map::new();
    let mut after = Map::new();
    for key in keys {
        if key == key_field || matches!(key.as_str(), "marker" | "_marker" | "_ownership") {
            continue;
        }
        let lv = live_payload.get(key);
        let dv = desired_payload.get(key);
        if lv == dv {
            continue;
        }
        before.insert(key.clone(), lv.cloned().unwrap_or(Value::Null));
        after.insert(key.clone(), dv.cloned().unwrap_or(Value::Null));
    }
    (before, after)
}

fn value_as_string_id(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Index a live snapshot collection by `uid_ref` / `name` / identifier, plus return raw orphan rows
/// so `allow_delete = true` can emit `DELETE` rows for omitted items.
fn extract_live_collection(
    live: &Value,
    allowed_keys: &[&str],
    error_message: &str,
) -> Result<(HashMap<String, Map<String, Value>>, Vec<(String, Map<String, Value>)>), KmError> {
    if is_empty_live(live) {
        return Ok((HashMap::new(), Vec::new()));
    }
    let Some(live_map) = live.as_object() else {
        return Err(KmError::capability(error_message, None));
    };

    let has_allowed = allowed_keys.iter().any(|k| live_map.contains_key(*k));
    let mut indexed: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_rows: Vec<(String, Map<String, Value>)> = Vec::new();

    if !has_allowed {
        // Also support direct `{uid_ref: {...}}` live dictionaries if all values are objects.
        if live_map.values().all(Value::is_object) {
            for (k, v) in live_map {
                if let Some(obj) = v.as_object() {
                    indexed.insert(k.clone(), obj.clone());
                    raw_rows.push((k.clone(), obj.clone()));
                }
            }
            return Ok((indexed, raw_rows));
        }
        return Err(KmError::capability(error_message, None));
    }

    const ID_KEYS: &[&str] = &[
        "uid_ref",
        "name",
        "server_name",
        "mcp_server_id",
        "spiffe_id",
        "practice_id",
        "article",
        "control_id",
        "repo",
        "framework",
        "uid",
        "record_uid",
        "network_uid",
        "queue_id",
        "cnappQueueId",
    ];

    for &key in allowed_keys {
        let Some(raw) = live_map.get(key) else {
            continue;
        };
        match raw {
            Value::Object(raw_obj) => {
                let looks_like_dict_of_dicts = raw_obj.values().any(Value::is_object)
                    && !["uid_ref", "name", "source", "finding_rules"]
                        .iter()
                        .any(|k| raw_obj.contains_key(*k));
                if looks_like_dict_of_dicts {
                    for (k, v) in raw_obj {
                        if let Some(sub) = v.as_object() {
                            indexed.insert(k.clone(), sub.clone());
                            raw_rows.push((k.clone(), sub.clone()));
                        }
                    }
                } else {
                    indexed.insert(key.to_string(), raw_obj.clone());
                    let primary = value_as_string_id(
                        raw_obj
                            .get("uid_ref")
                            .or_else(|| raw_obj.get("name"))
                            .unwrap_or(&Value::Null),
                    )
                    .unwrap_or_else(|| key.to_string());
                    raw_rows.push((primary, raw_obj.clone()));
                    for id_key in ["uid_ref", "name", "source", "network_uid"] {
                        if let Some(id_val) = raw_obj.get(id_key).and_then(value_as_string_id) {
                            indexed.insert(id_val, raw_obj.clone());
                        }
                    }
                }
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    if let Some(row) = item.as_object() {
                        let mut primary: Option<String> = None;
                        for &id_key in ID_KEYS {
                            if let Some(id_val) = row.get(id_key).and_then(value_as_string_id) {
                                if primary.is_none() {
                                    primary = Some(id_val.clone());
                                }
                                indexed.insert(id_val, row.clone());
                            }
                        }
                        raw_rows.push((
                            primary.unwrap_or_else(|| format!("{key}.{idx}")),
                            row.clone(),
                        ));
                    } else if let Some(s) = item.as_str().filter(|s| !s.is_empty()) {
                        let mut synth = Map::new();
                        synth.insert("value".to_string(), Value::String(s.to_string()));
                        synth.insert("repo".to_string(), Value::String(s.to_string()));
                        synth.insert("framework".to_string(), Value::String(s.to_string()));
                        indexed.insert(s.to_string(), synth.clone());
                        raw_rows.push((s.to_string(), synth));
                    }
                }
            }
            _ => {}
        }
    }

    Ok((indexed, raw_rows))
}

fn extract_keeper_uid_from_row(live_row: &Map<String, Value>) -> Option<String> {
    for k in ["keeper_uid", "record_uid", "app_uid", "uid"] {
        if let Some(id) = live_row.get(k).and_then(value_as_string_id) {
            return Some(id);
        }
    }
    None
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
    let mut matched_row = live_index.get(uid_ref);
    if matched_row.is_none() {
        for &mk in match_keys.iter().chain(std::iter::once(&title)) {
            if !mk.is_empty() {
                if let Some(r) = live_index.get(mk) {
                    matched_row = Some(r);
                    break;
                }
            }
        }
    }

    let Some(live_row) = matched_row else {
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

    let keeper_uid = extract_keeper_uid_from_row(live_row);
    let matches = payload
        .iter()
        .filter(|(k, _)| k.as_str() != "uid_ref" && k.as_str() != "mode")
        .all(|(k, v)| live_row.get(k) == Some(v));

    if matches {
        let mut ch = Change::new(
            ChangeKind::Noop,
            Some(uid_ref.to_string()),
            resource_type,
            title,
        );
        ch.keeper_uid = keeper_uid;
        ch.before = live_row.clone();
        ch.after = payload.clone();
        ch.reason = Some("no drift".to_string());
        ch.manifest_name = Some(manifest_name.to_string());
        (ch, Some(live_row.clone()))
    } else {
        let mut ch = Change::new(
            ChangeKind::Update,
            Some(uid_ref.to_string()),
            resource_type,
            title,
        );
        ch.keeper_uid = keeper_uid;
        ch.before = live_row.clone();
        ch.after = payload.clone();
        ch.manifest_name = Some(manifest_name.to_string());
        (ch, Some(live_row.clone()))
    }
}

fn append_orphan_deletes_from_rows(
    changes: &mut Vec<Change>,
    raw_rows: &[(String, Map<String, Value>)],
    matched_rows: &[Map<String, Value>],
    default_resource_type: &str,
    manifest_name: &str,
    allow_delete: bool,
) {
    append_orphan_deletes_from_rows_with_owner(
        changes,
        raw_rows,
        matched_rows,
        default_resource_type,
        manifest_name,
        manifest_name,
        allow_delete,
    );
}

fn append_orphan_deletes_from_rows_with_owner(
    changes: &mut Vec<Change>,
    raw_rows: &[(String, Map<String, Value>)],
    matched_rows: &[Map<String, Value>],
    default_resource_type: &str,
    manifest_name: &str,
    expected_manifest: &str,
    allow_delete: bool,
) {
    let desired_uids: HashSet<String> = changes
        .iter()
        .filter_map(|c| c.uid_ref.clone())
        .collect();
    let desired_titles: HashSet<String> = changes.iter().map(|c| c.title.clone()).collect();
    let matched_sigs: HashSet<String> = matched_rows
        .iter()
        .map(|m| canonical_json_str(&Value::Object(m.clone())))
        .collect();
    let mut emitted: HashSet<String> = HashSet::new();

    for (key, row) in raw_rows {
        let sig = canonical_json_str(&Value::Object(row.clone()));
        if matched_sigs.contains(&sig) {
            continue;
        }
        let uid_ref = row
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| key.clone());
        let title = row
            .get("name")
            .or_else(|| row.get("title"))
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        if desired_uids.contains(&uid_ref) || desired_titles.contains(&title) {
            continue;
        }
        if !emitted.insert(uid_ref.clone()) {
            continue;
        }
        let rtype = row
            .get("_artifact_resource_type")
            .or_else(|| row.get("resource_type"))
            .and_then(Value::as_str)
            .unwrap_or(default_resource_type);
        let owned = row_owned_by_manifest(row, expected_manifest)
            || (expected_manifest != manifest_name && row_owned_by_manifest(row, manifest_name));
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
                Some(format!(
                    "managed {rtype} absent from manifest; pass --allow-delete to remove"
                )),
            )
        };
        let mut ch = Change::new(kind, Some(uid_ref), rtype, title);
        ch.keeper_uid = extract_keeper_uid_from_row(row);
        ch.before = row.clone();
        ch.reason = reason;
        ch.manifest_name = Some(manifest_name.to_string());
        changes.push(ch);
    }
}

// ============================================================================
// 1. `pam-environment.v1`
// ============================================================================

fn pam_field_alias(key: &str) -> &str {
    match key {
        "hostname" => "host",
        "pam_config" | "pam_config_uid_ref" | "pam_config_uid" | "pam_configuration_uid" => {
            "pam_configuration_uid_ref"
        }
        "gateway_uid" | "gateway" => "gateway_uid_ref",
        "administrative_credentials" | "admin_credentials_uid_ref" => {
            "administrative_credentials_uid_ref"
        }
        "launch_credentials" => "launch_credentials_uid_ref",
        "autofill_credentials" => "autofill_credentials_uid_ref",
        "sftp_user_credentials" => "sftp_user_credentials_uid_ref",
        "sftp_resource" => "sftp_resource_uid_ref",
        "pam_directory" => "pam_directory_uid_ref",
        "dom_administrative_credential" | "dom_administrative_credentials_uid_ref" => {
            "dom_administrative_credential_uid_ref"
        }
        other => other,
    }
}

fn rename_pam_aliases_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if !v.is_null() {
                    out.insert(pam_field_alias(k).to_string(), rename_pam_aliases_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .filter(|v| !v.is_null())
                .map(rename_pam_aliases_value)
                .collect(),
        ),
        other => other.clone(),
    }
}

fn normalize_rbi_repeatable_list(val: &Value) -> Option<Vec<String>> {
    match val {
        Value::Null => None,
        Value::Array(items) => {
            let out: Vec<String> = items
                .iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s.trim().to_string()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .filter(|s| !s.is_empty())
                .collect();
            Some(out)
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.contains('\n') || trimmed.contains('\r') {
                let lines: Vec<String> = trimmed
                    .replace("\r\n", "\n")
                    .split('\n')
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                if lines.is_empty() {
                    None
                } else {
                    Some(lines)
                }
            } else {
                Some(vec![trimmed.to_string()])
            }
        }
        other => {
            let s = scalar_sort_string(other);
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(vec![t.to_string()])
            }
        }
    }
}

fn normalize_pam_user(raw: &Map<String, Value>) -> Map<String, Value> {
    let mut user = strip_nulls_map(raw);
    let rtype = user
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("pamUser")
        .to_string();
    user.insert("type".to_string(), Value::String(rtype.clone()));
    if rtype == "pamUser" {
        if let Some(Value::Object(rs)) = user.get_mut("rotation_settings") {
            rs.entry("enabled".to_string())
                .or_insert_with(|| Value::String("on".to_string()));
        }
        if let Some(Value::Object(aal)) = user.get_mut("aal_binding") {
            aal.entry("phishing_resistant".to_string())
                .or_insert(Value::Bool(false));
            aal.entry("hardware_bound".to_string())
                .or_insert(Value::Bool(false));
        }
        let sp = user
            .remove("saas_plugins")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let norm_sp: Vec<Value> = sp
            .into_iter()
            .map(|item| {
                if let Some(mut m) = item.as_object().cloned() {
                    m.entry("config".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    Value::Object(m)
                } else {
                    item
                }
            })
            .collect();
        user.insert("saas_plugins".to_string(), Value::Array(norm_sp));

        let rscripts = user
            .remove("rotation_scripts")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        user.insert("rotation_scripts".to_string(), Value::Array(rscripts));
    }
    user
}

fn normalize_pam_resource(raw: &Map<String, Value>) -> Result<Map<String, Value>, KmError> {
    let mut res = strip_nulls_map(raw);
    let rtype = res
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("pamMachine")
        .to_string();

    if rtype == "pamRemoteBrowser" {
        if let Some(Value::Object(ps)) = res.get_mut("pam_settings") {
            if let Some(Value::Object(opts)) = ps.get("options") {
                if opts.contains_key("rotation") {
                    return Err(KmError::schema("pamRemoteBrowser cannot set rotation"));
                }
            }
            if let Some(Value::Object(conn)) = ps.get_mut("connection") {
                conn.entry("protocol".to_string())
                    .or_insert_with(|| Value::String("http".to_string()));
                if let Some(bps) = conn.remove("audio_bps") {
                    conn.entry("audio_bit_depth".to_string()).or_insert(bps);
                }
                for key in [
                    "autofill_targets",
                    "allowed_url_patterns",
                    "allowed_resource_url_patterns",
                ] {
                    if let Some(existing) = conn.remove(key) {
                        if key == "autofill_targets"
                            && (existing.is_object()
                                || existing
                                    .as_array()
                                    .is_some_and(|a| a.iter().any(Value::is_object)))
                        {
                            conn.insert(key.to_string(), existing);
                        } else if let Some(list) = normalize_rbi_repeatable_list(&existing) {
                            conn.insert(
                                key.to_string(),
                                Value::Array(list.into_iter().map(Value::String).collect()),
                            );
                        }
                    }
                }
            }
        }
        return Ok(res);
    }

    // Promote `pam_settings.options.workflow` -> `workflow_settings` and exclude `workflow`.
    let mut promoted_workflow: Option<Value> = None;
    if let Some(Value::Object(ps)) = res.get_mut("pam_settings") {
        if let Some(Value::Object(opts)) = ps.get_mut("options") {
            if let Some(wf) = opts.remove("workflow") {
                promoted_workflow = Some(wf);
            }
        }
    }
    if !res.contains_key("workflow_settings") {
        if let Some(wf) = promoted_workflow {
            res.insert("workflow_settings".to_string(), wf);
        }
    }
    if let Some(Value::Object(wf)) = res.get_mut("workflow_settings") {
        wf.entry("approver_uid_refs".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
    }
    if let Some(Value::Object(aal)) = res.get_mut("aal_binding") {
        aal.entry("phishing_resistant".to_string())
            .or_insert(Value::Bool(false));
        aal.entry("hardware_bound".to_string())
            .or_insert(Value::Bool(false));
    }
    if let Some(Value::Object(mtls)) = res.get_mut("mtls_binding") {
        mtls.entry("require_mtls".to_string())
            .or_insert(Value::Bool(false));
    }
    if let Some(Value::Object(dpop)) = res.get_mut("dpop_binding") {
        dpop.entry("dpop_required".to_string())
            .or_insert(Value::Bool(false));
    }
    if let Some(Value::Object(rw)) = res.get_mut("rotation_when") {
        rw.entry("on_pr_merge".to_string())
            .or_insert(Value::Bool(false));
        rw.entry("on_login_failure".to_string())
            .or_insert(Value::Bool(false));
    }
    if rtype == "pamDatabase" {
        if let Some(Value::Object(ts)) = res.get_mut("tunnel_settings") {
            ts.entry("db_proxy_enabled".to_string())
                .or_insert(Value::Bool(false));
        }
    }

    let raw_users = res
        .remove("users")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let norm_users: Vec<Value> = raw_users
        .into_iter()
        .filter_map(|u| u.as_object().map(|m| Value::Object(normalize_pam_user(m))))
        .collect();
    res.insert("users".to_string(), Value::Array(norm_users));

    Ok(res)
}

fn normalize_pam_manifest_doc(doc: &Value) -> Result<Map<String, Value>, KmError> {
    let aliased = rename_pam_aliases_value(doc);
    let Some(root) = aliased.as_object() else {
        return Err(KmError::manifest("PAM manifest document must be a JSON/YAML mapping"));
    };
    let mut data = strip_nulls_map(root);

    // Gateways
    if let Some(Value::Array(gws)) = data.get_mut("gateways") {
        for gw in gws.iter_mut() {
            if let Some(m) = gw.as_object_mut() {
                m.entry("mode".to_string())
                    .or_insert_with(|| Value::String("reference_existing".to_string()));
            }
        }
    }

    // PAM configurations
    if let Some(Value::Array(cfgs)) = data.get_mut("pam_configurations") {
        for cfg in cfgs.iter_mut() {
            if let Some(m) = cfg.as_object_mut() {
                let is_ref = m.get("mode").and_then(Value::as_str) == Some("reference_existing");
                if !is_ref {
                    m.entry("environment".to_string())
                        .or_insert_with(|| Value::String("local".to_string()));
                }
            }
        }
    }

    // Extract declared shared folder references (`shared_folders.users` / `shared_folders.resources`)
    let sf_section = |section: &str| -> (Option<String>, Option<String>) {
        let Some(block) = data
            .get("shared_folders")
            .and_then(Value::as_object)
            .and_then(|sf| sf.get(section))
            .and_then(Value::as_object)
        else {
            return (None, None);
        };
        let folder_ref = non_empty_str(block.get("uid_ref"))
            .or_else(|| non_empty_str(block.get("keeper_uid")))
            .map(ToOwned::to_owned);
        let subpath = non_empty_str(block.get("subfolder_path")).map(ToOwned::to_owned);
        (folder_ref, subpath)
    };
    let (sf_users_ref, sf_users_subpath) = sf_section("users");
    let (sf_resources_ref, sf_resources_subpath) = sf_section("resources");

    let assign_folder_ref = |target: &mut Map<String, Value>, default_section: &str| {
        if non_empty_str(target.get("folder_uid_ref")).is_some() {
            return;
        }
        let chosen = non_empty_str(target.get("shared_folder")).unwrap_or(default_section);
        let (fref, subpath) = match chosen {
            "users" => (sf_users_ref.as_deref(), sf_users_subpath.as_deref()),
            "resources" => (sf_resources_ref.as_deref(), sf_resources_subpath.as_deref()),
            other if !other.is_empty() => (Some(other), None),
            _ => (None, None),
        };
        if let Some(f) = fref {
            target.insert("folder_uid_ref".to_string(), Value::String(f.to_string()));
        }
        if non_empty_str(target.get("subfolder_path")).is_none() {
            if let Some(sp) = subpath {
                target.insert("subfolder_path".to_string(), Value::String(sp.to_string()));
            }
        }
    };

    // Resources
    if let Some(raw_resources) = data.remove("resources") {
        if let Some(arr) = raw_resources.as_array() {
            let mut norm_res = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(m) = item.as_object() {
                    let mut res_map = normalize_pam_resource(m)?;
                    assign_folder_ref(&mut res_map, "resources");
                    if let Some(Value::Array(nested_users)) = res_map.get_mut("users") {
                        for u in nested_users.iter_mut() {
                            if let Some(um) = u.as_object_mut() {
                                assign_folder_ref(um, "users");
                                if non_empty_str(um.get("folder_uid_ref")).is_none() {
                                    if let Some(ref sfr) = sf_resources_ref {
                                        um.insert(
                                            "folder_uid_ref".to_string(),
                                            Value::String(sfr.clone()),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    norm_res.push(Value::Object(res_map));
                }
            }
            data.insert("resources".to_string(), Value::Array(norm_res));
        }
    }

    // Top-level users
    if let Some(raw_users) = data.remove("users") {
        if let Some(arr) = raw_users.as_array() {
            let norm_users: Vec<Value> = arr
                .iter()
                .filter_map(|u| {
                    u.as_object().map(|m| {
                        let mut um = normalize_pam_user(m);
                        assign_folder_ref(&mut um, "users");
                        Value::Object(um)
                    })
                })
                .collect();
            data.insert("users".to_string(), Value::Array(norm_users));
        }
    }

    Ok(data)
}

fn pam_execution_order(data: &Map<String, Value>, manifest_name: &str) -> Result<Vec<String>, KmError> {
    const SCALAR_REF_FIELDS: &[&str] = &[
        "pam_configuration_uid_ref",
        "gateway_uid_ref",
        "administrative_credentials_uid_ref",
        "launch_credentials_uid_ref",
        "autofill_credentials_uid_ref",
        "sftp_user_credentials_uid_ref",
        "sftp_resource_uid_ref",
        "pam_directory_uid_ref",
        "dom_administrative_credential_uid_ref",
    ];
    const LIST_REF_FIELDS: &[&str] = &["additional_credentials_uid_refs"];

    fn collect_refs(node: &Value, out: &mut Vec<String>) {
        match node {
            Value::Object(m) => {
                for (k, v) in m {
                    if SCALAR_REF_FIELDS.contains(&k.as_str()) {
                        if let Some(s) = v.as_str() {
                            out.push(s.to_string());
                        }
                    } else if LIST_REF_FIELDS.contains(&k.as_str()) {
                        if let Some(arr) = v.as_array() {
                            for item in arr {
                                if let Some(s) = item.as_str() {
                                    out.push(s.to_string());
                                }
                            }
                        }
                    } else {
                        collect_refs(v, out);
                    }
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    collect_refs(item, out);
                }
            }
            _ => {}
        }
    }

    let mut nodes: Vec<String> = Vec::new();
    let mut owners: HashMap<String, String> = HashMap::new();
    let mut dups: BTreeSet<String> = BTreeSet::new();

    let mut register = |uid_ref: &str, kind: &str| {
        if owners.contains_key(uid_ref) {
            dups.insert(uid_ref.to_string());
        } else {
            nodes.push(uid_ref.to_string());
        }
        owners.insert(uid_ref.to_string(), kind.to_string());
    };

    if let Some(sf) = data.get("shared_folders").and_then(Value::as_object) {
        for section in ["users", "resources"] {
            if let Some(u) = sf
                .get(section)
                .and_then(Value::as_object)
                .and_then(|b| non_empty_str(b.get("uid_ref")))
            {
                register(u, &format!("shared_folder_{section}"));
            }
        }
    }
    for proj in data
        .get("projects")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(u) = proj.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
            register(u, "project");
        }
    }
    for gw in data
        .get("gateways")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(u) = gw.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
            register(u, "gateway");
        }
    }
    for cfg in data
        .get("pam_configurations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(u) = cfg.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
            register(u, "pam_configuration");
        }
    }
    for res in data
        .get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(rm) = res.as_object() {
            let rtype = non_empty_str(rm.get("type")).unwrap_or("pamMachine");
            if let Some(u) = non_empty_str(rm.get("uid_ref")) {
                register(u, rtype);
            }
            for user in rm
                .get("users")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(um) = user.as_object() {
                    let utype = non_empty_str(um.get("type")).unwrap_or("pamUser");
                    if let Some(uu) = non_empty_str(um.get("uid_ref")) {
                        register(uu, utype);
                    }
                }
            }
        }
    }
    for user in data
        .get("users")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(um) = user.as_object() {
            let utype = non_empty_str(um.get("type")).unwrap_or("pamUser");
            if let Some(uu) = non_empty_str(um.get("uid_ref")) {
                register(uu, utype);
            }
        }
    }

    if let Some(first_dup) = dups.into_iter().next() {
        return Err(KmError::Ref {
            reason: format!(
                "Duplicate uid_ref {first_dup:?} in manifest {manifest_name:?} - uid_refs must be unique"
            ),
            uid_ref: None,
            next_action: Some("rename duplicates so every uid_ref is unique".to_string()),
        });
    }

    let mut edges: Vec<(String, String)> = Vec::new();
    let add_edge = |edges: &mut Vec<(String, String)>,
                    owner: &str,
                    target: &str,
                    nested: bool|
     -> Result<(), KmError> {
        if !owners.contains_key(target) {
            let reason = if nested {
                format!("nested user references unknown uid_ref '{target}'")
            } else {
                format!("reference to unknown uid_ref '{target}' from '{owner}'")
            };
            let next_action = if nested {
                "fix the uid_ref or add the target"
            } else {
                "add the target object or fix the uid_ref"
            };
            return Err(KmError::Ref {
                reason,
                uid_ref: Some(owner.to_string()),
                next_action: Some(next_action.to_string()),
            });
        }
        edges.push((owner.to_string(), target.to_string()));
        Ok(())
    };

    for section in ["gateways", "pam_configurations", "projects"] {
        for item in data
            .get(section)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(owner) = item.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
                let mut refs = Vec::new();
                collect_refs(item, &mut refs);
                for target in refs {
                    add_edge(&mut edges, owner, &target, false)?;
                }
            }
        }
    }

    // Top-level resources: skip edges to own nested users
    for item in data
        .get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(rm) = item.as_object() else {
            continue;
        };
        let Some(owner) = non_empty_str(rm.get("uid_ref")) else {
            continue;
        };
        let skip_refs: HashSet<String> = rm
            .get("users")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|u| u.as_object().and_then(|um| non_empty_str(um.get("uid_ref"))))
            .map(ToOwned::to_owned)
            .collect();
        let mut refs = Vec::new();
        collect_refs(item, &mut refs);
        for target in refs {
            if !skip_refs.contains(&target) {
                add_edge(&mut edges, owner, &target, false)?;
            }
        }
    }

    // Top-level users
    for item in data
        .get("users")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(owner) = item.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
            let mut refs = Vec::new();
            collect_refs(item, &mut refs);
            for target in refs {
                add_edge(&mut edges, owner, &target, false)?;
            }
        }
    }

    // Shared folder edges
    let sf_users_ref = data
        .get("shared_folders")
        .and_then(Value::as_object)
        .and_then(|sf| sf.get("users"))
        .and_then(Value::as_object)
        .and_then(|b| non_empty_str(b.get("uid_ref")));
    let sf_resources_ref = data
        .get("shared_folders")
        .and_then(Value::as_object)
        .and_then(|sf| sf.get("resources"))
        .and_then(Value::as_object)
        .and_then(|b| non_empty_str(b.get("uid_ref")));

    for item in data
        .get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(rm) = item.as_object() else {
            continue;
        };
        let Some(r_uid) = non_empty_str(rm.get("uid_ref")) else {
            continue;
        };
        match rm.get("shared_folder").and_then(Value::as_str) {
            Some("resources") => {
                if let Some(sfr) = sf_resources_ref.filter(|r| owners.contains_key(*r)) {
                    edges.push((r_uid.to_string(), sfr.to_string()));
                }
            }
            Some("users") => {
                if let Some(sfu) = sf_users_ref.filter(|r| owners.contains_key(*r)) {
                    edges.push((r_uid.to_string(), sfu.to_string()));
                }
            }
            _ => {}
        }
    }
    for item in data
        .get("users")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(um) = item.as_object() else {
            continue;
        };
        if um.get("shared_folder").and_then(Value::as_str) == Some("users") {
            if let (Some(u_uid), Some(sfu)) = (
                non_empty_str(um.get("uid_ref")).filter(|u| owners.contains_key(*u)),
                sf_users_ref.filter(|r| owners.contains_key(*r)),
            ) {
                edges.push((u_uid.to_string(), sfu.to_string()));
            }
        }
    }

    // Nested user edges (user -> target, and user -> parent resource)
    for item in data
        .get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(rm) = item.as_object() else {
            continue;
        };
        let owner = non_empty_str(rm.get("uid_ref"));
        for user in rm
            .get("users")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(um) = user.as_object() else {
                continue;
            };
            let user_ref = non_empty_str(um.get("uid_ref")).or(owner);
            let mut refs = Vec::new();
            collect_refs(user, &mut refs);
            for target in refs {
                if !owners.contains_key(&target) {
                    return Err(KmError::Ref {
                        reason: format!("nested user references unknown uid_ref '{target}'"),
                        uid_ref: user_ref.map(ToOwned::to_owned),
                        next_action: Some("fix the uid_ref or add the target".to_string()),
                    });
                }
                if let Some(ur) = user_ref {
                    edges.push((ur.to_string(), target));
                }
            }
            if let (Some(parent), Some(ur)) = (owner, user_ref) {
                if owners.contains_key(ur) && ur != parent {
                    edges.push((ur.to_string(), parent.to_string()));
                }
            }
        }
    }

    topological_execution_order(&nodes, &edges)
}

fn topological_execution_order(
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

    let mut in_degree: HashMap<String, usize> = HashMap::with_capacity(unique_nodes.len());
    let mut dependents: HashMap<String, Vec<String>> = HashMap::with_capacity(unique_nodes.len());
    let mut seen_edges: HashSet<(String, String)> = HashSet::new();

    for n in &unique_nodes {
        in_degree.insert(n.clone(), 0);
    }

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

fn parse_pam_live_records(live_state: &Value, manifest_name: &str) -> Vec<LiveRecord> {
    if is_empty_live(live_state) {
        return Vec::new();
    }
    if let Ok(records) = serde_json::from_value::<Vec<LiveRecord>>(live_state.clone()) {
        return records;
    }
    if let Some(obj) = live_state.as_object() {
        if let Some(arr) = obj.get("records") {
            if let Ok(records) = serde_json::from_value::<Vec<LiveRecord>>(arr.clone()) {
                return records;
            }
        }
        // Fallback: support `{uid_ref: payload_dict}` test snapshots
        let mut out = Vec::new();
        for (k, v) in obj {
            let Some(m) = v.as_object() else {
                continue;
            };
            if let Ok(lr) = serde_json::from_value::<LiveRecord>(v.clone()) {
                if !lr.keeper_uid.is_empty() && !lr.resource_type.is_empty() {
                    out.push(lr);
                    continue;
                }
            }
            let rtype = m
                .get("resource_type")
                .or_else(|| m.get("type"))
                .and_then(Value::as_str)
                .unwrap_or_else(|| {
                    if m.contains_key("environment") {
                        "pam_configuration"
                    } else if m.get("mode").and_then(Value::as_str) == Some("create") {
                        "gateway"
                    } else {
                        "pamMachine"
                    }
                })
                .to_string();
            let title = m
                .get("title")
                .or_else(|| m.get("name"))
                .and_then(Value::as_str)
                .unwrap_or(k)
                .to_string();
            let keeper_uid = extract_keeper_uid_from_row(m).unwrap_or_else(|| format!("uid:{k}"));
            let mut marker = Map::new();
            marker.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            marker.insert("version".to_string(), Value::String(MARKER_VERSION.to_string()));
            marker.insert("manifest".to_string(), Value::String(manifest_name.to_string()));
            marker.insert("uid_ref".to_string(), Value::String(k.clone()));
            marker.insert("resource_type".to_string(), Value::String(rtype.clone()));
            out.push(LiveRecord {
                keeper_uid,
                title,
                resource_type: rtype,
                folder_uid: None,
                payload: m.clone(),
                marker: Some(marker),
                owned: None,
            });
        }
        return out;
    }
    Vec::new()
}

fn check_pam_live_collisions(live_records: &[LiveRecord]) -> Result<(), KmError> {
    let mut marker_matches: HashMap<String, Vec<&LiveRecord>> = HashMap::new();
    let mut title_matches: HashMap<(String, String), Vec<&LiveRecord>> = HashMap::new();

    for live in live_records {
        if let Some(m_uid) = live
            .marker
            .as_ref()
            .and_then(|m| non_empty_str(m.get("uid_ref")))
        {
            marker_matches.entry(m_uid.to_string()).or_default().push(live);
        }
        title_matches
            .entry((live.resource_type.clone(), live.title.clone()))
            .or_default()
            .push(live);
    }

    for (uid_ref, matches) in marker_matches {
        if matches.len() >= 2 {
            return Err(KmError::Collision {
                reason: format!(
                    "live tenant has {} records claiming uid_ref='{uid_ref}'",
                    matches.len()
                ),
                uid_ref: Some(uid_ref),
                next_action: Some(
                    "reconcile the duplicate ownership markers manually before re-running apply"
                        .to_string(),
                ),
            });
        }
    }

    for ((resource_type, title), matches) in title_matches {
        if matches.len() < 2 {
            continue;
        }
        let marker_uids: Vec<Option<&str>> = matches
            .iter()
            .map(|lr| lr.marker.as_ref().and_then(|m| non_empty_str(m.get("uid_ref"))))
            .collect();
        let unique_uids: HashSet<&str> = marker_uids.iter().filter_map(|u| *u).collect();
        if marker_uids.iter().all(Option::is_some) && unique_uids.len() == marker_uids.len() {
            continue;
        }
        let mut reason =
            format!("duplicate titles found for '{title}' - cannot safely resolve; rename one");
        if marker_uids.iter().all(Option::is_none) {
            reason = format!(
                "{reason}; live tenant has {} {resource_type} records titled '{title}' with no ownership markers",
                matches.len()
            );
        }
        return Err(KmError::Collision {
            reason,
            uid_ref: None,
            next_action: Some("rename one duplicate title before planning".to_string()),
        });
    }
    Ok(())
}

const PAM_DIFF_IGNORED_FIELDS: &[&str] = &[
    "uid_ref",
    "type",
    "attachments",
    "scripts",
    "custom_fields",
    "record_uid",
    "generate",
    "labels",
    "pam_configuration",
    "pam_configuration_uid_ref",
    "shared_folder",
    "folder_uid_ref",
    "subfolder_path",
    "users",
    "gateway",
    "gateway_uid_ref",
    "tunnel_settings",
    "password_env_ref",
    "password_ksm_ref",
    "otp_env_ref",
    "otp_ksm_ref",
    "private_key_env_ref",
    "private_key_ksm_ref",
    "private_pem_key_env_ref",
    "private_pem_key_ksm_ref",
];

fn pam_ports_equivalent(live: Option<&Value>, desired: Option<&Value>) -> bool {
    let norm = |v: Option<&Value>| -> Option<String> {
        match v? {
            Value::Null => None,
            Value::Number(n) => Some(n.to_string()),
            Value::String(s) => {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_string())
            }
            other => Some(scalar_sort_string(other).trim().to_string()),
        }
    };
    norm(live) == norm(desired)
}

fn pam_canonical_db_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" => "postgresql".to_string(),
        "mssql" | "sqlserver" | "sql-server" | "ms-sql" => "mssql".to_string(),
        "oracle" | "oracledb" => "oracle".to_string(),
        "mongodb" | "mongo" => "mongodb".to_string(),
        other => other.to_string(),
    }
}

fn pam_canonical_dir_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ad" | "activedirectory" | "active_directory" | "active-directory" => {
            "active_directory".to_string()
        }
        "ldap" | "openldap" | "open_ldap" | "open-ldap" => "openldap".to_string(),
        "ipa" | "freeipa" | "free_ipa" | "free-ipa" => "freeipa".to_string(),
        other => other.to_string(),
    }
}

fn pam_case_insensitive_str_eq(live: Option<&Value>, desired: Option<&Value>) -> bool {
    match (live.and_then(Value::as_str), desired.and_then(Value::as_str)) {
        (Some(a), Some(b)) => a.trim().eq_ignore_ascii_case(b.trim()),
        _ => live == desired,
    }
}

fn dict_overlay_matches(live: &Map<String, Value>, desired: &Map<String, Value>) -> bool {
    for (k, want) in desired {
        if want.is_null() {
            continue;
        }
        let Some(got) = live.get(k) else {
            return false;
        };
        if let Some(want_obj) = want.as_object() {
            let Some(got_obj) = got.as_object() else {
                return false;
            };
            if !dict_overlay_matches(got_obj, want_obj) {
                return false;
            }
        } else if got != want {
            return false;
        }
    }
    true
}

fn normalize_rotation_enabled(val: Option<&Value>) -> Option<String> {
    let v = val?;
    match v {
        Value::Null => None,
        Value::Bool(b) => Some(if *b { "on" } else { "off" }.to_string()),
        _ => {
            let s = scalar_sort_string(v).trim().to_lowercase();
            if matches!(s.as_str(), "true" | "1" | "yes" | "on" | "rrs_online" | "rrs_success") {
                Some("on".to_string())
            } else if matches!(s.as_str(), "false" | "0" | "no" | "off") || s.starts_with("rrs_") {
                Some("off".to_string())
            } else {
                Some(s)
            }
        }
    }
}

fn pam_user_managed_bool(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) => true,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Some(Value::String(s)) => {
            let t = s.trim().to_lowercase();
            !t.is_empty() && !matches!(t.as_str(), "0" | "false" | "off" | "no" | "f" | "n")
        }
        Some(_) => true,
    }
}

fn pam_resource_settings_equivalent(live_ps: Option<&Value>, desired_ps: Option<&Value>) -> bool {
    let Some(live_val) = live_ps else {
        return true;
    };
    if live_val.is_null() {
        return true;
    }
    let Some(desired_obj) = desired_ps.and_then(Value::as_object) else {
        return Some(live_val) == desired_ps;
    };
    let empty_map = Map::new();
    let raw_live_obj = live_val.as_object().unwrap_or(&empty_map);
    let mut live_obj = raw_live_obj.clone();

    // Strip unowned `connections`/`rotation` defaults in `options`
    let owned_opts: HashSet<&str> = desired_obj
        .get("options")
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, _)| k.as_str())
                .collect()
        })
        .unwrap_or_default();
    if let Some(Value::Object(lo)) = live_obj.get_mut("options") {
        for def_key in ["connections", "rotation"] {
            if !owned_opts.contains(def_key) {
                lo.remove(def_key);
            }
        }
        if lo.is_empty() {
            live_obj.remove("options");
        }
    }

    let skip_absent_sections = !live_obj.is_empty();
    for section in ["options", "connection", "port_forward"] {
        let Some(desired_sec) = desired_obj.get(section).and_then(Value::as_object) else {
            continue;
        };
        let live_sec_val = live_obj.get(section);
        if (live_sec_val.is_none() || live_sec_val == Some(&Value::Null)) && skip_absent_sections {
            continue;
        }
        let live_sec = live_sec_val.and_then(Value::as_object).unwrap_or(&empty_map);
        if section != "connection" {
            if !dict_overlay_matches(live_sec, desired_sec) {
                return false;
            }
        } else {
            for (k, want) in desired_sec {
                if want.is_null() {
                    continue;
                }
                let got = live_sec.get(k);
                // GraphSync-stored credential link refs are not persisted inside `pamSettings`
                // record JSON; only compare when live discovery populated them.
                if matches!(
                    k.as_str(),
                    "launch_credentials_uid_ref"
                        | "launch_credentials"
                        | "launch_credential_uid_ref"
                        | "administrative_credentials_uid_ref"
                        | "administrative_credentials"
                        | "sftp_user_credentials_uid_ref"
                        | "sftp_resource_uid_ref"
                ) && got.filter(|v| !v.is_null()).is_none()
                {
                    continue;
                }
                if matches!(
                    k.as_str(),
                    "scrollback" | "rotate_on_termination" | "clear_launch_user" | "ai"
                ) {
                    let Some(g) = got.filter(|v| !v.is_null()) else {
                        continue;
                    };
                    if k == "ai" {
                        if let Some(want_ai) = want.as_object() {
                            let Some(got_ai) = g.as_object() else {
                                return false;
                            };
                            for (ak, aw) in want_ai {
                                if aw.is_null() {
                                    continue;
                                }
                                if let Some(ag) = got_ai.get(ak).filter(|v| !v.is_null()) {
                                    let gn = normalize_rotation_enabled(Some(ag));
                                    let wn = normalize_rotation_enabled(Some(aw));
                                    if gn != wn {
                                        return false;
                                    }
                                }
                            }
                            continue;
                        }
                    }
                    if normalize_rotation_enabled(Some(g)) != normalize_rotation_enabled(Some(want))
                    {
                        return false;
                    }
                    continue;
                }
                if k == "ignore_server_cert" || k == "ignore_cert" {
                    let g_eff = live_sec
                        .get("ignore_server_cert")
                        .or_else(|| live_sec.get("ignore_cert"))
                        .or_else(|| live_sec.get("ignore_initial_ssl_cert"));
                    if g_eff != Some(want) {
                        return false;
                    }
                    continue;
                }
                if k == "port" {
                    if !pam_ports_equivalent(got, Some(want)) {
                        return false;
                    }
                    continue;
                }
                if k == "protocol" {
                    let norm_p = |v: &Value| {
                        v.as_str().map(|s| match s.trim().to_ascii_lowercase().as_str() {
                            "postgres" | "postgresql" => "postgresql".to_string(),
                            "sqlserver" | "sql-server" | "mssql" => "sql-server".to_string(),
                            other => other.to_string(),
                        })
                    };
                    if got.and_then(norm_p) != norm_p(want) {
                        return false;
                    }
                    continue;
                }
                if let (Some(Value::Object(got_obj)), Value::Object(want_obj)) = (got, want) {
                    if !dict_overlay_matches(got_obj, want_obj) {
                        return false;
                    }
                    continue;
                }
                if got != Some(want) {
                    return false;
                }
            }
        }
    }

    if let Some(want_host) = desired_obj.get("allow_supply_host").filter(|v| !v.is_null()) {
        if live_obj.get("allow_supply_host") != Some(want_host) {
            return false;
        }
    }
    true
}

fn pam_rbi_settings_equivalent(live_ps: Option<&Value>, desired_ps: Option<&Value>) -> bool {
    let Some(live_val) = live_ps.filter(|v| !v.is_null()) else {
        return true;
    };
    let Some(desired_obj) = desired_ps.and_then(Value::as_object) else {
        return Some(live_val) == desired_ps;
    };
    let empty_map = Map::new();
    let live_obj = live_val.as_object().unwrap_or(&empty_map);
    let skip_absent_sections = !live_obj.is_empty();

    for section in ["options", "connection"] {
        let Some(desired_sec) = desired_obj.get(section).and_then(Value::as_object) else {
            continue;
        };
        let live_sec_val = live_obj.get(section);
        if (live_sec_val.is_none() || live_sec_val == Some(&Value::Null)) && skip_absent_sections {
            continue;
        }
        let live_sec = live_sec_val.and_then(Value::as_object).unwrap_or(&empty_map);
        for (k, want) in desired_sec {
            if want.is_null() {
                continue;
            }
            let got = live_sec.get(k).filter(|v| !v.is_null());
            if matches!(
                k.as_str(),
                "autofill_targets" | "allowed_url_patterns" | "allowed_resource_url_patterns"
            ) {
                let want_has_obj = k == "autofill_targets"
                    && (want.is_object()
                        || want
                            .as_array()
                            .is_some_and(|a| a.iter().any(Value::is_object)));
                if want_has_obj {
                    let Some(g) = got else {
                        continue;
                    };
                    let parsed_got = g
                        .as_str()
                        .and_then(|s| serde_json::from_str::<Value>(s).ok());
                    let cmp_got = parsed_got.as_ref().unwrap_or(g);
                    if cmp_got != want {
                        return false;
                    }
                } else {
                    let norm_want = normalize_rbi_repeatable_list(want);
                    if got.is_none() && norm_want.as_ref().map(|v| !v.is_empty()).unwrap_or(false) {
                        continue;
                    }
                    let norm_got = got.and_then(normalize_rbi_repeatable_list);
                    if norm_got != norm_want {
                        return false;
                    }
                }
            } else if matches!(
                k.as_str(),
                "allow_file_uploads" | "allow_file_downloads" | "session_persistence"
            ) {
                let Some(g) = got else {
                    continue;
                };
                if normalize_rotation_enabled(Some(g)) != normalize_rotation_enabled(Some(want)) {
                    return false;
                }
            } else if got != Some(want) {
                return false;
            }
        }
    }
    true
}

fn compute_pam_diff_fields(
    resource_type: &str,
    live: &LiveRecord,
    desired: &Map<String, Value>,
    uid_ref: &str,
) -> Vec<String> {
    let mut keys: BTreeSet<&String> = BTreeSet::new();
    keys.extend(live.payload.keys());
    keys.extend(desired.keys());
    let mut changed = Vec::new();

    for key in keys {
        if PAM_DIFF_IGNORED_FIELDS.contains(&key.as_str()) || !desired.contains_key(key) {
            continue;
        }
        match resource_type {
            "pam_configuration" if key == "environment" => {
                let norm_env = |v: Option<&Value>| -> Option<String> {
                    v.and_then(Value::as_str).map(|s| {
                        let lc = s.trim().to_ascii_lowercase();
                        if lc == "local" {
                            "network".to_string()
                        } else {
                            lc
                        }
                    })
                };
                if norm_env(live.payload.get("environment"))
                    != norm_env(desired.get("environment"))
                {
                    changed.push(key.clone());
                }
            }
            "pam_configuration" if key == "options" => {
                if let Some(d_opts) = desired.get("options").and_then(Value::as_object) {
                    let empty = Map::new();
                    let l_opts = live
                        .payload
                        .get("options")
                        .and_then(Value::as_object)
                        .unwrap_or(&empty);
                    if !dict_overlay_matches(l_opts, d_opts) {
                        changed.push(key.clone());
                    }
                } else if live.payload.get("options") != desired.get("options") {
                    changed.push(key.clone());
                }
            }
            "pamMachine" | "pamDatabase" | "pamDirectory" => {
                if key == "pam_settings" {
                    if !pam_resource_settings_equivalent(
                        live.payload.get(key),
                        desired.get(key),
                    ) {
                        changed.push(key.clone());
                    }
                } else if key == "port" {
                    if !pam_ports_equivalent(live.payload.get(key), desired.get(key)) {
                        changed.push(key.clone());
                    }
                } else if key == "operating_system" {
                    if !pam_case_insensitive_str_eq(live.payload.get(key), desired.get(key)) {
                        changed.push(key.clone());
                    }
                } else if key == "database_type" {
                    let l = live
                        .payload
                        .get(key)
                        .and_then(Value::as_str)
                        .map(pam_canonical_db_type);
                    let d = desired
                        .get(key)
                        .and_then(Value::as_str)
                        .map(pam_canonical_db_type);
                    if l != d {
                        changed.push(key.clone());
                    }
                } else if key == "directory_type" {
                    let l = live
                        .payload
                        .get(key)
                        .and_then(Value::as_str)
                        .map(pam_canonical_dir_type);
                    let d = desired
                        .get(key)
                        .and_then(Value::as_str)
                        .map(pam_canonical_dir_type);
                    if l != d {
                        changed.push(key.clone());
                    }
                } else if matches!(key.as_str(), "ssl_verification" | "workflow_settings")
                    && live.payload.get(key).filter(|v| !v.is_null()).is_none()
                {
                    continue;
                } else if live.payload.get(key) != desired.get(key) {
                    changed.push(key.clone());
                }
            }
            "pamRemoteBrowser" => {
                if key == "pam_settings" {
                    if !pam_rbi_settings_equivalent(live.payload.get(key), desired.get(key)) {
                        changed.push(key.clone());
                    }
                } else if matches!(key.as_str(), "ssl_verification" | "workflow_settings")
                    && live.payload.get(key).filter(|v| !v.is_null()).is_none()
                {
                    continue;
                } else if live.payload.get(key) != desired.get(key) {
                    changed.push(key.clone());
                }
            }
            "pamUser" | "login" => {
                if key == "rotation_scripts" {
                    continue;
                } else if matches!(
                    key.as_str(),
                    "password" | "private_pem_key" | "private_key" | "otp"
                ) {
                    // Secret fields are write-only on live discovery; when the live payload omits
                    // the secret on a record owned by this manifest, treat it as converged rather
                    // than reporting perpetual Update drift.
                    let trusted_missing = !live.payload.contains_key(key)
                        && !uid_ref.is_empty()
                        && live
                            .marker
                            .as_ref()
                            .map(|m| {
                                m.get("manager")
                                    .and_then(Value::as_str)
                                    .is_some_and(is_supported_marker_manager_name)
                                    && m.get("uid_ref").and_then(Value::as_str) == Some(uid_ref)
                            })
                            .unwrap_or(false);
                    if !trusted_missing && live.payload.get(key) != desired.get(key) {
                        changed.push(key.clone());
                    }
                } else if key == "saas_plugins" {
                    let empty_arr = Value::Array(Vec::new());
                    let ls = live
                        .payload
                        .get(key)
                        .filter(|v| !v.is_null())
                        .unwrap_or(&empty_arr);
                    let ds = desired
                        .get(key)
                        .filter(|v| !v.is_null())
                        .unwrap_or(&empty_arr);
                    if ls != ds {
                        changed.push(key.clone());
                    }
                } else if key == "managed" {
                    if pam_user_managed_bool(live.payload.get(key))
                        != pam_user_managed_bool(desired.get(key))
                    {
                        changed.push(key.clone());
                    }
                } else if key == "rotation_settings" {
                    let trusted_missing = !live.payload.contains_key("rotation_settings")
                        && !uid_ref.is_empty()
                        && live
                            .marker
                            .as_ref()
                            .map(|m| {
                                m.get("manager")
                                    .and_then(Value::as_str)
                                    .is_some_and(is_supported_marker_manager_name)
                                    && m.get("uid_ref").and_then(Value::as_str) == Some(uid_ref)
                            })
                            .unwrap_or(false);
                    if !trusted_missing && live.payload.get(key) != desired.get(key) {
                        changed.push(key.clone());
                    }
                } else if live.payload.get(key) != desired.get(key) {
                    changed.push(key.clone());
                }
            }
            _ => {
                if live.payload.get(key) != desired.get(key) {
                    changed.push(key.clone());
                }
            }
        }
    }
    changed
}

fn plan_pam_environment(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = manifest_name_or_stem(doc, file_stem, "pam-environment");
    let data = normalize_pam_manifest_doc(doc)?;
    let order = pam_execution_order(&data, &manifest_name)?;
    let live_records = parse_pam_live_records(live_state, &manifest_name);
    check_pam_live_collisions(&live_records)?;

    // Build desired objects `(uid_ref, resource_type, title, payload)`
    let mut desired: Vec<(String, String, String, Map<String, Value>)> = Vec::new();
    for gw in data
        .get("gateways")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(m) = gw.as_object() {
            if m.get("mode").and_then(Value::as_str) == Some("create") {
                let uid_ref = non_empty_str(m.get("uid_ref")).unwrap_or("").to_string();
                let title = m.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                desired.push((uid_ref, "gateway".to_string(), title, m.clone()));
            }
        }
    }
    for cfg in data
        .get("pam_configurations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(m) = cfg.as_object() {
            if m.get("mode").and_then(Value::as_str) == Some("reference_existing") {
                continue;
            }
            let uid_ref = non_empty_str(m.get("uid_ref")).unwrap_or("").to_string();
            let title = non_empty_str(m.get("title"))
                .unwrap_or(&uid_ref)
                .to_string();
            desired.push((uid_ref, "pam_configuration".to_string(), title, m.clone()));
        }
    }
    for res in data
        .get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(m) = res.as_object() {
            let uid_ref = non_empty_str(m.get("uid_ref")).unwrap_or("").to_string();
            let rtype = non_empty_str(m.get("type"))
                .unwrap_or("pamMachine")
                .to_string();
            let title = m.get("title").and_then(Value::as_str).unwrap_or("").to_string();
            desired.push((uid_ref, rtype, title, m.clone()));
            for user in m
                .get("users")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(um) = user.as_object() {
                    let u_ref = non_empty_str(um.get("uid_ref")).unwrap_or("").to_string();
                    let utype = non_empty_str(um.get("type"))
                        .unwrap_or("pamUser")
                        .to_string();
                    let utitle = um.get("title").and_then(Value::as_str).unwrap_or("").to_string();
                    desired.push((u_ref, utype, utitle, um.clone()));
                }
            }
        }
    }
    for user in data
        .get("users")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(um) = user.as_object() {
            let u_ref = non_empty_str(um.get("uid_ref")).unwrap_or("").to_string();
            let utype = non_empty_str(um.get("type"))
                .unwrap_or("pamUser")
                .to_string();
            let utitle = um.get("title").and_then(Value::as_str).unwrap_or("").to_string();
            desired.push((u_ref, utype, utitle, um.clone()));
        }
    }

    // Index live records
    let mut by_uid_ref: HashMap<String, usize> = HashMap::new();
    let mut by_title: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (idx, lr) in live_records.iter().enumerate() {
        if let Some(m_uid) = lr
            .marker
            .as_ref()
            .and_then(|m| non_empty_str(m.get("uid_ref")))
        {
            by_uid_ref.insert(m_uid.to_string(), idx);
        }
        by_title
            .entry((lr.resource_type.clone(), lr.title.clone()))
            .or_default()
            .push(idx);
    }

    let desired_refs: HashSet<&str> = desired
        .iter()
        .map(|(u, _, _, _)| u.as_str())
        .filter(|u| !u.is_empty())
        .collect();
    let mut matches: Vec<Option<usize>> = Vec::with_capacity(desired.len());
    let mut conflicts: HashMap<usize, String> = HashMap::new();
    let mut protected: HashSet<String> = HashSet::new();
    let mut claims: HashMap<String, Vec<usize>> = HashMap::new();

    for (idx, (uid_ref, rtype, title, _)) in desired.iter().enumerate() {
        let mut matched_idx = if !uid_ref.is_empty() {
            by_uid_ref.get(uid_ref).copied()
        } else {
            None
        };
        if matched_idx.is_none() {
            let candidates: Vec<usize> = by_title
                .get(&(rtype.clone(), title.clone()))
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|&c_idx| {
                    let cand = &live_records[c_idx];
                    let cand_ref = cand
                        .marker
                        .as_ref()
                        .and_then(|m| non_empty_str(m.get("uid_ref")));
                    !matches!(cand_ref, Some(cr) if cr != uid_ref && desired_refs.contains(cr))
                })
                .collect();
            if candidates.len() > 1 {
                let mut uids: Vec<String> = candidates
                    .iter()
                    .map(|&i| live_records[i].keeper_uid.clone())
                    .collect();
                uids.sort();
                conflicts.insert(
                    idx,
                    format!("ambiguous title match for '{title}': {}", uids.join(", ")),
                );
                protected.extend(uids);
            } else if let Some(&first) = candidates.first() {
                matched_idx = Some(first);
            }
        }
        matches.push(matched_idx);
        if let Some(m_idx) = matched_idx {
            claims
                .entry(live_records[m_idx].keeper_uid.clone())
                .or_default()
                .push(idx);
        }
    }

    for (keeper_uid, indices) in claims {
        if indices.len() > 1 {
            let mut refs: Vec<String> = indices.iter().map(|&i| desired[i].0.clone()).collect();
            refs.sort();
            let reason = format!(
                "live record {keeper_uid} matches multiple desired uid_refs: {}",
                refs.join(", ")
            );
            for i in indices {
                conflicts.insert(i, reason.clone());
            }
            protected.insert(keeper_uid);
        }
    }

    let mut changes: Vec<Change> = Vec::new();
    for (idx, (uid_ref, rtype, title, payload)) in desired.iter().enumerate() {
        let opt_uid_ref = if uid_ref.is_empty() {
            None
        } else {
            Some(uid_ref.clone())
        };
        let live_opt = matches[idx].map(|i| &live_records[i]);
        if let Some(l) = live_opt {
            protected.insert(l.keeper_uid.clone());
        }

        if let Some(reason) = conflicts.get(&idx) {
            let mut ch = Change::new(ChangeKind::Conflict, opt_uid_ref, rtype, title);
            ch.keeper_uid = live_opt.map(|l| l.keeper_uid.clone());
            ch.reason = Some(reason.clone());
            changes.push(ch);
            continue;
        }

        let Some(live) = live_opt else {
            let mut ch = Change::new(ChangeKind::Create, opt_uid_ref, rtype, title);
            ch.after = payload.clone();
            changes.push(ch);
            continue;
        };

        let empty_marker = Map::new();
        let marker = live.marker.as_ref().unwrap_or(&empty_marker);
        if let Some(mgr) = non_empty_str(marker.get("manager")) {
            if !is_supported_marker_manager_name(mgr) {
                let mut ch = Change::new(ChangeKind::Conflict, opt_uid_ref, rtype, title);
                ch.keeper_uid = Some(live.keeper_uid.clone());
                ch.reason = Some(format!("record managed by '{mgr}', refusing to touch"));
                changes.push(ch);
                continue;
            }
        }
        if let Some(ver) = non_empty_str(marker.get("version")) {
            if ver != MARKER_VERSION {
                return Err(KmError::Ownership {
                    reason: format!("marker version {ver} not supported by core v{MARKER_VERSION}"),
                    uid_ref: opt_uid_ref,
                    next_action: Some(
                        "upgrade the declarative core or rewrite the marker".to_string(),
                    ),
                });
            }
        }
        if let Some(owner_manifest) = non_empty_str(marker.get("manifest")) {
            if owner_manifest != manifest_name {
                let mut ch = Change::new(ChangeKind::Conflict, opt_uid_ref, rtype, title);
                ch.keeper_uid = Some(live.keeper_uid.clone());
                ch.reason = Some(format!(
                    "record owned by manifest '{owner_manifest}', refusing to claim it for '{manifest_name}'"
                ));
                changes.push(ch);
                continue;
            }
        }
        if marker.is_empty() {
            let title_matched = by_title
                .get(&(rtype.clone(), title.clone()))
                .map(|v| v.iter().any(|&i| live_records[i].keeper_uid == live.keeper_uid))
                .unwrap_or(false);
            if title_matched {
                let mut ch = Change::new(ChangeKind::Conflict, opt_uid_ref, rtype, title);
                ch.keeper_uid = Some(live.keeper_uid.clone());
                ch.reason = Some(
                    "unmanaged record with matching title; pass --adopt or use an import workflow to claim it"
                        .to_string(),
                );
                changes.push(ch);
                continue;
            }
        }

        let diff_fields = compute_pam_diff_fields(rtype, live, payload, uid_ref);
        if diff_fields.is_empty() {
            let mut ch = Change::new(ChangeKind::Noop, opt_uid_ref, rtype, title);
            ch.keeper_uid = Some(live.keeper_uid.clone());
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Update, opt_uid_ref, rtype, title);
            ch.keeper_uid = Some(live.keeper_uid.clone());
            for f in diff_fields {
                ch.before.insert(
                    f.clone(),
                    live.payload.get(&f).cloned().unwrap_or(Value::Null),
                );
                ch.after
                    .insert(f.clone(), payload.get(&f).cloned().unwrap_or(Value::Null));
            }
            changes.push(ch);
        }
    }

    // Emit NOOP warning row for nested `pamUser` with non-empty `rotation_scripts`
    for res in data
        .get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(rm) = res.as_object() {
            for user in rm
                .get("users")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(um) = user.as_object() {
                    if um.get("type").and_then(Value::as_str) == Some("pamUser")
                        && um
                            .get("rotation_scripts")
                            .and_then(Value::as_array)
                            .map(|a| !a.is_empty())
                            .unwrap_or(false)
                    {
                        let u_ref = non_empty_str(um.get("uid_ref")).map(ToOwned::to_owned);
                        let utitle = um.get("title").and_then(Value::as_str).unwrap_or("");
                        let mut warn = Change::new(ChangeKind::Noop, u_ref, "pamUser", utitle);
                        warn.reason = Some(
                            "rotation_scripts readback warning: attachment will run on apply but cannot be verified (no pam rotation info --format=json in Commander 17.x)"
                                .to_string(),
                        );
                        warn.manifest_name = Some(manifest_name.clone());
                        changes.push(warn);
                    }
                }
            }
        }
    }

    let reference_only_uid_refs: HashSet<String> = data
        .get("pam_configurations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .filter(|m| m.get("mode").and_then(Value::as_str) == Some("reference_existing"))
        .filter_map(|m| non_empty_str(m.get("uid_ref")).map(ToOwned::to_owned))
        .collect();

    // Orphans
    for live in &live_records {
        if protected.contains(&live.keeper_uid) {
            continue;
        }
        let Some(marker) = live.marker.as_ref() else {
            continue;
        };
        if !marker_owned_by_manifest(marker, &manifest_name) {
            continue;
        }
        if let Some(ver) = non_empty_str(marker.get("version")) {
            if ver != MARKER_VERSION {
                return Err(KmError::Ownership {
                    reason: format!("marker version {ver} not supported by core v{MARKER_VERSION}"),
                    uid_ref: non_empty_str(marker.get("uid_ref")).map(ToOwned::to_owned),
                    next_action: Some(
                        "upgrade the declarative core or rewrite the marker".to_string(),
                    ),
                });
            }
        }
        let m_uid = non_empty_str(marker.get("uid_ref")).map(ToOwned::to_owned);
        if let Some(ref u) = m_uid {
            if reference_only_uid_refs.contains(u) {
                let mut ch =
                    Change::new(ChangeKind::Noop, m_uid, &live.resource_type, &live.title);
                ch.keeper_uid = Some(live.keeper_uid.clone());
                ch.reason =
                    Some("reference_existing anchor - not managed by keeper-manifest".to_string());
                changes.push(ch);
                continue;
            }
        }
        if allow_delete {
            let mut ch = Change::new(ChangeKind::Delete, m_uid, &live.resource_type, &live.title);
            ch.keeper_uid = Some(live.keeper_uid.clone());
            ch.before = live.payload.clone();
            changes.push(ch);
        } else {
            let mut ch =
                Change::new(ChangeKind::Conflict, m_uid, &live.resource_type, &live.title);
            ch.keeper_uid = Some(live.keeper_uid.clone());
            ch.reason =
                Some("managed record missing from manifest; pass --allow-delete to remove".to_string());
            changes.push(ch);
        }
    }

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 2. `keeper-pam-extended.v1`
// ============================================================================

#[derive(Clone)]
struct PamExtendedObject {
    key: String,
    key_field: &'static str,
    resource_type: &'static str,
    uid_ref: String,
    title: String,
    keeper_uid: Option<String>,
    owned: bool,
    payload: Map<String, Value>,
}

const PAM_EXTENDED_BLOCKS: &[(&str, &str, &str)] = &[
    ("resources", "pam_extended_resource", "name"),
    ("gateway_configs", "pam_extended_gateway_config", "gateway_uid_ref"),
    ("rotation_schedules", "pam_extended_rotation_schedule", "uid_ref"),
    ("discovery_rules", "pam_extended_discovery_rule", "uid_ref"),
    ("service_mappings", "pam_extended_service_mapping", "uid_ref"),
];

fn build_pam_extended_object(
    block: &str,
    raw: &Map<String, Value>,
    owned: bool,
) -> Option<PamExtendedObject> {
    let (_, resource_type, key_field) = PAM_EXTENDED_BLOCKS
        .iter()
        .find(|&&(b, _, _)| b == block)
        .copied()?;

    let keeper_uid = raw.get("keeper_uid").and_then(value_as_string_id);
    let mut payload = Map::new();
    for (k, v) in raw {
        if !v.is_null()
            && !matches!(
                k.as_str(),
                "keeper_uid" | "marker" | "_marker" | "_ownership"
            )
        {
            payload.insert(k.clone(), normalise_value(v));
        }
    }
    match block {
        "resources" => {
            payload
                .entry("tags".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
        }
        "gateway_configs" => {
            payload
                .entry("allowed_ports".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
        }
        "rotation_schedules" => {
            payload
                .entry("resource_uid_refs".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            payload
                .entry("notify_emails".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
        }
        "discovery_rules" => {
            payload
                .entry("rule_action".to_string())
                .or_insert_with(|| Value::String("add".to_string()));
            payload
                .entry("priority".to_string())
                .or_insert_with(|| json!(1));
        }
        _ => {}
    }

    let id = payload.get(key_field).and_then(value_as_string_id)?;
    let key = format!("{block}:{id}");
    let title = match block {
        "resources" => id.clone(),
        "gateway_configs" => payload
            .get("network_segment")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| id.clone()),
        _ => payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| id.clone()),
    };

    Some(PamExtendedObject {
        key,
        key_field,
        resource_type,
        uid_ref: id,
        title,
        keeper_uid,
        owned,
        payload,
    })
}

fn kind_sort_rank(kind: ChangeKind) -> usize {
    match kind {
        ChangeKind::Create => 0,
        ChangeKind::Update => 1,
        ChangeKind::Noop => 2,
        ChangeKind::Delete | ChangeKind::Skip => 3,
        ChangeKind::Conflict => 4,
    }
}

fn plan_pam_extended(doc: &Value, live_state: &Value, allow_delete: bool) -> Result<Plan, KmError> {
    let manifest_name = "keeper-pam-extended.v1";
    let expected_manifest = non_empty_str(doc.get("name")).unwrap_or(manifest_name);
    let mut order: Vec<String> = Vec::new();
    let mut desired_list: Vec<PamExtendedObject> = Vec::new();
    let mut desired_by_key: HashMap<String, PamExtendedObject> = HashMap::new();

    for &(block, _, _) in PAM_EXTENDED_BLOCKS {
        for item in doc
            .get(block)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(m) = item.as_object() {
                if let Some(obj) = build_pam_extended_object(block, m, false) {
                    order.push(obj.uid_ref.clone());
                    desired_by_key.insert(obj.key.clone(), obj.clone());
                    desired_list.push(obj);
                }
            }
        }
    }

    let mut grouped_live: HashMap<String, Vec<PamExtendedObject>> = HashMap::new();
    let mut live_key_order: Vec<String> = Vec::new();
    if let Some(live_map) = live_state.as_object().filter(|m| !m.is_empty()) {
        for &(block, _, _) in PAM_EXTENDED_BLOCKS {
            if let Some(arr) = live_map.get(block).and_then(Value::as_array) {
                for item in arr {
                    if let Some(m) = item.as_object() {
                        let owned = row_owned_by_manifest(m, expected_manifest)
                            || (expected_manifest != manifest_name
                                && row_owned_by_manifest(m, manifest_name));
                        if let Some(obj) = build_pam_extended_object(block, m, owned) {
                            if !grouped_live.contains_key(&obj.key) {
                                live_key_order.push(obj.key.clone());
                            }
                            grouped_live.entry(obj.key.clone()).or_default().push(obj);
                        }
                    }
                }
            }
        }
    }

    let mut live_single: HashMap<String, PamExtendedObject> = HashMap::new();
    let mut duplicate_live: Vec<Vec<PamExtendedObject>> = Vec::new();
    let mut dup_keys: HashSet<String> = HashSet::new();
    for k in &live_key_order {
        if let Some(rows) = grouped_live.remove(k) {
            if rows.len() > 1 {
                dup_keys.insert(k.clone());
                duplicate_live.push(rows);
            } else if let Some(first) = rows.into_iter().next() {
                live_single.insert(k.clone(), first);
            }
        }
    }

    let mut changes: Vec<Change> = Vec::new();
    for dobj in &desired_list {
        if dup_keys.contains(&dobj.key) {
            continue;
        }
        let Some(lobj) = live_single.get(&dobj.key) else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(dobj.uid_ref.clone()),
                dobj.resource_type,
                &dobj.title,
            );
            ch.after = dobj.payload.clone();
            ch.manifest_name = Some("keeper-pam-extended".to_string());
            changes.push(ch);
            continue;
        };

        let (before, after) = field_delta(&lobj.payload, &dobj.payload, dobj.key_field);
        if !before.is_empty() || !after.is_empty() {
            let mut ch = Change::new(
                ChangeKind::Update,
                Some(dobj.uid_ref.clone()),
                dobj.resource_type,
                &dobj.title,
            );
            ch.keeper_uid = lobj.keeper_uid.clone();
            ch.before = before;
            ch.after = after;
            ch.manifest_name = Some("keeper-pam-extended".to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(
                ChangeKind::Noop,
                Some(dobj.uid_ref.clone()),
                dobj.resource_type,
                &dobj.title,
            );
            ch.keeper_uid = lobj.keeper_uid.clone();
            ch.before = lobj.payload.clone();
            ch.after = dobj.payload.clone();
            ch.reason = Some("no drift".to_string());
            ch.manifest_name = Some("keeper-pam-extended".to_string());
            changes.push(ch);
        }
    }

    for k in &live_key_order {
        if desired_by_key.contains_key(k) || dup_keys.contains(k) {
            continue;
        }
        if let Some(lobj) = live_single.get(k) {
            let (kind, reason) = if !lobj.owned {
                (
                    ChangeKind::Skip,
                    Some(
                        "unmanaged PAM extended object (skipped; no matching manifest ownership marker)"
                            .to_string(),
                    ),
                )
            } else if allow_delete {
                (ChangeKind::Delete, None)
            } else {
                (
                    ChangeKind::Skip,
                    Some(
                        "managed PAM extended object absent from manifest; pass allow_delete=True to remove"
                            .to_string(),
                    ),
                )
            };
            let mut ch = Change::new(
                kind,
                Some(lobj.uid_ref.clone()),
                lobj.resource_type,
                &lobj.title,
            );
            ch.keeper_uid = lobj.keeper_uid.clone();
            ch.before = lobj.payload.clone();
            ch.reason = reason;
            ch.manifest_name = Some("keeper-pam-extended".to_string());
            changes.push(ch);
        }
    }

    for rows in duplicate_live {
        if let Some(first) = rows.first() {
            let mut ch = Change::new(
                ChangeKind::Conflict,
                Some(first.uid_ref.clone()),
                first.resource_type,
                &first.title,
            );
            ch.before.insert("key".to_string(), Value::String(first.key.clone()));
            ch.before.insert("count".to_string(), json!(rows.len()));
            ch.reason = Some(format!("duplicate live PAM extended object key: {}", first.key));
            ch.manifest_name = Some("keeper-pam-extended".to_string());
            changes.push(ch);
        }
    }

    changes.sort_by(|a, b| {
        let block_rank = |rt: &str| -> usize {
            PAM_EXTENDED_BLOCKS
                .iter()
                .position(|&(_, r, _)| r == rt)
                .unwrap_or(PAM_EXTENDED_BLOCKS.len())
        };
        let ka = a.uid_ref.as_deref().unwrap_or(&a.title);
        let kb = b.uid_ref.as_deref().unwrap_or(&b.title);
        (kind_sort_rank(a.kind), block_rank(&a.resource_type), ka).cmp(&(
            kind_sort_rank(b.kind),
            block_rank(&b.resource_type),
            kb,
        ))
    });

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 3. `pam-connection-profile.v1`
// ============================================================================

fn strip_vault_record_prefix(s: &str) -> &str {
    s.strip_prefix("keeper-vault:records:").unwrap_or(s)
}

fn connection_profile_row_uid(key: &str, row: &Map<String, Value>) -> String {
    for k in ["record_uid", "record_uid_ref", "keeper_uid", "uid_ref"] {
        if let Some(v) = row.get(k).and_then(value_as_string_id) {
            return strip_vault_record_prefix(&v).to_string();
        }
    }
    strip_vault_record_prefix(key).to_string()
}

fn plan_pam_connection_profile(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "pam-connection-profile").to_string();
    let mut live_by_uid: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut live_by_name: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();

    if let Some(live_obj) = live_state.as_object().filter(|m| !m.is_empty()) {
        if let Some(arr) = live_obj.get("profiles").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(m) = item.as_object() {
                    let uid = connection_profile_row_uid(&format!("profiles.{idx}"), m);
                    live_by_uid.insert(uid.clone(), m.clone());
                    if let Some(n) = non_empty_str(m.get("name")) {
                        live_by_name.insert(n.to_string(), m.clone());
                    }
                    raw_live_rows.push((uid, m.clone()));
                }
            }
        } else {
            for (k, v) in live_obj {
                if let Some(m) = v.as_object() {
                    let uid = connection_profile_row_uid(k, m);
                    live_by_uid.insert(uid.clone(), m.clone());
                    live_by_uid.insert(k.clone(), m.clone());
                    if let Some(n) = non_empty_str(m.get("name")) {
                        live_by_name.insert(n.to_string(), m.clone());
                    }
                    raw_live_rows.push((uid, m.clone()));
                }
            }
        }
    }

    let mut changes: Vec<Change> = Vec::new();
    let mut matched_rows: Vec<Map<String, Value>> = Vec::new();

    for (idx, item) in doc
        .get("profiles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(raw_profile) = item.as_object() else {
            continue;
        };
        // `exclude_none=True, exclude_unset=True` with alias mapping:
        // `pam_configuration_uid_ref` -> `pam_config_uid_ref`, `launch_credentials_uid_ref` -> `launch_credentials`
        let mut payload = Map::new();
        for (k, v) in raw_profile {
            if v.is_null() {
                continue;
            }
            let mapped_key = match k.as_str() {
                "pam_configuration_uid_ref" => "pam_config_uid_ref",
                "launch_credentials_uid_ref" => "launch_credentials",
                other => other,
            };
            payload.insert(mapped_key.to_string(), strip_nulls_value(v));
        }

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.profiles.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        let record_uid = payload
            .get("record_uid_ref")
            .and_then(value_as_string_id)
            .map(|s| strip_vault_record_prefix(&s).to_string());

        let live_row = record_uid
            .as_deref()
            .and_then(|r| live_by_uid.get(r))
            .or_else(|| live_by_uid.get(strip_vault_record_prefix(&uid_ref)))
            .or_else(|| live_by_uid.get(&uid_ref))
            .or_else(|| live_by_name.get(&title));

        let Some(lrow) = live_row else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(uid_ref),
                "pam_connection_profile",
                title,
            );
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        };

        matched_rows.push(lrow.clone());
        let keeper_uid = extract_keeper_uid_from_row(lrow).or(record_uid);

        // Compare desired fields against live readback
        let mut is_match = true;
        for (k, want) in &payload {
            if matches!(k.as_str(), "uid_ref" | "record_uid_ref") {
                continue;
            }
            match lrow.get(k) {
                Some(got) if got == want => {}
                None if matches!(k.as_str(), "name" | "description" | "pam_config_uid_ref")
                    && !lrow.contains_key(k)
                    && lrow.contains_key("protocol") =>
                {
                    // Partial Commander readback subset
                }
                _ => {
                    is_match = false;
                    break;
                }
            }
        }

        let kind = if is_match {
            ChangeKind::Noop
        } else {
            ChangeKind::Update
        };
        let mut ch = Change::new(kind, Some(uid_ref), "pam_connection_profile", title);
        ch.keeper_uid = keeper_uid;
        ch.before = lrow.clone();
        ch.after = payload;
        if kind == ChangeKind::Noop {
            ch.reason = Some("no drift".to_string());
        }
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    append_orphan_deletes_from_rows(
        &mut changes,
        &raw_live_rows,
        &matched_rows,
        "pam_connection_profile",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 4. `keeper-tunnel.v1`
// ============================================================================

fn plan_keeper_tunnel(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "keeper-tunnel").to_string();
    let mut live_by_uid: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut live_by_name: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();

    if let Some(live_obj) = live_state.as_object().filter(|m| !m.is_empty()) {
        let has_blocks = ["tunnels", "gateway_bindings", "host_mappings"]
            .iter()
            .any(|k| live_obj.contains_key(*k));
        if has_blocks {
            for block in ["tunnels", "gateway_bindings", "host_mappings"] {
                if let Some(arr) = live_obj.get(block).and_then(Value::as_array) {
                    for (idx, item) in arr.iter().enumerate() {
                        if let Some(m) = item.as_object() {
                            let uid = m
                                .get("uid_ref")
                                .or_else(|| m.get("keeper_uid"))
                                .or_else(|| m.get("record_uid"))
                                .and_then(value_as_string_id)
                                .unwrap_or_else(|| format!("{block}.{idx}"));
                            live_by_uid.insert(uid.clone(), m.clone());
                            if let Some(n) = non_empty_str(m.get("name")) {
                                live_by_name.insert(n.to_string(), m.clone());
                            }
                            raw_live_rows.push((uid, m.clone()));
                        }
                    }
                }
            }
        } else {
            for (k, v) in live_obj {
                if let Some(m) = v.as_object() {
                    let uid = m
                        .get("keeper_uid")
                        .or_else(|| m.get("record_uid"))
                        .or_else(|| m.get("uid_ref"))
                        .and_then(value_as_string_id)
                        .unwrap_or_else(|| k.clone());
                    live_by_uid.insert(uid.clone(), m.clone());
                    live_by_uid.insert(k.clone(), m.clone());
                    if let Some(n) = non_empty_str(m.get("name")) {
                        live_by_name.insert(n.to_string(), m.clone());
                    }
                    raw_live_rows.push((uid, m.clone()));
                }
            }
        }
    }

    let mut changes: Vec<Change> = Vec::new();
    let mut matched_rows: Vec<Map<String, Value>> = Vec::new();

    let mut push_tunnel_item = |uid_ref: String,
                                title: String,
                                rtype: &str,
                                payload: Map<String, Value>,
                                compare_keys: &[&str]| {
        let lrow = live_by_uid
            .get(&uid_ref)
            .or_else(|| live_by_name.get(&title));
        let Some(live_row) = lrow else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), rtype, title);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            return;
        };
        matched_rows.push(live_row.clone());
        let keeper_uid = extract_keeper_uid_from_row(live_row);
        let is_match = compare_keys
            .iter()
            .filter(|&&k| payload.contains_key(k))
            .all(|&k| live_row.get(k) == payload.get(k));
        let kind = if is_match {
            ChangeKind::Noop
        } else {
            ChangeKind::Update
        };
        let mut ch = Change::new(kind, Some(uid_ref), rtype, title);
        ch.keeper_uid = keeper_uid;
        ch.before = live_row.clone();
        ch.after = payload;
        if kind == ChangeKind::Noop {
            ch.reason = Some("no drift".to_string());
        }
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    };

    for (idx, item) in doc
        .get("tunnels")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        if let Some(raw) = item.as_object() {
            let mut payload = strip_nulls_map(raw);
            payload
                .entry("protocol".to_string())
                .or_insert_with(|| Value::String("tcp".to_string()));
            payload
                .entry("enabled".to_string())
                .or_insert(Value::Bool(true));
            let uid_ref = payload
                .get("uid_ref")
                .and_then(value_as_string_id)
                .unwrap_or_else(|| format!("{manifest_name}.tunnels.{idx}"));
            let title = payload
                .get("name")
                .and_then(value_as_string_id)
                .unwrap_or_else(|| uid_ref.clone());
            push_tunnel_item(
                uid_ref,
                title,
                "tunnel_config",
                payload,
                &["name", "protocol", "enabled"],
            );
        }
    }

    for (idx, item) in doc
        .get("gateway_bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        if let Some(raw) = item.as_object() {
            let payload = strip_nulls_map(raw);
            let uid_ref = payload
                .get("uid_ref")
                .and_then(value_as_string_id)
                .unwrap_or_else(|| format!("{manifest_name}.gateway_bindings.{idx}"));
            let title = payload
                .get("name")
                .and_then(value_as_string_id)
                .unwrap_or_else(|| uid_ref.clone());
            push_tunnel_item(
                uid_ref,
                title,
                "tunnel_gateway_binding",
                payload,
                &["tunnel_uid_ref", "gateway_uid_ref"],
            );
        }
    }

    for (idx, item) in doc
        .get("host_mappings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        if let Some(raw) = item.as_object() {
            let payload = strip_nulls_map(raw);
            let uid_ref = payload
                .get("uid_ref")
                .and_then(value_as_string_id)
                .unwrap_or_else(|| format!("{manifest_name}.host_mappings.{idx}"));
            let title = payload
                .get("name")
                .and_then(value_as_string_id)
                .unwrap_or_else(|| uid_ref.clone());
            push_tunnel_item(
                uid_ref,
                title,
                "tunnel_host_mapping",
                payload,
                &["tunnel_uid_ref", "host", "port"],
            );
        }
    }

    append_orphan_deletes_from_rows(
        &mut changes,
        &raw_live_rows,
        &matched_rows,
        "tunnel_config",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 5. `db-access-policy.v1`
// ============================================================================

fn plan_db_access_policy(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "db-access-policy").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["rules"],
        "db-access-policy.v1 live readback requires {'rules': [...]} snapshot or None",
    )?;
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("account_mode".to_string())
            .or_insert_with(|| Value::String("jit_checkout".to_string()));
        payload
            .entry("allowed_users".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("sql_assist".to_string())
            .or_insert_with(|| Value::String("disabled".to_string()));

        let mut audit = payload
            .remove("audit")
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        audit
            .entry("record_queries".to_string())
            .or_insert(Value::Bool(true));
        audit
            .entry("retain_days".to_string())
            .or_insert_with(|| json!(365));
        audit
            .entry("alert_on_ddl".to_string())
            .or_insert(Value::Bool(true));
        audit
            .entry("alert_on_bulk_export".to_string())
            .or_insert(Value::Bool(true));
        payload.insert("audit".to_string(), Value::Object(audit));

        payload
            .entry("db_proxy_enabled".to_string())
            .or_insert(Value::Bool(false));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.rules.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "db_access_rule",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[],
        );
        if let Some(mrow) = m {
            matched_rows.push(mrow);
        }
        changes.push(ch);
    }

    append_orphan_deletes_from_rows(
        &mut changes,
        &raw_rows,
        &matched_rows,
        "db_access_rule",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 6. `gateway-ha.v1`
// ============================================================================

fn gateway_ha_exclude_defaults_payload(raw_cluster: &Map<String, Value>) -> Map<String, Value> {
    let mut payload = strip_nulls_map(raw_cluster);

    if payload.get("strategy").and_then(Value::as_str) == Some("active_passive") {
        payload.remove("strategy");
    }
    if payload.get("failover_delay_seconds").and_then(Value::as_i64) == Some(0) {
        payload.remove("failover_delay_seconds");
    }
    if payload.get("session_persistence").and_then(Value::as_bool) == Some(false) {
        payload.remove("session_persistence");
    }

    if let Some(hc_val) = payload.remove("health_check") {
        if let Some(mut hc) = hc_val.as_object().cloned() {
            if hc.get("interval_seconds").and_then(Value::as_i64) == Some(30) {
                hc.remove("interval_seconds");
            }
            if hc.get("timeout_seconds").and_then(Value::as_i64) == Some(10) {
                hc.remove("timeout_seconds");
            }
            if hc.get("failure_threshold").and_then(Value::as_i64) == Some(3) {
                hc.remove("failure_threshold");
            }
            if hc.get("recovery_threshold").and_then(Value::as_i64) == Some(2) {
                hc.remove("recovery_threshold");
            }
            if !hc.is_empty() {
                payload.insert("health_check".to_string(), Value::Object(hc));
            }
        }
    }

    if let Some(members_val) = payload.remove("members") {
        if let Some(arr) = members_val.as_array() {
            if !arr.is_empty() {
                let norm_members: Vec<Value> = arr
                    .iter()
                    .filter_map(|item| {
                        let mut m = item.as_object().cloned()?;
                        m = strip_nulls_map(&m);
                        if m.get("priority").and_then(Value::as_i64) == Some(100) {
                            m.remove("priority");
                        }
                        if m.get("weight").and_then(Value::as_i64) == Some(1) {
                            m.remove("weight");
                        }
                        if m.get("labels")
                            .and_then(Value::as_object)
                            .map(Map::is_empty)
                            .unwrap_or(false)
                        {
                            m.remove("labels");
                        }
                        Some(Value::Object(m))
                    })
                    .collect();
                payload.insert("members".to_string(), Value::Array(norm_members));
            }
        }
    }

    payload
}

fn gateway_ha_unsupported_field(payload: &Map<String, Value>) -> Option<String> {
    const ALLOWED: &[&str] = &[
        "uid_ref",
        "gateway",
        "gateway_uid",
        "gateway_uid_ref",
        "max_instances",
        "name",
    ];
    for (field, value) in payload {
        if ALLOWED.contains(&field.as_str()) {
            continue;
        }
        let is_empty = match value {
            Value::Null => true,
            Value::String(s) => s.is_empty(),
            Value::Array(a) => a.is_empty(),
            Value::Object(m) => m.is_empty(),
            _ => false,
        };
        if is_empty {
            continue;
        }
        return Some(field.clone());
    }
    None
}

fn plan_gateway_ha(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "gateway-ha").to_string();
    let live_obj_opt = live_state.as_object().filter(|m| !m.is_empty());
    if let Some(lm) = live_obj_opt {
        if lm.contains_key("clusters") {
            return Err(KmError::capability(
                "gateway-ha.v1 live readback requires Commander gateway HA max_instances and topology export APIs - pass live=None",
                None,
            ));
        }
    }

    let check_live_caps = is_live_provider || live_obj_opt.is_some();
    let mut changes: Vec<Change> = Vec::new();
    let mut matched_gw_keys: HashSet<String> = HashSet::new();

    for (idx, item) in doc
        .get("clusters")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(raw_cluster) = item.as_object() else {
            continue;
        };
        let payload = gateway_ha_exclude_defaults_payload(raw_cluster);
        let uid_ref = raw_cluster
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.clusters.{idx}"));
        let title = raw_cluster
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        if check_live_caps {
            if let Some(unsupported) = gateway_ha_unsupported_field(&payload) {
                return Err(KmError::Capability {
                    reason: format!("gateway-ha.v1 field '{unsupported}' has no Commander verb"),
                    uid_ref: Some(uid_ref),
                    resource_type: Some("gateway_ha_cluster".to_string()),
                    next_action: Some(
                        "monitor Keeper Gateway HA API - no release date confirmed".to_string(),
                    ),
                });
            }
            if raw_cluster.get("max_instances").and_then(Value::as_i64).is_none() {
                return Err(KmError::Capability {
                    reason: "gateway-ha.v1 Commander apply supports only max_instances".to_string(),
                    uid_ref: Some(uid_ref),
                    resource_type: Some("gateway_ha_cluster".to_string()),
                    next_action: Some(
                        "monitor Keeper Gateway HA API - no release date confirmed".to_string(),
                    ),
                });
            }
        }

        let gw_ref = raw_cluster
            .get("gateway_uid_ref")
            .or_else(|| raw_cluster.get("gateway_uid"))
            .or_else(|| raw_cluster.get("gateway"))
            .and_then(value_as_string_id);

        let mut matched_entry: Option<(String, &Map<String, Value>)> = None;
        if let Some(live_map) = live_obj_opt {
            let mut candidates: Vec<String> = Vec::new();
            if let Some(ref g) = gw_ref {
                candidates.push(g.clone());
            }
            if let Some(n) = raw_cluster.get("name").and_then(value_as_string_id) {
                candidates.push(n);
            }
            candidates.push(uid_ref.clone());

            for cand in &candidates {
                if let Some(entry) = live_map.get(cand).and_then(Value::as_object) {
                    matched_entry = Some((cand.clone(), entry));
                    break;
                }
            }
            if matched_entry.is_none() {
                for (lk, lv) in live_map {
                    let Some(entry) = lv.as_object() else {
                        continue;
                    };
                    let entry_keys: HashSet<String> = ["uid", "gateway_uid", "gateway", "name", "uid_ref"]
                        .iter()
                        .filter_map(|&k| entry.get(k).and_then(value_as_string_id))
                        .collect();
                    if candidates.iter().any(|c| entry_keys.contains(c)) {
                        matched_entry = Some((lk.clone(), entry));
                        break;
                    }
                }
            }
        }

        if let Some((mkey, matched)) = matched_entry {
            matched_gw_keys.insert(mkey);
            let live_max = matched
                .get("max_instances")
                .and_then(Value::as_i64)
                .filter(|&n| n >= 1)
                .ok_or_else(|| KmError::Capability {
                    reason: format!(
                        "gateway-ha.v1 live discovery did not report max_instances capacity for gateway '{title}'"
                    ),
                    uid_ref: Some(uid_ref.clone()),
                    resource_type: Some("gateway_ha_cluster".to_string()),
                    next_action: Some(
                        "ensure Keeper Commander protobuf gateway readback (`gateway_helper.get_all_gateways`) is available"
                            .to_string(),
                    ),
                })?;
            let desired_max = raw_cluster
                .get("max_instances")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            let keeper_uid = matched
                .get("uid")
                .or_else(|| matched.get("gateway_uid"))
                .and_then(value_as_string_id);
            let mut before_state = payload.clone();
            before_state.insert("max_instances".to_string(), json!(live_max));
            let kind = if live_max == desired_max {
                ChangeKind::Noop
            } else {
                ChangeKind::Update
            };
            let mut ch = Change::new(kind, Some(uid_ref), "gateway_ha_cluster", title);
            ch.keeper_uid = keeper_uid;
            ch.before = before_state;
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        }

        let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "gateway_ha_cluster", title);
        ch.after = payload;
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    if let Some(live_map) = live_obj_opt {
        for (lk, lv) in live_map {
            if matched_gw_keys.contains(lk) {
                continue;
            }
            if let Some(entry) = lv.as_object() {
                let uid_ref = entry
                    .get("uid_ref")
                    .and_then(value_as_string_id)
                    .unwrap_or_else(|| lk.clone());
                let title = entry
                    .get("name")
                    .and_then(value_as_string_id)
                    .unwrap_or_else(|| uid_ref.clone());
                let owned = row_owned_by_manifest(entry, &manifest_name);
                let (kind, reason) = if !owned {
                    (
                        ChangeKind::Skip,
                        Some(
                            "unmanaged gateway_ha_cluster (skipped; no matching manifest ownership marker)"
                                .to_string(),
                        ),
                    )
                } else if allow_delete {
                    (ChangeKind::Delete, None)
                } else {
                    (
                        ChangeKind::Skip,
                        Some(
                            "managed gateway_ha_cluster absent from manifest; pass --allow-delete to remove"
                                .to_string(),
                        ),
                    )
                };
                let mut ch = Change::new(kind, Some(uid_ref), "gateway_ha_cluster", title);
                ch.keeper_uid = entry
                    .get("uid")
                    .or_else(|| entry.get("gateway_uid"))
                    .and_then(value_as_string_id);
                ch.before = entry.clone();
                ch.reason = reason;
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            }
        }
    }

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 7. `rotation-policy.v1`
// ============================================================================

fn normalize_rotation_schedule_alias(val: &str) -> &str {
    match val {
        "on-demand" | "on_demand" | "manual" | "on_use" => "ON_DEMAND",
        "cron" => "CRON",
        "daily" | "interval" => "DAILY",
        other => other,
    }
}

fn build_rotation_policy_desired(policy: &Map<String, Value>, record_uid_ref: &str) -> Map<String, Value> {
    let mut desired = Map::new();
    let policy_name = policy
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    desired.insert("policy_name".to_string(), Value::String(policy_name));
    desired.insert(
        "record_uid_ref".to_string(),
        Value::String(record_uid_ref.to_string()),
    );

    let empty_sched = Map::new();
    let sched = policy
        .get("schedule")
        .and_then(Value::as_object)
        .unwrap_or(&empty_sched);
    let st_raw = sched
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("interval")
        .trim()
        .to_lowercase();

    desired.insert("enabled".to_string(), Value::Bool(st_raw != "manual"));
    if st_raw == "cron" {
        desired.insert(
            "schedule_type".to_string(),
            Value::String("CRON".to_string()),
        );
        if let Some(cron_expr) = non_empty_str(sched.get("cron")) {
            desired.insert(
                "schedule_cron".to_string(),
                Value::String(cron_expr.to_string()),
            );
        }
    } else if st_raw == "on_use" || st_raw == "manual" {
        desired.insert(
            "schedule_type".to_string(),
            Value::String("ON_DEMAND".to_string()),
        );
    } else {
        desired.insert(
            "schedule_type".to_string(),
            Value::String("DAILY".to_string()),
        );
        let interval_days = sched
            .get("interval_days")
            .and_then(Value::as_i64)
            .unwrap_or(90)
            .max(1);
        let mut sj = Map::new();
        sj.insert("type".to_string(), Value::String("DAILY".to_string()));
        sj.insert("intervalCount".to_string(), json!(interval_days));
        if let Some(ws) = non_empty_str(sched.get("window_start")) {
            sj.insert("utcTime".to_string(), Value::String(ws.to_string()));
        }
        desired.insert("schedule_json".to_string(), Value::Object(sj));
    }

    let empty_pp = Map::new();
    let raw_pp = policy
        .get("password_policy")
        .and_then(Value::as_object)
        .unwrap_or(&empty_pp);
    let mut pp = Map::new();
    pp.insert(
        "min_length".to_string(),
        json!(raw_pp.get("min_length").and_then(Value::as_i64).unwrap_or(20)),
    );
    pp.insert(
        "max_length".to_string(),
        json!(raw_pp.get("max_length").and_then(Value::as_i64).unwrap_or(64)),
    );
    pp.insert(
        "require_uppercase".to_string(),
        Value::Bool(
            raw_pp
                .get("require_uppercase")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
    );
    pp.insert(
        "require_lowercase".to_string(),
        Value::Bool(
            raw_pp
                .get("require_lowercase")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
    );
    pp.insert(
        "require_digits".to_string(),
        Value::Bool(
            raw_pp
                .get("require_digits")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
    );
    pp.insert(
        "require_special".to_string(),
        Value::Bool(
            raw_pp
                .get("require_special")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
    );
    pp.insert(
        "excluded_special".to_string(),
        Value::String(
            raw_pp
                .get("excluded_special")
                .and_then(Value::as_str)
                .unwrap_or("'\"\\`")
                .to_string(),
        ),
    );
    if let Some(regex_val) = non_empty_str(raw_pp.get("complexity_regex")) {
        pp.insert(
            "complexity_regex".to_string(),
            Value::String(regex_val.to_string()),
        );
    }
    desired.insert("password_policy".to_string(), Value::Object(pp));

    desired
}

fn plan_rotation_policy(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = manifest_name_or_stem(doc, file_stem, "rotation-policy");

    let mut order: Vec<String> = Vec::new();
    let mut seen_order: HashSet<String> = HashSet::new();
    for pol in doc
        .get("policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(pm) = pol.as_object() {
            for target in pm
                .get("applies_to")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(r) = target.as_str() {
                    if seen_order.insert(r.to_string()) {
                        order.push(r.to_string());
                    }
                }
            }
        }
    }

    // Index live state: supports `{record_uid_ref: {...}}`, `{"policies": [...]}`, or `[LiveRecord, ...]`
    let mut live_map: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut live_records_by_uid_ref: HashMap<String, LiveRecord> = HashMap::new();
    if let Ok(lrs) = serde_json::from_value::<Vec<LiveRecord>>(live_state.clone()) {
        for lr in lrs {
            if let Some(u) = lr
                .marker
                .as_ref()
                .and_then(|m| non_empty_str(m.get("uid_ref")))
            {
                live_records_by_uid_ref.insert(u.to_string(), lr);
            }
        }
    } else if let Some(obj) = live_state.as_object().filter(|m| !m.is_empty()) {
        if let Some(arr) = obj.get("policies").and_then(Value::as_array) {
            for item in arr {
                if let Some(m) = item.as_object() {
                    if let Some(r) = m
                        .get("record_uid_ref")
                        .or_else(|| m.get("uid_ref"))
                        .and_then(value_as_string_id)
                    {
                        live_map.insert(r, m.clone());
                    }
                }
            }
        } else {
            for (k, v) in obj {
                if let Some(m) = v.as_object() {
                    live_map.insert(k.clone(), m.clone());
                    if let Some(r) = m.get("record_uid_ref").and_then(value_as_string_id) {
                        live_map.insert(r, m.clone());
                    }
                }
            }
        }
    }

    let mut changes: Vec<Change> = Vec::new();
    let mut claimed: HashMap<String, String> = HashMap::new();
    let mut matched_refs: HashSet<String> = HashSet::new();

    for pol in doc
        .get("policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(pm) = pol.as_object() else {
            continue;
        };
        let pol_name = pm.get("name").and_then(Value::as_str).unwrap_or("");
        for target in pm
            .get("applies_to")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(record_uid_ref) = target.as_str() else {
                continue;
            };
            if let Some(prev_pol) = claimed.get(record_uid_ref) {
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(record_uid_ref.to_string()),
                    "rotation_policy",
                    pol_name,
                );
                ch.reason = Some(format!(
                    "rotation target '{record_uid_ref}' is claimed by both '{prev_pol}' and '{pol_name}'"
                ));
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
                continue;
            }
            claimed.insert(record_uid_ref.to_string(), pol_name.to_string());
            matched_refs.insert(record_uid_ref.to_string());

            let desired = build_rotation_policy_desired(pm, record_uid_ref);
            let live_rec = live_records_by_uid_ref.get(record_uid_ref);

            if let Some(live_entry) = live_map.get(record_uid_ref) {
                let keeper_uid = extract_keeper_uid_from_row(live_entry)
                    .or_else(|| live_rec.map(|r| r.keeper_uid.clone()));
                let live_en = live_entry.get("enabled");
                let want_en = desired.get("enabled");
                let live_st = live_entry
                    .get("schedule_type")
                    .and_then(Value::as_str)
                    .map(normalize_rotation_schedule_alias);
                let want_st = desired
                    .get("schedule_type")
                    .and_then(Value::as_str)
                    .map(normalize_rotation_schedule_alias);
                let live_ref = live_entry
                    .get("record_uid_ref")
                    .and_then(Value::as_str)
                    .unwrap_or(record_uid_ref);

                let extra_match = ["schedule_cron", "schedule_json", "password_policy"]
                    .iter()
                    .all(|k| match (live_entry.get(*k), desired.get(*k)) {
                        (Some(lv), Some(dv)) => lv == dv,
                        _ => true,
                    });

                let converged =
                    live_en == want_en && live_st == want_st && live_ref == record_uid_ref && extra_match;

                let kind = if converged {
                    ChangeKind::Noop
                } else {
                    ChangeKind::Update
                };
                let mut ch = Change::new(
                    kind,
                    Some(record_uid_ref.to_string()),
                    "rotation_policy",
                    pol_name,
                );
                ch.keeper_uid = keeper_uid;
                ch.before = live_entry.clone();
                ch.after = desired;
                if kind == ChangeKind::Noop {
                    ch.reason = Some("no drift".to_string());
                }
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            } else {
                // Matches Python `_build_rotation_policy_changes`: emits UPDATE against target record
                let mut ch = Change::new(
                    ChangeKind::Update,
                    Some(record_uid_ref.to_string()),
                    "rotation_policy",
                    pol_name,
                );
                ch.keeper_uid = live_rec.map(|r| r.keeper_uid.clone());
                ch.before = live_rec.map(|r| r.payload.clone()).unwrap_or_default();
                ch.after = desired;
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            }
        }
    }

    let mut live_keys_sorted: Vec<&String> = live_map.keys().collect();
    live_keys_sorted.sort();
    let mut emitted = HashSet::new();
    for k in live_keys_sorted {
        let row = &live_map[k];
        let ref_id = row
            .get("record_uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| k.clone());
        if matched_refs.contains(&ref_id) || !emitted.insert(ref_id.clone()) {
            continue;
        }
        let title = row
            .get("policy_name")
            .or_else(|| row.get("name"))
            .and_then(value_as_string_id)
            .unwrap_or_else(|| ref_id.clone());
        let owned = row_owned_by_manifest(row, &manifest_name);
        let (kind, reason) = if !owned {
            (
                ChangeKind::Skip,
                Some(
                    "unmanaged rotation_policy (skipped; no matching manifest ownership marker)"
                        .to_string(),
                ),
            )
        } else if allow_delete {
            (ChangeKind::Delete, None)
        } else {
            (
                ChangeKind::Skip,
                Some(
                    "managed rotation_policy absent from manifest; pass --allow-delete to remove"
                        .to_string(),
                ),
            )
        };
        let mut ch = Change::new(kind, Some(ref_id), "rotation_policy", title);
        ch.keeper_uid = extract_keeper_uid_from_row(row);
        ch.before = row.clone();
        ch.reason = reason;
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 8. `keeper-secrets-sync.v1`
// ============================================================================

fn secrets_sync_network(cfg: &Map<String, Value>) -> String {
    cfg.get("network_uid")
        .or_else(|| cfg.get("network_uid_ref"))
        .or_else(|| cfg.get("network"))
        .and_then(value_as_string_id)
        .unwrap_or_default()
}

fn plan_secrets_sync(doc: &Value, live_state: &Value, allow_delete: bool) -> Result<Plan, KmError> {
    let manifest_name = "keeper-secrets-sync";
    let configs = doc
        .get("sync_configs")
        .or_else(|| doc.get("configs"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut order: Vec<String> = Vec::new();
    for item in &configs {
        if let Some(u) = item.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
            order.push(u.to_string());
        }
    }

    let mut live_by_net: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();
    if let Some(live_obj) = live_state.as_object().filter(|m| !m.is_empty()) {
        if let Some(arr) = live_obj
            .get("sync_configs")
            .or_else(|| live_obj.get("configs"))
            .and_then(Value::as_array)
        {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(m) = item.as_object() {
                    let net = secrets_sync_network(m);
                    let key = if net.is_empty() {
                        format!("sync_configs.{idx}")
                    } else {
                        net
                    };
                    live_by_net.insert(key.clone(), m.clone());
                    if let Some(u) = non_empty_str(m.get("uid_ref")) {
                        live_by_net.insert(u.to_string(), m.clone());
                    }
                    raw_live_rows.push((key, m.clone()));
                }
            }
        } else {
            for (k, v) in live_obj {
                if let Some(m) = v.as_object() {
                    let net = secrets_sync_network(m);
                    let key = if net.is_empty() { k.clone() } else { net };
                    live_by_net.insert(key.clone(), m.clone());
                    live_by_net.insert(k.clone(), m.clone());
                    raw_live_rows.push((key, m.clone()));
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for item in &configs {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("enabled".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("dry_run".to_string())
            .or_insert(Value::Bool(false));
        payload
            .entry("folders".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("run_after_apply".to_string())
            .or_insert(Value::Bool(false));

        let network = secrets_sync_network(&payload);
        let uid_ref = non_empty_str(payload.get("uid_ref")).map(ToOwned::to_owned);

        let live_row = live_by_net
            .get(&network)
            .or_else(|| uid_ref.as_deref().and_then(|u| live_by_net.get(u)));

        let Some(lrow) = live_row else {
            let mut ch = Change::new(ChangeKind::Create, uid_ref, "secrets_sync_config", &network);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        };

        matched_rows.push(lrow.clone());
        let compare_keys = [
            "enabled",
            "dry_run",
            "sync_identity_uid",
            "vault_name",
            "object_storage_bucket",
        ];
        let is_match = compare_keys
            .iter()
            .filter(|&&k| payload.contains_key(k))
            .all(|&k| {
                if k == "dry_run"
                    && payload.get("dry_run") == Some(&Value::Bool(false))
                    && !lrow.contains_key("dry_run")
                {
                    return true;
                }
                lrow.get(k) == payload.get(k)
            });

        let kind = if is_match {
            ChangeKind::Noop
        } else {
            ChangeKind::Update
        };
        let mut ch = Change::new(kind, uid_ref, "secrets_sync_config", &network);
        ch.keeper_uid = if network.is_empty() {
            extract_keeper_uid_from_row(lrow)
        } else {
            Some(network)
        };
        ch.before = lrow.clone();
        ch.after = payload;
        if kind == ChangeKind::Noop {
            ch.reason = Some("no drift".to_string());
        }
        ch.manifest_name = Some(manifest_name.to_string());
        changes.push(ch);
    }

    let expected_manifest = non_empty_str(doc.get("name")).unwrap_or(manifest_name);
    append_orphan_deletes_from_rows_with_owner(
        &mut changes,
        &raw_live_rows,
        &matched_rows,
        "secrets_sync_config",
        manifest_name,
        expected_manifest,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 9. `cspm-remediation.v1`
// ============================================================================

fn plan_cspm_remediation(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "cspm-remediation").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["cnapp", "cnapp_queue", "webhook", "policies"],
        "cspm-remediation.v1 live readback requires {'cnapp' | 'cnapp_queue' | 'webhook': ...} snapshot or None",
    )?;
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    let has_cnapp = doc.get("cnapp").and_then(Value::as_object).is_some();
    if let Some(raw_cnapp) = doc.get("cnapp").and_then(Value::as_object) {
        let mut cnapp_payload = strip_nulls_map(raw_cnapp);
        cnapp_payload
            .entry("provider".to_string())
            .or_insert_with(|| Value::String("wiz".to_string()));
        if !raw_cnapp.contains_key("client_secret_env") {
            cnapp_payload.insert(
                "client_secret_env".to_string(),
                Value::String("KEEPER_CNAPP_CLIENT_SECRET".to_string()),
            );
        }
        let raw_queue = cnapp_payload
            .remove("queue_items")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let mut norm_queue = Vec::with_capacity(raw_queue.len());
        for q in &raw_queue {
            if let Some(qm) = q.as_object() {
                let mut nq = strip_nulls_map(qm);
                nq.entry("action".to_string())
                    .or_insert_with(|| Value::String("rotate_credentials".to_string()));
                norm_queue.push(Value::Object(nq));
            }
        }
        cnapp_payload.insert("queue_items".to_string(), Value::Array(norm_queue.clone()));

        let cnapp_uid_ref = cnapp_payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.cnapp"));
        let provider = cnapp_payload
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or("wiz")
            .to_string();
        let network_uid = cnapp_payload
            .get("network_uid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let cnapp_title = format!("cnapp:{provider}:{network_uid}");

        let (ch, m) = classify_live_item_change(
            &cnapp_uid_ref,
            "cspm_cnapp_config",
            &cnapp_title,
            &cnapp_payload,
            &manifest_name,
            &live_index,
            &[&network_uid, "cnapp"],
        );
        if let Some(mrow) = m {
            matched_rows.push(mrow);
        }
        changes.push(ch);

        let enc_rec = cnapp_payload
            .get("cnapp_config_record_uid")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        for q_val in norm_queue {
            if let Some(mut q_payload) = q_val.as_object().cloned() {
                let queue_id = q_payload
                    .get("queue_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let action = q_payload
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("rotate_credentials")
                    .to_string();
                q_payload.insert("network_uid".to_string(), Value::String(network_uid.clone()));
                q_payload.insert("provider".to_string(), Value::String(provider.clone()));
                if let Some(ref rec) = enc_rec {
                    q_payload.insert(
                        "cnapp_config_record_uid".to_string(),
                        Value::String(rec.clone()),
                    );
                }
                let q_uid_ref = format!("{cnapp_uid_ref}.queue.{queue_id}");
                let q_title = format!("cnapp-queue:{queue_id}:{action}");
                let (qch, qm) = classify_live_item_change(
                    &q_uid_ref,
                    "cspm_cnapp_queue_item",
                    &q_title,
                    &q_payload,
                    &manifest_name,
                    &live_index,
                    &[&queue_id],
                );
                if let Some(mrow) = qm {
                    matched_rows.push(mrow);
                }
                changes.push(qch);
            }
        }
    }

    let empty_wh = Map::new();
    let raw_wh = doc
        .get("webhook")
        .and_then(Value::as_object)
        .unwrap_or(&empty_wh);
    let raw_rules = raw_wh
        .get("finding_rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if !has_cnapp || !raw_rules.is_empty() {
        let mut wh_payload = strip_nulls_map(raw_wh);
        wh_payload
            .entry("source".to_string())
            .or_insert_with(|| Value::String("generic".to_string()));
        wh_payload
            .entry("listen_port".to_string())
            .or_insert_with(|| json!(8087));
        wh_payload
            .entry("secret_env_var".to_string())
            .or_insert_with(|| Value::String("CSPM_WEBHOOK_SECRET".to_string()));

        let norm_rules: Vec<Value> = raw_rules
            .into_iter()
            .filter_map(|r| {
                let m = r.as_object()?;
                let mut nr = strip_nulls_map(m);
                nr.entry("min_severity".to_string())
                    .or_insert_with(|| Value::String("high".to_string()));
                nr.entry("action".to_string())
                    .or_insert_with(|| Value::String("alert_only".to_string()));
                nr.entry("auto_approve".to_string())
                    .or_insert(Value::Bool(false));
                nr.entry("create_pr".to_string())
                    .or_insert(Value::Bool(true));
                Some(Value::Object(nr))
            })
            .collect();
        wh_payload.insert("finding_rules".to_string(), Value::Array(norm_rules));

        let wh_uid_ref = format!("{manifest_name}.webhook");
        let wh_title = wh_payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| wh_uid_ref.clone());
        let wh_source = wh_payload
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("generic")
            .to_string();

        let (ch, m) = classify_live_item_change(
            &wh_uid_ref,
            "cspm_webhook",
            &wh_title,
            &wh_payload,
            &manifest_name,
            &live_index,
            &["webhook", &wh_source],
        );
        if let Some(mrow) = m {
            matched_rows.push(mrow);
        }
        changes.push(ch);
    }

    append_orphan_deletes_from_rows(
        &mut changes,
        &raw_rows,
        &matched_rows,
        "cspm_webhook",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 10. `keeper-workflow.v1`
// ============================================================================

fn workflow_ref_leaf(s: &str) -> &str {
    s.rsplit(':').next().unwrap_or(s)
}

fn workflow_record_uid(payload: &Map<String, Value>) -> Option<String> {
    for key in [
        "pam_configuration_uid_ref",
        "pam_config_uid_ref",
        "record_uid_ref",
        "resource_uid_ref",
        "record",
        "record_uid",
    ] {
        if let Some(val) = payload.get(key).and_then(value_as_string_id) {
            return Some(workflow_ref_leaf(&val).to_string());
        }
    }
    if let Some(res_ref) = payload.get("resource_ref").and_then(Value::as_object) {
        if let Some(val) = res_ref
            .get("uid")
            .or_else(|| res_ref.get("uid_ref"))
            .and_then(value_as_string_id)
        {
            return Some(workflow_ref_leaf(&val).to_string());
        }
    }
    None
}

fn plan_keeper_workflow(doc: &Value, live_state: &Value, allow_delete: bool) -> Result<Plan, KmError> {
    let manifest_name = "keeper-workflow";
    let workflows = doc
        .get("workflows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let approvers = doc
        .get("approvers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let requests = doc
        .get("requests")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    // `order`: workflows + approvers + requests
    let mut order: Vec<String> = Vec::new();
    for item in workflows.iter().chain(approvers.iter()).chain(requests.iter()) {
        if let Some(u) = item.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
            order.push(u.to_string());
        }
    }

    // Build approver email index `(uid_ref -> email)` matching `_approver_email_by_ref`
    let mut approver_email_by_ref: HashMap<String, String> = HashMap::new();
    for app in &approvers {
        if let Some(am) = app.as_object() {
            if let (Some(u), Some(email)) = (
                non_empty_str(am.get("uid_ref")),
                non_empty_str(am.get("email")),
            ) {
                approver_email_by_ref.insert(u.to_string(), email.to_string());
                approver_email_by_ref
                    .insert(workflow_ref_leaf(u).to_string(), email.to_string());
                approver_email_by_ref.insert(
                    format!("keeper-workflow:approvers:{u}"),
                    email.to_string(),
                );
            }
        }
    }

    // Map workflow record_uid by workflow uid_ref
    let mut wf_record_uid_by_ref: HashMap<String, String> = HashMap::new();
    let mut first_wf_uid_ref: Option<String> = None;
    let mut first_wf_for_approver: HashMap<String, String> = HashMap::new();
    for wf in &workflows {
        if let Some(wm) = wf.as_object() {
            if let Some(wu) = non_empty_str(wm.get("uid_ref")) {
                if first_wf_uid_ref.is_none() {
                    first_wf_uid_ref = Some(wu.to_string());
                }
                if let Some(rec_uid) = workflow_record_uid(wm) {
                    wf_record_uid_by_ref.insert(wu.to_string(), rec_uid.clone());
                    wf_record_uid_by_ref
                        .insert(workflow_ref_leaf(wu).to_string(), rec_uid.clone());
                    wf_record_uid_by_ref
                        .insert(format!("keeper-workflow:workflows:{wu}"), rec_uid);
                }
                for ar in wm
                    .get("approver_uid_refs")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(as_str) = ar.as_str() {
                        first_wf_for_approver
                            .entry(workflow_ref_leaf(as_str).to_string())
                            .or_insert_with(|| wu.to_string());
                        first_wf_for_approver
                            .entry(as_str.to_string())
                            .or_insert_with(|| wu.to_string());
                    }
                }
            }
        }
    }

    // Index live state
    let mut live_map: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();
    if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        let has_blocks = ["workflows", "approvers", "requests"]
            .iter()
            .any(|k| lobj.contains_key(*k));
        if has_blocks {
            for block in ["approvers", "workflows", "requests"] {
                if let Some(arr) = lobj.get(block).and_then(Value::as_array) {
                    for (idx, item) in arr.iter().enumerate() {
                        if let Some(m) = item.as_object() {
                            let id = m
                                .get("uid_ref")
                                .or_else(|| m.get("record_uid"))
                                .and_then(value_as_string_id)
                                .unwrap_or_else(|| format!("{block}.{idx}"));
                            live_map.insert(id.clone(), m.clone());
                            raw_live_rows.push((id, m.clone()));
                        }
                    }
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    live_map.insert(k.clone(), m.clone());
                    raw_live_rows.push((k.clone(), m.clone()));
                }
            }
        }
    }

    let mut changes: Vec<Change> = Vec::new();
    let mut matched_rows: Vec<Map<String, Value>> = Vec::new();

    // 1. Approvers first in `changes`
    for app in &approvers {
        let Some(raw) = app.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        if !payload.contains_key("workflow_uid_ref") {
            let inferred = first_wf_for_approver
                .get(&uid_ref)
                .or_else(|| first_wf_for_approver.get(workflow_ref_leaf(&uid_ref)))
                .or(first_wf_uid_ref.as_ref())
                .cloned();
            if let Some(wref) = inferred {
                payload.insert("workflow_uid_ref".to_string(), Value::String(wref));
            }
        }

        let record_uid = payload
            .get("record_uid_ref")
            .and_then(Value::as_str)
            .map(|s| workflow_ref_leaf(s).to_string())
            .or_else(|| {
                payload
                    .get("workflow_uid_ref")
                    .and_then(Value::as_str)
                    .and_then(|w| {
                        wf_record_uid_by_ref
                            .get(w)
                            .or_else(|| wf_record_uid_by_ref.get(workflow_ref_leaf(w)))
                            .cloned()
                    })
            })
            .filter(|s| !s.is_empty());

        let email_or_name = payload
            .get("email")
            .or_else(|| payload.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();

        let live_by_uid = live_map.get(&uid_ref);
        let live_by_rec = record_uid.as_deref().and_then(|r| live_map.get(r));

        if let Some(lrow) = live_by_uid {
            matched_rows.push(lrow.clone());
            let eq = payload
                .iter()
                .filter(|(k, _)| k.as_str() != "uid_ref")
                .all(|(k, v)| lrow.get(k) == Some(v));
            let kind = if eq {
                ChangeKind::Noop
            } else {
                ChangeKind::Update
            };
            let mut ch = Change::new(kind, Some(uid_ref), "workflow_approver", title);
            ch.keeper_uid = record_uid.or_else(|| extract_keeper_uid_from_row(lrow));
            ch.before = lrow.clone();
            ch.after = payload;
            if kind == ChangeKind::Noop {
                ch.reason = Some("no drift".to_string());
            }
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        } else if let Some(lrec) = live_by_rec {
            matched_rows.push(lrec.clone());
            let in_live_approvers = lrec
                .get("approvers")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter().any(|a| {
                        a.as_str()
                            .map(|s| s.trim().to_lowercase() == email_or_name)
                            .unwrap_or_else(|| {
                                a.as_object()
                                    .and_then(|m| m.get("email").or_else(|| m.get("name")))
                                    .and_then(Value::as_str)
                                    .map(|s| s.trim().to_lowercase() == email_or_name)
                                    .unwrap_or(false)
                            })
                    })
                })
                .unwrap_or(false);
            if in_live_approvers {
                let mut ch =
                    Change::new(ChangeKind::Noop, Some(uid_ref), "workflow_approver", title);
                ch.keeper_uid = record_uid;
                ch.before = lrec.clone();
                ch.after = payload;
                ch.reason = Some("no drift".to_string());
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
            } else {
                let mut ch = Change::new(
                    ChangeKind::Create,
                    Some(uid_ref),
                    "workflow_approver",
                    title,
                );
                ch.keeper_uid = record_uid;
                ch.after = payload;
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
            }
        } else {
            let mut ch =
                Change::new(ChangeKind::Create, Some(uid_ref), "workflow_approver", title);
            ch.keeper_uid = record_uid;
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    // 2. Workflows second in `changes`
    for wf in &workflows {
        let Some(raw) = wf.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let requires_approval = payload
            .get("requires_approval")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        payload.insert(
            "requires_approval".to_string(),
            Value::Bool(requires_approval),
        );
        payload
            .entry("enabled".to_string())
            .or_insert(Value::Bool(true));

        let app_uid_refs: Vec<String> = payload
            .get("approver_uid_refs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect();
        payload
            .entry("approver_uid_refs".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));

        let mut resolved_approvers: BTreeSet<String> = BTreeSet::new();
        for existing in payload
            .get("approvers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(s) = existing.as_str().filter(|s| !s.trim().is_empty()) {
                resolved_approvers.insert(s.trim().to_string());
            }
        }
        for ar in &app_uid_refs {
            if let Some(email) = approver_email_by_ref
                .get(ar)
                .or_else(|| approver_email_by_ref.get(workflow_ref_leaf(ar)))
            {
                resolved_approvers.insert(email.clone());
            }
        }
        let sorted_approvers: Vec<Value> = resolved_approvers
            .iter()
            .cloned()
            .map(Value::String)
            .collect();
        payload.insert("approvers".to_string(), Value::Array(sorted_approvers.clone()));

        if !payload.contains_key("approvals_needed") {
            if !requires_approval {
                payload.insert("approvals_needed".to_string(), json!(0));
            } else if !sorted_approvers.is_empty() {
                payload.insert(
                    "approvals_needed".to_string(),
                    json!(sorted_approvers.len()),
                );
            }
        }

        let record_uid = wf_record_uid_by_ref.get(&uid_ref).cloned();
        let live_entry = live_map
            .get(&uid_ref)
            .or_else(|| record_uid.as_deref().and_then(|r| live_map.get(r)));

        if let Some(lrow) = live_entry {
            if lrow.get("status").and_then(Value::as_str) == Some("no_workflow") {
                let mut ch =
                    Change::new(ChangeKind::Create, Some(uid_ref), "workflow_config", title);
                ch.keeper_uid = record_uid;
                ch.after = payload;
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
            } else {
                matched_rows.push(lrow.clone());
                let eq = if lrow.contains_key("parameters") {
                    lrow.get("parameters")
                        .and_then(Value::as_object)
                        .and_then(|p| p.get("approvals_needed"))
                        == payload.get("approvals_needed")
                } else {
                    payload
                        .iter()
                        .filter(|(k, _)| k.as_str() != "uid_ref")
                        .all(|(k, v)| lrow.get(k) == Some(v))
                };
                let kind = if eq {
                    ChangeKind::Noop
                } else {
                    ChangeKind::Update
                };
                let mut ch = Change::new(kind, Some(uid_ref), "workflow_config", title);
                ch.keeper_uid = record_uid.or_else(|| extract_keeper_uid_from_row(lrow));
                ch.before = lrow.clone();
                ch.after = payload;
                if kind == ChangeKind::Noop {
                    ch.reason = Some("no drift".to_string());
                }
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
            }
        } else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "workflow_config", title);
            ch.keeper_uid = record_uid;
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    // 3. Requests third in `changes`
    for req in &requests {
        let Some(raw) = req.as_object() else {
            continue;
        };
        let payload = strip_nulls_map(raw);
        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        if let Some(lrow) = live_map.get(&uid_ref) {
            matched_rows.push(lrow.clone());
            let eq = payload
                .iter()
                .filter(|(k, _)| k.as_str() != "uid_ref")
                .all(|(k, v)| lrow.get(k) == Some(v));
            let kind = if eq {
                ChangeKind::Noop
            } else {
                ChangeKind::Update
            };
            let mut ch = Change::new(kind, Some(uid_ref.clone()), "workflow_request", &uid_ref);
            ch.keeper_uid = extract_keeper_uid_from_row(lrow);
            ch.before = lrow.clone();
            ch.after = payload;
            if kind == ChangeKind::Noop {
                ch.reason = Some("no drift".to_string());
            }
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(uid_ref.clone()),
                "workflow_request",
                &uid_ref,
            );
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    let expected_manifest = non_empty_str(doc.get("name")).unwrap_or(manifest_name);
    append_orphan_deletes_from_rows_with_owner(
        &mut changes,
        &raw_live_rows,
        &matched_rows,
        "workflow_config",
        manifest_name,
        expected_manifest,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 11. `workflow-gate.v1`
// ============================================================================

fn workflow_gate_record_uid(payload: &Map<String, Value>) -> Option<String> {
    const KEYS: &[&str] = &[
        "pam_configuration_uid_ref",
        "pam_config_uid_ref",
        "record_uid_ref",
        "resource_uid_ref",
        "record",
        "record_uid",
    ];
    if let Some(trig) = payload.get("trigger").and_then(Value::as_object) {
        for &k in KEYS {
            if let Some(v) = trig.get(k).and_then(value_as_string_id) {
                return Some(workflow_ref_leaf(&v).to_string());
            }
        }
    }
    for &k in KEYS {
        if let Some(v) = payload.get(k).and_then(value_as_string_id) {
            return Some(workflow_ref_leaf(&v).to_string());
        }
    }
    None
}

fn workflow_duration_minutes(val: &Value) -> Option<i64> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)^(\d+)\s*(m|min|minute|minutes|h|hr|hour|hours|d|day|days)?$").unwrap()
    });
    match val {
        Value::Number(n) => n.as_i64().filter(|&x| x > 0),
        Value::String(s) => {
            let caps = re.captures(s.trim())?;
            let amount: i64 = caps.get(1)?.as_str().parse().ok()?;
            if amount <= 0 {
                return None;
            }
            let unit = caps
                .get(2)
                .map(|m| m.as_str().to_lowercase())
                .unwrap_or_else(|| "m".to_string());
            if unit.starts_with('d') {
                Some(amount * 1440)
            } else if unit.starts_with('h') {
                Some(amount * 60)
            } else {
                Some(amount)
            }
        }
        _ => None,
    }
}

fn workflow_gate_matches_commander_live(
    payload: &Map<String, Value>,
    live_entry: &Map<String, Value>,
) -> bool {
    // Direct payload equality (offline/mock snapshots)
    let direct_eq = payload
        .iter()
        .filter(|(k, _)| k.as_str() != "uid_ref")
        .all(|(k, v)| live_entry.get(k) == Some(v));
    if direct_eq && !live_entry.contains_key("parameters") {
        return true;
    }

    let Some(live_params) = live_entry.get("parameters").and_then(Value::as_object) else {
        return false;
    };
    let Some(raw_live_apps) = live_entry.get("approvers").and_then(Value::as_array) else {
        return false;
    };

    let mut live_emails: Vec<String> = Vec::new();
    for item in raw_live_apps {
        let email_opt = if let Some(s) = item.as_str() {
            Some(s.trim().to_lowercase())
        } else if let Some(m) = item.as_object() {
            m.get("email")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_lowercase())
        } else {
            None
        };
        let Some(e) = email_opt.filter(|e| e.contains('@')) else {
            return false;
        };
        if !live_emails.contains(&e) {
            live_emails.push(e);
        }
    }
    live_emails.sort();

    // Compute desired parameters & approvers from steps + trigger
    let mut desired_emails: Vec<String> = Vec::new();
    let mut approvals_needed: i64 = 0;
    for step in payload
        .get("steps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(sm) = step.as_object() else {
            continue;
        };
        let mut step_count: i64 = 0;
        for app in sm
            .get("approvers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let e_opt = app
                .as_str()
                .map(|s| s.trim().to_lowercase())
                .or_else(|| {
                    app.as_object()
                        .and_then(|am| {
                            am.get("email")
                                .or_else(|| am.get("name"))
                                .or_else(|| am.get("uid_ref"))
                        })
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_lowercase())
                });
            if let Some(e) = e_opt.filter(|s| !s.is_empty()) {
                step_count += 1;
                if !desired_emails.contains(&e) {
                    desired_emails.push(e);
                }
            }
        }
        let app_type = sm
            .get("approval_type")
            .and_then(Value::as_str)
            .unwrap_or("any_approver");
        if step_count > 0 && app_type != "auto" {
            approvals_needed += match app_type {
                "all_approvers" => step_count,
                "majority" => (step_count / 2) + 1,
                _ => 1,
            };
        }
    }
    desired_emails.sort();
    if desired_emails.iter().any(|e| !e.contains('@')) || desired_emails != live_emails {
        return false;
    }

    if live_params.get("approvals_needed").and_then(Value::as_i64) != Some(approvals_needed) {
        return false;
    }
    if let Some(trig) = payload.get("trigger").and_then(Value::as_object) {
        if let Some(rj) = trig.get("require_justification").and_then(Value::as_bool) {
            if live_params.get("require_reason").and_then(Value::as_bool) != Some(rj) {
                return false;
            }
        }
        if let Some(max_min) = trig.get("max_session_minutes") {
            let Some(live_dur) = live_params.get("access_duration") else {
                return false;
            };
            if workflow_duration_minutes(max_min) != workflow_duration_minutes(live_dur) {
                return false;
            }
        }
    }
    true
}

fn plan_workflow_gate(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Plan, KmError> {
    if is_live_provider && live_state.is_null() {
        return Err(KmError::capability(
            "workflow-gate.v1 live discovery unavailable; pass live workflow gate readback",
            Some("use an active Commander session with workflow readback support".to_string()),
        ));
    }

    let manifest_name = effective_stem(file_stem, doc, "workflow-gate").to_string();
    let mut live_by_key: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();

    if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        if let Some(arr) = lobj.get("workflows").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(m) = item.as_object() {
                    let uid = m
                        .get("uid_ref")
                        .and_then(value_as_string_id)
                        .or_else(|| workflow_gate_record_uid(m))
                        .unwrap_or_else(|| format!("workflows.{idx}"));
                    live_by_key.insert(uid.clone(), m.clone());
                    if let Some(ru) = workflow_gate_record_uid(m) {
                        live_by_key.insert(ru, m.clone());
                    }
                    raw_live_rows.push((uid, m.clone()));
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    live_by_key.insert(k.clone(), m.clone());
                    raw_live_rows.push((k.clone(), m.clone()));
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("workflows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        if let Some(Value::Object(trig)) = payload.get_mut("trigger") {
            trig.entry("require_justification".to_string())
                .or_insert(Value::Bool(true));
            trig.entry("max_session_minutes".to_string())
                .or_insert_with(|| json!(60));
        }
        let raw_steps = payload
            .remove("steps")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let norm_steps: Vec<Value> = raw_steps
            .into_iter()
            .filter_map(|s| {
                let mut sm = strip_nulls_map(s.as_object()?);
                sm.entry("approvers".to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                sm.entry("approval_type".to_string())
                    .or_insert_with(|| Value::String("any_approver".to_string()));
                Some(Value::Object(sm))
            })
            .collect();
        payload.insert("steps".to_string(), Value::Array(norm_steps));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.workflows.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        let record_uid = workflow_gate_record_uid(&payload);

        let live_entry = record_uid
            .as_deref()
            .and_then(|r| live_by_key.get(r))
            .or_else(|| live_by_key.get(&uid_ref));

        let is_missing = match live_entry {
            None => true,
            Some(m) => m.get("status").and_then(Value::as_str) == Some("no_workflow"),
        };

        if is_missing {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "workflow_gate", title);
            ch.keeper_uid = record_uid;
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        } else if let Some(lrow) = live_entry {
            matched_rows.push(lrow.clone());
            if workflow_gate_matches_commander_live(&payload, lrow) {
                let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref), "workflow_gate", title);
                ch.keeper_uid = record_uid.or_else(|| extract_keeper_uid_from_row(lrow));
                ch.before = lrow.clone();
                ch.after = payload;
                ch.reason = Some("no drift".to_string());
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            } else {
                let mut ch =
                    Change::new(ChangeKind::Update, Some(uid_ref), "workflow_gate", title);
                ch.keeper_uid = record_uid.or_else(|| extract_keeper_uid_from_row(lrow));
                ch.before = lrow.clone();
                ch.after = payload;
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            }
        }
    }

    append_orphan_deletes_from_rows(
        &mut changes,
        &raw_live_rows,
        &matched_rows,
        "workflow_gate",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 12. `itsm-approval-gate.v1`
// ============================================================================

fn plan_itsm_gate(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "itsm-approval-gate").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["gates"],
        "itsm-approval-gate.v1 live readback requires {'gates': [...]} snapshot or None",
    )?;
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("gates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("platform".to_string())
            .or_insert_with(|| Value::String("servicenow".to_string()));
        payload
            .entry("instance_url_env".to_string())
            .or_insert_with(|| Value::String("SERVICENOW_INSTANCE_URL".to_string()));
        payload
            .entry("api_token_env".to_string())
            .or_insert_with(|| Value::String("ITSM_API_TOKEN".to_string()));
        payload
            .entry("change_category".to_string())
            .or_insert_with(|| Value::String("normal".to_string()));
        payload
            .entry("required_state".to_string())
            .or_insert_with(|| Value::String("approved".to_string()));
        payload
            .entry("policy".to_string())
            .or_insert_with(|| Value::String("require_approved".to_string()));
        payload
            .entry("auto_create_ticket".to_string())
            .or_insert(Value::Bool(false));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.gates.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "itsm_gate",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[],
        );
        if let Some(mrow) = m {
            matched_rows.push(mrow);
        }
        changes.push(ch);
    }

    append_orphan_deletes_from_rows(
        &mut changes,
        &raw_rows,
        &matched_rows,
        "itsm_gate",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 13. `slack-approval-gate.v1`
// ============================================================================

fn plan_slack_gate(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "slack-approval-gate").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["gates"],
        "slack-approval-gate.v1 live readback requires {'gates': [...]} snapshot or None",
    )?;
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("gates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("approvers".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("mode".to_string())
            .or_insert_with(|| Value::String("any_approver".to_string()));
        payload
            .entry("timeout_minutes".to_string())
            .or_insert_with(|| json!(30));
        payload
            .entry("on_timeout".to_string())
            .or_insert_with(|| Value::String("block".to_string()));
        payload
            .entry("require_explicit_approval_opt_in".to_string())
            .or_insert(Value::Bool(false));
        payload
            .entry("require_reason".to_string())
            .or_insert(Value::Bool(false));

        if payload.get("on_timeout").and_then(Value::as_str) == Some("auto_approve")
            && payload
                .get("require_explicit_approval_opt_in")
                .and_then(Value::as_bool)
                != Some(true)
        {
            return Err(KmError::schema(
                "slack-approval-gate.v1 on_timeout='auto_approve' requires require_explicit_approval_opt_in=true",
            ));
        }

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.gates.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "slack_gate",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[],
        );
        if let Some(mrow) = m {
            matched_rows.push(mrow);
        }
        changes.push(ch);
    }

    append_orphan_deletes_from_rows(
        &mut changes,
        &raw_rows,
        &matched_rows,
        "slack_gate",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_slice3_family_returns_none() {
        let res = compute_slice3_family_plan(
            "keeper-vault.v1",
            &json!({}),
            &Value::Null,
            "vault",
            false,
            false,
        )
        .unwrap();
        assert!(res.is_none());
    }

    #[test]
    fn pam_environment_dag_order_and_lifecycle() {
        let doc = json!({
            "version": "1",
            "name": "acme-pam",
            "shared_folders": {
                "resources": { "uid_ref": "sf.res", "name": "Resources" }
            },
            "gateways": [
                { "uid_ref": "gw.main", "name": "Main GW", "mode": "reference_existing" }
            ],
            "pam_configurations": [
                {
                    "uid_ref": "cfg.local",
                    "environment": "local",
                    "title": "Local Config",
                    "gateway_uid_ref": "gw.main"
                }
            ],
            "resources": [
                {
                    "uid_ref": "db.pg",
                    "type": "pamDatabase",
                    "title": "db.pg",
                    "database_type": "postgresql",
                    "host": "10.0.0.5",
                    "port": "5432",
                    "pam_configuration_uid_ref": "cfg.local",
                    "shared_folder": "resources"
                }
            ]
        });

        let p_empty = compute_slice3_family_plan(
            "pam-environment.v1",
            &doc,
            &Value::Null,
            "acme-pam",
            false,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(p_empty.manifest_name, "acme-pam");
        assert_eq!(
            p_empty.order,
            vec!["sf.res", "gw.main", "cfg.local", "db.pg"]
        );
        assert_eq!(p_empty.creates().len(), 2);

        // Converge with LiveRecord state
        let live_records = json!([
            {
                "keeper_uid": "K_CFG",
                "title": "Local Config",
                "resource_type": "pam_configuration",
                "payload": p_empty.changes[0].after,
                "marker": {
                    "manager": MANAGER_NAME,
                    "version": MARKER_VERSION,
                    "manifest": "acme-pam",
                    "uid_ref": "cfg.local"
                }
            },
            {
                "keeper_uid": "K_DB",
                "title": "db.pg",
                "resource_type": "pamDatabase",
                "payload": p_empty.changes[1].after,
                "marker": {
                    "manager": MANAGER_NAME,
                    "version": MARKER_VERSION,
                    "manifest": "acme-pam",
                    "uid_ref": "db.pg"
                }
            },
            {
                "keeper_uid": "K_OLD",
                "title": "old-srv",
                "resource_type": "pamMachine",
                "payload": { "host": "10.0.0.99" },
                "marker": {
                    "manager": MANAGER_NAME,
                    "version": MARKER_VERSION,
                    "manifest": "acme-pam",
                    "uid_ref": "srv.old"
                }
            }
        ]);

        let p_del = compute_slice3_family_plan(
            "pam-environment.v1",
            &doc,
            &live_records,
            "acme-pam",
            true,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(p_del.noops().len(), 2);
        assert_eq!(p_del.deletes().len(), 1);
    }

    #[test]
    fn rotation_policy_and_workflow_families_match_ground_truth_shapes() {
        let rot_doc = json!({
            "schema": "rotation-policy.v1",
            "name": "acme-rot",
            "policies": [
                {
                    "name": "db-90d",
                    "applies_to": ["rec.db1"],
                    "schedule": { "type": "interval", "interval_days": 90 }
                }
            ]
        });
        let p_rot = compute_slice3_family_plan(
            "rotation-policy.v1",
            &rot_doc,
            &Value::Null,
            "rot-file",
            false,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(p_rot.manifest_name, "acme-rot");
        assert_eq!(p_rot.order, vec!["rec.db1"]);
        assert_eq!(p_rot.updates().len(), 1);

        let wf_doc = json!({
            "schema": "keeper-workflow.v1",
            "workflows": [
                {
                    "uid_ref": "wf.db",
                    "name": "db-wf",
                    "record_uid_ref": "pam.db",
                    "approver_uid_refs": ["app.sec"]
                }
            ],
            "approvers": [
                { "uid_ref": "app.sec", "name": "sec-lead", "email": "sec@example.com" }
            ]
        });
        let p_wf = compute_slice3_family_plan(
            "keeper-workflow.v1",
            &wf_doc,
            &Value::Null,
            "wf-file",
            false,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(p_wf.manifest_name, "keeper-workflow");
        assert_eq!(p_wf.order, vec!["wf.db", "app.sec"]);
        assert_eq!(p_wf.changes[0].resource_type, "workflow_approver");
        assert_eq!(p_wf.changes[1].resource_type, "workflow_config");
        assert_eq!(p_wf.changes[0].keeper_uid.as_deref(), Some("pam.db"));
    }

    #[test]
    fn r1_shared_folders_propagate_to_resources_and_users() {
        let doc = json!({
            "version": "1",
            "name": "kcm-dual-sf",
            "shared_folders": {
                "resources": {
                    "uid_ref": "SF_RES_UID",
                    "name": "KCM Resources",
                    "subfolder_path": "Prod/Servers"
                },
                "users": {
                    "uid_ref": "SF_USR_UID",
                    "name": "KCM Users"
                }
            },
            "pam_configurations": [
                {
                    "uid_ref": "cfg.1",
                    "mode": "reference_existing",
                    "keeper_uid": "CFG_UID",
                    "title": "Existing Config"
                }
            ],
            "resources": [
                {
                    "uid_ref": "mach.1",
                    "type": "pamMachine",
                    "title": "App Server",
                    "host": "10.0.0.10",
                    "port": 22,
                    "operating_system": "Linux",
                    "pam_configuration_uid_ref": "cfg.1",
                    "shared_folder": "resources",
                    "users": [
                        {
                            "uid_ref": "usr.nested",
                            "type": "pamUser",
                            "title": "Nested Admin",
                            "login": "admin"
                        }
                    ]
                },
                {
                    "uid_ref": "rbi.1",
                    "type": "pamRemoteBrowser",
                    "title": "Console",
                    "url": "https://console.internal",
                    "pam_configuration_uid_ref": "cfg.1",
                    "subfolder_path": "Web/Consoles"
                }
            ],
            "users": [
                {
                    "uid_ref": "usr.top",
                    "type": "pamUser",
                    "title": "Top Admin",
                    "login": "root"
                }
            ]
        });

        let plan = compute_slice3_family_plan(
            "pam-environment.v1",
            &doc,
            &Value::Null,
            "kcm-dual-sf",
            false,
            false,
        )
        .unwrap()
        .unwrap();

        let by_ref: HashMap<&str, &Change> = plan
            .changes
            .iter()
            .filter_map(|c| c.uid_ref.as_deref().map(|u| (u, c)))
            .collect();

        assert_eq!(
            by_ref["mach.1"].after.get("folder_uid_ref").and_then(Value::as_str),
            Some("SF_RES_UID")
        );
        assert_eq!(
            by_ref["mach.1"].after.get("subfolder_path").and_then(Value::as_str),
            Some("Prod/Servers")
        );
        assert_eq!(
            by_ref["rbi.1"].after.get("folder_uid_ref").and_then(Value::as_str),
            Some("SF_RES_UID")
        );
        assert_eq!(
            by_ref["rbi.1"].after.get("subfolder_path").and_then(Value::as_str),
            Some("Web/Consoles")
        );
        assert_eq!(
            by_ref["usr.top"].after.get("folder_uid_ref").and_then(Value::as_str),
            Some("SF_USR_UID")
        );
        assert_eq!(
            by_ref["usr.nested"]
                .after
                .get("folder_uid_ref")
                .and_then(Value::as_str),
            Some("SF_USR_UID")
        );
    }

    #[test]
    fn r4_clean_replan_converges_to_zero_changes_with_live_payload_shape() {
        let doc = json!({
            "version": "1",
            "name": "kcm-converge",
            "shared_folders": {
                "resources": { "uid_ref": "SF_RES", "name": "Resources" },
                "users": { "uid_ref": "SF_USR", "name": "Users" }
            },
            "pam_configurations": [
                {
                    "uid_ref": "cfg.1",
                    "mode": "reference_existing",
                    "keeper_uid": "CFG_1",
                    "title": "GW1 Config"
                }
            ],
            "resources": [
                {
                    "uid_ref": "mach.1",
                    "type": "pamMachine",
                    "title": "Linux Host",
                    "host": "10.16.0.10",
                    "port": "22",
                    "operating_system": "Linux",
                    "pam_configuration_uid_ref": "cfg.1",
                    "shared_folder": "resources",
                    "pam_settings": {
                        "connection": {
                            "protocol": "ssh",
                            "port": 22,
                            "launch_credentials_uid_ref": "usr.1"
                        },
                        "options": { "connections": "on" }
                    }
                },
                {
                    "uid_ref": "db.1",
                    "type": "pamDatabase",
                    "title": "Prod PG",
                    "database_type": "Postgres",
                    "host": "10.16.0.20",
                    "port": 5432,
                    "pam_configuration_uid_ref": "cfg.1",
                    "shared_folder": "resources"
                },
                {
                    "uid_ref": "rbi.1",
                    "type": "pamRemoteBrowser",
                    "title": "Admin Portal",
                    "url": "https://portal.example.com",
                    "pam_configuration_uid_ref": "cfg.1",
                    "shared_folder": "resources",
                    "pam_settings": {
                        "connection": {
                            "protocol": "http",
                            "autofill_credentials_uid_ref": "usr.1",
                            "allowed_url_patterns": ["https://portal.example.com/*"]
                        }
                    }
                }
            ],
            "users": [
                {
                    "uid_ref": "usr.1",
                    "type": "pamUser",
                    "title": "SSH Admin",
                    "login": "ec2-user",
                    "private_pem_key": "-----BEGIN RSA PRIVATE KEY-----\nTEST\n-----END RSA PRIVATE KEY-----",
                    "password_env_ref": "PAM_ADMIN_PW"
                }
            ]
        });

        // Simulate exact output of `extract_pam_live_payload` (no `type`, no `folder_uid_ref`,
        // lowercase `operating_system`, integer `port`, canonical `database_type`, write-only secrets omitted).
        let live = json!([
            {
                "keeper_uid": "K_MACH",
                "title": "Linux Host",
                "resource_type": "pamMachine",
                "folder_uid": "SF_RES",
                "payload": {
                    "title": "Linux Host",
                    "host": "10.16.0.10",
                    "port": 22,
                    "operating_system": "linux"
                },
                "marker": {
                    "manager": MANAGER_NAME,
                    "version": MARKER_VERSION,
                    "manifest": "kcm-converge",
                    "uid_ref": "mach.1"
                }
            },
            {
                "keeper_uid": "K_DB",
                "title": "Prod PG",
                "resource_type": "pamDatabase",
                "folder_uid": "SF_RES",
                "payload": {
                    "title": "Prod PG",
                    "host": "10.16.0.20",
                    "port": 5432,
                    "database_type": "postgresql"
                },
                "marker": {
                    "manager": MANAGER_NAME,
                    "version": MARKER_VERSION,
                    "manifest": "kcm-converge",
                    "uid_ref": "db.1"
                }
            },
            {
                "keeper_uid": "K_RBI",
                "title": "Admin Portal",
                "resource_type": "pamRemoteBrowser",
                "folder_uid": "SF_RES",
                "payload": {
                    "title": "Admin Portal",
                    "url": "https://portal.example.com"
                },
                "marker": {
                    "manager": MANAGER_NAME,
                    "version": MARKER_VERSION,
                    "manifest": "kcm-converge",
                    "uid_ref": "rbi.1"
                }
            },
            {
                "keeper_uid": "K_USR",
                "title": "SSH Admin",
                "resource_type": "pamUser",
                "folder_uid": "SF_USR",
                "payload": {
                    "title": "SSH Admin",
                    "login": "ec2-user"
                },
                "marker": {
                    "manager": MANAGER_NAME,
                    "version": MARKER_VERSION,
                    "manifest": "kcm-converge",
                    "uid_ref": "usr.1"
                }
            }
        ]);

        let plan = compute_slice3_family_plan(
            "pam-environment.v1",
            &doc,
            &live,
            "kcm-converge",
            false,
            false,
        )
        .unwrap()
        .unwrap();

        assert_eq!(plan.creates().len(), 0);
        assert_eq!(
            plan.updates().len(),
            0,
            "expected zero Update drift on clean re-plan, got: {:?}",
            plan.updates()
        );
        assert_eq!(plan.deletes().len(), 0);
        assert_eq!(plan.conflicts().len(), 0);
        assert_eq!(plan.noops().len(), 4);
    }

    #[test]
    fn dogfood_regression_schema_and_rbi_autofill_object_array_preserved() {
        let doc = json!({
            "version": "1",
            "name": "dogfood-schema-regression",
            "shared_folders": {
                "resources": {
                    "uid_ref": "SF_RES",
                    "keeper_uid": "SF_RES",
                    "subfolder_path": "Prod",
                    "name": "Resources"
                },
                "users": {
                    "uid_ref": "SF_USR",
                    "keeper_uid": "SF_USR",
                    "name": "Users"
                }
            },
            "users": [
                {
                    "uid_ref": "usr-ssh",
                    "type": "pamUser",
                    "title": "SSH User",
                    "login": "ec2-user",
                    "private_key_ksm_ref": "gDt2MLPLux67D7Hmm7Gypg",
                    "shared_folder": "users",
                    "subfolder_path": "Linux/Rocky"
                }
            ],
            "resources": [
                {
                    "uid_ref": "rbi-web",
                    "type": "pamRemoteBrowser",
                    "title": "Web Admin",
                    "url": "http://10.16.10.8:8888/admin",
                    "shared_folder": "resources",
                    "subfolder_path": "Web/Admin",
                    "pam_settings": {
                        "options": { "remote_browser_isolation": "on" },
                        "connection": {
                            "protocol": "http",
                            "autofill_credentials_uid_ref": "usr-ssh",
                            "autofill_targets": [
                                { "page": "10.16.10.8:8888", "password-field": "#pw" }
                            ],
                            "allowed_url_patterns": ["http://10.16.10.8:8888/*"],
                            "allow_url_manipulation": true,
                            "ignore_server_cert": true
                        }
                    }
                }
            ]
        });

        // Bug #1: schema must accept subfolder_path, shared_folder, private_key_ksm_ref,
        // shared_folder_block.keeper_uid, and object-array autofill_targets.
        km_schema::validate_manifest_document(&doc)
            .expect("dogfood PAM manifest must pass pam-environment.v1 JSON schema");

        // Bug #9: normalize_pam_manifest_doc must NOT strip object-array `autofill_targets`.
        let norm = normalize_pam_manifest_doc(&doc).expect("normalize_pam_manifest_doc should succeed");
        let af = norm["resources"][0]["pam_settings"]["connection"]["autofill_targets"]
            .as_array()
            .expect("autofill_targets must remain an array after normalization");
        assert_eq!(af.len(), 1);
        assert_eq!(af[0]["password-field"], json!("#pw"));
    }

    #[test]
    fn security_review_login_record_write_only_secrets_and_rbi_autofill_object_diff() {
        let doc = json!({
            "version": "1",
            "name": "login-converge",
            "users": [
                {
                    "uid_ref": "web.login",
                    "type": "login",
                    "title": "Portal Login",
                    "login": "portal-admin",
                    "password": "initial-secret-not-echoed",
                    "otp": "otpauth://totp/Portal?secret=JBSWY3DPEHPK3PXP"
                }
            ]
        });
        let live = json!([
            {
                "keeper_uid": "K_LOGIN_1",
                "title": "Portal Login",
                "resource_type": "login",
                "payload": {
                    "title": "Portal Login",
                    "login": "portal-admin"
                },
                "marker": {
                    "manager": MANAGER_NAME,
                    "version": MARKER_VERSION,
                    "manifest": "login-converge",
                    "uid_ref": "web.login"
                }
            }
        ]);
        let plan = compute_slice3_family_plan(
            "pam-environment.v1",
            &doc,
            &live,
            "login-converge",
            false,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan.creates().len(), 0);
        assert_eq!(plan.updates().len(), 0, "login write-only secrets must not cause drift");
        assert_eq!(plan.noops().len(), 1);

        // Object-array autofill_targets must detect actual diffs and match equivalent JSON strings.
        let desired_rbi = json!({
            "connection": {
                "autofill_targets": [
                    { "page": "https://app.internal/login", "password-field": "#pw" }
                ]
            }
        });
        let live_same_str = json!({
            "connection": {
                "autofill_targets": "[{\"page\":\"https://app.internal/login\",\"password-field\":\"#pw\"}]"
            }
        });
        let live_changed = json!({
            "connection": {
                "autofill_targets": [
                    { "page": "https://app.internal/login", "password-field": "#new-pw" }
                ]
            }
        });
        assert!(pam_rbi_settings_equivalent(
            Some(&live_same_str),
            Some(&desired_rbi)
        ));
        assert!(!pam_rbi_settings_equivalent(
            Some(&live_changed),
            Some(&desired_rbi)
        ));
    }
}
