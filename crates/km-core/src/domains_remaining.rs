//! Domain Slice 4: Automator, EPM, Cloud JIT, Privileged Access, SaaS Rotation,
//! Identity & Email Integrations, Compliance/CMMC/DORA/Evidence Streams, AI Token & Policy,
//! Kubernetes ESO, Terraform, and 9 Offline/Static-Refusal Governance & AI/PQC Families
//! (25 canonical manifest families).

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use km_schema::{check_live_family_supported, KmError};

use crate::domains_common::{
    canonical_json_str, effective_stem, field_delta, is_empty_live, kind_sort_rank,
    manifest_name_or_stem, non_empty_str, normalise_value, scalar_sort_string, strip_nulls_map,
    value_as_string_id,
};
use crate::{
    extract_row_marker_map, is_supported_marker_manager_name, row_owned_by_manifest, Change,
    ChangeKind, Plan, MARKER_VERSION,
};

const SLICE4_FAMILIES: &[&str] = &[
    "keeper-automator.v1",
    "epm-policy.v1",
    "keeper-epm.v1",
    "cloud-jit.v1",
    "keeper-privileged-access.v1",
    "keeper-saas-rotation.v1",
    "keeper-integrations-identity.v1",
    "keeper-email.v1",
    "compliance-bundle.v1",
    "cmmc-profile.v1",
    "dora-profile.v1",
    "continuous-evidence-stream.v1",
    "ai-token.v1",
    "keeper-ai-policy.v1",
    "keeper-k8s-eso.v1",
    "keeper-terraform.v1",
    "jit-access.v1",
    "pipeline-ephemeral-environment.v1",
    "spiffe-binding.v1",
    "ai-agent.v1",
    "agent-memory-policy.v1",
    "ai-act-profile.v1",
    "ai-agent-trust-chain.v1",
    "keeper-agent-kit.v1",
    "pqc-policy.v1",
];

/// Compute a declarative `Plan` for any of the 25 Slice 4 families.
/// Returns `Ok(None)` when `family` does not belong to Slice 4.
pub fn compute_slice4_family_plan(
    family: &str,
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Option<Plan>, KmError> {
    if !SLICE4_FAMILIES.contains(&family) {
        return Ok(None);
    }
    if is_live_provider {
        check_live_family_supported(family)?;
    }

    let mut plan = match family {
        "keeper-automator.v1" => plan_automator(doc, live_state, file_stem, allow_delete)?,
        "epm-policy.v1" => plan_epm_policy(doc, live_state, allow_delete)?,
        "keeper-epm.v1" => plan_keeper_epm(doc, live_state, allow_delete)?,
        "cloud-jit.v1" => plan_cloud_jit(doc, live_state, file_stem, allow_delete)?,
        "keeper-privileged-access.v1" => {
            plan_privileged_access(doc, live_state, file_stem, allow_delete)?
        }
        "keeper-saas-rotation.v1" => plan_saas_rotation(doc, live_state, allow_delete)?,
        "keeper-integrations-identity.v1" => {
            plan_integrations_identity(doc, live_state, allow_delete)?
        }
        "keeper-email.v1" => plan_keeper_email(doc, live_state, file_stem, allow_delete)?,
        "compliance-bundle.v1" => {
            plan_compliance_bundle(doc, live_state, file_stem, allow_delete)?
        }
        "cmmc-profile.v1" => plan_cmmc_profile(doc, live_state, file_stem, allow_delete)?,
        "dora-profile.v1" => plan_dora_profile(doc, live_state, file_stem, allow_delete)?,
        "continuous-evidence-stream.v1" => {
            plan_evidence_stream(doc, live_state, file_stem, allow_delete)?
        }
        "ai-token.v1" => plan_ai_token(doc, live_state, file_stem, allow_delete)?,
        "keeper-ai-policy.v1" => plan_ai_policy(doc, live_state, file_stem, allow_delete)?,
        "keeper-k8s-eso.v1" => plan_k8s_eso(doc, live_state, allow_delete)?,
        "keeper-terraform.v1" => plan_terraform(doc, live_state, allow_delete)?,
        "jit-access.v1" => plan_jit_access(doc, live_state, file_stem, allow_delete)?,
        "pipeline-ephemeral-environment.v1" => {
            plan_pipeline_ephemeral_env(doc, live_state, file_stem, allow_delete)?
        }
        "spiffe-binding.v1" => plan_spiffe_binding(doc, live_state, file_stem, allow_delete)?,
        "ai-agent.v1" => plan_ai_agent(doc, live_state, file_stem, allow_delete)?,
        "agent-memory-policy.v1" => {
            plan_agent_memory_policy(doc, live_state, file_stem, allow_delete)?
        }
        "ai-act-profile.v1" => plan_ai_act_profile(doc, live_state, file_stem, allow_delete)?,
        "ai-agent-trust-chain.v1" => {
            plan_ai_agent_trust_chain(doc, live_state, file_stem, allow_delete)?
        }
        "keeper-agent-kit.v1" => plan_keeper_agent_kit(doc, live_state, file_stem, allow_delete)?,
        "pqc-policy.v1" => plan_pqc_policy(doc, live_state, file_stem, allow_delete)?,
        _ => return Ok(None),
    };
    plan.allow_delete = allow_delete;
    Ok(Some(plan))
}

// ============================================================================
// Shared Low-Level Helpers
// ============================================================================

fn extract_keeper_uid_from_row(live_row: &Map<String, Value>) -> Option<String> {
    for k in ["keeper_uid", "record_uid", "app_uid", "uid", "id"] {
        if let Some(id) = live_row.get(k).and_then(value_as_string_id) {
            return Some(id);
        }
    }
    None
}

#[allow(clippy::type_complexity)]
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
                        if let (Some(art), Some(par)) = (
                            row.get("article").and_then(value_as_string_id),
                            row.get("paragraph").and_then(value_as_string_id),
                        ) {
                            let combined = format!("{art}.{par}");
                            if primary.is_none() {
                                primary = Some(combined.clone());
                            }
                            indexed.insert(combined, row.clone());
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

fn block_rows_vec(payload: &Map<String, Value>, block: &str) -> Vec<Map<String, Value>> {
    match payload.get(block) {
        Some(Value::Array(arr)) => arr.iter().filter_map(|v| v.as_object().cloned()).collect(),
        Some(Value::Object(map)) => map
            .values()
            .filter_map(|v| v.as_object().cloned())
            .collect(),
        _ => Vec::new(),
    }
}

fn posix_join(dir: &str, file: &str) -> String {
    if dir.is_empty() || dir == "." {
        file.trim_start_matches('/').to_string()
    } else {
        format!(
            "{}/{}",
            dir.trim_end_matches('/'),
            file.trim_start_matches('/')
        )
    }
}

// ============================================================================
// 14. `keeper-automator.v1`
// ============================================================================

fn normalize_automator_skill(raw: &str) -> Option<&'static str> {
    match raw.trim().to_lowercase().replace('-', "_").as_str() {
        "device" | "device_approval" => Some("device"),
        "team" | "team_approval" => Some("team"),
        "team_for_user" | "teamforuser" => Some("team_for_user"),
        _ => None,
    }
}

fn extract_automator_skills(val: Option<&Value>) -> Vec<String> {
    let mut set = BTreeSet::new();
    match val {
        Some(Value::Array(arr)) => {
            for item in arr {
                let token = if let Some(s) = item.as_str() {
                    Some(s.to_string())
                } else if let Some(m) = item.as_object() {
                    m.get("type")
                        .or_else(|| m.get("skill"))
                        .or_else(|| m.get("name"))
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                } else {
                    None
                };
                if let Some(t) = token {
                    if let Some(canon) = normalize_automator_skill(&t) {
                        set.insert(canon.to_string());
                    } else if !t.trim().is_empty() {
                        set.insert(t.trim().to_string());
                    }
                }
            }
        }
        Some(Value::String(s)) => {
            for part in s.split(',') {
                if let Some(canon) = normalize_automator_skill(part) {
                    set.insert(canon.to_string());
                } else if !part.trim().is_empty() {
                    set.insert(part.trim().to_string());
                }
            }
        }
        _ => {}
    }
    set.into_iter().collect()
}

fn normalize_live_automator_row(raw: &Map<String, Value>) -> Option<Map<String, Value>> {
    let name = raw
        .get("name")
        .or_else(|| raw.get("Name"))
        .and_then(value_as_string_id)?;
    let automator_id = raw
        .get("automator_id")
        .or_else(|| raw.get("automatorId"))
        .or_else(|| raw.get("id"))
        .or_else(|| raw.get("ID"))
        .and_then(value_as_string_id)
        .unwrap_or_default();
    let node_id = raw
        .get("node_id")
        .or_else(|| raw.get("nodeId"))
        .or_else(|| raw.get("node"))
        .or_else(|| raw.get("Node"))
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        })
        .unwrap_or(0);
    let url = raw
        .get("url")
        .or_else(|| raw.get("URL"))
        .or_else(|| raw.get("endpoint"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let enabled = match raw.get("enabled").or_else(|| raw.get("Enabled")) {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(other) => matches!(
            scalar_sort_string(other).trim().to_lowercase().as_str(),
            "true" | "yes" | "1" | "enabled" | "active"
        ),
    };
    let skills = extract_automator_skills(
        raw.get("skills")
            .or_else(|| raw.get("Skills"))
            .or_else(|| raw.get("skill_types")),
    );

    let mut out = Map::new();
    out.insert("automator_id".to_string(), Value::String(automator_id));
    out.insert("name".to_string(), Value::String(name));
    out.insert("node_id".to_string(), json!(node_id));
    out.insert("url".to_string(), Value::String(url));
    out.insert("enabled".to_string(), Value::Bool(enabled));
    out.insert(
        "skills".to_string(),
        Value::Array(skills.into_iter().map(Value::String).collect()),
    );
    if let Some(mk) = raw.get("marker") { out.insert("marker".to_string(), mk.clone()); }
    if let Some(mk) = raw.get("_marker") { out.insert("_marker".to_string(), mk.clone()); }
    if let Some(mk) = raw.get("_ownership") { out.insert("_ownership".to_string(), mk.clone()); }
    if let Some(u) = raw.get("uid_ref").and_then(value_as_string_id) {
        out.insert("uid_ref".to_string(), Value::String(u));
    }
    Some(out)
}

fn plan_automator(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "keeper-automator").to_string();
    let automators = doc
        .get("automators")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut order = Vec::new();
    for item in &automators {
        if let Some(u) = item.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
            order.push(u.to_string());
        }
    }

    let mut live_by_name: HashMap<String, Vec<Map<String, Value>>> = HashMap::new();
    let mut live_by_id: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut live_order: Vec<String> = Vec::new();
    let mut push_live = |m: Map<String, Value>| {
        if let Some(id) = m.get("automator_id").and_then(value_as_string_id) {
            if !id.is_empty() {
                live_by_id.insert(id, m.clone());
            }
        }
        let key = m
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();
        if !key.is_empty() {
            if !live_by_name.contains_key(&key) {
                live_order.push(key.clone());
            }
            live_by_name.entry(key).or_default().push(m);
        }
    };
    if let Some(arr) = live_state.as_array() {
        for item in arr {
            if let Some(m) = item.as_object().and_then(normalize_live_automator_row) {
                push_live(m);
            }
        }
    } else if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        let list_opt = ["automators", "rows", "result"]
            .iter()
            .find_map(|k| lobj.get(*k).and_then(Value::as_array));
        if let Some(arr) = list_opt {
            for item in arr {
                if let Some(m) = item.as_object().and_then(normalize_live_automator_row) {
                    push_live(m);
                }
            }
        } else {
            for (_, v) in lobj {
                if let Some(m) = v.as_object().and_then(normalize_live_automator_row) {
                    push_live(m);
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut matched_keys = HashSet::new();
    let mut matched_ids = HashSet::new();

    for item in &automators {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("enabled".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("skills".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let name = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        let name_key = name.to_lowercase();

        let explicit_id = payload
            .get("automator_id")
            .or_else(|| payload.get("keeper_uid"))
            .and_then(value_as_string_id)
            .filter(|s| !s.is_empty());

        let live_row = if let Some(ref eid) = explicit_id {
            let Some(found) = live_by_id.get(eid) else {
                let mut ch = Change::new(ChangeKind::Conflict, Some(uid_ref), "automator", name);
                ch.keeper_uid = Some(eid.clone());
                ch.after = payload;
                ch.reason = Some(format!(
                    "explicit automator_id '{eid}' not found in live state; refusing name-based fallback"
                ));
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
                continue;
            };
            matched_ids.insert(eid.clone());
            found
        } else {
            let candidates = live_by_name.get(&name_key).map(Vec::as_slice).unwrap_or(&[]);
            if candidates.is_empty() {
                let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "automator", name);
                ch.after = payload;
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
                continue;
            }
            if candidates.len() > 1 {
                let mut ch = Change::new(ChangeKind::Conflict, Some(uid_ref), "automator", name.clone());
                ch.before.insert("candidate_count".to_string(), json!(candidates.len()));
                ch.after = payload;
                ch.reason = Some(format!(
                    "ambiguous live automators named '{name}' ({} matches); specify explicit automator_id",
                    candidates.len()
                ));
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
                continue;
            }
            if let Some(lid) = candidates[0].get("automator_id").and_then(value_as_string_id) {
                matched_ids.insert(lid);
            }
            &candidates[0]
        };

        matched_keys.insert(name_key);
        let keeper_uid = live_row
            .get("automator_id")
            .and_then(value_as_string_id);

        let desired_skills = extract_automator_skills(payload.get("skills"));
        let live_skills = extract_automator_skills(live_row.get("skills"));
        let url_drifted = payload.get("url").and_then(Value::as_str).map(str::trim)
            != live_row.get("url").and_then(Value::as_str).map(str::trim);
        let enabled_drifted = payload.get("enabled") != live_row.get("enabled");
        let node_drifted = match (
            payload.get("node_id").and_then(Value::as_i64),
            live_row.get("node_id").and_then(Value::as_i64),
        ) {
            (Some(dn), Some(ln)) if ln != 0 => dn != ln,
            _ => false,
        };
        let skills_drifted = !desired_skills.is_empty() && desired_skills != live_skills;

        let kind = if url_drifted || enabled_drifted || node_drifted || skills_drifted {
            ChangeKind::Update
        } else {
            ChangeKind::Noop
        };
        let mut ch = Change::new(kind, Some(uid_ref), "automator", name);
        ch.keeper_uid = keeper_uid;
        ch.before = live_row.clone();
        ch.after = payload;
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    for key in &live_order {
        if let Some(rows) = live_by_name.get(key) {
            for live_row in rows {
                let keeper_uid = live_row
                    .get("automator_id")
                    .and_then(value_as_string_id);
                if let Some(ref kid) = keeper_uid {
                    if matched_ids.contains(kid) {
                        continue;
                    }
                } else if matched_keys.contains(key) {
                    continue;
                }
                let name = live_row
                    .get("name")
                    .and_then(value_as_string_id)
                    .unwrap_or_else(|| key.clone());
                let uid_ref = live_row.get("uid_ref").and_then(value_as_string_id);
                let owned = row_owned_by_manifest(live_row, &manifest_name);
                let (kind, reason) = if !owned {
                    (
                        ChangeKind::Skip,
                        Some(
                            "unmanaged automator (skipped; no matching manifest ownership marker)"
                                .to_string(),
                        ),
                    )
                } else if allow_delete {
                    (ChangeKind::Delete, None)
                } else {
                    (
                        ChangeKind::Skip,
                        Some(
                            "managed automator absent from manifest; pass allow_delete=True to remove"
                                .to_string(),
                        ),
                    )
                };
                let mut ch = Change::new(kind, uid_ref, "automator", name);
                ch.keeper_uid = keeper_uid;
                ch.before = live_row.clone();
                ch.reason = reason;
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            }
        }
    }

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 15. `epm-policy.v1`
// ============================================================================

fn normalize_epm_policy_enable(val: Option<&Value>) -> Option<bool> {
    match val? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_lowercase().as_str() {
            "on" | "true" | "1" => Some(true),
            "off" | "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn canonical_epm_policy_type_key(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().replace(['-', '_', ' '], "").as_str() {
        "elevation" | "privilegeelevation" => "privilegeelevation".to_string(),
        "command" | "commandline" => "commandline".to_string(),
        "fileaccess" => "fileaccess".to_string(),
        "leastprivilege" => "leastprivilege".to_string(),
        "agenticprivilegeelevation" => "agenticprivilegeelevation".to_string(),
        "agenticai" => "agenticai".to_string(),
        "agenticaccess" => "agenticaccess".to_string(),
        "keeperupdate" => "keeperupdate".to_string(),
        other => other.to_string(),
    }
}

fn canonical_epm_control_token(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "allow" | "elevate" => "ALLOW".to_string(),
        "deny" | "denied" => "DENY".to_string(),
        "audit" => "AUDIT".to_string(),
        "notify" => "NOTIFY".to_string(),
        "mfa" | "require_mfa" => "MFA".to_string(),
        "justify" | "justification" | "require_justification" => "JUSTIFY".to_string(),
        "approval" | "require_approval" => "APPROVAL".to_string(),
        "operator_approval" | "operatorapproval" => "OPERATORAPPROVAL".to_string(),
        "record" => "RECORD".to_string(),
        other => other.to_ascii_uppercase(),
    }
}

fn epm_policy_live_matches(desired: &Map<String, Value>, live: &Map<String, Value>) -> bool {
    let d_name = desired
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let l_name = live
        .get("name")
        .or_else(|| live.get("policy_name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !d_name.is_empty() && !l_name.is_empty() && d_name != l_name {
        return false;
    }

    if let Some(d_pt) = non_empty_str(desired.get("policy_type")) {
        if let Some(l_pt) = non_empty_str(live.get("policy_type")) {
            if canonical_epm_policy_type_key(d_pt) != canonical_epm_policy_type_key(l_pt) {
                return false;
            }
        }
    }

    let d_controls: Vec<&str> = desired
        .get("control")
        .or_else(|| desired.get("controls"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if d_controls.is_empty() {
        if let Some(effect) = desired.get("default_effect").and_then(Value::as_str) {
            let expected = match effect.trim().to_lowercase().as_str() {
                "allow" => vec!["ALLOW"],
                "deny" => vec!["DENY"],
                "require_mfa" => vec!["MFA"],
                "require_approval" => vec!["APPROVAL"],
                "require_justification" => vec!["JUSTIFY"],
                _ => vec!["AUDIT"],
            };
            if let Some(l_arr) = live
                .get("controls")
                .or_else(|| live.get("control"))
                .and_then(Value::as_array)
            {
                let l_norm: BTreeSet<String> = l_arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(canonical_epm_control_token)
                    .collect();
                let e_norm: BTreeSet<String> = expected.into_iter().map(ToOwned::to_owned).collect();
                if l_norm != e_norm {
                    return false;
                }
            } else if let Some(le) = live.get("default_effect").and_then(Value::as_str) {
                if le.trim() != effect.trim() {
                    return false;
                }
            }
        }
    } else {
        let d_norm: BTreeSet<String> = d_controls
            .iter()
            .map(|s| canonical_epm_control_token(s))
            .collect();
        let l_norm: BTreeSet<String> = live
            .get("controls")
            .or_else(|| live.get("control"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(canonical_epm_control_token)
            .collect();
        if d_norm != l_norm {
            return false;
        }
    }

    if let Some(want_en) = normalize_epm_policy_enable(
        desired.get("enable").or_else(|| desired.get("enabled")),
    ) {
        if let Some(got_en) = normalize_epm_policy_enable(
            live.get("enabled").or_else(|| live.get("enable")),
        ) {
            if want_en != got_en {
                return false;
            }
        }
    }
    if let Some(st) = non_empty_str(desired.get("status")) {
        let lst = non_empty_str(live.get("status")).unwrap_or("");
        if st.to_lowercase() != lst.to_lowercase() {
            return false;
        }
    }

    for k in [
        "subjects",
        "actions",
        "applications",
        "application_patterns",
        "users",
        "target_users",
        "target_groups",
        "roles",
        "teams",
        "collections",
        "machines",
        "date",
        "time",
        "day",
        "risk_level",
        "extension",
    ] {
        if let Some(dv) = desired.get(k) {
            if live.get(k) != Some(dv) {
                return false;
            }
        }
    }
    true
}

fn plan_epm_policy(doc: &Value, live_state: &Value, allow_delete: bool) -> Result<Plan, KmError> {
    let manifest_name = "epm-policy.v1";
    let policies = doc
        .get("policies")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut order = Vec::new();
    for item in &policies {
        if let Some(m) = item.as_object() {
            if let Some(u) = non_empty_str(m.get("uid_ref")).or_else(|| non_empty_str(m.get("name")))
            {
                order.push(u.to_string());
            }
        }
    }

    let mut live_rules: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut live_key_order: Vec<String> = Vec::new();
    let mut snapshot_conflicts: Vec<Change> = Vec::new();

    if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        if let Some(arr) = lobj.get("policies").and_then(Value::as_array) {
            let mut by_key: HashMap<String, Vec<Map<String, Value>>> = HashMap::new();
            let mut order_keys: Vec<String> = Vec::new();
            for row in arr {
                let Some(rm) = row.as_object() else {
                    continue;
                };
                let norm = strip_nulls_map(rm);
                let key_opt = norm
                    .get("uid_ref")
                    .or_else(|| norm.get("name"))
                    .or_else(|| norm.get("policy_name"))
                    .or_else(|| norm.get("policy_id"))
                    .and_then(value_as_string_id);
                if let Some(k) = key_opt {
                    if !by_key.contains_key(&k) {
                        order_keys.push(k.clone());
                    }
                    by_key.entry(k).or_default().push(norm);
                }
            }
            for k in order_keys {
                if let Some(rows) = by_key.remove(&k) {
                    if rows.len() > 1 {
                        let first = &rows[0];
                        let title = first
                            .get("name")
                            .or_else(|| first.get("policy_name"))
                            .and_then(value_as_string_id)
                            .unwrap_or_else(|| k.clone());
                        let mut ch = Change::new(
                            ChangeKind::Conflict,
                            Some(k.clone()),
                            "epm_policy_rule",
                            title,
                        );
                        ch.keeper_uid = first.get("policy_id").and_then(value_as_string_id);
                        ch.before.insert("key".to_string(), Value::String(k.clone()));
                        ch.before.insert("count".to_string(), json!(rows.len()));
                        ch.reason = Some(format!("duplicate live EPM policy key: {k}"));
                        snapshot_conflicts.push(ch);
                    } else if let Some(single) = rows.into_iter().next() {
                        live_key_order.push(k.clone());
                        live_rules.insert(k, single);
                    }
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    live_key_order.push(k.clone());
                    live_rules.insert(k.clone(), m.clone());
                }
            }
        }
    }

    let conflict_keys: HashSet<String> = snapshot_conflicts
        .iter()
        .filter_map(|c| c.uid_ref.clone())
        .collect();
    let mut changes = snapshot_conflicts;
    let mut matched_live_keys: HashSet<String> = HashSet::new();

    for (idx, item) in policies.iter().enumerate() {
        let Some(raw) = item.as_object() else {
            continue;
        };
        // `exclude_none=True, exclude_unset=True` + `_preserve_omitted_audit_default`
        let mut payload = strip_nulls_map(raw);
        let has_control = payload
            .get("control")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false);
        if !has_control && !raw.contains_key("default_effect") {
            payload.insert(
                "default_effect".to_string(),
                Value::String("audit".to_string()),
            );
        }

        let uid_ref = payload
            .get("uid_ref")
            .or_else(|| payload.get("name"))
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("epm-policy.policies.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        if conflict_keys.contains(&uid_ref) || conflict_keys.contains(&title) {
            continue;
        }

        let mut matched_key_and_row: Option<(String, &Map<String, Value>)> = None;
        if let Some(r) = live_rules.get(&uid_ref) {
            matched_key_and_row = Some((uid_ref.clone(), r));
        } else if let Some(r) = live_rules.get(&title) {
            matched_key_and_row = Some((title.clone(), r));
        } else {
            for (lk, lr) in &live_rules {
                if matched_live_keys.contains(lk) {
                    continue;
                }
                let lr_name = lr
                    .get("name")
                    .or_else(|| lr.get("policy_name"))
                    .and_then(Value::as_str);
                let lr_uid = lr.get("uid_ref").and_then(Value::as_str);
                if lr_uid == Some(uid_ref.as_str()) || lr_name == Some(title.as_str()) {
                    matched_key_and_row = Some((lk.clone(), lr));
                    break;
                }
            }
        }

        let Some((mkey, live_row)) = matched_key_and_row else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "epm_policy_rule", title);
            ch.after = payload;
            changes.push(ch);
            continue;
        };

        matched_live_keys.insert(mkey);
        let keeper_uid = live_row
            .get("policy_id")
            .or_else(|| live_row.get("keeper_uid"))
            .and_then(value_as_string_id);
        let kind = if epm_policy_live_matches(&payload, live_row) {
            ChangeKind::Noop
        } else {
            ChangeKind::Update
        };
        let mut ch = Change::new(kind, Some(uid_ref), "epm_policy_rule", title);
        ch.keeper_uid = keeper_uid;
        ch.before = live_row.clone();
        ch.after = payload;
        changes.push(ch);
    }

    let expected_manifest = non_empty_str(doc.get("name")).unwrap_or(manifest_name);
    for lk in &live_key_order {
        if matched_live_keys.contains(lk) {
            continue;
        }
        if let Some(lrow) = live_rules.get(lk) {
            let uid_ref = lrow
                .get("uid_ref")
                .and_then(value_as_string_id)
                .unwrap_or_else(|| lk.clone());
            let title = lrow
                .get("name")
                .or_else(|| lrow.get("policy_name"))
                .and_then(value_as_string_id)
                .unwrap_or_else(|| uid_ref.clone());
            let owned = row_owned_by_manifest(lrow, expected_manifest)
                || (expected_manifest != manifest_name && row_owned_by_manifest(lrow, manifest_name));
            let (kind, reason) = if !owned {
                (
                    ChangeKind::Skip,
                    Some(
                        "unmanaged epm_policy_rule (skipped; no matching manifest ownership marker)"
                            .to_string(),
                    ),
                )
            } else if allow_delete {
                (ChangeKind::Delete, None)
            } else {
                (
                    ChangeKind::Skip,
                    Some(
                        "managed epm_policy_rule absent from manifest; pass --allow-delete to remove"
                            .to_string(),
                    ),
                )
            };
            let mut ch = Change::new(kind, Some(uid_ref), "epm_policy_rule", title);
            ch.keeper_uid = lrow
                .get("policy_id")
                .or_else(|| lrow.get("keeper_uid"))
                .and_then(value_as_string_id);
            ch.before = lrow.clone();
            ch.reason = reason;
            changes.push(ch);
        }
    }

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 16. `keeper-epm.v1`
// ============================================================================

#[derive(Clone)]
struct EpmObject {
    key: String,
    key_field: &'static str,
    resource_type: &'static str,
    uid_ref: String,
    title: String,
    keeper_uid: Option<String>,
    owned: bool,
    payload: Map<String, Value>,
}

const KEEPER_EPM_BLOCKS: &[(&str, &str)] = &[
    ("watchlists", "epm_watchlist"),
    ("policies", "epm_policy"),
    ("approvers", "epm_approver"),
    ("audit_config", "epm_audit_config"),
    ("deployments", "epm_deployment"),
    ("agents", "epm_agent"),
    ("approvals", "epm_approval"),
    ("collection_links", "epm_collection_link"),
];

const KEEPER_EPM_EXTENDED_ARRAY_BLOCKS: &[&str] = &[
    "deployments",
    "agents",
    "approvals",
    "collection_links",
];

fn build_keeper_epm_object(
    block: &str,
    raw: &Map<String, Value>,
    owned: bool,
) -> Option<EpmObject> {
    let (_, resource_type) = KEEPER_EPM_BLOCKS
        .iter()
        .find(|&&(b, _)| b == block)
        .copied()?;

    let mut keeper_uid = raw.get("keeper_uid").and_then(value_as_string_id);
    match block {
        "watchlists" | "approvers" | "audit_config" => {
            if keeper_uid.is_none() {
                keeper_uid = raw.get("id").and_then(value_as_string_id);
            }
        }
        "policies" => {
            if keeper_uid.is_none() {
                keeper_uid = raw
                    .get("policy_id")
                    .or_else(|| raw.get("id"))
                    .and_then(value_as_string_id);
            }
        }
        "deployments" => {
            if keeper_uid.is_none() {
                keeper_uid = raw.get("deployment_uid").and_then(value_as_string_id);
            }
        }
        "agents" => {
            if keeper_uid.is_none() {
                keeper_uid = raw.get("agent_uid").and_then(value_as_string_id);
            }
        }
        "approvals" => {
            if keeper_uid.is_none() {
                keeper_uid = raw
                    .get("approval_uid")
                    .or_else(|| raw.get("uid_ref"))
                    .and_then(value_as_string_id);
            }
        }
        "collection_links" => {
            if keeper_uid.is_none() {
                let col = raw
                    .get("collection_uid")
                    .or_else(|| raw.get("collection_uid_ref"))
                    .and_then(value_as_string_id);
                let ltype = raw.get("link_type").and_then(value_as_string_id);
                let luid = raw
                    .get("link_uid")
                    .or_else(|| raw.get("link_uid_ref"))
                    .or_else(|| raw.get("target_uid"))
                    .and_then(value_as_string_id);
                if let (Some(c), Some(t), Some(l)) = (col, ltype, luid) {
                    keeper_uid = Some(format!("{c}:{t}:{l}"));
                }
            }
        }
        _ => {}
    }

    let readonly_keys: &[&str] = match block {
        "audit_config" => &["uid_ref"],
        "deployments" => &["created", "modified", "deployment_uid", "enabled"],
        "agents" => &["created", "modified", "agent_uid", "enabled", "properties"],
        "approvals" => &[
            "created",
            "modified",
            "approval_uid",
            "approval_type",
            "approval_type_name",
            "agent_uid",
            "enterprise_user_id",
            "account_info",
            "application_info",
            "justification",
            "expire_in",
        ],
        "collection_links" => &["link_type_id"],
        _ => &[],
    };

    let mut payload = Map::new();
    for (k, v) in raw {
        if !v.is_null()
            && !matches!(
                k.as_str(),
                "keeper_uid"
                    | "marker"
                    | "_marker"
                    | "_ownership"
                    | "id"
                    | "policy_id"
                    | "km_kind"
                    | "manifest"
            )
            && !readonly_keys.contains(&k.as_str())
        {
            payload.insert(k.clone(), normalise_value(v));
        }
    }
    match block {
        "watchlists" => {
            payload
                .entry("description".to_string())
                .or_insert_with(|| Value::String(String::new()));
            payload
                .entry("entries".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
        }
        "policies" => {
            if let Some(pt) = payload
                .get("policy_type")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            {
                let canonical = match canonical_epm_policy_type_key(&pt).as_str() {
                    "privilegeelevation" => "PrivilegeElevation".to_string(),
                    "commandline" => "CommandLine".to_string(),
                    "fileaccess" => "FileAccess".to_string(),
                    "leastprivilege" => "LeastPrivilege".to_string(),
                    "agenticprivilegeelevation" => "AgenticPrivilegeElevation".to_string(),
                    "agenticai" => "AgenticAi".to_string(),
                    "agenticaccess" => "AgenticAccess".to_string(),
                    "keeperupdate" => "KeeperUpdate".to_string(),
                    _ => pt,
                };
                payload.insert("policy_type".to_string(), Value::String(canonical));
            }
            if let Some(ctrls) = payload
                .remove("control")
                .or_else(|| payload.get("controls").cloned())
                .and_then(|v| v.as_array().cloned())
            {
                let norm_ctrls: Vec<Value> = ctrls
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| Value::String(canonical_epm_control_token(s)))
                    .collect();
                if !norm_ctrls.is_empty() {
                    payload.insert("controls".to_string(), Value::Array(norm_ctrls));
                }
            }
            if let Some(en) = normalize_epm_policy_enable(
                payload.get("enable").or_else(|| payload.get("enabled")),
            ) {
                payload.remove("enable");
                payload.insert("enabled".to_string(), Value::Bool(en));
            }
            payload
                .entry("target_users".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            payload
                .entry("target_groups".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            payload
                .entry("application_patterns".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
        }
        "approvers" => {
            payload
                .entry("scope_uid_refs".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
        }
        "deployments" => {
            let derived_disabled = raw
                .get("disabled")
                .and_then(Value::as_bool)
                .or_else(|| raw.get("enabled").and_then(Value::as_bool).map(|b| !b))
                .unwrap_or(false);
            payload.insert("disabled".to_string(), Value::Bool(derived_disabled));
            if let Some(u) = payload
                .get("uid_ref")
                .or_else(|| payload.get("name"))
                .or_else(|| raw.get("deployment_uid"))
                .and_then(value_as_string_id)
            {
                payload
                    .entry("uid_ref".to_string())
                    .or_insert_with(|| Value::String(u.clone()));
                payload
                    .entry("name".to_string())
                    .or_insert_with(|| Value::String(u));
            }
        }
        "agents" => {
            let derived_disabled = raw
                .get("disabled")
                .and_then(Value::as_bool)
                .or_else(|| raw.get("enabled").and_then(Value::as_bool).map(|b| !b))
                .unwrap_or(false);
            payload.insert("disabled".to_string(), Value::Bool(derived_disabled));
            if payload
                .get("deployment_uid")
                .and_then(Value::as_str)
                .is_some_and(str::is_empty)
            {
                payload.remove("deployment_uid");
            }
            if let Some(u) = payload
                .get("uid_ref")
                .or_else(|| payload.get("machine_id"))
                .or_else(|| raw.get("agent_uid"))
                .and_then(value_as_string_id)
            {
                payload
                    .entry("uid_ref".to_string())
                    .or_insert_with(|| Value::String(u.clone()));
                payload
                    .entry("machine_id".to_string())
                    .or_insert_with(|| Value::String(u));
            }
        }
        "approvals" => {
            if let Some(u) = payload
                .get("uid_ref")
                .or_else(|| raw.get("approval_uid"))
                .and_then(value_as_string_id)
            {
                payload
                    .entry("uid_ref".to_string())
                    .or_insert_with(|| Value::String(u));
            }
        }
        "collection_links" => {
            if !payload.contains_key("uid_ref") {
                if let Some(ref coord) = keeper_uid {
                    payload.insert("uid_ref".to_string(), Value::String(coord.clone()));
                }
            }
        }
        _ => {}
    }

    if block == "audit_config" {
        return Some(EpmObject {
            key: "audit_config:singleton".to_string(),
            key_field: "_singleton",
            resource_type,
            uid_ref: "audit_config".to_string(),
            title: "audit_config".to_string(),
            keeper_uid,
            owned,
            payload,
        });
    }

    let uid_ref = payload.get("uid_ref").and_then(value_as_string_id)?;
    let title = payload
        .get("name")
        .or_else(|| payload.get("machine_id"))
        .and_then(value_as_string_id)
        .unwrap_or_else(|| uid_ref.clone());

    Some(EpmObject {
        key: format!("{block}:{uid_ref}"),
        key_field: "uid_ref",
        resource_type,
        uid_ref,
        title,
        keeper_uid,
        owned,
        payload,
    })
}

fn plan_keeper_epm(doc: &Value, live_state: &Value, allow_delete: bool) -> Result<Plan, KmError> {
    let manifest_name = "keeper-epm.v1";
    let expected_manifest = non_empty_str(doc.get("name")).unwrap_or(manifest_name);
    let mut order: Vec<String> = Vec::new();
    let mut desired_list: Vec<EpmObject> = Vec::new();
    let mut desired_by_key: HashMap<String, EpmObject> = HashMap::new();

    for block in ["watchlists", "policies", "approvers"] {
        for item in doc
            .get(block)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(m) = item.as_object() {
                if let Some(obj) = build_keeper_epm_object(block, m, false) {
                    order.push(obj.uid_ref.clone());
                    desired_by_key.insert(obj.key.clone(), obj.clone());
                    desired_list.push(obj);
                }
            }
        }
    }
    if let Some(ac) = doc.get("audit_config").and_then(Value::as_object) {
        if let Some(obj) = build_keeper_epm_object("audit_config", ac, false) {
            order.push("audit_config".to_string());
            desired_by_key.insert(obj.key.clone(), obj.clone());
            desired_list.push(obj);
        }
    }
    for &block in KEEPER_EPM_EXTENDED_ARRAY_BLOCKS {
        for item in doc
            .get(block)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(m) = item.as_object() {
                if let Some(obj) = build_keeper_epm_object(block, m, false) {
                    order.push(obj.uid_ref.clone());
                    desired_by_key.insert(obj.key.clone(), obj.clone());
                    desired_list.push(obj);
                }
            }
        }
    }

    let is_epm_row_owned = |m: &Map<String, Value>| -> bool {
        row_owned_by_manifest(m, expected_manifest)
            || (expected_manifest != manifest_name && row_owned_by_manifest(m, manifest_name))
    };

    let mut grouped_live: HashMap<String, Vec<EpmObject>> = HashMap::new();
    let mut live_key_order: Vec<String> = Vec::new();
    if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        for block in ["watchlists", "policies", "approvers"] {
            if let Some(arr) = lobj.get(block).and_then(Value::as_array) {
                for item in arr {
                    if let Some(m) = item.as_object() {
                        if let Some(obj) =
                            build_keeper_epm_object(block, m, is_epm_row_owned(m))
                        {
                            if !grouped_live.contains_key(&obj.key) {
                                live_key_order.push(obj.key.clone());
                            }
                            grouped_live.entry(obj.key.clone()).or_default().push(obj);
                        }
                    }
                }
            }
        }
        if let Some(ac) = lobj.get("audit_config").and_then(Value::as_object) {
            if let Some(obj) = build_keeper_epm_object("audit_config", ac, is_epm_row_owned(ac)) {
                if !grouped_live.contains_key(&obj.key) {
                    live_key_order.push(obj.key.clone());
                }
                grouped_live.entry(obj.key.clone()).or_default().push(obj);
            }
        }
        for &block in KEEPER_EPM_EXTENDED_ARRAY_BLOCKS {
            if doc.get(block).is_none() {
                continue;
            }
            if let Some(arr) = lobj.get(block).and_then(Value::as_array) {
                for item in arr {
                    if let Some(m) = item.as_object() {
                        if let Some(obj) =
                            build_keeper_epm_object(block, m, is_epm_row_owned(m))
                        {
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

    let mut live_single: HashMap<String, EpmObject> = HashMap::new();
    let mut duplicate_live: Vec<Vec<EpmObject>> = Vec::new();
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

    let mut changes = Vec::new();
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
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        };

        let (before_delta, after_delta) = field_delta(&lobj.payload, &dobj.payload, dobj.key_field);
        if !before_delta.is_empty() || !after_delta.is_empty() {
            let mut ch = Change::new(
                ChangeKind::Update,
                Some(dobj.uid_ref.clone()),
                dobj.resource_type,
                &dobj.title,
            );
            ch.keeper_uid = lobj.keeper_uid.clone();
            // Populate full before/after payloads so provider full-replacement updates
            // (collections/policies) never wipe unchanged fields like name/entries/description.
            ch.before = lobj.payload.clone();
            ch.after = dobj.payload.clone();
            ch.manifest_name = Some(manifest_name.to_string());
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
            ch.manifest_name = Some(manifest_name.to_string());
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
                        "unmanaged EPM object (skipped; no matching manifest ownership marker)"
                            .to_string(),
                    ),
                )
            } else if allow_delete {
                (ChangeKind::Delete, None)
            } else {
                (
                    ChangeKind::Skip,
                    Some(
                        "managed EPM object absent from manifest; pass allow_delete=True to remove"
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
            ch.manifest_name = Some(manifest_name.to_string());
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
            ch.reason = Some(format!("duplicate live EPM object key: {}", first.key));
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    changes.sort_by(|a, b| {
        let block_rank = |rt: &str| -> usize {
            KEEPER_EPM_BLOCKS
                .iter()
                .position(|&(_, r)| r == rt)
                .unwrap_or(KEEPER_EPM_BLOCKS.len())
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
// 17. `cloud-jit.v1`
// ============================================================================

fn plan_cloud_jit(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "cloud-jit").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["policies"],
        "cloud-jit.v1 live readback requires {'policies': [...]} snapshot or None",
    )?;
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        if let Some(Value::Object(aws)) = payload.get_mut("aws") {
            aws.entry("duration_hours".to_string())
                .or_insert_with(|| json!(1));
        }
        if let Some(Value::Object(azure)) = payload.get_mut("azure") {
            azure
                .entry("duration_hours".to_string())
                .or_insert_with(|| json!(1));
            azure
                .entry("require_mfa".to_string())
                .or_insert(Value::Bool(true));
        }
        if let Some(Value::Object(gcp)) = payload.get_mut("gcp") {
            gcp.entry("duration_hours".to_string())
                .or_insert_with(|| json!(1));
        }
        payload
            .entry("require_keeper_session".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("audit_log".to_string())
            .or_insert(Value::Bool(true));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.policies.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "cloud_jit_policy",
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
        "cloud_jit_policy",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 18. `keeper-privileged-access.v1`
// ============================================================================

fn ref_leaf_str(s: &str) -> Result<&str, KmError> {
    if s.trim().is_empty() {
        return Ok("");
    }
    crate::canonical_ref::canonical_ref_key_if_known(s)
        .map_err(|err| KmError::reference(err.to_string(), Some(s.to_string())))
}

fn plan_privileged_access(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "keeper-privileged-access").to_string();
    let manifest_pam_cfg = non_empty_str(doc.get("pam_configuration_uid_ref")).map(ToOwned::to_owned);

    let raw_users = doc
        .get("users")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let raw_groups = doc
        .get("groups")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let raw_memberships = doc
        .get("group_memberships")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut order = Vec::new();
    for item in raw_users
        .iter()
        .chain(raw_groups.iter())
        .chain(raw_memberships.iter())
    {
        if let Some(u) = item.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
            order.push(u.to_string());
        }
    }

    // Index live state (`users`, `groups`, `group_memberships` or flat dict)
    let mut live_users: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut live_groups: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut live_memberships: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut live_memberships_by_pair: HashMap<(String, String), Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();

    if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        let has_blocks = ["users", "groups", "group_memberships"]
            .iter()
            .any(|k| lobj.contains_key(*k));
        if has_blocks {
            for item in lobj
                .get("users")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(m) = item.as_object() {
                    let mut primary = String::new();
                    for k in ["uid_ref", "principal", "email", "username", "name"] {
                        if let Some(v) = m.get(k).and_then(value_as_string_id) {
                            if primary.is_empty() {
                                primary = v.clone();
                            }
                            live_users.insert(v.to_lowercase(), m.clone());
                        }
                    }
                    raw_live_rows.push((primary, m.clone()));
                }
            }
            for item in lobj
                .get("groups")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(m) = item.as_object() {
                    let mut primary = String::new();
                    for k in ["uid_ref", "name", "group_name"] {
                        if let Some(v) = m.get(k).and_then(value_as_string_id) {
                            if primary.is_empty() {
                                primary = v.clone();
                            }
                            live_groups.insert(v.to_lowercase(), m.clone());
                        }
                    }
                    raw_live_rows.push((primary, m.clone()));
                }
            }
            for item in lobj
                .get("group_memberships")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(m) = item.as_object() {
                    let u = m
                        .get("uid_ref")
                        .and_then(value_as_string_id)
                        .unwrap_or_default();
                    if !u.is_empty() {
                        crate::insert_unique(
                            &mut live_memberships,
                            u.to_lowercase(),
                            m.clone(),
                            "privileged_access live_memberships (uid_ref)",
                        )?;
                    }
                    if let (Some(p), Some(g)) = (
                        m.get("_resolved_principal")
                            .or_else(|| m.get("principal"))
                            .and_then(Value::as_str),
                        m.get("_resolved_group_name")
                            .or_else(|| m.get("group_name"))
                            .and_then(Value::as_str),
                    ) {
                        crate::insert_unique(
                            &mut live_memberships_by_pair,
                            (p.to_lowercase(), g.to_lowercase()),
                            m.clone(),
                            "privileged_access live_memberships (principal, group_name)",
                        )?;
                    }
                    raw_live_rows.push((u, m.clone()));
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    live_users.insert(k.to_lowercase(), m.clone());
                    live_groups.insert(k.to_lowercase(), m.clone());
                    live_memberships.insert(k.to_lowercase(), m.clone());
                    raw_live_rows.push((k.clone(), m.clone()));
                }
            }
        }
    }

    let mut user_by_leaf: HashMap<String, (String, Option<String>)> = HashMap::new();
    let mut group_by_leaf: HashMap<String, String> = HashMap::new();
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for item in &raw_users {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("provider".to_string())
            .or_insert_with(|| Value::String("generic".to_string()));
        payload
            .entry("enabled".to_string())
            .or_insert(Value::Bool(true));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let principal = payload
            .get("principal")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        let effective_cfg = non_empty_str(payload.get("pam_configuration_uid_ref"))
            .map(ToOwned::to_owned)
            .or_else(|| manifest_pam_cfg.clone());
        if let Some(ref cfg) = effective_cfg {
            payload.insert("_pam_config_uid".to_string(), Value::String(cfg.clone()));
        }

        user_by_leaf.insert(
            ref_leaf_str(&uid_ref)?.to_string(),
            (principal.clone(), effective_cfg),
        );

        let lrow = live_users
            .get(&uid_ref.to_lowercase())
            .or_else(|| live_users.get(&principal.to_lowercase()));
        if let Some(lr) = lrow {
            matched_rows.push(lr.clone());
            let drifted = ["provider", "enabled"]
                .iter()
                .any(|&k| lr.contains_key(k) && lr.get(k) != payload.get(k));
            let kind = if drifted {
                ChangeKind::Update
            } else {
                ChangeKind::Noop
            };
            let mut ch = Change::new(kind, Some(uid_ref), "privileged_user", principal);
            ch.keeper_uid = extract_keeper_uid_from_row(lr);
            ch.before = lr.clone();
            ch.after = payload;
            if kind == ChangeKind::Noop {
                ch.reason = Some("no drift".to_string());
            }
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        } else {
            let mut ch =
                Change::new(ChangeKind::Create, Some(uid_ref), "privileged_user", principal);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    }

    for item in &raw_groups {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("provider".to_string())
            .or_insert_with(|| Value::String("generic".to_string()));
        payload
            .entry("enabled".to_string())
            .or_insert(Value::Bool(true));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let name = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        crate::insert_unique(
            &mut group_by_leaf,
            ref_leaf_str(&uid_ref)?.to_string(),
            name.clone(),
            "privileged_access group_by_leaf",
        )?;

        let lrow = live_groups
            .get(&uid_ref.to_lowercase())
            .or_else(|| live_groups.get(&name.to_lowercase()));
        if let Some(lr) = lrow {
            matched_rows.push(lr.clone());
            let drifted = ["provider", "enabled"]
                .iter()
                .any(|&k| lr.contains_key(k) && lr.get(k) != payload.get(k));
            let kind = if drifted {
                ChangeKind::Update
            } else {
                ChangeKind::Noop
            };
            let mut ch = Change::new(kind, Some(uid_ref), "privileged_group", name);
            ch.keeper_uid = extract_keeper_uid_from_row(lr);
            ch.before = lr.clone();
            ch.after = payload;
            if kind == ChangeKind::Noop {
                ch.reason = Some("no drift".to_string());
            }
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "privileged_group", name);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    }

    for item in &raw_memberships {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let user_leaf = match payload.get("user_uid_ref").and_then(Value::as_str) {
            Some(s) => ref_leaf_str(s)?.to_string(),
            None => String::new(),
        };
        let group_leaf = match payload.get("group_uid_ref").and_then(Value::as_str) {
            Some(s) => ref_leaf_str(s)?.to_string(),
            None => String::new(),
        };

        let mut resolved_principal = String::new();
        if let Some((princ, u_cfg)) = user_by_leaf.get(user_leaf.as_str()) {
            resolved_principal = princ.clone();
            payload.insert(
                "_resolved_principal".to_string(),
                Value::String(princ.clone()),
            );
            if let Some(cfg) = u_cfg.as_ref().or(manifest_pam_cfg.as_ref()) {
                payload.insert("_pam_config_uid".to_string(), Value::String(cfg.clone()));
            }
        }
        let mut resolved_group = String::new();
        if let Some(gname) = group_by_leaf.get(group_leaf.as_str()) {
            resolved_group = gname.clone();
            payload.insert(
                "_resolved_group_name".to_string(),
                Value::String(gname.clone()),
            );
        }

        let pair_key = (
            resolved_principal.to_lowercase(),
            resolved_group.to_lowercase(),
        );
        let lrow = live_memberships
            .get(&uid_ref.to_lowercase())
            .or_else(|| live_memberships_by_pair.get(&pair_key));

        if let Some(lr) = lrow {
            matched_rows.push(lr.clone());
            let eq = payload
                .iter()
                .filter(|(k, _)| !k.starts_with('_') && k.as_str() != "uid_ref")
                .all(|(k, v)| !lr.contains_key(k) || lr.get(k) == Some(v));
            let kind = if eq {
                ChangeKind::Noop
            } else {
                ChangeKind::Update
            };
            let mut ch = Change::new(
                kind,
                Some(uid_ref.clone()),
                "privileged_group_membership",
                &uid_ref,
            );
            ch.keeper_uid = extract_keeper_uid_from_row(lr);
            ch.before = lr.clone();
            ch.after = payload;
            if kind == ChangeKind::Noop {
                ch.reason = Some("no drift".to_string());
            }
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        } else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(uid_ref.clone()),
                "privileged_group_membership",
                &uid_ref,
            );
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    }

    append_orphan_deletes_from_rows(
        &mut changes,
        &raw_live_rows,
        &matched_rows,
        "privileged_user",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 19. `keeper-saas-rotation.v1`
// ============================================================================

fn plan_saas_rotation(doc: &Value, live_state: &Value, allow_delete: bool) -> Result<Plan, KmError> {
    let manifest_name = "keeper-saas-rotation";
    let rotations = doc
        .get("rotations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let bindings = doc
        .get("bindings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut order = Vec::new();
    for item in rotations.iter().chain(bindings.iter()) {
        if let Some(u) = item.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
            order.push(u.to_string());
        }
    }

    let mut live_by_uid: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut live_by_name: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();

    if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        let has_blocks = lobj.contains_key("rotations") || lobj.contains_key("bindings");
        if has_blocks {
            for block in ["rotations", "bindings"] {
                if let Some(arr) = lobj.get(block).and_then(Value::as_array) {
                    for (idx, item) in arr.iter().enumerate() {
                        if let Some(m) = item.as_object() {
                            let u = m
                                .get("uid_ref")
                                .or_else(|| m.get("keeper_uid"))
                                .and_then(value_as_string_id)
                                .unwrap_or_else(|| format!("{block}.{idx}"));
                            live_by_uid.insert(u.clone(), m.clone());
                            if let Some(n) = non_empty_str(m.get("name")) {
                                live_by_name.insert(n.to_string(), m.clone());
                            }
                            raw_live_rows.push((u, m.clone()));
                        }
                    }
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    let u = m
                        .get("keeper_uid")
                        .or_else(|| m.get("record_uid"))
                        .or_else(|| m.get("uid_ref"))
                        .and_then(value_as_string_id)
                        .unwrap_or_else(|| k.clone());
                    live_by_uid.insert(u.clone(), m.clone());
                    live_by_uid.insert(k.clone(), m.clone());
                    if let Some(n) = non_empty_str(m.get("name")) {
                        live_by_name.insert(n.to_string(), m.clone());
                    }
                    raw_live_rows.push((u, m.clone()));
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();
    let mut rotation_name_by_ref: HashMap<String, String> = HashMap::new();

    for item in &rotations {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("enabled".to_string())
            .or_insert(Value::Bool(true));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let name = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        rotation_name_by_ref.insert(uid_ref.clone(), name.clone());

        let lrow = live_by_uid
            .get(&uid_ref)
            .or_else(|| live_by_name.get(&name));
        let Some(lr) = lrow else {
            let mut ch =
                Change::new(ChangeKind::Create, Some(uid_ref), "saas_rotation_config", name);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        };

        matched_rows.push(lr.clone());
        let is_match = ["name", "provider", "schedule", "enabled"]
            .iter()
            .filter(|&&k| payload.contains_key(k))
            .all(|&k| lr.get(k) == payload.get(k));
        let kind = if is_match {
            ChangeKind::Noop
        } else {
            ChangeKind::Update
        };
        let mut ch = Change::new(kind, Some(uid_ref), "saas_rotation_config", name);
        ch.keeper_uid = extract_keeper_uid_from_row(lr);
        ch.before = lr.clone();
        ch.after = payload;
        if kind == ChangeKind::Noop {
            ch.reason = Some("no drift".to_string());
        }
        ch.manifest_name = Some(manifest_name.to_string());
        changes.push(ch);
    }

    for item in &bindings {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let payload = strip_nulls_map(raw);
        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();

        if let Some(direct_lr) = live_by_uid.get(&uid_ref) {
            matched_rows.push(direct_lr.clone());
            let eq = payload
                .iter()
                .filter(|(k, _)| k.as_str() != "uid_ref")
                .all(|(k, v)| direct_lr.get(k) == Some(v));
            let kind = if eq {
                ChangeKind::Noop
            } else {
                ChangeKind::Update
            };
            let mut ch = Change::new(
                kind,
                Some(uid_ref.clone()),
                "saas_rotation_binding",
                &uid_ref,
            );
            ch.keeper_uid = extract_keeper_uid_from_row(direct_lr);
            ch.before = direct_lr.clone();
            ch.after = payload;
            if kind == ChangeKind::Noop {
                ch.reason = Some("no drift".to_string());
            }
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        }

        let rot_leaf = match payload.get("rotation_uid_ref").and_then(Value::as_str) {
            Some(s) => ref_leaf_str(s)?,
            None => "",
        };
        let rec_leaf = match payload.get("record_uid_ref").and_then(Value::as_str) {
            Some(s) => ref_leaf_str(s)?,
            None => "",
        };
        let account = payload
            .get("account")
            .and_then(Value::as_str)
            .unwrap_or("");
        let parent_live = live_by_uid.get(rot_leaf).or_else(|| {
            rotation_name_by_ref
                .get(rot_leaf)
                .and_then(|n| live_by_name.get(n))
        });

        let bound_in_parent = parent_live
            .map(|plr| {
                let in_users = plr
                    .get("user_uids")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().any(|v| v.as_str() == Some(rec_leaf)))
                    .unwrap_or(false);
                let in_accs = !account.is_empty()
                    && plr
                        .get("accounts")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().any(|v| v.as_str() == Some(account)))
                        .unwrap_or(false);
                in_users || in_accs
            })
            .unwrap_or(false);

        if bound_in_parent {
            let plr = parent_live.unwrap();
            let mut ch = Change::new(
                ChangeKind::Noop,
                Some(uid_ref.clone()),
                "saas_rotation_binding",
                &uid_ref,
            );
            ch.keeper_uid = extract_keeper_uid_from_row(plr);
            ch.before = plr.clone();
            ch.after = payload;
            ch.reason = Some("no drift".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(uid_ref.clone()),
                "saas_rotation_binding",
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
        "saas_rotation_config",
        manifest_name,
        expected_manifest,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 20. `keeper-integrations-identity.v1`
// ============================================================================

#[derive(Clone)]
struct IdentityObject {
    block: &'static str,
    key: String,
    key_field: &'static str,
    resource_type: &'static str,
    uid_ref: String,
    title: String,
    keeper_uid: Option<String>,
    owned: bool,
    payload: Map<String, Value>,
}

const IDENTITY_BLOCKS: &[(&str, &str)] = &[
    ("domains", "identity_domain"),
    ("scim", "identity_scim"),
    ("api_keys", "identity_api_key"),
    ("automators", "identity_automator"),
    ("sso_providers", "identity_sso_provider"),
    ("outbound_email", "identity_outbound_email"),
];

fn roles_from_readback(val: &Value) -> Vec<Value> {
    let mut roles: Vec<(String, String)> = Vec::new();
    let parts: Vec<Value> = match val {
        Value::String(s) => s
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| Value::String(p.to_string()))
            .collect(),
        Value::Array(arr) => arr.clone(),
        other => vec![other.clone()],
    };
    for part in parts {
        let (name, raw_action) = if let Some(m) = part.as_object() {
            let n = m
                .get("name")
                .or_else(|| m.get("role_name"))
                .or_else(|| m.get("apiIntegrationTypeName"))
                .or_else(|| m.get("api_integration_type_name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_uppercase();
            let a = m
                .get("action")
                .or_else(|| m.get("actionType"))
                .or_else(|| m.get("action_type"))
                .map(scalar_sort_string)
                .unwrap_or_else(|| "read".to_string());
            (n, a)
        } else if let Some(s) = part.as_str() {
            let (n, a) = match s.split_once(':') {
                Some((l, r)) => (l.trim().to_uppercase(), r.trim().to_string()),
                None => (s.trim().to_uppercase(), "read".to_string()),
            };
            (n, a)
        } else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let action = match raw_action.trim().to_lowercase().as_str() {
            "2" | "read_write" | "read-write" | "readwrite" | "rw" => "read_write",
            _ => "read",
        };
        roles.push((name, action.to_string()));
    }
    roles.sort();
    roles
        .into_iter()
        .map(|(n, a)| {
            let mut m = Map::new();
            m.insert("action".to_string(), Value::String(a));
            m.insert("name".to_string(), Value::String(n));
            Value::Object(m)
        })
        .collect()
}

fn normalise_identity_payload(block: &str, raw: &Map<String, Value>, from_manifest: bool) -> Map<String, Value> {
    let mut pre = Map::new();
    for (k, v) in raw {
        if !v.is_null()
            && !matches!(
                k.as_str(),
                "keeper_uid" | "marker" | "_marker" | "_ownership"
            )
        {
            pre.insert(k.clone(), v.clone());
        }
    }
    if block == "api_keys" {
        if !pre.contains_key("roles") {
            if let Some(integ) = pre.get("integration") {
                pre.insert("roles".to_string(), Value::Array(roles_from_readback(integ)));
            }
        } else if let Some(Value::Array(arr)) = pre.get_mut("roles") {
            for r in arr.iter_mut() {
                if let Some(rm) = r.as_object_mut() {
                    rm.entry("action".to_string())
                        .or_insert_with(|| Value::String("read".to_string()));
                }
            }
        }
        if from_manifest {
            pre.entry("external".to_string())
                .or_insert(Value::Bool(false));
        }
    }

    let mut out = Map::new();
    for (k, v) in &pre {
        out.insert(k.clone(), normalise_value(v));
    }

    match block {
        "domains" => {
            out.entry("verified".to_string())
                .or_insert(Value::Bool(false));
            out.entry("primary".to_string())
                .or_insert(Value::Bool(false));
            let aliases = out
                .remove("aliases")
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default();
            let mut uniq: BTreeSet<String> = BTreeSet::new();
            for a in aliases {
                if let Some(s) = value_as_string_id(&a) {
                    uniq.insert(s);
                }
            }
            out.insert(
                "aliases".to_string(),
                Value::Array(uniq.into_iter().map(Value::String).collect()),
            );
        }
        "scim" => {
            if !out.contains_key("uid_ref") {
                let fallback = out
                    .get("name")
                    .or_else(|| out.get("scim_id"))
                    .or_else(|| out.get("node_id"))
                    .and_then(value_as_string_id)
                    .unwrap_or_default();
                out.insert("uid_ref".to_string(), Value::String(fallback));
            }
            if let Some(nid) = out.get("node_id").and_then(value_as_string_id) {
                out.insert("node_id".to_string(), Value::String(nid));
            }
            out.entry("sync_groups".to_string())
                .or_insert(Value::Bool(false));
            out.entry("unique_groups".to_string())
                .or_insert(Value::Bool(false));
        }
        "api_keys" => {
            if !out.contains_key("uid_ref") {
                let fallback = out
                    .get("name")
                    .or_else(|| out.get("token_id"))
                    .and_then(value_as_string_id)
                    .unwrap_or_default();
                out.insert("uid_ref".to_string(), Value::String(fallback));
            }
            out.entry("expires".to_string())
                .or_insert_with(|| Value::String("never".to_string()));
        }
        "automators" => {
            if let Some(nid) = out.get("node_id").and_then(value_as_string_id) {
                if from_manifest && raw.get("node_id").map(Value::is_string).unwrap_or(false) {
                    out.insert("node_id".to_string(), Value::String(nid));
                }
            }
            out.entry("skills".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
        }
        _ => {}
    }
    out
}

fn build_identity_object(
    block: &'static str,
    raw: &Map<String, Value>,
    from_manifest: bool,
    owned: bool,
) -> Option<IdentityObject> {
    let (_, resource_type) = IDENTITY_BLOCKS.iter().find(|&&(b, _)| b == block).copied()?;
    let keeper_uid = raw
        .get("keeper_uid")
        .or_else(|| raw.get("scim_id"))
        .or_else(|| raw.get("token_id"))
        .or_else(|| raw.get("id"))
        .and_then(value_as_string_id);
    let payload = normalise_identity_payload(block, raw, from_manifest);

    if block == "outbound_email" {
        let title = payload
            .get("from_address")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| "outbound_email".to_string());
        return Some(IdentityObject {
            block,
            key: "outbound_email:singleton".to_string(),
            key_field: "uid_ref",
            resource_type,
            uid_ref: "outbound_email".to_string(),
            title,
            keeper_uid,
            owned,
            payload,
        });
    }
    if block == "domains" {
        let name = payload.get("name").and_then(value_as_string_id)?;
        return Some(IdentityObject {
            block,
            key: format!("domains:{}", name.to_lowercase()),
            key_field: "name",
            resource_type,
            uid_ref: name.clone(),
            title: name,
            keeper_uid,
            owned,
            payload,
        });
    }

    let uid_ref = payload.get("uid_ref").and_then(value_as_string_id)?;
    let title = payload
        .get("name")
        .and_then(value_as_string_id)
        .unwrap_or_else(|| uid_ref.clone());
    Some(IdentityObject {
        block,
        key: format!("{block}:{uid_ref}"),
        key_field: "uid_ref",
        resource_type,
        uid_ref,
        title,
        keeper_uid,
        owned,
        payload,
    })
}

fn identity_match_tokens(obj: &IdentityObject) -> HashSet<String> {
    let mut vals: Vec<Option<String>> = vec![
        Some(obj.uid_ref.clone()),
        obj.payload.get("name").and_then(value_as_string_id),
    ];
    if obj.block == "scim" {
        vals.push(obj.payload.get("node_id").and_then(value_as_string_id));
        vals.push(obj.payload.get("prefix").and_then(value_as_string_id));
        vals.push(obj.payload.get("scim_id").and_then(value_as_string_id));
    }
    if obj.block == "api_keys" {
        vals.push(obj.payload.get("token_id").and_then(value_as_string_id));
    }
    vals.into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase())
        .collect()
}

fn identity_has_readback_only(payload: &Map<String, Value>) -> bool {
    [
        "scim_id",
        "node_name",
        "status",
        "last_synced",
        "token_id",
        "issued_date",
        "expiration_date",
        "integration",
        "enterprise_id",
    ]
    .iter()
    .any(|k| payload.contains_key(*k))
}

fn plan_integrations_identity(doc: &Value, live_state: &Value, allow_delete: bool) -> Result<Plan, KmError> {
    let manifest_name = "keeper-integrations-identity.v1";
    let empty_doc = Map::new();
    let doc_map = doc.as_object().unwrap_or(&empty_doc);

    let mut order = Vec::new();
    let mut desired_list: Vec<IdentityObject> = Vec::new();
    let mut desired_by_key: HashMap<String, IdentityObject> = HashMap::new();

    let expected_manifest = non_empty_str(doc.get("name")).unwrap_or(manifest_name);
    let is_id_row_owned = |m: &Map<String, Value>| -> bool {
        row_owned_by_manifest(m, expected_manifest)
            || (expected_manifest != manifest_name && row_owned_by_manifest(m, manifest_name))
    };

    for &block in &["domains", "scim", "api_keys", "automators", "sso_providers"] {
        for row in block_rows_vec(doc_map, block) {
            if let Some(obj) = build_identity_object(block, &row, true, false) {
                order.push(obj.uid_ref.clone());
                desired_by_key.insert(obj.key.clone(), obj.clone());
                desired_list.push(obj);
            }
        }
    }
    if let Some(oe) = doc_map.get("outbound_email").and_then(Value::as_object) {
        if let Some(obj) = build_identity_object("outbound_email", oe, true, false) {
            order.push("outbound_email".to_string());
            desired_by_key.insert(obj.key.clone(), obj.clone());
            desired_list.push(obj);
        }
    }

    let mut grouped_live: HashMap<String, Vec<IdentityObject>> = HashMap::new();
    let mut live_key_order: Vec<String> = Vec::new();
    if let Some(raw_lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        let mut lobj = raw_lobj.clone();
        if !lobj.contains_key("scim") {
            if let Some(se) = lobj.get("scim_endpoints").cloned() {
                lobj.insert("scim".to_string(), se);
            }
        }
        for &block in &["domains", "scim", "api_keys", "automators", "sso_providers"] {
            for row in block_rows_vec(&lobj, block) {
                if let Some(obj) = build_identity_object(block, &row, false, is_id_row_owned(&row)) {
                    if !grouped_live.contains_key(&obj.key) {
                        live_key_order.push(obj.key.clone());
                    }
                    grouped_live.entry(obj.key.clone()).or_default().push(obj);
                }
            }
        }
        if let Some(oe) = lobj.get("outbound_email").and_then(Value::as_object) {
            if let Some(obj) = build_identity_object("outbound_email", oe, false, is_id_row_owned(oe)) {
                if !grouped_live.contains_key(&obj.key) {
                    live_key_order.push(obj.key.clone());
                }
                grouped_live.entry(obj.key.clone()).or_default().push(obj);
            }
        }
    }

    let mut live_single: HashMap<String, IdentityObject> = HashMap::new();
    let mut duplicate_live: Vec<Vec<IdentityObject>> = Vec::new();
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

    let mut changes = Vec::new();
    let mut used_live_keys: HashSet<String> = HashSet::new();

    for dobj in &desired_list {
        if dup_keys.contains(&dobj.key) {
            continue;
        }
        let mut lobj_opt = live_single.get(&dobj.key);
        if lobj_opt.is_none() {
            let dtokens = identity_match_tokens(dobj);
            for lk in &live_key_order {
                if used_live_keys.contains(lk) {
                    continue;
                }
                if let Some(cand) = live_single.get(lk) {
                    if cand.block == dobj.block
                        && !dtokens.is_disjoint(&identity_match_tokens(cand))
                    {
                        lobj_opt = Some(cand);
                        break;
                    }
                }
            }
        }

        let Some(lobj) = lobj_opt else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(dobj.uid_ref.clone()),
                dobj.resource_type,
                &dobj.title,
            );
            ch.after = dobj.payload.clone();
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        };

        used_live_keys.insert(lobj.key.clone());
        let live_payload_for_delta = if !identity_has_readback_only(&lobj.payload)
            && lobj.key == dobj.key
            && (dobj.block != "api_keys" || lobj.payload.contains_key("external"))
        {
            lobj.payload.clone()
        } else {
            let mut trimmed = Map::new();
            for (k, v) in &lobj.payload {
                if dobj.payload.contains_key(k) || k == "uid_ref" || k == "name" {
                    trimmed.insert(k.clone(), v.clone());
                }
            }
            for (k, v) in &dobj.payload {
                trimmed.entry(k.clone()).or_insert_with(|| v.clone());
            }
            if dobj.block != "domains" {
                trimmed.insert("uid_ref".to_string(), Value::String(dobj.uid_ref.clone()));
            }
            normalise_identity_payload(dobj.block, &trimmed, true)
        };

        let (before, after) =
            field_delta(&live_payload_for_delta, &dobj.payload, dobj.key_field);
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
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(
                ChangeKind::Noop,
                Some(dobj.uid_ref.clone()),
                dobj.resource_type,
                &dobj.title,
            );
            ch.keeper_uid = lobj.keeper_uid.clone();
            ch.before = live_payload_for_delta;
            ch.after = dobj.payload.clone();
            ch.reason = Some("no drift".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    for k in &live_key_order {
        if desired_by_key.contains_key(k) || dup_keys.contains(k) || used_live_keys.contains(k) {
            continue;
        }
        if let Some(lobj) = live_single.get(k) {
            let (kind, reason) = if !lobj.owned {
                (
                    ChangeKind::Skip,
                    Some(
                        "unmanaged identity object (skipped; no matching manifest ownership marker)"
                            .to_string(),
                    ),
                )
            } else if allow_delete {
                (ChangeKind::Delete, None)
            } else {
                (
                    ChangeKind::Skip,
                    Some(
                        "managed identity object absent from manifest; pass allow_delete=True to remove"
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
            ch.manifest_name = Some(manifest_name.to_string());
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
            ch.reason = Some(format!("duplicate live identity object key: {}", first.key));
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    changes.sort_by(|a, b| {
        let block_rank = |rt: &str| -> usize {
            IDENTITY_BLOCKS
                .iter()
                .position(|&(_, r)| r == rt)
                .unwrap_or(IDENTITY_BLOCKS.len())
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
// 21. `keeper-email.v1`
// ============================================================================

fn owned_email_payload(
    payload: &Map<String, Value>,
    plan_manifest_name: &str,
    diff_manifest_name: &str,
    uid_ref: Option<&str>,
) -> bool {
    if payload.get("_current_owner") == Some(&Value::Bool(false)) {
        return false;
    }
    let Some(marker) = extract_row_marker_map(payload) else {
        return false;
    };
    if let Some(ver) = non_empty_str(marker.get("version")) {
        if ver != MARKER_VERSION {
            return false;
        }
    }
    if payload.contains_key("_ownership")
        && !payload.contains_key("marker")
        && !payload.contains_key("_marker")
        && (payload.get("_current_owner").and_then(Value::as_bool) != Some(true)
            || non_empty_str(payload.get("record_uid")).is_none())
        {
            return false;
        }
    if let Some(u) = uid_ref {
        if marker.get("uid_ref").and_then(Value::as_str) != Some(u) {
            return false;
        }
    }
    row_owned_by_manifest(payload, plan_manifest_name)
        || (diff_manifest_name != plan_manifest_name
            && row_owned_by_manifest(payload, diff_manifest_name))
}

fn normalise_email_map(raw: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in raw {
        if !v.is_null() {
            out.insert(k.clone(), normalise_value(v));
        }
    }
    out
}

fn plan_keeper_email(doc: &Value, live_state: &Value, file_stem: &str, allow_delete: bool) -> Result<Plan, KmError> {
    let m_name = crate::resolve_stem_or_doc_name(doc, file_stem, "keeper-email.v1"); let manifest_name = m_name.clone();
    let diff_manifest_name = non_empty_str(doc.get("name"))
        .unwrap_or("keeper-email")
        .to_string();

    let configs = doc
        .get("configs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut order = Vec::new();
    for item in &configs {
        if let Some(u) = item.as_object().and_then(|m| non_empty_str(m.get("uid_ref"))) {
            order.push(u.to_string());
        }
    }

    let mut live_index: Vec<(String, Map<String, Value>)> = Vec::new();
    if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        if let Some(arr) = lobj.get("configs").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(m) = item.as_object() {
                    let norm = normalise_email_map(m);
                    let name = norm
                        .get("name")
                        .or_else(|| norm.get("uid_ref"))
                        .and_then(value_as_string_id)
                        .unwrap_or_else(|| format!("configs.{idx}"));
                    live_index.push((name, norm));
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    live_index.push((k.clone(), normalise_email_map(m)));
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut matched_names: HashSet<String> = HashSet::new();

    for item in &configs {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut pre = strip_nulls_map(raw);
        pre.entry("from_name".to_string())
            .or_insert_with(|| Value::String("Keeper Commander".to_string()));
        pre.entry("smtp_port".to_string())
            .or_insert_with(|| json!(587));
        let desired_payload = normalise_email_map(&pre);

        let uid_ref = desired_payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let name = desired_payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let ownership_candidates: Vec<&(String, Map<String, Value>)> = live_index
            .iter()
            .filter(|(_, p)| {
                extract_row_marker_map(p)
                    .map(|om| {
                        om.get("manager")
                            .and_then(Value::as_str)
                            .is_some_and(is_supported_marker_manager_name)
                            && (om.get("manifest").and_then(Value::as_str)
                                == Some(&manifest_name)
                                || om.get("manifest").and_then(Value::as_str)
                                    == Some(&diff_manifest_name))
                            && om.get("uid_ref").and_then(Value::as_str) == Some(&uid_ref)
                    })
                    .unwrap_or(false)
            })
            .collect();

        if ownership_candidates.len() > 1 {
            for (cname, _) in &ownership_candidates {
                matched_names.insert(cname.clone());
            }
            let mut ch = Change::new(
                ChangeKind::Conflict,
                Some(uid_ref),
                "email_config",
                name,
            );
            ch.after = desired_payload;
            ch.reason = Some("ambiguous email ownership identity".to_string());
            ch.manifest_name = Some(diff_manifest_name.clone());
            changes.push(ch);
            continue;
        }

        let matched_pair = ownership_candidates.first().copied().or_else(|| {
            live_index
                .iter()
                .find(|(k, p)| k == &name || k == &uid_ref || p.get("uid_ref").and_then(Value::as_str) == Some(&uid_ref))
        });

        let Some((live_name, live_payload)) = matched_pair else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "email_config", name);
            ch.after = desired_payload;
            ch.manifest_name = Some(diff_manifest_name.clone());
            changes.push(ch);
            continue;
        };

        matched_names.insert(live_name.clone());
        let record_uid = non_empty_str(live_payload.get("record_uid")).map(ToOwned::to_owned);
        if (live_payload.contains_key("_ownership")
            || live_payload.contains_key("marker")
            || live_payload.contains_key("_marker")
            || record_uid.is_some())
            && !owned_email_payload(
                live_payload,
                &manifest_name,
                &diff_manifest_name,
                Some(&uid_ref),
            ) {
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(uid_ref),
                    "email_config",
                    name,
                );
                ch.keeper_uid = record_uid;
                ch.before = live_payload.clone();
                ch.after = desired_payload;
                ch.reason = Some(
                    "email record ownership identity is unverified or belongs to another manifest"
                        .to_string(),
                );
                ch.manifest_name = Some(diff_manifest_name.clone());
                changes.push(ch);
                continue;
            }
        if desired_payload.contains_key("secret_ref") && !live_payload.contains_key("secret_ref") {
            let mut ch = Change::new(
                ChangeKind::Conflict,
                Some(uid_ref),
                "email_config",
                name,
            );
            ch.keeper_uid = record_uid;
            ch.before = live_payload.clone();
            ch.after = desired_payload;
            ch.reason = Some(
                "email secret reference has no verified last-applied metadata; safely adopt the configuration before updating"
                    .to_string(),
            );
            ch.manifest_name = Some(diff_manifest_name.clone());
            changes.push(ch);
            continue;
        }

        let drifted = desired_payload
            .iter()
            .filter(|(k, _)| k.as_str() != "uid_ref")
            .any(|(k, v)| live_payload.get(k) != Some(v));
        let kind = if drifted {
            ChangeKind::Update
        } else {
            ChangeKind::Noop
        };
        let mut ch = Change::new(kind, Some(uid_ref), "email_config", name);
        ch.keeper_uid = record_uid;
        ch.before = live_payload.clone();
        ch.after = desired_payload;
        if kind == ChangeKind::Noop {
            ch.reason = Some("no drift".to_string());
        }
        ch.manifest_name = Some(diff_manifest_name.clone());
        changes.push(ch);
    }

    for (lname, lpayload) in &live_index {
        if matched_names.contains(lname) {
            continue;
        }
        let owned =
            owned_email_payload(lpayload, &manifest_name, &diff_manifest_name, None);
        let (kind, reason) = if !owned {
            (
                ChangeKind::Skip,
                Some(
                    "unmanaged email_config (skipped; no matching manifest ownership marker)"
                        .to_string(),
                ),
            )
        } else if allow_delete {
            (ChangeKind::Delete, None)
        } else {
            (
                ChangeKind::Skip,
                Some(
                    "email config lacks verified current-manifest ownership or explicit deletion consent"
                        .to_string(),
                ),
            )
        };
        let uid_ref = extract_row_marker_map(lpayload)
            .and_then(|m| non_empty_str(m.get("uid_ref")).map(ToOwned::to_owned))
            .or_else(|| lpayload.get("uid_ref").and_then(value_as_string_id))
            .unwrap_or_else(|| lname.clone());
        let mut ch = Change::new(kind, Some(uid_ref), "email_config", lname);
        ch.keeper_uid = non_empty_str(lpayload.get("record_uid")).map(ToOwned::to_owned);
        ch.before = lpayload.clone();
        ch.reason = reason;
        ch.manifest_name = Some(diff_manifest_name.clone());
        changes.push(ch);
    }

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 22. `compliance-bundle.v1`
// ============================================================================

fn plan_compliance_bundle(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "compliance-bundle").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["controls", "attestation_records", "frameworks"],
        "compliance-bundle.v1 live readback requires {'controls' | 'attestation_records' | 'frameworks': [...]} snapshot or None",
    )?;
    let output_dir = non_empty_str(doc.get("output_dir"))
        .unwrap_or("compliance-evidence/")
        .to_string();

    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("controls")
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
            .entry("report_args".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        let ev_file = payload
            .get("evidence_file")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        payload.insert("output_dir".to_string(), Value::String(output_dir.clone()));
        payload.insert(
            "output_path".to_string(),
            Value::String(posix_join(&output_dir, &ev_file)),
        );
        payload.insert(
            "mode".to_string(),
            Value::String("evidence-generation-only".to_string()),
        );

        let uid_ref = format!("{manifest_name}.controls.{idx}");
        let control_id = payload
            .get("control_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "compliance_evidence_export",
            &uid_ref,
            &payload,
            &manifest_name,
            &live_index,
            &[&control_id],
        );
        if let Some(mrow) = m {
            matched_rows.push(mrow);
        }
        changes.push(ch);
    }

    for item in doc
        .get("attestation_records")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("record_type".to_string())
            .or_insert_with(|| Value::String("keeper_compliance_attestation".to_string()));
        payload
            .entry("evidence_files".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload.insert(
            "mode".to_string(),
            Value::String("vault-reference-only".to_string()),
        );

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let title = payload
            .get("title")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "compliance_attestation_record",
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

    for (idx, fw_val) in doc
        .get("frameworks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(title) = fw_val.as_str().map(ToOwned::to_owned) else {
            continue;
        };
        let uid_ref = format!("{manifest_name}.frameworks.{idx}");
        let mut payload = Map::new();
        payload.insert("framework".to_string(), Value::String(title.clone()));
        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "compliance_framework",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[&title],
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
        "compliance_evidence_export",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 23. `cmmc-profile.v1`
// ============================================================================

fn plan_cmmc_profile(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "cmmc-profile").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["controls"],
        "cmmc-profile.v1 live readback requires {'controls': [...]} snapshot or None",
    )?;
    let evidence_output_dir = non_empty_str(doc.get("evidence_output_dir"))
        .unwrap_or("cmmc-evidence/")
        .to_string();

    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("controls")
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
            .entry("keeper_resources".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("evidence_artifacts".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload.insert(
            "evidence_output_dir".to_string(),
            Value::String(evidence_output_dir.clone()),
        );
        payload.insert(
            "mode".to_string(),
            Value::String("mapping-report-only".to_string()),
        );

        let practice_id = payload.get("practice_id").and_then(value_as_string_id);
        let uid_ref = practice_id
            .clone()
            .or_else(|| payload.get("uid_ref").and_then(value_as_string_id))
            .unwrap_or_else(|| format!("{manifest_name}.{idx}"));
        let title = practice_id.unwrap_or_else(|| uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "cmmc_mapping_report",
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
        "cmmc_mapping_report",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 24. `dora-profile.v1`
// ============================================================================

fn plan_dora_profile(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    if let Some(mro) = doc.get("mapping_report_only") {
        match mro.as_bool() {
            Some(true) => {}
            Some(false) => {
                return Err(KmError::Schema {
                    reason: "dora-profile.v1 mapping_report_only=false is unsupported; this family is mapping-report-only".to_string(),
                    next_action: Some(
                        "set mapping_report_only: true or omit it from the dora-profile.v1 manifest".to_string(),
                    ),
                });
            }
            None if !mro.is_null() => {
                return Err(KmError::Schema {
                    reason: "dora-profile.v1 mapping_report_only must be a boolean".to_string(),
                    next_action: Some("set mapping_report_only to true".to_string()),
                });
            }
            None => {}
        }
    }
    let manifest_name = effective_stem(file_stem, doc, "dora-profile").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["controls"],
        "dora-profile.v1 live readback requires {'controls': [...]} snapshot or None",
    )?;
    let output_dir = doc
        .get("reporting")
        .and_then(Value::as_object)
        .and_then(|r| non_empty_str(r.get("output_dir")))
        .unwrap_or("dora-evidence/")
        .to_string();
    let entity_name = doc.get("entity_name").filter(|v| !v.is_null()).cloned();
    let lei_code = doc.get("lei_code").filter(|v| !v.is_null()).cloned();
    let reviewed_by = doc.get("reviewed_by").filter(|v| !v.is_null()).cloned();
    let review_date = doc.get("review_date").filter(|v| !v.is_null()).cloned();
    let mapping_report_only = doc.get("mapping_report_only").and_then(Value::as_bool);

    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("controls")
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
            .entry("keeper_resources".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("evidence_types".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload.insert(
            "mode".to_string(),
            Value::String("mapping-report-only".to_string()),
        );
        payload.insert("output_dir".to_string(), Value::String(output_dir.clone()));
        if let Some(ref v) = entity_name {
            payload.insert("entity_name".to_string(), v.clone());
        }
        if let Some(ref v) = lei_code {
            payload.insert("lei_code".to_string(), v.clone());
        }
        if let Some(ref v) = reviewed_by {
            payload.insert("reviewed_by".to_string(), v.clone());
        }
        if let Some(ref v) = review_date {
            payload.insert("review_date".to_string(), v.clone());
        }
        if let Some(v) = mapping_report_only {
            payload.insert("mapping_report_only".to_string(), Value::Bool(v));
        }

        let article = payload.get("article").and_then(value_as_string_id);
        let paragraph = payload.get("paragraph").and_then(value_as_string_id);
        let uid_ref = match (&article, &paragraph) {
            (Some(a), Some(p)) => format!("{a}.{p}"),
            (Some(a), None) => a.clone(),
            _ => payload
                .get("uid_ref")
                .and_then(value_as_string_id)
                .unwrap_or_else(|| format!("{manifest_name}.{idx}")),
        };
        let title = article.unwrap_or_else(|| uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "dora_mapping_report",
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
        "dora_mapping_report",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 25. `continuous-evidence-stream.v1`
// ============================================================================

/// Extract a declared webhook URL (and optional token) from a
/// `continuous-evidence-stream.v1` document. Shared by planning and apply so
/// both agree on when an `audit_alert` resource is managed.
pub fn extract_ces_webhook_config(doc: &Value) -> Option<(String, Option<String>)> {
    let clean_str = |v: Option<&Value>| -> Option<String> {
        v.and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != crate::REDACTED_SENTINEL)
            .map(str::to_string)
    };

    let storage_is_webhook = doc
        .pointer("/storage/backend")
        .and_then(Value::as_str)
        .is_some_and(|b| b.trim().eq_ignore_ascii_case("webhook"));

    let mut url_opt = clean_str(doc.pointer("/destination/webhook_url"))
        .or_else(|| clean_str(doc.pointer("/destination/url")))
        .or_else(|| clean_str(doc.pointer("/webhook/webhook_url")))
        .or_else(|| clean_str(doc.pointer("/webhook/url")))
        .or_else(|| clean_str(doc.get("webhook_url")))
        .or_else(|| clean_str(doc.get("destination_url")))
        .or_else(|| clean_str(doc.get("alert_webhook_url")))
        .or_else(|| clean_str(doc.pointer("/storage/webhook_url")));

    if url_opt.is_none() && storage_is_webhook {
        url_opt = clean_str(doc.pointer("/storage/url"))
            .or_else(|| clean_str(doc.pointer("/storage/endpoint")));
    }

    let mut token_opt = clean_str(doc.pointer("/destination/webhook_token"))
        .or_else(|| clean_str(doc.pointer("/webhook/webhook_token")))
        .or_else(|| clean_str(doc.pointer("/webhook/token")))
        .or_else(|| clean_str(doc.get("webhook_token")))
        .or_else(|| clean_str(doc.pointer("/storage/webhook_token")));

    if let Some(entries) = doc.get("entries").and_then(Value::as_array) {
        for entry in entries {
            if url_opt.is_none() {
                url_opt = clean_str(entry.get("webhook_url"))
                    .or_else(|| clean_str(entry.get("destination_url")))
                    .or_else(|| clean_str(entry.pointer("/destination/webhook_url")))
                    .or_else(|| clean_str(entry.pointer("/destination/url")));
            }
            if token_opt.is_none() {
                token_opt = clean_str(entry.get("webhook_token"))
                    .or_else(|| clean_str(entry.pointer("/destination/webhook_token")));
            }
        }
    }

    url_opt.map(|u| (u, token_opt))
}

fn plan_evidence_stream(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "continuous-evidence-stream").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["entries", "frameworks"],
        "continuous-evidence-stream.v1 live readback requires {'entries' | 'frameworks': [...]} snapshot or None",
    )?;

    let schedule = non_empty_str(doc.get("schedule"))
        .unwrap_or("daily")
        .to_string();
    let cron_opt = non_empty_str(doc.get("cron")).map(ToOwned::to_owned);

    let mut storage = doc
        .get("storage")
        .and_then(Value::as_object)
        .map(strip_nulls_map)
        .unwrap_or_default();
    storage
        .entry("backend".to_string())
        .or_insert_with(|| Value::String("local".to_string()));
    storage
        .entry("prefix".to_string())
        .or_insert_with(|| Value::String("keeper-manifest-evidence/".to_string()));
    storage
        .entry("credential_env_var".to_string())
        .or_insert_with(|| Value::String("CLOUD_STORAGE_CREDENTIALS".to_string()));
    storage
        .entry("retention_days".to_string())
        .or_insert_with(|| json!(365));

    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("entries")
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
            .entry("report_args".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload.insert("schedule".to_string(), Value::String(schedule.clone()));
        if let Some(ref cr) = cron_opt {
            payload.insert("cron".to_string(), Value::String(cr.clone()));
        }
        payload.insert("storage".to_string(), Value::Object(storage.clone()));
        payload.insert(
            "mode".to_string(),
            Value::String("scheduled-evidence-export".to_string()),
        );

        let uid_ref = format!("{manifest_name}.entries.{idx}");
        let control_id = payload
            .get("control_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "evidence_export_schedule",
            &uid_ref,
            &payload,
            &manifest_name,
            &live_index,
            &[&control_id],
        );
        if let Some(mrow) = m {
            matched_rows.push(mrow);
        }
        changes.push(ch);
    }

    for (idx, fw_val) in doc
        .get("frameworks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(title) = fw_val.as_str().map(ToOwned::to_owned) else {
            continue;
        };
        let uid_ref = format!("{manifest_name}.frameworks.{idx}");
        let mut payload = Map::new();
        payload.insert("framework".to_string(), Value::String(title.clone()));
        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "evidence_framework",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[&title],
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
        "evidence_export_schedule",
        &manifest_name,
        allow_delete,
    );

    let alert_name = format!("km-ces:{manifest_name}");
    let alert_uid_ref = format!("{manifest_name}.audit_alert");
    if let Some((raw_url, token_opt)) = extract_ces_webhook_config(doc) {
        let mut payload = Map::new();
        payload.insert("name".to_string(), Value::String(alert_name.clone()));
        payload.insert(
            "webhook_url".to_string(),
            Value::String(crate::redact_str(&raw_url)),
        );
        payload.insert(
            "webhook_token_configured".to_string(),
            Value::Bool(token_opt.is_some()),
        );
        let mut ch = Change::new(
            ChangeKind::Create,
            Some(alert_uid_ref),
            "audit_alert",
            &alert_name,
        );
        ch.after = payload;
        ch.reason = Some(
            "continuous-evidence-stream webhook alert target synced to Keeper audit alerts on apply"
                .to_string(),
        );
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    } else {
        let has_desired_entries = doc
            .get("entries")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty());
        let has_upsert = changes
            .iter()
            .any(|c| matches!(c.kind, ChangeKind::Create | ChangeKind::Update));
        let has_schedule_delete = changes
            .iter()
            .any(|c| c.kind == ChangeKind::Delete && c.resource_type == "evidence_export_schedule");
        let has_managed_schedule_skip = changes.iter().any(|c| {
            c.kind == ChangeKind::Skip
                && c.resource_type == "evidence_export_schedule"
                && c.reason
                    .as_deref()
                    .is_some_and(|r| r.starts_with("managed "))
        });
        if !has_desired_entries && !has_upsert {
            if allow_delete && has_schedule_delete {
                let mut ch = Change::new(
                    ChangeKind::Delete,
                    Some(alert_uid_ref),
                    "audit_alert",
                    &alert_name,
                );
                ch.reason = Some(format!(
                    "all evidence_export_schedule entries removed with --allow-delete; deletes audit alert '{alert_name}' if present"
                ));
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            } else if !allow_delete && has_managed_schedule_skip {
                let mut ch = Change::new(
                    ChangeKind::Skip,
                    Some(alert_uid_ref),
                    "audit_alert",
                    &alert_name,
                );
                ch.reason = Some(format!(
                    "managed evidence_export_schedule absent from manifest; pass --allow-delete to remove audit alert '{alert_name}'"
                ));
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            }
        }
    }

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 26. `ai-token.v1`
// ============================================================================

fn normalize_ai_token_payload(raw: &Map<String, Value>) -> Map<String, Value> {
    let mut payload = strip_nulls_map(raw);
    let raw_res = payload
        .remove("resources")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let norm_res: Vec<Value> = raw_res
        .into_iter()
        .filter_map(|r| {
            let mut rm = strip_nulls_map(r.as_object()?);
            rm.entry("scope".to_string())
                .or_insert_with(|| Value::String("read".to_string()));
            rm.entry("allow_secret_fetch".to_string())
                .or_insert(Value::Bool(true));
            rm.entry("allow_connection".to_string())
                .or_insert(Value::Bool(false));
            Some(Value::Object(rm))
        })
        .collect();
    payload.insert("resources".to_string(), Value::Array(norm_res));

    if let Some(Value::Object(wi)) = payload.get_mut("workload_identity") {
        wi.entry("max_token_lifetime_seconds".to_string())
            .or_insert_with(|| json!(3600));
    }
    payload
        .entry("ttl_seconds".to_string())
        .or_insert_with(|| json!(900));
    payload
        .entry("revocation".to_string())
        .or_insert_with(|| Value::String("any".to_string()));
    payload
        .entry("audit_log".to_string())
        .or_insert(Value::Bool(true));
    payload
        .entry("max_issuances_per_hour".to_string())
        .or_insert_with(|| json!(10));
    payload
}

fn plan_ai_token(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "ai-token").to_string();
    let mut live_by_key: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();

    if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        if let Some(arr) = lobj.get("tokens").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(m) = item.as_object() {
                    let norm = normalize_ai_token_payload(m);
                    let id = norm
                        .get("name")
                        .or_else(|| norm.get("uid_ref"))
                        .and_then(value_as_string_id)
                        .unwrap_or_else(|| format!("tokens.{idx}"));
                    live_by_key.insert(id.clone(), norm.clone());
                    if let Some(u) = norm.get("uid_ref").and_then(value_as_string_id) {
                        live_by_key.insert(u, norm.clone());
                    }
                    raw_live_rows.push((id, norm));
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    let norm = normalize_ai_token_payload(m);
                    live_by_key.insert(k.clone(), norm.clone());
                    if let Some(n) = norm.get("name").and_then(value_as_string_id) {
                        live_by_key.insert(n, norm.clone());
                    }
                    raw_live_rows.push((k.clone(), norm));
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("tokens")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let payload = normalize_ai_token_payload(raw);
        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let live_opt = live_by_key
            .get(&title)
            .or_else(|| live_by_key.get(&uid_ref));
        let Some(live_norm) = live_opt else {
            let mut ch =
                Change::new(ChangeKind::Create, Some(uid_ref), "ai_capability_token", title);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        };

        matched_rows.push(live_norm.clone());
        let mut live_cmp = live_norm.clone();
        let mut desired_cmp = payload.clone();
        for k in [
            "uid_ref",
            "keeper_uid",
            "record_uid",
            "marker",
            "_marker",
            "_ownership",
        ] {
            live_cmp.remove(k);
            desired_cmp.remove(k);
        }
        let eq = canonical_json_str(&Value::Object(live_cmp))
            == canonical_json_str(&Value::Object(desired_cmp));
        let kind = if eq {
            ChangeKind::Noop
        } else {
            ChangeKind::Update
        };
        let mut ch = Change::new(kind, Some(uid_ref), "ai_capability_token", title);
        ch.keeper_uid = extract_keeper_uid_from_row(live_norm);
        ch.before = live_norm.clone();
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
        "ai_capability_token",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 27. `keeper-ai-policy.v1`
// ============================================================================

fn normalize_ai_policy_payload(raw: &Map<String, Value>) -> Map<String, Value> {
    let mut payload = strip_nulls_map(raw);
    payload
        .entry("applies_to_pam_config_uid_refs".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    payload
        .entry("recording_required".to_string())
        .or_insert(Value::Bool(true));

    let raw_rules = payload
        .remove("anomaly_rules")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let norm_rules: Vec<Value> = raw_rules
        .into_iter()
        .filter_map(|r| {
            let mut rm = strip_nulls_map(r.as_object()?);
            rm.entry("sensitivity".to_string())
                .or_insert_with(|| Value::String("medium".to_string()));
            rm.entry("actions".to_string())
                .or_insert_with(|| json!(["alert"]));
            rm.entry("cooldown_minutes".to_string())
                .or_insert_with(|| json!(15));
            Some(Value::Object(rm))
        })
        .collect();
    payload.insert("anomaly_rules".to_string(), Value::Array(norm_rules));

    payload
        .entry("baseline_window_days".to_string())
        .or_insert_with(|| json!(30));
    payload
        .entry("audit_log".to_string())
        .or_insert(Value::Bool(true));
    payload
}

fn plan_ai_policy(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "keeper-ai-policy").to_string();
    let mut live_by_key: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();

    if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        if let Some(arr) = lobj.get("policies").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(m) = item.as_object() {
                    let norm = normalize_ai_policy_payload(m);
                    let id = norm
                        .get("name")
                        .or_else(|| norm.get("uid_ref"))
                        .and_then(value_as_string_id)
                        .unwrap_or_else(|| format!("policies.{idx}"));
                    live_by_key.insert(id.clone(), norm.clone());
                    if let Some(u) = norm.get("uid_ref").and_then(value_as_string_id) {
                        live_by_key.insert(u, norm.clone());
                    }
                    raw_live_rows.push((id, norm));
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    let norm = normalize_ai_policy_payload(m);
                    live_by_key.insert(k.clone(), norm.clone());
                    if let Some(n) = norm.get("name").and_then(value_as_string_id) {
                        live_by_key.insert(n, norm.clone());
                    }
                    raw_live_rows.push((k.clone(), norm));
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let payload = normalize_ai_policy_payload(raw);
        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let live_opt = live_by_key
            .get(&title)
            .or_else(|| live_by_key.get(&uid_ref));
        let Some(live_norm) = live_opt else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "ai_session_policy", title);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        };

        matched_rows.push(live_norm.clone());
        let mut live_cmp = live_norm.clone();
        let mut desired_cmp = payload.clone();
        for k in [
            "uid_ref",
            "keeper_uid",
            "record_uid",
            "marker",
            "_marker",
            "_ownership",
        ] {
            live_cmp.remove(k);
            desired_cmp.remove(k);
        }
        let eq = canonical_json_str(&Value::Object(live_cmp))
            == canonical_json_str(&Value::Object(desired_cmp));
        let kind = if eq {
            ChangeKind::Noop
        } else {
            ChangeKind::Update
        };
        let mut ch = Change::new(kind, Some(uid_ref), "ai_session_policy", title);
        ch.keeper_uid = extract_keeper_uid_from_row(live_norm);
        ch.before = live_norm.clone();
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
        "ai_session_policy",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 28. `keeper-k8s-eso.v1`
// ============================================================================

pub const K8S_ESO_OWNERSHIP_LABEL_KEY: &str = "app.kubernetes.io/managed-by";
pub const K8S_ESO_MANAGED_BY_VALUE: &str = "keeper-manifest";
pub const K8S_ESO_MANAGED_BY_ANNOTATION: &str = "keeper-manifest.keepersecurity.com/managed-by";
pub const K8S_ESO_MANIFEST_IDENTITY_ANNOTATION: &str =
    "keeper-manifest.keepersecurity.com/manifest-identity";
pub const K8S_ESO_UID_REF_ANNOTATION: &str = "keeper-manifest.keepersecurity.com/uid-ref";
pub const K8S_ESO_TARGET_SECRET_ANNOTATION: &str =
    "keeper-manifest.keepersecurity.com/target-secret";

/// Return `true` iff `raw` is a canonical native Keeper record UID
/// (exact 22-char base64url-encoded 16-byte UID matching `[A-Za-z0-9_-]{21}[AQgw]`) (C321).
pub fn is_canonical_keeper_uid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 22 {
        return false;
    }
    let prefix_ok = bytes[..21]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-');
    let last_ok = matches!(bytes[21], b'A' | b'Q' | b'g' | b'w');
    prefix_ok && last_ok
}

/// Generate a deterministic, DNS-safe (`<= 63` char), collision-resistant
/// ExternalSecret bridge name with a 24-hex (96-bit) SHA-256 suffix (C331, C369).
///
/// Prevents truncation collisions, punctuation collisions such as `app.db` vs
/// `app-db`, and 32-bit birthday collisions.
pub fn k8s_eso_bridge_name(source_name: &str) -> String {
    let digest = Sha256::digest(source_name.as_bytes());
    let digest_hex = hex::encode(digest);
    let short = &digest_hex[..24];
    let mut sanitized = String::with_capacity(source_name.len());
    let mut prev_dash = false;
    for ch in source_name.to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            sanitized.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            sanitized.push('-');
            prev_dash = true;
        }
    }
    let trimmed = sanitized.trim_matches('-');
    let prefix: String = trimmed.chars().take(34).collect();
    let prefix = prefix.trim_end_matches('-');
    if prefix.is_empty() {
        format!("secret-{short}-ksm")
    } else {
        format!("{prefix}-{short}-ksm")
    }
}

/// Forbid retargeting an already-managed `ExternalSecret` to a different
/// `spec.target.name` even when `adopt_existing_secret: true` (C331).
pub fn verify_k8s_eso_retarget_allowed(
    live_es: &Map<String, Value>,
    desired_target_secret: &str,
) -> Result<(), KmError> {
    let live_target = live_es
        .get("spec")
        .and_then(Value::as_object)
        .and_then(|s| s.get("target"))
        .and_then(Value::as_object)
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !live_target.is_empty() && live_target != desired_target_secret {
        return Err(KmError::capability(
            format!(
                "refusing to retarget managed ExternalSecret from target Secret '{live_target}' \
                 to '{desired_target_secret}' (adopt_existing_secret does not authorize retargeting) (C331)"
            ),
            Some(
                "create a new ExternalSecret with a distinct name or manually migrate the existing ExternalSecret"
                    .to_string(),
            ),
        ));
    }
    let ann_target = live_es
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|m| m.get("annotations"))
        .and_then(Value::as_object)
        .and_then(|a| a.get(K8S_ESO_TARGET_SECRET_ANNOTATION))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !ann_target.is_empty() && ann_target != desired_target_secret {
        return Err(KmError::capability(
            format!(
                "refusing to retarget managed ExternalSecret: ownership annotation \
                 {K8S_ESO_TARGET_SECRET_ANNOTATION}='{ann_target}' does not match '{desired_target_secret}' (C331)"
            ),
            Some(
                "create a new ExternalSecret with a distinct name or reconcile the ownership annotation manually"
                    .to_string(),
            ),
        ));
    }
    Ok(())
}

/// Precheck that an `ExternalSecret` will not clobber an unowned/orphan target
/// Kubernetes `Secret` (C315 mitigation).
///
/// NOTE: This mitigates C315 at the provider precheck level, not fully closing
/// it. An asynchronous Secret insert or controller reconciliation race after the
/// precheck still requires cluster RBAC and admission-policy enforcement.
///
/// Rules:
/// - On `CREATE`: reject any pre-existing target `Secret` unless
///   `adopt_existing_secret: true` is explicitly set (labels/annotations are
///   never trusted as ownership proof).
/// - On `UPDATE`: require an exact `metadata.ownerReferences` match
///   `(kind == "ExternalSecret", name == es_name, uid == live_es_uid)`. Labels
///   and annotations alone are never accepted.
pub fn verify_k8s_eso_target_secret_safe(
    is_create: bool,
    es_name: &str,
    ns: &str,
    target_secret_name: &str,
    adopt_existing_secret: bool,
    live_es_uid: Option<&str>,
    existing_secret: Option<&Value>,
) -> Result<(), KmError> {
    let Some(existing) = existing_secret else {
        return Ok(());
    };
    if is_create {
        if adopt_existing_secret {
            return Ok(());
        }
        return Err(KmError::capability(
            format!(
                "refusing to CREATE ExternalSecret {ns}/{es_name}: target Secret \
                 {ns}/{target_secret_name} already exists (labels/annotations are not \
                 accepted as ownership proof) (C315)"
            ),
            Some(
                "rename target_k8s_secret, remove the existing orphan Secret, or set \
                 adopt_existing_secret: true explicitly (pair with ESO RBAC/admission policy)"
                    .to_string(),
            ),
        ));
    }
    let expected_uid = live_es_uid.map(str::trim).unwrap_or("");
    let owner_refs = existing
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|m| m.get("ownerReferences"))
        .and_then(Value::as_array);
    let owned_by_this_es = !expected_uid.is_empty()
        && owner_refs.is_some_and(|refs| {
            refs.iter().any(|r| {
                r.get("kind").and_then(Value::as_str) == Some("ExternalSecret")
                    && r.get("name").and_then(Value::as_str) == Some(es_name)
                    && r.get("uid").and_then(Value::as_str) == Some(expected_uid)
            })
        });
    if !owned_by_this_es {
        return Err(KmError::capability(
            format!(
                "refusing to UPDATE ExternalSecret {ns}/{es_name}: target Secret \
                 {ns}/{target_secret_name} is not owned by live ExternalSecret UID \
                 (exact ownerReferences kind/name/uid match required; labels/annotations \
                 are not trusted) (C315)"
            ),
            Some(
                "verify target Secret ownerReferences or reconcile ownership before updating; \
                 pair with cluster RBAC/admission policy for full multi-writer race closure"
                    .to_string(),
            ),
        ));
    }
    Ok(())
}

fn normalize_k8s_resource(raw: &Map<String, Value>) -> Map<String, Value> {
    let api_version = raw
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or("external-secrets.io/v1")
        .to_string();
    let kind = raw
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let empty_meta = Map::new();
    let raw_meta = raw
        .get("metadata")
        .and_then(Value::as_object)
        .unwrap_or(&empty_meta);
    let mut meta = Map::new();
    meta.insert(
        "name".to_string(),
        Value::String(
            raw_meta
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ),
    );
    if let Some(ns) = non_empty_str(raw_meta.get("namespace")) {
        meta.insert("namespace".to_string(), Value::String(ns.to_string()));
    }
    let spec = raw
        .get("spec")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let mut out = Map::new();
    out.insert("apiVersion".to_string(), Value::String(api_version));
    out.insert("kind".to_string(), Value::String(kind));
    out.insert("metadata".to_string(), Value::Object(meta));
    out.insert("spec".to_string(), Value::Object(spec));
    out
}

fn k8s_eso_uid_ref(res: &Map<String, Value>) -> String {
    let kind = res.get("kind").and_then(Value::as_str).unwrap_or("");
    let empty_meta = Map::new();
    let meta = res
        .get("metadata")
        .and_then(Value::as_object)
        .unwrap_or(&empty_meta);
    let name = meta.get("name").and_then(Value::as_str).unwrap_or("");
    if let Some(ns) = non_empty_str(meta.get("namespace")) {
        format!("{kind}:{ns}/{name}")
    } else {
        format!("{kind}:{name}")
    }
}

fn plan_k8s_eso(doc: &Value, live_state: &Value, allow_delete: bool) -> Result<Plan, KmError> {
    let manifest_name = "keeper-k8s-eso.v1";
    let mut stores_by_name: HashMap<String, String> = HashMap::new();
    let mut desired_resources: Vec<(String, String, String, Map<String, Value>)> = Vec::new();

    for store_val in doc
        .get("eso_stores")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(sm) = store_val.as_object() else {
            continue;
        };
        let name = sm.get("name").and_then(Value::as_str).unwrap_or("");
        let ks_uid = sm.get("ks_uid").and_then(Value::as_str).unwrap_or("");
        let ns = sm
            .get("namespace")
            .and_then(Value::as_str)
            .unwrap_or("external-secrets");
        crate::insert_unique(
            &mut stores_by_name,
            name.to_string(),
            ns.to_string(),
            "k8s_eso stores_by_name",
        )?;

        let allow_cluster_wide = sm
            .get("allow_cluster_wide")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let allowed_namespaces: Vec<String> = sm
            .get("allowed_namespaces")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if allow_cluster_wide && !allowed_namespaces.is_empty() {
            return Err(KmError::schema(format!(
                "eso_store '{name}' cannot set both allow_cluster_wide=true and allowed_namespaces"
            )));
        }
        if !allow_cluster_wide && allowed_namespaces.is_empty() {
            return Err(KmError::schema(format!(
                "eso_store '{name}' must specify non-empty allowed_namespaces or explicit allow_cluster_wide: true"
            )));
        }

        let mut spec = json!({
            "provider": {
                "keepersecurity": {
                    "authRef": {
                        "name": ks_uid,
                        "key": "ksm_config",
                        "namespace": ns
                    }
                }
            }
        });
        if !allow_cluster_wide {
            if let Some(spec_obj) = spec.as_object_mut() {
                spec_obj.insert(
                    "conditions".to_string(),
                    json!([{ "namespaces": allowed_namespaces }]),
                );
            }
        }
        let crd = json!({
            "apiVersion": "external-secrets.io/v1",
            "kind": "ClusterSecretStore",
            "metadata": {
                "name": name
            },
            "spec": spec
        });
        let map = crd.as_object().cloned().unwrap_or_default();
        desired_resources.push((
            format!("ClusterSecretStore:{name}"),
            "ClusterSecretStore".to_string(),
            name.to_string(),
            map,
        ));
    }

    for es_val in doc
        .get("external_secrets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(em) = es_val.as_object() else {
            continue;
        };
        let name = em.get("name").and_then(Value::as_str).unwrap_or("");
        let store_ref = em.get("store_ref").and_then(Value::as_str).unwrap_or("");
        let Some(store_ns) = stores_by_name.get(store_ref) else {
            return Err(KmError::schema(format!(
                "external_secrets references unknown store_ref: {store_ref}"
            )));
        };
        let ns = non_empty_str(em.get("namespace")).unwrap_or(store_ns.as_str());
        let target_secret = em
            .get("target_k8s_secret")
            .and_then(Value::as_str)
            .unwrap_or(name);

        let mut data_entries = Vec::new();
        for d_val in em
            .get("data")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(dm) = d_val.as_object() else {
                continue;
            };
            let remote_key = dm.get("remote_key").and_then(Value::as_str).unwrap_or("");
            let keeper_uid_ref = dm
                .get("keeper_uid_ref")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !is_canonical_keeper_uid(keeper_uid_ref) {
                return Err(KmError::schema(format!(
                    "keeper_uid_ref '{keeper_uid_ref}' must be a canonical native Keeper record UID \
                     (22-char base64url UID matching [A-Za-z0-9_-]{{21}}[AQgw]); manifest aliases are \
                     not supported by ESO remoteRef.key (C321)"
                )));
            }
            let mut remote_ref = Map::new();
            remote_ref.insert("key".to_string(), Value::String(keeper_uid_ref.to_string()));
            if let Some(prop) = non_empty_str(dm.get("property")) {
                remote_ref.insert("property".to_string(), Value::String(prop.to_string()));
            }
            let mut entry = Map::new();
            entry.insert(
                "secretKey".to_string(),
                Value::String(remote_key.to_string()),
            );
            entry.insert("remoteRef".to_string(), Value::Object(remote_ref));
            data_entries.push(Value::Object(entry));
        }

        let crd = json!({
            "apiVersion": "external-secrets.io/v1",
            "kind": "ExternalSecret",
            "metadata": {
                "name": name,
                "namespace": ns
            },
            "spec": {
                "secretStoreRef": {
                    "name": store_ref,
                    "kind": "ClusterSecretStore"
                },
                "target": {
                    "name": target_secret,
                    "creationPolicy": "Owner"
                },
                "data": data_entries
            }
        });
        let map = crd.as_object().cloned().unwrap_or_default();
        desired_resources.push((
            format!("ExternalSecret:{ns}/{name}"),
            "ExternalSecret".to_string(),
            name.to_string(),
            map,
        ));
    }

    let order: Vec<String> = desired_resources
        .iter()
        .map(|(u, _, _, _)| u.clone())
        .collect();

    let expected_manifest = non_empty_str(doc.get("name")).unwrap_or(manifest_name);
    let is_k8s_owned = |m: &Map<String, Value>| -> bool {
        row_owned_by_manifest(m, expected_manifest)
            || (expected_manifest != manifest_name && row_owned_by_manifest(m, manifest_name))
    };

    type LiveK8sEntry = (Map<String, Value>, Map<String, Value>, bool);
    let mut live_by_uid: HashMap<String, LiveK8sEntry> = HashMap::new();
    let mut live_order: Vec<String> = Vec::new();
    if let Some(arr) = live_state.as_array() {
        for item in arr {
            if let Some(m) = item.as_object() {
                let owned = is_k8s_owned(m);
                let norm = normalize_k8s_resource(m);
                let u = k8s_eso_uid_ref(&norm);
                if !live_by_uid.contains_key(&u) {
                    live_order.push(u.clone());
                }
                live_by_uid.insert(u, (norm, m.clone(), owned));
            }
        }
    } else if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        if let Some(arr) = lobj.get("items").and_then(Value::as_array) {
            for item in arr {
                if let Some(m) = item.as_object() {
                    let owned = is_k8s_owned(m);
                    let norm = normalize_k8s_resource(m);
                    let u = k8s_eso_uid_ref(&norm);
                    if !live_by_uid.contains_key(&u) {
                        live_order.push(u.clone());
                    }
                    live_by_uid.insert(u, (norm, m.clone(), owned));
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    let owned = is_k8s_owned(m);
                    let norm = normalize_k8s_resource(m);
                    let u = if k.contains(':') {
                        k.clone()
                    } else {
                        k8s_eso_uid_ref(&norm)
                    };
                    if !live_by_uid.contains_key(&u) {
                        live_order.push(u.clone());
                    }
                    live_by_uid.insert(u, (norm, m.clone(), owned));
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut matched_uids: HashSet<String> = HashSet::new();

    for (uid_ref, rtype, title, desired_map) in desired_resources {
        let Some((live_norm, live_raw, _)) = live_by_uid.get(&uid_ref) else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), rtype, title);
            ch.after = desired_map;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
            continue;
        };

        if rtype == "ExternalSecret" {
            let desired_target = desired_map
                .get("spec")
                .and_then(Value::as_object)
                .and_then(|s| s.get("target"))
                .and_then(Value::as_object)
                .and_then(|t| t.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !desired_target.is_empty() {
                verify_k8s_eso_retarget_allowed(live_raw, desired_target)?;
            }
        }

        matched_uids.insert(uid_ref.clone());
        let desired_norm = normalize_k8s_resource(&desired_map);
        let keeper_uid = live_norm
            .get("metadata")
            .and_then(Value::as_object)
            .map(|meta| {
                let n = meta.get("name").and_then(Value::as_str).unwrap_or(&title);
                if let Some(ns) = non_empty_str(meta.get("namespace")) {
                    format!("{ns}/{n}")
                } else {
                    n.to_string()
                }
            });

        if canonical_json_str(&Value::Object(live_norm.clone()))
            == canonical_json_str(&Value::Object(desired_norm))
        {
            let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref), rtype, title);
            ch.keeper_uid = keeper_uid;
            ch.before = live_norm.clone();
            ch.after = desired_map;
            ch.reason = Some("Kubernetes resource matches desired manifest".to_string());
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Update, Some(uid_ref), rtype, title);
            ch.keeper_uid = keeper_uid;
            ch.before = live_norm.clone();
            ch.after = desired_map;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    for u in &live_order {
        if matched_uids.contains(u) {
            continue;
        }
        if let Some((lnorm, _lraw, owned)) = live_by_uid.get(u) {
            let rtype = lnorm
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("ExternalSecret")
                .to_string();
            let title = lnorm
                .get("metadata")
                .and_then(Value::as_object)
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .unwrap_or(u)
                .to_string();
            let (kind, reason) = if !*owned {
                (
                    ChangeKind::Skip,
                    Some(
                        "unmanaged k8s_eso_resource (skipped; no matching manifest ownership marker)"
                            .to_string(),
                    ),
                )
            } else if allow_delete {
                (ChangeKind::Delete, None)
            } else {
                (
                    ChangeKind::Skip,
                    Some(
                        "managed k8s_eso_resource absent from manifest; pass --allow-delete to remove"
                            .to_string(),
                    ),
                )
            };
            let mut ch = Change::new(kind, Some(u.clone()), rtype, title);
            ch.before = lnorm.clone();
            ch.reason = reason;
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 29. `keeper-terraform.v1`
// ============================================================================

fn plan_terraform(doc: &Value, live_state: &Value, allow_delete: bool) -> Result<Plan, KmError> {
    let manifest_name = "keeper-terraform.v1";
    let mappings = doc
        .get("resource_mappings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut order = Vec::new();
    let mut desired_items: Vec<(String, String, Map<String, Value>)> = Vec::new();

    for item in &mappings {
        let Some(rm) = item.as_object() else {
            continue;
        };
        let fam = rm
            .get("keeper_manifest_family")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let tf_type = rm
            .get("tf_resource_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let direction = rm
            .get("direction")
            .and_then(Value::as_str)
            .unwrap_or("keeper_manifest_source")
            .to_string();

        let uid_ref = format!("{fam}:{tf_type}");
        order.push(uid_ref.clone());

        let mut payload = Map::new();
        payload.insert("keeper_manifest_family".to_string(), Value::String(fam));
        payload.insert("tf_resource_type".to_string(), Value::String(tf_type.clone()));
        payload.insert("direction".to_string(), Value::String(direction));
        desired_items.push((uid_ref, tf_type, payload));
    }

    if is_empty_live(live_state) {
        let mut changes = Vec::with_capacity(desired_items.len());
        for (uid_ref, title, payload) in desired_items {
            let mut ch =
                Change::new(ChangeKind::Create, Some(uid_ref), "terraform_mapping", title);
            ch.after = payload;
            ch.reason = Some(
                "Terraform workspace is not initialized; generated HCL will be created".to_string(),
            );
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
        return Ok(Plan::new(manifest_name, changes, order));
    }

    // Populated live state: supports `{"initialized": true, "has_changes": bool}`,
    // `{"resource_mappings": [...]}`, or `{uid_ref: {...}}`
    let mut live_by_uid: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut global_tf_state: Option<(bool, bool)> = None;

    if let Some(lobj) = live_state.as_object() {
        if lobj.contains_key("initialized") || lobj.contains_key("has_changes") {
            let init = lobj
                .get("initialized")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let has_ch = lobj
                .get("has_changes")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            global_tf_state = Some((init, has_ch));
        } else if let Some(arr) = lobj.get("resource_mappings").and_then(Value::as_array) {
            for item in arr {
                if let Some(m) = item.as_object() {
                    let u = m
                        .get("uid_ref")
                        .and_then(value_as_string_id)
                        .unwrap_or_else(|| {
                            format!(
                                "{}:{}",
                                m.get("keeper_manifest_family")
                                    .and_then(Value::as_str)
                                    .unwrap_or(""),
                                m.get("tf_resource_type")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                            )
                        });
                    live_by_uid.insert(u.clone(), m.clone());
                    raw_live_rows.push((u, m.clone()));
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    live_by_uid.insert(k.clone(), m.clone());
                    raw_live_rows.push((k.clone(), m.clone()));
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (uid_ref, title, payload) in desired_items {
        if let Some((initialized, has_changes)) = global_tf_state {
            if !initialized {
                let mut ch =
                    Change::new(ChangeKind::Create, Some(uid_ref), "terraform_mapping", title);
                ch.after = payload;
                ch.reason = Some(
                    "Terraform workspace is not initialized; generated HCL will be created"
                        .to_string(),
                );
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
            } else if has_changes {
                let mut ch =
                    Change::new(ChangeKind::Update, Some(uid_ref), "terraform_mapping", title);
                ch.after = payload;
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
            } else {
                let mut ch =
                    Change::new(ChangeKind::Noop, Some(uid_ref), "terraform_mapping", title);
                ch.before = payload.clone();
                ch.after = payload;
                ch.reason = Some("terraform plan reported no changes".to_string());
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
            }
            continue;
        }

        if let Some(lrow) = live_by_uid.get(&uid_ref) {
            matched_rows.push(lrow.clone());
            let eq = payload
                .iter()
                .all(|(k, v)| lrow.get(k) == Some(v));
            if eq {
                let mut ch =
                    Change::new(ChangeKind::Noop, Some(uid_ref), "terraform_mapping", title);
                ch.before = lrow.clone();
                ch.after = payload;
                ch.reason = Some("terraform plan reported no changes".to_string());
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
            } else {
                let mut ch =
                    Change::new(ChangeKind::Update, Some(uid_ref), "terraform_mapping", title);
                ch.before = lrow.clone();
                ch.after = payload;
                ch.manifest_name = Some(manifest_name.to_string());
                changes.push(ch);
            }
        } else {
            let mut ch =
                Change::new(ChangeKind::Create, Some(uid_ref), "terraform_mapping", title);
            ch.after = payload;
            ch.reason = Some(
                "Terraform workspace is not initialized; generated HCL will be created".to_string(),
            );
            ch.manifest_name = Some(manifest_name.to_string());
            changes.push(ch);
        }
    }

    let expected_manifest = non_empty_str(doc.get("name")).unwrap_or(manifest_name);
    append_orphan_deletes_from_rows_with_owner(
        &mut changes,
        &raw_live_rows,
        &matched_rows,
        "terraform_mapping",
        manifest_name,
        expected_manifest,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 30. `jit-access.v1`
// ============================================================================

fn jit_preview_enabled() -> bool {
    std::env::var("KEEPER_MANIFEST_PREVIEW")
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn build_jit_binding_payload(
    policy: &Map<String, Value>,
    resource: &Map<String, Value>,
) -> Map<String, Value> {
    let mut payload = Map::new();
    let policy_name = policy
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let uid_ref = resource
        .get("uid_ref")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let role = resource
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("read")
        .to_string();
    let just_req = resource
        .get("justification_required")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let empty_map = Map::new();
    let raw_win = policy
        .get("window")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);
    let mut win = Map::new();
    win.insert(
        "duration_minutes".to_string(),
        json!(raw_win
            .get("duration_minutes")
            .and_then(Value::as_i64)
            .unwrap_or(60)),
    );
    win.insert(
        "max_extensions".to_string(),
        json!(raw_win
            .get("max_extensions")
            .and_then(Value::as_i64)
            .unwrap_or(0)),
    );
    win.insert(
        "extension_minutes".to_string(),
        json!(raw_win
            .get("extension_minutes")
            .and_then(Value::as_i64)
            .unwrap_or(30)),
    );

    let raw_app = policy
        .get("approval")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);
    let mut app = Map::new();
    app.insert(
        "mode".to_string(),
        Value::String(
            raw_app
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("single")
                .to_string(),
        ),
    );
    app.insert(
        "approvers".to_string(),
        raw_app
            .get("approvers")
            .and_then(Value::as_array)
            .cloned()
            .map(Value::Array)
            .unwrap_or_else(|| Value::Array(Vec::new())),
    );
    for nullable_key in ["ticket_system", "ticket_field", "ticket_value"] {
        app.insert(
            nullable_key.to_string(),
            raw_app.get(nullable_key).cloned().unwrap_or(Value::Null),
        );
    }

    payload.insert("policy_name".to_string(), Value::String(policy_name));
    payload.insert("uid_ref".to_string(), Value::String(uid_ref));
    payload.insert("role".to_string(), Value::String(role));
    payload.insert(
        "justification_required".to_string(),
        Value::Bool(just_req),
    );
    payload.insert("window".to_string(), Value::Object(win));
    payload.insert("approval".to_string(), Value::Object(app));
    payload.insert(
        "audit_log".to_string(),
        Value::Bool(
            policy
                .get("audit_log")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
    );
    payload.insert(
        "auto_revoke".to_string(),
        Value::Bool(
            policy
                .get("auto_revoke")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
    );
    // Keep `description` even when `null` (`model_dump` without `exclude_none=True`)
    payload.insert(
        "description".to_string(),
        policy.get("description").cloned().unwrap_or(Value::Null),
    );

    const EXTRA_KEYS: &[&str] = &[
        "approval_required",
        "principal",
        "username",
        "user",
        "requester",
        "pam_config_uid",
        "pam_config_uid_ref",
        "pam_configuration_uid_ref",
        "save_record",
        "display_name",
        "domain",
        "folder_uid",
        "gateway",
        "rotation_on_revoke",
        "rotation_record_uid",
        "pam_user_record_uid",
    ];
    for src in [policy, resource] {
        for &k in EXTRA_KEYS {
            if let Some(v) = src.get(k) {
                let non_blank = match v {
                    Value::Null => false,
                    Value::String(s) => !s.is_empty(),
                    Value::Array(a) => !a.is_empty(),
                    Value::Object(m) => !m.is_empty(),
                    _ => true,
                };
                if non_blank {
                    payload.insert(k.to_string(), v.clone());
                }
            }
        }
    }

    payload
}

fn plan_jit_access(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = manifest_name_or_stem(doc, file_stem, "jit-access");
    let policies = doc
        .get("policies")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut order = Vec::new();
    let mut seen_order = HashSet::new();
    let mut preview_refs: Vec<(String, String)> = Vec::new();

    for pol in &policies {
        let Some(pm) = pol.as_object() else {
            continue;
        };
        let pol_name = pm.get("name").and_then(Value::as_str).unwrap_or("");
        if let Some(pr) = pm
            .get("rotation_on_release")
            .and_then(Value::as_object)
            .and_then(|r| non_empty_str(r.get("policy_ref")))
        {
            preview_refs.push((pol_name.to_string(), pr.to_string()));
        }
        for res in pm
            .get("resources")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(u) = res.as_object().and_then(|rm| non_empty_str(rm.get("uid_ref"))) {
                if seen_order.insert(u.to_string()) {
                    order.push(u.to_string());
                }
            }
        }
    }

    let mut live_snapshot: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut raw_live_rows: Vec<(String, Map<String, Value>)> = Vec::new();
    if let Some(lobj) = live_state.as_object().filter(|m| !m.is_empty()) {
        if let Some(arr) = lobj
            .get("bindings")
            .or_else(|| lobj.get("policies"))
            .and_then(Value::as_array)
        {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(m) = item.as_object() {
                    let u = m
                        .get("uid_ref")
                        .and_then(value_as_string_id)
                        .unwrap_or_else(|| format!("bindings.{idx}"));
                    live_snapshot.insert(u.clone(), m.clone());
                    raw_live_rows.push((u, m.clone()));
                }
            }
        } else {
            for (k, v) in lobj {
                if let Some(m) = v.as_object() {
                    live_snapshot.insert(k.clone(), m.clone());
                    raw_live_rows.push((k.clone(), m.clone()));
                }
            }
        }
    }

    let mut changes = Vec::new();
    if !preview_refs.is_empty() && !jit_preview_enabled() {
        let joined: Vec<String> = preview_refs
            .iter()
            .map(|(p, r)| format!("{p}->{r}"))
            .collect();
        let mut ch = Change::new(
            ChangeKind::Conflict,
            Some(String::new()),
            "jit_access",
            &manifest_name,
        );
        ch.reason = Some(format!(
            "preview feature 'jit.rotation_on_release' ({}) requires KEEPER_MANIFEST_PREVIEW=1",
            joined.join(", ")
        ));
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    let mut claimed: HashMap<String, String> = HashMap::new();
    let mut matched_rows = Vec::new();

    for pol in &policies {
        let Some(pm) = pol.as_object() else {
            continue;
        };
        let pol_name = pm
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        for res in pm
            .get("resources")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(rm) = res.as_object() else {
                continue;
            };
            let uid_ref = rm
                .get("uid_ref")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if let Some(prev) = claimed.get(&uid_ref) {
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(uid_ref.clone()),
                    "jit_access",
                    &pol_name,
                );
                ch.reason = Some(format!(
                    "resource '{uid_ref}' is claimed by both '{prev}' and '{pol_name}'"
                ));
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
                continue;
            }
            claimed.insert(uid_ref.clone(), pol_name.clone());

            let desired = build_jit_binding_payload(pm, rm);
            let Some(live_row) = live_snapshot.get(&uid_ref) else {
                let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "jit_access", &pol_name);
                ch.after = desired;
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
                continue;
            };

            matched_rows.push(live_row.clone());
            let mut live_cmp = live_row.clone();
            let mut desired_cmp = desired.clone();
            for k in ["marker", "_marker", "_ownership", "keeper_uid"] {
                live_cmp.remove(k);
                desired_cmp.remove(k);
            }
            if live_cmp == desired_cmp {
                let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref), "jit_access", &pol_name);
                ch.before = live_row.clone();
                ch.after = desired;
                ch.reason = Some("jit binding matches mock state".to_string());
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            } else {
                let mut ch =
                    Change::new(ChangeKind::Update, Some(uid_ref), "jit_access", &pol_name);
                ch.before = live_row.clone();
                ch.after = desired;
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            }
        }
    }

    append_orphan_deletes_from_rows(
        &mut changes,
        &raw_live_rows,
        &matched_rows,
        "jit_access",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 31. `pipeline-ephemeral-environment.v1`
// ============================================================================

fn plan_pipeline_ephemeral_env(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name =
        effective_stem(file_stem, doc, "pipeline-ephemeral-environment").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["environments"],
        "pipeline-ephemeral-environment.v1 live readback requires {'environments': [...]} snapshot or None",
    )?;
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("environments")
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
            .entry("provider".to_string())
            .or_insert_with(|| Value::String("github_actions".to_string()));
        payload
            .entry("trigger_on".to_string())
            .or_insert_with(|| json!(["push", "pull_request"]));
        payload
            .entry("branch_pattern".to_string())
            .or_insert_with(|| Value::String("*".to_string()));

        let raw_res = payload
            .remove("resources")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let norm_res: Vec<Value> = raw_res
            .into_iter()
            .filter_map(|r| {
                let mut rm = strip_nulls_map(r.as_object()?);
                rm.entry("credential_scope".to_string())
                    .or_insert_with(|| Value::String("read".to_string()));
                rm.entry("rotate_on_destroy".to_string())
                    .or_insert(Value::Bool(true));
                Some(Value::Object(rm))
            })
            .collect();
        payload.insert("resources".to_string(), Value::Array(norm_res));

        payload
            .entry("max_lifetime_minutes".to_string())
            .or_insert_with(|| json!(60));
        payload
            .entry("destroy_on_completion".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("audit_log".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("isolate_per_pr".to_string())
            .or_insert(Value::Bool(true));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.environments.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "pipeline_ephemeral_env",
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
        "pipeline_ephemeral_env",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 32. `spiffe-binding.v1`
// ============================================================================

fn plan_spiffe_binding(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let top_trust_domain = non_empty_str(doc.get("trust_domain")).map(str::to_string);
    if let Some(raw_td) = doc.get("trust_domain").filter(|v| !v.is_null()) {
        if raw_td.as_str().map(str::trim).unwrap_or("").is_empty() {
            return Err(KmError::Schema {
                reason: "spiffe-binding.v1 trust_domain must be a non-empty string".to_string(),
                next_action: Some("set trust_domain to a valid SPIFFE trust domain".to_string()),
            });
        }
    }
    let allowed_audiences: Option<Vec<Value>> = match doc.get("allowed_audiences") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) if !arr.is_empty() => {
            if arr
                .iter()
                .any(|v| v.as_str().map(str::trim).unwrap_or("").is_empty())
            {
                return Err(KmError::Schema {
                    reason: "spiffe-binding.v1 allowed_audiences entries must be non-empty strings"
                        .to_string(),
                    next_action: Some(
                        "remove empty entries from allowed_audiences".to_string(),
                    ),
                });
            }
            Some(arr.clone())
        }
        _ => {
            return Err(KmError::Schema {
                reason: "spiffe-binding.v1 allowed_audiences must be a non-empty array of strings"
                    .to_string(),
                next_action: Some("set allowed_audiences to at least one audience string".to_string()),
            });
        }
    };
    let manifest_name = effective_stem(file_stem, doc, "spiffe-binding").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["rules"],
        "spiffe-binding.v1 live readback requires {'rules': [...]} snapshot or None",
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
            .entry("match".to_string())
            .or_insert_with(|| Value::String("exact".to_string()));

        let raw_res = payload
            .remove("resources")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let norm_res: Vec<Value> = raw_res
            .into_iter()
            .filter_map(|r| {
                let mut rm = strip_nulls_map(r.as_object()?);
                rm.entry("role".to_string())
                    .or_insert_with(|| Value::String("read".to_string()));
                rm.entry("ttl_seconds".to_string())
                    .or_insert_with(|| json!(3600));
                Some(Value::Object(rm))
            })
            .collect();
        payload.insert("resources".to_string(), Value::Array(norm_res));

        payload
            .entry("allow_jit".to_string())
            .or_insert(Value::Bool(false));
        payload
            .entry("audit_log".to_string())
            .or_insert(Value::Bool(true));
        if let Some(ref td) = top_trust_domain {
            match payload.get("trust_domain").and_then(Value::as_str).map(str::trim) {
                Some(rule_td) if !rule_td.is_empty() && rule_td != td => {
                    return Err(KmError::Schema {
                        reason: format!(
                            "spiffe-binding.v1 rule[{idx}] trust_domain '{rule_td}' conflicts with top-level trust_domain '{td}'"
                        ),
                        next_action: Some(
                            "align rule trust_domain with the manifest top-level trust_domain"
                                .to_string(),
                        ),
                    });
                }
                _ => {
                    payload.insert("trust_domain".to_string(), Value::String(td.clone()));
                }
            }
        }
        if let Some(ref auds) = allowed_audiences {
            payload.insert("allowed_audiences".to_string(), Value::Array(auds.clone()));
        }

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.rules.{idx}"));
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        let spiffe_id = payload
            .get("spiffe_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "spiffe_rule",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[&spiffe_id],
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
        "spiffe_rule",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 33. `ai-agent.v1`
// ============================================================================

fn plan_ai_agent(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "ai-agent").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["resources", "agents"],
        "ai-agent.v1 live readback requires {'resources' | 'agents': [...]} snapshot or None",
    )?;
    let mut order = Vec::new();
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for item in doc
        .get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("scope".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("allowed_tools".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("tags".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        payload
            .entry("allowed_mcp_server_refs".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("prompt_injection_guard".to_string())
            .or_insert(Value::Bool(false));
        payload
            .entry("memory_isolation".to_string())
            .or_insert(Value::Bool(false));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        order.push(uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "ai_agent",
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
        "ai_agent",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 34. `agent-memory-policy.v1`
// ============================================================================

fn plan_agent_memory_policy(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = manifest_name_or_stem(doc, file_stem, "agent-memory-policy");
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["policies"],
        "agent-memory-policy.v1 live readback requires {'policies': [...]} snapshot or None",
    )?;
    let mut order = Vec::new();
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for item in doc
        .get("policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("applies_to_agent_refs".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("isolation_mode".to_string())
            .or_insert_with(|| Value::String("session".to_string()));
        payload
            .entry("allow_cross_session_recall".to_string())
            .or_insert(Value::Bool(false));
        payload
            .entry("allow_tool_output_in_memory".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("allow_file_content_in_memory".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("allow_web_content_in_memory".to_string())
            .or_insert(Value::Bool(false));
        payload
            .entry("sanitize_html".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("sanitize_markdown_links".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("goal_lock_enabled".to_string())
            .or_insert(Value::Bool(false));
        payload
            .entry("tags".to_string())
            .or_insert_with(|| Value::Object(Map::new()));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let title = payload
            .get("name")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        order.push(uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "agent_memory_policy",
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
        "agent_memory_policy",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 35. `ai-act-profile.v1`
// ============================================================================

fn plan_ai_act_profile(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "ai-act-profile").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["logging_requirements", "oversight_gates", "controls"],
        "ai-act-profile.v1 live readback requires {'logging_requirements' | 'oversight_gates' | 'controls': [...]} snapshot or None",
    )?;
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("logging_requirements")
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
            .entry("retain_days".to_string())
            .or_insert_with(|| json!(365));
        payload
            .entry("log_inputs".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("log_outputs".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("log_credential_access".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("log_human_overrides".to_string())
            .or_insert(Value::Bool(true));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.{idx}"));
        let title = payload
            .get("article")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "ai_act_logging_req",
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

    for (idx, item) in doc
        .get("oversight_gates")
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
            .entry("override_allowed".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("stop_button".to_string())
            .or_insert(Value::Bool(true));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.{idx}"));
        let title = payload
            .get("article")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());
        let gate_name = payload
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "ai_act_oversight_gate",
            &title,
            &payload,
            &manifest_name,
            &live_index,
            &[&gate_name],
        );
        if let Some(mrow) = m {
            matched_rows.push(mrow);
        }
        changes.push(ch);
    }

    for (idx, item) in doc
        .get("controls")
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
            .entry("keeper_manifest_families_used".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.{idx}"));
        let title = payload
            .get("article")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| uid_ref.clone());

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "ai_act_control",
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
        "ai_act_control",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 36. `ai-agent-trust-chain.v1`
// ============================================================================

fn plan_ai_agent_trust_chain(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "ai-agent-trust-chain").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["rules"],
        "ai-agent-trust-chain.v1 live readback requires {'rules': [...]} snapshot or None",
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
            .entry("sub_agent_uid_refs".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("mode".to_string())
            .or_insert_with(|| Value::String("attenuation".to_string()));
        payload
            .entry("attestation".to_string())
            .or_insert_with(|| Value::String("signed_jwt".to_string()));

        let mut scope = payload
            .remove("scope")
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        scope
            .entry("uid_refs".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        scope
            .entry("max_ttl_seconds".to_string())
            .or_insert_with(|| json!(900));
        scope
            .entry("allow_re_delegation".to_string())
            .or_insert(Value::Bool(false));
        scope
            .entry("scopes".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload.insert("scope".to_string(), Value::Object(scope));

        payload
            .entry("audit_log".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("revoke_on_orchestrator_exit".to_string())
            .or_insert(Value::Bool(true));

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
            "trust_chain_rule",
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
        "trust_chain_rule",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 37. `keeper-agent-kit.v1`
// ============================================================================

fn plan_keeper_agent_kit(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "keeper-agent-kit").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["policies"],
        "keeper-agent-kit.v1 live readback requires {'policies': [...]} snapshot or None",
    )?;
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for item in doc
        .get("policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(raw) = item.as_object() else {
            continue;
        };
        let mut payload = strip_nulls_map(raw);
        payload
            .entry("enabled_skills".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        payload
            .entry("enabled_agents".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(Value::Object(kb)) = payload.get_mut("ksm_binding") {
            kb.entry("allowed_secret_refs".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
        }
        if let Some(Value::Object(cb)) = payload.get_mut("commander_binding") {
            cb.entry("allowed_commands".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
        }
        payload
            .entry("audit_log_enabled".to_string())
            .or_insert(Value::Bool(true));
        payload
            .entry("session_timeout_minutes".to_string())
            .or_insert_with(|| json!(60));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_default();
        let name = payload
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        // Note: Python `agent_kit_diff.py` sets `title = policy.uid_ref`
        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "agent_kit_policy",
            &uid_ref,
            &payload,
            &manifest_name,
            &live_index,
            &[&name],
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
        "agent_kit_policy",
        &manifest_name,
        allow_delete,
    );

    Ok(Plan::new(manifest_name, changes, Vec::new()))
}

// ============================================================================
// 38. `pqc-policy.v1`
// ============================================================================

fn plan_pqc_policy(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = effective_stem(file_stem, doc, "pqc-policy").to_string();
    let (live_index, raw_rows) = extract_live_collection(
        live_state,
        &["requirements"],
        "pqc-policy.v1 live readback requires {'requirements': [...]} snapshot or None",
    )?;
    let mut changes = Vec::new();
    let mut matched_rows = Vec::new();

    for (idx, item) in doc
        .get("requirements")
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
            .entry("required_algorithm".to_string())
            .or_insert_with(|| Value::String("kyber-768".to_string()));
        payload
            .entry("current_status".to_string())
            .or_insert_with(|| Value::String("not_started".to_string()));

        let uid_ref = payload
            .get("uid_ref")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.{idx}"));
        let title = payload
            .get("resource_type")
            .and_then(value_as_string_id)
            .unwrap_or_else(|| format!("{manifest_name}.req.{idx}"));

        let (ch, m) = classify_live_item_change(
            &uid_ref,
            "pqc_requirement",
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
        "pqc_requirement",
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
    fn non_slice4_family_returns_none() {
        let res = compute_slice4_family_plan(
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
    fn static_refusal_families_reject_live_provider() {
        let refused = [
            "jit-access.v1",
            "pipeline-ephemeral-environment.v1",
            "spiffe-binding.v1",
            "ai-agent.v1",
            "agent-memory-policy.v1",
            "ai-act-profile.v1",
            "ai-agent-trust-chain.v1",
            "keeper-agent-kit.v1",
            "pqc-policy.v1",
        ];
        for fam in refused {
            let err = compute_slice4_family_plan(
                fam,
                &json!({ "schema": fam, "name": "test" }),
                &Value::Null,
                "test",
                false,
                true,
            )
            .unwrap_err();
            assert!(
                matches!(err, KmError::Capability { .. }),
                "expected KmError::Capability for {fam}, got {err:?}"
            );
        }
    }

    #[test]
    fn k8s_eso_and_terraform_and_jit_match_expected_shapes() {
        let eso_doc = json!({
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-acme-prod",
                    "ks_uid": "keeper-ksm-acme-prod",
                    "namespace": "external-secrets",
                    "allowed_namespaces": ["external-secrets"]
                }
            ],
            "external_secrets": [
                {
                    "name": "payments-api-database",
                    "store_ref": "keeper-acme-prod",
                    "target_k8s_secret": "payments-api-db",
                    "data": [
                        {
                            "remote_key": "DB_USER",
                            "keeper_uid_ref": "AAAAAAAAAAAAAAAAAAAAAQ",
                            "property": "login"
                        }
                    ]
                }
            ]
        });
        let p_eso = compute_slice4_family_plan(
            "keeper-k8s-eso.v1",
            &eso_doc,
            &Value::Null,
            "acme-eso",
            false,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(p_eso.manifest_name, "keeper-k8s-eso.v1");
        assert_eq!(
            p_eso.order,
            vec![
                "ClusterSecretStore:keeper-acme-prod",
                "ExternalSecret:external-secrets/payments-api-database"
            ]
        );
        assert_eq!(p_eso.creates().len(), 2);

        let tf_doc = json!({
            "schema": "keeper-terraform.v1",
            "resource_mappings": [
                {
                    "keeper_manifest_family": "keeper-vault.v1",
                    "tf_resource_type": "keeper_record",
                    "direction": "bidirectional"
                }
            ]
        });
        let p_tf = compute_slice4_family_plan(
            "keeper-terraform.v1",
            &tf_doc,
            &Value::Null,
            "acme-tf",
            false,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(p_tf.manifest_name, "keeper-terraform.v1");
        assert_eq!(p_tf.order, vec!["keeper-vault.v1:keeper_record"]);
        assert_eq!(
            p_tf.changes[0].reason.as_deref(),
            Some("Terraform workspace is not initialized; generated HCL will be created")
        );

        let jit_doc = json!({
            "schema": "jit-access.v1",
            "name": "acme-jit",
            "policies": [
                {
                    "name": "db-emergency",
                    "resources": [{ "uid_ref": "res.db-prod", "role": "admin", "justification_required": true }],
                    "window": { "duration_minutes": 60, "max_extensions": 1, "extension_minutes": 30 },
                    "approval": { "mode": "dual", "approvers": ["a@b.com", "c@d.com"] }
                }
            ]
        });
        let p_jit = compute_slice4_family_plan(
            "jit-access.v1",
            &jit_doc,
            &Value::Null,
            "jit-file",
            false,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(p_jit.manifest_name, "acme-jit");
        assert_eq!(p_jit.order, vec!["res.db-prod"]);
        assert!(p_jit.changes[0]
            .after
            .get("approval")
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("ticket_system"));
    }

    #[test]
    fn keeper_epm_replan_zero_drift_preserves_keeper_uid_and_full_update_payload() {
        let doc = json!({
            "schema": "keeper-epm.v1",
            "name": "epm-test",
            "watchlists": [
                {
                    "uid_ref": "wl-linux",
                    "name": "Linux Watchlist",
                    "description": "initial desc",
                    "entries": ["/usr/bin/id", "/usr/bin/uname"]
                }
            ],
            "policies": [
                {
                    "uid_ref": "pol-cmd",
                    "name": "pol-cmd",
                    "policy_type": "command",
                    "status": "enforce",
                    "control": ["justify"],
                    "enable": "on",
                    "application_patterns": ["/usr/bin/id"],
                    "target_users": ["*"],
                    "target_groups": []
                }
            ],
            "audit_config": {
                "log_level": "info"
            }
        });
        let live = json!({
            "watchlists": [
                {
                    "id": "WL_UID_1",
                    "km_kind": "epm_watchlist",
                    "uid_ref": "wl-linux",
                    "name": "Linux Watchlist",
                    "description": "initial desc",
                    "entries": ["/usr/bin/id", "/usr/bin/uname"],
                    "marker": { "manager": "keeper-manifest", "manifest": "keeper-epm.v1", "uid_ref": "wl-linux" }
                }
            ],
            "policies": [
                {
                    "policy_id": "POL_UID_1",
                    "uid_ref": "pol-cmd",
                    "name": "pol-cmd",
                    "policy_type": "CommandLine",
                    "status": "enforce",
                    "controls": ["JUSTIFY"],
                    "enabled": true,
                    "application_patterns": ["/usr/bin/id"],
                    "target_users": ["*"],
                    "target_groups": [],
                    "marker": { "manager": "keeper-manifest", "manifest": "keeper-epm.v1", "uid_ref": "pol-cmd" }
                }
            ],
            "audit_config": {
                "id": "AUD_UID_1",
                "km_kind": "epm_audit_config",
                "uid_ref": "audit_config",
                "log_level": "info",
                "marker": { "manager": "keeper-manifest", "manifest": "keeper-epm.v1", "uid_ref": "audit_config" }
            }
        });

        // 1. Replan must be 0-drift and preserve keeper_uid for all objects
        let replan = compute_slice4_family_plan("keeper-epm.v1", &doc, &live, "epm-test", false, true)
            .unwrap()
            .unwrap();
        assert_eq!(replan.updates().len(), 0, "expected 0 updates, got {:?}", replan.updates());
        assert_eq!(replan.noops().len(), 3);
        for ch in &replan.changes {
            assert!(ch.keeper_uid.is_some(), "missing keeper_uid on {:?}", ch.uid_ref);
        }

        // 2. Updating watchlist description must pass FULL desired payload in ch.after (never wipe name/entries!)
        let mut doc_upd = doc.clone();
        doc_upd["watchlists"][0]["description"] = json!("updated desc");
        let upd_plan =
            compute_slice4_family_plan("keeper-epm.v1", &doc_upd, &live, "epm-test", false, true)
                .unwrap()
                .unwrap();
        let wl_upd = upd_plan
            .updates()
            .into_iter()
            .find(|c| c.uid_ref.as_deref() == Some("wl-linux"))
            .expect("wl-linux update");
        assert_eq!(wl_upd.keeper_uid.as_deref(), Some("WL_UID_1"));
        assert_eq!(wl_upd.after.get("name"), Some(&json!("Linux Watchlist")));
        assert_eq!(
            wl_upd.after.get("entries"),
            Some(&json!(["/usr/bin/id", "/usr/bin/uname"]))
        );
        assert_eq!(wl_upd.after.get("description"), Some(&json!("updated desc")));

        // 3. Removing owned watchlist with allow_delete=true must plan Delete with keeper_uid
        let mut doc_del = doc.clone();
        doc_del["watchlists"] = json!([]);
        let del_plan =
            compute_slice4_family_plan("keeper-epm.v1", &doc_del, &live, "epm-test", true, true)
                .unwrap()
                .unwrap();
        let wl_del = del_plan
            .deletes()
            .into_iter()
            .find(|c| c.uid_ref.as_deref() == Some("wl-linux"))
            .expect("wl-linux delete");
        assert_eq!(wl_del.keeper_uid.as_deref(), Some("WL_UID_1"));
    }

    #[test]
    fn epm_policy_normalizes_policy_type_controls_enable_and_allow_delete() {
        let doc = json!({
            "schema": "epm-policy.v1",
            "name": "fix23-epm",
            "target_mc": 999001,
            "policies": [
                {
                    "uid_ref": "pol-cmd",
                    "name": "pol-cmd",
                    "policy_type": "command",
                    "status": "enforce",
                    "control": ["justify"],
                    "enable": "on",
                    "application_patterns": ["/usr/bin/id"],
                    "target_users": ["*"]
                }
            ]
        });
        km_schema::validate_manifest_document(&doc)
            .expect("updated epm-policy.v1 schema must accept target_mc & application_patterns");

        let live = json!({
            "policies": [
                {
                    "policy_id": "POL_LIVE_1",
                    "uid_ref": "pol-cmd",
                    "name": "pol-cmd",
                    "policy_type": "CommandLine",
                    "status": "enforce",
                    "controls": ["JUSTIFY"],
                    "enabled": true,
                    "enable": "on",
                    "application_patterns": ["/usr/bin/id"],
                    "target_users": ["*"],
                    "marker": { "manager": "keeper-manifest", "manifest": "epm-policy.v1", "uid_ref": "pol-cmd" }
                }
            ]
        });

        let replan = compute_slice4_family_plan("epm-policy.v1", &doc, &live, "fix23-epm", false, true)
            .unwrap()
            .unwrap();
        assert_eq!(replan.updates().len(), 0);
        assert_eq!(replan.noops().len(), 1);

        // Changing enable: "off" triggers Update
        let mut doc_off = doc.clone();
        doc_off["policies"][0]["enable"] = json!("off");
        let off_plan =
            compute_slice4_family_plan("epm-policy.v1", &doc_off, &live, "fix23-epm", false, true)
                .unwrap()
                .unwrap();
        assert_eq!(off_plan.updates().len(), 1);

        // Removing policy with allow_delete=true triggers Delete via canonical marker object
        let mut doc_empty = doc.clone();
        doc_empty["policies"] = json!([]);
        let del_plan =
            compute_slice4_family_plan("epm-policy.v1", &doc_empty, &live, "fix23-epm", true, true)
                .unwrap()
                .unwrap();
        assert_eq!(del_plan.deletes().len(), 1);
        assert_eq!(del_plan.deletes()[0].keeper_uid.as_deref(), Some("POL_LIVE_1"));
    }

    #[test]
    fn keeper_epm_deployment_ownership_replan_allow_delete_and_unmanaged_protection() {
        let doc = json!({
            "schema": "keeper-epm.v1",
            "deployments": [
                {
                    "uid_ref": "qa23-fix-rs-dep",
                    "name": "qa23-fix-rs-dep",
                    "disabled": true
                }
            ]
        });

        let live = json!({
            "watchlists": [],
            "policies": [],
            "approvers": [],
            "audit_config": null,
            "deployments": [
                {
                    "deployment_uid": "DEP_OWNED_QA23",
                    "uid_ref": "qa23-fix-rs-dep",
                    "name": "qa23-fix-rs-dep",
                    "disabled": true,
                    "enabled": false,
                    "created": 1795400000000_i64,
                    "modified": 1795400000000_i64,
                    "marker": {
                        "manager": "keeper-manifest",
                        "manifest": "keeper-epm.v1",
                        "uid_ref": "qa23-fix-rs-dep"
                    }
                },
                {
                    "deployment_uid": "Eb7z-VaMAb6oWPz6-EUuVA",
                    "uid_ref": "kcm-windows-2022",
                    "name": "kcm-windows-2022",
                    "disabled": false,
                    "enabled": true,
                    "created": 1795397728000_i64,
                    "modified": 1795397728000_i64
                },
                {
                    "deployment_uid": "Nl5Fk4Po-aPzM0BrPlFUdg",
                    "uid_ref": "kcm-linux-ubuntu2404",
                    "name": "kcm-linux-ubuntu2404",
                    "disabled": false,
                    "enabled": true,
                    "created": 1795397728000_i64,
                    "modified": 1795397728000_i64
                }
            ]
        });

        // 1. Owned deployment converges to 0-drift Noop; unmanaged deployments are Skipped.
        let replan = compute_slice4_family_plan("keeper-epm.v1", &doc, &live, "epm-dep", false, true)
            .unwrap()
            .unwrap();
        assert_eq!(replan.creates().len(), 0);
        assert_eq!(replan.updates().len(), 0);
        assert_eq!(replan.deletes().len(), 0);
        assert_eq!(replan.noops().len(), 1);
        assert_eq!(
            replan.noops()[0].keeper_uid.as_deref(),
            Some("DEP_OWNED_QA23")
        );

        // 2. Removing owned deployment WITHOUT allow_delete skips it (does not delete).
        let doc_removed = json!({
            "schema": "keeper-epm.v1",
            "deployments": []
        });
        let no_del_plan =
            compute_slice4_family_plan("keeper-epm.v1", &doc_removed, &live, "epm-dep", false, true)
                .unwrap()
                .unwrap();
        assert_eq!(no_del_plan.deletes().len(), 0);
        assert_eq!(no_del_plan.skips().len(), 3);

        // 3. Removing owned deployment WITH allow_delete deletes ONLY the owned deployment
        //    and strictly skips unmanaged deployments (`kcm-windows-2022`, `kcm-linux-ubuntu2404`).
        let del_plan =
            compute_slice4_family_plan("keeper-epm.v1", &doc_removed, &live, "epm-dep", true, true)
                .unwrap()
                .unwrap();
        assert_eq!(del_plan.deletes().len(), 1);
        assert_eq!(del_plan.deletes()[0].resource_type, "epm_deployment");
        assert_eq!(
            del_plan.deletes()[0].uid_ref.as_deref(),
            Some("qa23-fix-rs-dep")
        );
        assert_eq!(
            del_plan.deletes()[0].keeper_uid.as_deref(),
            Some("DEP_OWNED_QA23")
        );

        let skipped_refs: Vec<&str> = del_plan
            .skips()
            .iter()
            .filter_map(|c| c.uid_ref.as_deref())
            .collect();
        assert!(skipped_refs.contains(&"kcm-windows-2022"));
        assert!(skipped_refs.contains(&"kcm-linux-ubuntu2404"));
        for skip in del_plan.skips() {
            assert!(
                skip.reason
                    .as_deref()
                    .unwrap_or("")
                    .contains("unmanaged EPM object"),
                "expected unmanaged skip reason, got {:?}",
                skip.reason
            );
        }
    }

    #[test]
    fn privileged_access_rejects_live_membership_uid_ref_and_pair_collisions() {
        let doc = json!({
            "schema": "keeper-privileged-access.v1",
            "users": [{ "uid_ref": "u1", "principal": "alice" }],
            "groups": [{ "uid_ref": "g1", "name": "db" }],
            "group_memberships": [
                { "uid_ref": "GM.1", "user_uid_ref": "u1", "group_uid_ref": "g1" }
            ]
        });
        // Case-colliding uid_ref
        let live_uid_dup = json!({
            "group_memberships": [
                { "uid_ref": "GM.1", "principal": "alice", "group_name": "db" },
                { "uid_ref": "gm.1", "principal": "bob", "group_name": "prod" }
            ]
        });
        assert!(
            compute_slice4_family_plan("keeper-privileged-access.v1", &doc, &live_uid_dup, "pa", false, false)
                .is_err(),
            "duplicate live_memberships uid_ref must fail closed"
        );
        // Case-colliding principal::group pair
        let live_pair_dup = json!({
            "group_memberships": [
                { "uid_ref": "m1", "principal": "Alice", "group_name": "db" },
                { "uid_ref": "m2", "principal": "alice", "group_name": "DB" }
            ]
        });
        assert!(
            compute_slice4_family_plan("keeper-privileged-access.v1", &doc, &live_pair_dup, "pa", false, false)
                .is_err(),
            "duplicate live_memberships (principal, group_name) must fail closed"
        );
        // Delimiter collision: ("a::b", "c") vs ("a", "b::c") are distinct tuples, must NOT collide.
        let live_delim = json!({
            "group_memberships": [
                { "uid_ref": "m1", "principal": "a::b", "group_name": "c" },
                { "uid_ref": "m2", "principal": "a", "group_name": "b::c" }
            ]
        });
        assert!(
            compute_slice4_family_plan("keeper-privileged-access.v1", &doc, &live_delim, "pa", false, false)
                .is_ok(),
            "distinct (principal, group_name) tuples containing '::' must not collide"
        );
    }

    #[test]
    fn privileged_access_rejects_group_leaf_collision() {
        let doc = json!({
            "schema": "keeper-privileged-access.v1",
            "groups": [
                { "uid_ref": "ns1:grp", "name": "Admins" },
                { "uid_ref": "ns2:grp", "name": "Viewers" }
            ]
        });
        let live = json!({});
        assert!(
            compute_slice4_family_plan("keeper-privileged-access.v1", &doc, &live, "pa", false, false)
                .is_err(),
            "colliding group_by_leaf must fail closed"
        );
    }

    #[test]
    fn k8s_eso_rejects_duplicate_store_names() {
        let doc = json!({
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                { "name": "ksm-store", "ks_uid": "k1", "namespace": "ns-a", "allowed_namespaces": ["app-a"] },
                { "name": "ksm-store", "ks_uid": "k2", "namespace": "ns-b", "allowed_namespaces": ["app-b"] }
            ],
            "external_secrets": []
        });
        let live = json!({});
        assert!(
            compute_slice4_family_plan("keeper-k8s-eso.v1", &doc, &live, "eso", false, false)
                .is_err(),
            "duplicate eso_stores name must fail closed"
        );
    }

    #[test]
    fn ces_plan_empty_manifest_without_allow_delete_emits_skip_not_delete() {
        let marker = crate::encode_marker(
            "ces-a.entries.0",
            "ces-a",
            "evidence_export_schedule",
            Some("2026-01-01T00:00:00Z"),
        );
        let doc = json!({
            "schema": "continuous-evidence-stream.v1",
            "name": "ces-a",
            "entries": [],
            "frameworks": []
        });
        let live = json!({
            "entries": [{
                "uid_ref": "ces-a.entries.0",
                "control_id": "AC-2",
                "_artifact_resource_type": "evidence_export_schedule",
                "marker": marker,
            }],
            "frameworks": []
        });
        let plan =
            compute_slice4_family_plan("continuous-evidence-stream.v1", &doc, &live, "ces-a", false, false)
                .expect("plan ces-a")
                .expect("slice4 plan");
        assert!(
            plan.changes.iter().all(|c| c.kind != ChangeKind::Delete),
            "empty manifest without allow_delete must not emit deletes: {:?}",
            plan.changes
        );
        let alert = plan
            .changes
            .iter()
            .find(|c| c.resource_type == "audit_alert")
            .expect("audit_alert visibility row expected");
        assert_eq!(alert.kind, ChangeKind::Skip);
        assert_eq!(alert.title, "km-ces:ces-a");
    }

    #[test]
    fn ces_plan_emits_audit_alert_for_webhook_and_schedule_delete() {
        let doc_hook = json!({
            "schema": "continuous-evidence-stream.v1",
            "name": "ces-hook",
            "webhook_url": "https://hooks.example.com/ces?token=topsecret",
            "entries": [],
            "frameworks": []
        });
        let plan_hook = compute_slice4_family_plan(
            "continuous-evidence-stream.v1",
            &doc_hook,
            &json!({}),
            "ces-hook",
            true,
            false,
        )
        .expect("plan webhook")
        .expect("slice4 plan");
        let alert_hook = plan_hook
            .changes
            .iter()
            .find(|c| c.resource_type == "audit_alert")
            .expect("webhook must emit audit_alert row");
        assert_eq!(alert_hook.kind, ChangeKind::Create);
        assert_eq!(alert_hook.title, "km-ces:ces-hook");
        assert!(
            !alert_hook
                .after
                .get("webhook_url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("topsecret"),
            "webhook query secret must be redacted in plan"
        );

        let fw_marker = crate::encode_marker(
            "ces-fw.frameworks.0",
            "ces-fw",
            "evidence_framework",
            Some("2026-01-01T00:00:00Z"),
        );
        let doc_fw = json!({
            "schema": "continuous-evidence-stream.v1",
            "name": "ces-fw",
            "entries": [],
            "frameworks": []
        });
        let live_fw = json!({
            "entries": [],
            "frameworks": [{
                "uid_ref": "ces-fw.frameworks.0",
                "framework": "soc2",
                "_artifact_resource_type": "evidence_framework",
                "marker": fw_marker,
            }]
        });
        let plan_fw = compute_slice4_family_plan(
            "continuous-evidence-stream.v1",
            &doc_fw,
            &live_fw,
            "ces-fw",
            true,
            false,
        )
        .expect("plan fw delete")
        .expect("slice4 plan");
        assert!(
            plan_fw
                .changes
                .iter()
                .all(|c| c.resource_type != "audit_alert"),
            "framework-only delete must not emit audit_alert delete: {:?}",
            plan_fw.changes
        );

        let sched_marker = crate::encode_marker(
            "ces-del.entries.0",
            "ces-del",
            "evidence_export_schedule",
            Some("2026-01-01T00:00:00Z"),
        );
        let doc_del = json!({
            "schema": "continuous-evidence-stream.v1",
            "name": "ces-del",
            "entries": [],
            "frameworks": []
        });
        let live_del = json!({
            "entries": [{
                "uid_ref": "ces-del.entries.0",
                "control_id": "AC-2",
                "_artifact_resource_type": "evidence_export_schedule",
                "marker": sched_marker,
            }],
            "frameworks": []
        });
        let plan_del = compute_slice4_family_plan(
            "continuous-evidence-stream.v1",
            &doc_del,
            &live_del,
            "ces-del",
            true,
            false,
        )
        .expect("plan sched delete")
        .expect("slice4 plan");
        let alert_del = plan_del
            .changes
            .iter()
            .find(|c| c.resource_type == "audit_alert")
            .expect("schedule delete with allow_delete must emit audit_alert delete");
        assert_eq!(alert_del.kind, ChangeKind::Delete);
        assert_eq!(alert_del.title, "km-ces:ces-del");
    }
}
