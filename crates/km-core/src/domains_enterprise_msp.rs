//! Slice 2 domain planners: Enterprise, Enterprise API Key, Policy, Device Approval,
//! SCIM, MSP Environment, MSP Target Admin Bootstrap, Multi-Context Apply Envelope,
//! SIEM, Integrations Events, and NHI Agent families.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value, json};

use km_schema::{
    KSM_FAMILY, KmError, KsmManifestV1, VAULT_FAMILY, VaultManifestV1, canonicalize_document,
    check_live_family_supported, extract_lock_intents, validate_manifest_document,
};

use crate::{
    Change, ChangeKind, LiveRecord, MANAGER_NAME, Plan, compute_ksm_diff, compute_vault_diff,
    decode_marker, is_supported_marker_manager_name, ksm_apply_order, redact_str,
    row_owned_by_manifest, vault_record_apply_order,
};

pub const ENTERPRISE_FAMILY: &str = "keeper-enterprise.v1";
pub const ENTERPRISE_API_KEY_FAMILY: &str = "keeper-enterprise-api-key.v1";
pub const POLICY_FAMILY: &str = "keeper-policy.v1";
pub const DEVICE_APPROVAL_FAMILY: &str = "device-approval.v1";
pub const SCIM_FAMILY: &str = "keeper-scim.v1";
pub const MSP_ENVIRONMENT_FAMILY: &str = "msp-environment.v1";
pub const MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY: &str = "msp-target-admin-bootstrap.v1";
pub const APPLY_ENVELOPE_FAMILY: &str = "keeper-manifest-apply-envelope.v1";
pub const SIEM_FAMILY: &str = "keeper-siem.v1";
pub const INTEGRATIONS_EVENTS_FAMILY: &str = "keeper-integrations-events.v1";
pub const NHI_AGENT_FAMILY: &str = "nhi-agent.v1";

const MSP_CONTEXT_FAMILIES: &[&str] = &[MSP_ENVIRONMENT_FAMILY, MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY];

// ============================================================================
// Public Entrypoints
// ============================================================================

/// Compute an execution [`Plan`] for any of the 11 Slice 2 manifest families,
/// returning `Ok(None)` when `family` belongs to another slice.
pub fn compute_slice2_family_plan(
    family: &str,
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Option<Plan>, KmError> {
    let plan = match family {
        ENTERPRISE_FAMILY => plan_enterprise(doc, live_state, file_stem, allow_delete)?,
        ENTERPRISE_API_KEY_FAMILY => {
            plan_enterprise_api_key(doc, live_state, file_stem, allow_delete)?
        }
        POLICY_FAMILY => {
            plan_policy(doc, live_state, file_stem, allow_delete, is_live_provider)?
        }
        DEVICE_APPROVAL_FAMILY => plan_device_approval(doc, live_state, file_stem)?,
        SCIM_FAMILY => plan_scim(doc, live_state, file_stem)?,
        MSP_ENVIRONMENT_FAMILY => plan_msp_environment(doc, live_state, file_stem, allow_delete)?,
        MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY => plan_msp_target_admin_bootstrap(doc, live_state)?,
        APPLY_ENVELOPE_FAMILY => {
            plan_apply_envelope(doc, live_state, file_stem, allow_delete, is_live_provider)?
        }
        SIEM_FAMILY => plan_siem(doc, live_state, file_stem, allow_delete)?,
        INTEGRATIONS_EVENTS_FAMILY => {
            plan_integrations_events(doc, live_state, file_stem, allow_delete)?
        }
        NHI_AGENT_FAMILY => {
            plan_nhi_agent(doc, live_state, file_stem, allow_delete, is_live_provider)?
        }
        _ => return Ok(None),
    };
    Ok(Some(plan))
}

fn is_valid_envelope_ctx_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'))
}

/// Validate a `keeper-manifest-apply-envelope.v1` document and return its
/// `contexts` ordered deterministically according to `depends_on` (preserving
/// input declaration order on ties, with legacy `"msp"` ordered before `"vault"`
/// when no explicit `depends_on` is declared).
pub fn ordered_envelope_contexts(doc: &Value) -> Result<Vec<Value>, KmError> {
    let Some(obj) = doc.as_object() else {
        return Err(KmError::Schema {
            reason: "apply-envelope document must be a mapping".to_string(),
            next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
        });
    };
    let Some(contexts) = obj.get("contexts").and_then(Value::as_array) else {
        return Err(KmError::Schema {
            reason: "apply-envelope requires a non-empty contexts list".to_string(),
            next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
        });
    };
    if contexts.is_empty() {
        return Err(KmError::Schema {
            reason: "apply-envelope contexts must not be empty".to_string(),
            next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
        });
    }

    let mut by_name: HashMap<String, Value> = HashMap::with_capacity(contexts.len());
    let mut input_order: Vec<String> = Vec::with_capacity(contexts.len());
    let mut raw_deps: HashMap<String, Vec<String>> = HashMap::with_capacity(contexts.len());
    let mut any_explicit_deps = false;

    for ctx_val in contexts {
        let Some(ctx_obj) = ctx_val.as_object() else {
            return Err(KmError::Schema {
                reason: "each apply-envelope context must be a mapping".to_string(),
                next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
            });
        };
        let raw_name = ctx_obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !is_valid_envelope_ctx_name(raw_name) {
            return Err(KmError::Schema {
                reason: format!("invalid context name {raw_name:?}"),
                next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
            });
        }
        if by_name.contains_key(raw_name) {
            return Err(KmError::Schema {
                reason: "context names must be unique".to_string(),
                next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
            });
        }
        let Some(embedded) = ctx_obj.get("manifest") else {
            return Err(KmError::Schema {
                reason: format!("context {raw_name} is missing manifest mapping"),
                next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
            });
        };
        if !embedded.is_object() {
            return Err(KmError::Schema {
                reason: "context manifest must be a mapping".to_string(),
                next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
            });
        }

        let mut embedded_work = embedded.clone();
        if let (Some(outer_mc), Some(emb_obj)) =
            (ctx_obj.get("target_mc"), embedded_work.as_object_mut())
        {
            if !outer_mc.is_null() && !emb_obj.contains_key("target_mc") {
                let fam_hint = emb_obj
                    .get("family")
                    .or_else(|| emb_obj.get("schema"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if matches!(
                    fam_hint,
                    ENTERPRISE_FAMILY | KSM_FAMILY | MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY
                ) {
                    emb_obj.insert("target_mc".to_string(), outer_mc.clone());
                }
            }
        }

        let (cleaned_embedded, _) = extract_lock_intents(&embedded_work)?;
        let canon_embedded = canonicalize_document(&cleaned_embedded)?;
        let embedded_family =
            validate_manifest_document(&canon_embedded).map_err(|e| KmError::Schema {
                reason: format!("context manifest failed schema validation: {e}"),
                next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
            })?;
        if embedded_family == APPLY_ENVELOPE_FAMILY {
            return Err(KmError::Schema {
                reason: "apply envelope cannot nest itself".to_string(),
                next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
            });
        }
        if raw_name == "msp" && !MSP_CONTEXT_FAMILIES.contains(&embedded_family.as_str()) {
            return Err(KmError::Schema {
                reason: "context msp must use msp-environment.v1 or msp-target-admin-bootstrap.v1"
                    .to_string(),
                next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
            });
        }
        if raw_name == "vault" && MSP_CONTEXT_FAMILIES.contains(&embedded_family.as_str()) {
            return Err(KmError::Schema {
                reason: "context vault must not use MSP-only families".to_string(),
                next_action: Some("fix the apply-envelope fields to match the schema".to_string()),
            });
        }

        let mut deps_vec = Vec::new();
        if let Some(dep_arr) = ctx_obj.get("depends_on").and_then(Value::as_array) {
            if !dep_arr.is_empty() {
                any_explicit_deps = true;
            }
            for d in dep_arr {
                if let Some(ds) = d.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    if !deps_vec.iter().any(|existing: &String| existing == ds) {
                        deps_vec.push(ds.to_string());
                    }
                }
            }
        }

        let mut normalized_ctx = ctx_obj.clone();
        normalized_ctx.insert("name".to_string(), Value::String(raw_name.to_string()));
        normalized_ctx.insert("manifest".to_string(), canon_embedded);
        by_name.insert(raw_name.to_string(), Value::Object(normalized_ctx));
        input_order.push(raw_name.to_string());
        raw_deps.insert(raw_name.to_string(), deps_vec);
    }

    if !any_explicit_deps && by_name.contains_key("msp") && by_name.contains_key("vault") {
        raw_deps
            .entry("vault".to_string())
            .or_default()
            .push("msp".to_string());
    }

    let pos_map: HashMap<String, usize> = input_order
        .iter()
        .enumerate()
        .map(|(i, n)| (n.clone(), i))
        .collect();
    let mut in_deg: HashMap<String, usize> = input_order.iter().map(|n| (n.clone(), 0)).collect();
    let mut dependents: HashMap<String, Vec<String>> = HashMap::new();

    for (ctx_name, deps) in &raw_deps {
        for dep in deps {
            if dep == ctx_name {
                return Err(KmError::Schema {
                    reason: format!("context '{ctx_name}' cannot depend on itself"),
                    next_action: Some("remove self-dependency in depends_on".to_string()),
                });
            }
            if !by_name.contains_key(dep) {
                return Err(KmError::Schema {
                    reason: format!("context '{ctx_name}' depends_on unknown context '{dep}'"),
                    next_action: Some(
                        "ensure depends_on references declared context names".to_string(),
                    ),
                });
            }
            *in_deg.entry(ctx_name.clone()).or_insert(0) += 1;
            dependents
                .entry(dep.clone())
                .or_default()
                .push(ctx_name.clone());
        }
    }

    let mut ready: Vec<String> = input_order
        .iter()
        .filter(|n| in_deg.get(*n).copied().unwrap_or(0) == 0)
        .cloned()
        .collect();
    let mut sorted_names: Vec<String> = Vec::with_capacity(input_order.len());
    while !ready.is_empty() {
        ready.sort_by_key(|n| pos_map.get(n).copied().unwrap_or(usize::MAX));
        let next = ready.remove(0);
        sorted_names.push(next.clone());
        if let Some(children) = dependents.get(&next) {
            for child in children {
                if let Some(deg) = in_deg.get_mut(child) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.push(child.clone());
                    }
                }
            }
        }
    }
    if sorted_names.len() != input_order.len() {
        return Err(KmError::Schema {
            reason: "apply-envelope contexts contain a dependency cycle in depends_on".to_string(),
            next_action: Some("break the dependency cycle in contexts[].depends_on".to_string()),
        });
    }

    Ok(sorted_names
        .into_iter()
        .filter_map(|name| by_name.remove(&name))
        .collect())
}

/// Compute ordered `(context_name, Plan)` pairs (`["msp", "vault"]`) for a
/// `keeper-manifest-apply-envelope.v1` document.
pub fn compute_apply_envelope_plans(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Vec<(String, Plan)>, KmError> {
    let ordered = ordered_envelope_contexts(doc)?;
    let base_stem = if file_stem.trim().is_empty() {
        "apply-envelope"
    } else {
        file_stem.trim()
    };
    let mut sub_plans = Vec::with_capacity(ordered.len());

    for ctx_val in &ordered {
        let ctx_name = ctx_val
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("vault");
        let sub_doc = ctx_val.get("manifest").unwrap_or(&Value::Null);
        let sub_family = validate_manifest_document(sub_doc)?;
        if is_live_provider {
            check_live_family_supported(&sub_family)?;
        }
        let sub_stem = format!("{base_stem}-{ctx_name}");
        let sub_live = live_state
            .as_object()
            .and_then(|m| m.get(ctx_name))
            .unwrap_or(&Value::Null);

        let mut sub_plan = if let Some(p) = compute_slice2_family_plan(
            &sub_family,
            sub_doc,
            sub_live,
            &sub_stem,
            allow_delete,
            is_live_provider,
        )? {
            p
        } else if sub_family == VAULT_FAMILY {
            let vm = VaultManifestV1::from_document(sub_doc)?;
            let ord = vault_record_apply_order(&vm)?;
            let sub_name = doc_or_stem_name(sub_doc, &sub_stem, VAULT_FAMILY);
            let live_records = parse_vault_live_records(sub_live);
            let mut ch = compute_vault_diff(&vm, &live_records, &sub_name, allow_delete, false)?;
            stamp_manifest_name(&mut ch, &sub_name);
            let mut p = Plan::new(sub_name, ch, ord);
            p.allow_delete = allow_delete;
            p
        } else if sub_family == KSM_FAMILY {
            let km = KsmManifestV1::from_document(sub_doc)?;
            let ord = ksm_apply_order(&km)?;
            let sub_name = doc_or_stem_name(sub_doc, &sub_stem, KSM_FAMILY);
            let mut ch = compute_ksm_diff(&km, sub_live, &sub_name, allow_delete);
            stamp_manifest_name(&mut ch, &sub_name);
            let mut p = Plan::new(sub_name, ch, ord);
            p.allow_delete = allow_delete;
            p
        } else {
            let mut p = crate::compute_any_family_plan(
                &sub_family,
                sub_doc,
                sub_live,
                &sub_stem,
                allow_delete,
                is_live_provider,
            )?;
            stamp_manifest_name(&mut p.changes, &p.manifest_name);
            p
        };
        for c in &mut sub_plan.changes {
            c.context = Some(ctx_name.to_string());
        }

        sub_plans.push((ctx_name.to_string(), sub_plan));
    }

    Ok(sub_plans)
}

/// Render the canonical `plan --json` payload for `keeper-manifest-apply-envelope.v1`.
pub fn render_apply_envelope_plan_json(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
    explain: bool,
) -> Result<Value, KmError> {
    let manifest_name = doc_or_stem_name(doc, file_stem, APPLY_ENVELOPE_FAMILY);
    let sub_plans =
        compute_apply_envelope_plans(doc, live_state, file_stem, allow_delete, is_live_provider)?;
    let mut context_order = Vec::with_capacity(sub_plans.len());
    let mut summary_by_context = Map::new();
    let mut plans_map = Map::new();

    for (ctx_name, p) in sub_plans {
        let plan_json = p.to_json_value(explain);
        let summary = plan_json
            .get("summary")
            .cloned()
            .unwrap_or_else(|| json!({"create": 0, "update": 0, "delete": 0, "conflict": 0, "noop": 0}));
        context_order.push(Value::String(ctx_name.clone()));
        summary_by_context.insert(ctx_name.clone(), summary);
        plans_map.insert(ctx_name, plan_json);
    }

    Ok(json!({
        "schema": APPLY_ENVELOPE_FAMILY,
        "manifest_name": redact_str(&manifest_name),
        "context_order": context_order,
        "summary_by_context": summary_by_context,
        "plans": plans_map,
    }))
}

fn parse_vault_live_records(sub_live: &Value) -> Vec<LiveRecord> {
    match sub_live {
        Value::Array(_) => serde_json::from_value::<Vec<LiveRecord>>(sub_live.clone()).unwrap_or_default(),
        Value::Object(m) => m
            .get("records")
            .and_then(|v| serde_json::from_value::<Vec<LiveRecord>>(v.clone()).ok())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn plan_apply_envelope(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Plan, KmError> {
    let manifest_name = doc_or_stem_name(doc, file_stem, APPLY_ENVELOPE_FAMILY);
    let sub_plans =
        compute_apply_envelope_plans(doc, live_state, file_stem, allow_delete, is_live_provider)?;
    let mut all_changes = Vec::new();
    let mut all_order = Vec::new();

    for (_, sub_plan) in sub_plans {
        all_order.extend(sub_plan.order);
        all_changes.extend(sub_plan.changes);
    }

    let mut plan = Plan::new(manifest_name, all_changes, all_order);
    plan.allow_delete = allow_delete;
    Ok(plan)
}

// ============================================================================
// Shared Normalisation, Delta & Graph Helpers
// ============================================================================

fn kind_rank(kind: ChangeKind) -> u8 {
    match kind {
        ChangeKind::Create => 0,
        ChangeKind::Update => 1,
        ChangeKind::Noop => 2,
        ChangeKind::Delete | ChangeKind::Skip => 3,
        ChangeKind::Conflict => 4,
    }
}

fn py_str_sort_key(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn normalise_value(v: &Value) -> Value {
    match v {
        Value::Array(items) => {
            let mut norm: Vec<Value> = items.iter().map(normalise_value).collect();
            let all_scalars = norm
                .iter()
                .all(|item| !matches!(item, Value::Object(_) | Value::Array(_)));
            if all_scalars {
                norm.sort_by_key(py_str_sort_key);
            } else {
                norm.sort_by_key(|item| serde_json::to_string(item).unwrap_or_default());
            }
            Value::Array(norm)
        }
        Value::Object(map) => {
            let mut out = Map::new();
            let sorted_keys: BTreeSet<&String> = map.keys().collect();
            for k in sorted_keys {
                if let Some(val) = map.get(k) {
                    out.insert(k.clone(), normalise_value(val));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn drop_nulls_deep(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map {
                if !val.is_null() {
                    out.insert(k.clone(), drop_nulls_deep(val));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(drop_nulls_deep).collect()),
        other => other.clone(),
    }
}

fn field_delta_simple(
    live_payload: &Map<String, Value>,
    desired_payload: &Map<String, Value>,
    key_field: &str,
) -> (Map<String, Value>, Map<String, Value>) {
    let keys: BTreeSet<&String> = live_payload.keys().chain(desired_payload.keys()).collect();
    let mut before = Map::new();
    let mut after = Map::new();
    for k in keys {
        if k == key_field || matches!(k.as_str(), "marker" | "_marker" | "_ownership") {
            continue;
        }
        let lv = live_payload.get(k);
        let dv = desired_payload.get(k);
        if lv == dv {
            continue;
        }
        if k == "email" {
            if let (Some(Value::String(ls)), Some(Value::String(ds))) = (lv, dv) {
                if ls.trim().to_lowercase() == ds.trim().to_lowercase() {
                    continue;
                }
            }
        }
        before.insert(k.clone(), lv.cloned().unwrap_or(Value::Null));
        after.insert(k.clone(), dv.cloned().unwrap_or(Value::Null));
    }
    (before, after)
}

fn non_empty_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn doc_or_stem_name(doc: &Value, file_stem: &str, fallback: &str) -> String {
    if let Some(name) = doc
        .as_object()
        .and_then(|o| non_empty_str(o, "name"))
    {
        return name.to_string();
    }
    let stem = file_stem.trim();
    if !stem.is_empty() {
        return stem.to_string();
    }
    fallback.to_string()
}

fn stem_or_doc_name(doc: &Value, file_stem: &str, fallback: &str) -> String {
    let stem = file_stem.trim();
    if !stem.is_empty() {
        return stem.to_string();
    }
    if let Some(name) = doc
        .as_object()
        .and_then(|o| non_empty_str(o, "name"))
    {
        return name.to_string();
    }
    fallback.to_string()
}

fn stamp_manifest_name(changes: &mut [Change], manifest_name: &str) {
    for c in changes {
        if c.manifest_name.is_none() {
            c.manifest_name = Some(manifest_name.to_string());
        }
    }
}

fn block_rows_from_val(payload: &Value, block: &str) -> Vec<Map<String, Value>> {
    let Some(raw) = payload.as_object().and_then(|m| m.get(block)) else {
        return Vec::new();
    };
    match raw {
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).cloned().collect(),
        Value::Object(map) => map.values().filter_map(Value::as_object).cloned().collect(),
        _ => Vec::new(),
    }
}

fn find_duplicates<'a>(items: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut dups = BTreeSet::new();
    for item in items {
        if !seen.insert(item) {
            dups.insert(item.to_string());
        }
    }
    dups.into_iter().collect()
}

fn insertion_order_toposort(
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
            next_action: Some("break the circular reference between resources".to_string()),
        });
    }
    Ok(order)
}

// ============================================================================
// 1. `keeper-enterprise.v1`
// ============================================================================

const ENTERPRISE_BLOCKS: &[(&str, &str)] = &[
    ("nodes", "enterprise_node"),
    ("users", "enterprise_user"),
    ("roles", "enterprise_role"),
    ("teams", "enterprise_team"),
    ("enforcements", "enterprise_enforcement"),
    ("aliases", "enterprise_alias"),
];

const ENTERPRISE_DELETE_SKIP_REASON: &str =
    "managed enterprise object absent from manifest; pass allow_delete=True to remove";
const ENTERPRISE_DEFAULT_FALSE_FIELDS: &[&str] =
    &["manage_nodes", "visible_below", "new_user_inherit"];

#[derive(Debug, Clone)]
struct EnterpriseObject {
    block: &'static str,
    resource_type: &'static str,
    uid_ref: String,
    title: String,
    keeper_uid: Option<String>,
    manager: Option<String>,
    owned_by_manifest: bool,
    is_external: bool,
    is_root: bool,
    is_system_role: bool,
    is_current_user: bool,
    unmanaged_live: bool,
    payload: Map<String, Value>,
}

impl EnterpriseObject {
    fn from_row(
        block: &'static str,
        resource_type: &'static str,
        raw: &Map<String, Value>,
        manifest_name: &str,
    ) -> Self {
        let keeper_uid = raw.get("keeper_uid").and_then(|v| match v {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            other => Some(py_str_sort_key(other)),
        });
        let manager = enterprise_manager_from_payload(raw);
        let owned_by_manifest = row_owned_by_manifest(raw, manifest_name);
        let is_external = raw.get("external").and_then(Value::as_bool).unwrap_or(false);
        let is_root = raw.get("is_root").and_then(Value::as_bool).unwrap_or(false);
        let is_system_role = raw
            .get("is_system_role")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_current_user = raw
            .get("is_current_user")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let unmanaged_live = raw
            .get("unmanaged_live")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let payload = enterprise_normalise_payload(raw);
        let uid_ref = payload
            .get("uid_ref")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let title = enterprise_title_for(block, &payload, &uid_ref);
        Self {
            block,
            resource_type,
            uid_ref,
            title,
            keeper_uid,
            manager,
            owned_by_manifest,
            is_external,
            is_root,
            is_system_role,
            is_current_user,
            unmanaged_live,
            payload,
        }
    }
}

fn plan_enterprise(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    if let Some(pushes) = doc.get("enterprise_pushes") {
        let non_empty = match pushes {
            Value::Null => false,
            Value::Array(arr) => !arr.is_empty(),
            _ => true,
        };
        if non_empty {
            return Err(KmError::Schema {
                reason: "keeper-enterprise.v1 enterprise_pushes is not supported (maxItems: 0)"
                    .to_string(),
                next_action: Some(
                    "remove enterprise_pushes from the keeper-enterprise.v1 manifest".to_string(),
                ),
            });
        }
    }
    let order = enterprise_apply_order(doc)?;
    let manifest_name = doc_or_stem_name(doc, file_stem, "keeper-enterprise");

    let desired = index_desired_enterprise(doc);
    let desired_keys: HashSet<&str> = desired.iter().map(|(k, _)| k.as_str()).collect();
    let (live, duplicate_live) = index_live_enterprise(live_state, &manifest_name);
    let live_by_key: HashMap<&str, &EnterpriseObject> =
        live.iter().map(|(k, o)| (k.as_str(), o)).collect();
    let live_user_by_email = index_enterprise_users_by_email(&live);
    let live_role_by_name = index_enterprise_roles_by_name(&live);
    let mut node_ref_remap = build_enterprise_node_ref_remap(&desired, &live);
    let mut matched_live_keys: HashSet<String> = HashSet::new();
    let mut changes: Vec<Change> = Vec::new();

    for (key, desired_obj) in &desired {
        if duplicate_live.contains_key(key) {
            continue;
        }
        let mut live_obj = live_by_key.get(key.as_str()).copied().cloned();

        let (resolved_user, user_conflict) = resolve_enterprise_user_match(
            desired_obj,
            live_obj,
            &live_user_by_email,
            &mut matched_live_keys,
            &manifest_name,
        );
        if let Some(c) = user_conflict {
            changes.push(c);
            continue;
        }
        live_obj = resolved_user;

        let (resolved_role, role_conflict) = resolve_enterprise_role_match(
            desired_obj,
            live_obj,
            &live_role_by_name,
            &mut matched_live_keys,
            &manifest_name,
        );
        if let Some(c) = role_conflict {
            changes.push(c);
            continue;
        }
        live_obj = resolved_role;

        if matches!(desired_obj.block, "nodes" | "teams") && !desired_obj.is_external {
            let name_key = desired_obj
                .payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_lowercase();
            let candidates: Vec<&EnterpriseObject> = live
                .iter()
                .map(|(_, o)| o)
                .filter(|c| {
                    c.block == desired_obj.block
                        && c.payload
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_lowercase()
                            == name_key
                        && (!desired_keys.contains(c.uid_ref.as_str())
                            || c.uid_ref == desired_obj.uid_ref)
                })
                .collect();

            let ambiguous = candidates.len() > 1
                || (live_obj.is_some()
                    && !candidates.is_empty()
                    && candidates[0].uid_ref != live_obj.as_ref().unwrap().uid_ref)
                || (live_obj.is_none()
                    && !candidates.is_empty()
                    && matched_live_keys.contains(&candidates[0].uid_ref));
            if ambiguous {
                for c in &candidates {
                    matched_live_keys.insert(c.uid_ref.clone());
                }
                if let Some(ref lo) = live_obj {
                    matched_live_keys.insert(lo.uid_ref.clone());
                }
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(desired_obj.uid_ref.clone()),
                    desired_obj.resource_type,
                    desired_obj.title.clone(),
                );
                ch.after = desired_obj.payload.clone();
                ch.reason = Some(
                    "ambiguous enterprise identity or a live object already claimed by another desired row"
                        .to_string(),
                );
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
                continue;
            }
            if live_obj.is_none() && !candidates.is_empty() {
                live_obj = Some(candidates[0].clone());
            }
            if let Some(ref lo) = live_obj {
                matched_live_keys.insert(lo.uid_ref.clone());
                if desired_obj.block == "nodes" {
                    node_ref_remap.insert(
                        format!("keeper-enterprise:nodes:{}", lo.uid_ref),
                        format!("keeper-enterprise:nodes:{}", desired_obj.uid_ref),
                    );
                }
            }
        }

        let Some(lo) = live_obj else {
            let mut ch = Change::new(
                if desired_obj.is_external {
                    ChangeKind::Noop
                } else {
                    ChangeKind::Create
                },
                Some(desired_obj.uid_ref.clone()),
                desired_obj.resource_type,
                desired_obj.title.clone(),
            );
            ch.after = desired_obj.payload.clone();
            if desired_obj.is_external {
                ch.reason =
                    Some("external: tenant-pre-existing object adopted by reference".to_string());
            }
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        };

        changes.push(enterprise_change_with_live(
            desired_obj,
            &lo,
            &manifest_name,
            &node_ref_remap,
        ));
    }

    for (key, live_obj) in &live {
        if desired_keys.contains(key.as_str())
            || duplicate_live.contains_key(key)
            || matched_live_keys.contains(key)
        {
            continue;
        }
        let is_root_node = live_obj.block == "nodes"
            && (live_obj.is_root
                || (!live_obj.payload.contains_key("parent_uid_ref") && live_obj.unmanaged_live));
        let tlow = live_obj.title.trim().to_ascii_lowercase();
        let is_builtin_role = live_obj.block == "roles"
            && (live_obj.is_system_role
                || matches!(tlow.as_str(), "keeper administrator" | "all users"));
        let is_current_user = live_obj.block == "users" && live_obj.is_current_user;
        let is_unmanaged_live = !live_obj.owned_by_manifest;
        let protected_reason = if is_root_node {
            Some("protected tenant root node cannot be deleted")
        } else if is_builtin_role {
            Some("protected built-in enterprise role cannot be deleted")
        } else if is_current_user {
            Some("currently authenticated enterprise user cannot be self-deleted")
        } else if is_unmanaged_live {
            Some("unmanaged enterprise object (skipped; no keeper_manifest ownership marker)")
        } else {
            None
        };

        let effective_kind = if allow_delete && protected_reason.is_none() {
            ChangeKind::Delete
        } else {
            ChangeKind::Skip
        };
        let mut ch = Change::new(
            effective_kind,
            Some(live_obj.uid_ref.clone()),
            live_obj.resource_type,
            live_obj.title.clone(),
        );
        ch.keeper_uid = live_obj.keeper_uid.clone();
        ch.before = live_obj.payload.clone();
        if let Some(pr) = protected_reason {
            ch.reason = Some(pr.to_string());
        } else if !allow_delete {
            ch.reason = Some(ENTERPRISE_DELETE_SKIP_REASON.to_string());
        }
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    for rows in duplicate_live.values() {
        let first = &rows[0];
        let mut ch = Change::new(
            ChangeKind::Conflict,
            Some(first.uid_ref.clone()),
            first.resource_type,
            first.title.clone(),
        );
        ch.before.insert("uid_ref".to_string(), json!(first.uid_ref));
        ch.before.insert("count".to_string(), json!(rows.len()));
        ch.reason = Some(format!("duplicate live enterprise uid_ref: {}", first.uid_ref));
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    changes.sort_by(|a, b| {
        let ba = ENTERPRISE_BLOCKS
            .iter()
            .position(|(_, rt)| *rt == a.resource_type)
            .unwrap_or(ENTERPRISE_BLOCKS.len());
        let bb = ENTERPRISE_BLOCKS
            .iter()
            .position(|(_, rt)| *rt == b.resource_type)
            .unwrap_or(ENTERPRISE_BLOCKS.len());
        let ka = a.uid_ref.as_deref().unwrap_or(&a.title);
        let kb = b.uid_ref.as_deref().unwrap_or(&b.title);
        (kind_rank(a.kind), ba, ka).cmp(&(kind_rank(b.kind), bb, kb))
    });

    let mut plan = Plan::new(manifest_name, changes, order);
    plan.allow_delete = allow_delete;
    Ok(plan)
}

fn enterprise_ref_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^keeper-enterprise:(?P<block>nodes|users|roles|teams):(?P<uid_ref>[A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$",
        )
        .expect("valid enterprise ref regex")
    })
}

fn enterprise_apply_order(doc: &Value) -> Result<Vec<String>, KmError> {
    let mut nodes_in_order: Vec<String> = Vec::new();
    let mut owners: HashMap<String, &'static str> = HashMap::new();
    let mut dups: BTreeSet<String> = BTreeSet::new();

    for &(block, _) in ENTERPRISE_BLOCKS {
        for row in block_rows_from_val(doc, block) {
            if block == "enforcements" {
                let role_ref = row.get("role_uid_ref").and_then(Value::as_str).unwrap_or("");
                if let Some(val_s) = row.get("value").and_then(Value::as_str) {
                    if !role_ref.is_empty() && val_s == role_ref {
                        return Err(KmError::schema(
                            "enforcement value cannot equal its own role_uid_ref",
                        ));
                    }
                }
            }
            let Some(u) = non_empty_str(&row, "uid_ref") else {
                continue;
            };
            if owners.contains_key(u) {
                dups.insert(u.to_string());
            }
            owners.insert(u.to_string(), block);
            nodes_in_order.push(u.to_string());
        }
    }
    for row in block_rows_from_val(doc, "role_assignments") {
        if let Some(u) = non_empty_str(&row, "uid_ref") {
            if owners.contains_key(u) {
                dups.insert(u.to_string());
            }
            owners.insert(u.to_string(), "role_assignments");
            nodes_in_order.push(u.to_string());
        }
    }
    if !dups.is_empty() {
        let list: Vec<String> = dups.into_iter().collect();
        return Err(KmError::Ref {
            reason: format!("duplicate uid_ref values: {list:?}"),
            uid_ref: None,
            next_action: Some("rename duplicates so every uid_ref is unique".to_string()),
        });
    }

    let parse_and_check = |owner: &str, raw_ref: &str, expected_block: &str| -> Result<String, KmError> {
        let Some(caps) = enterprise_ref_re().captures(raw_ref) else {
            return Err(KmError::Ref {
                reason: format!("malformed enterprise reference {raw_ref:?} on {owner:?}"),
                uid_ref: Some(owner.to_string()),
                next_action: Some(format!(
                    "use keeper-enterprise:{expected_block}:<uid_ref> syntax"
                )),
            });
        };
        let actual_block = caps.name("block").map(|m| m.as_str()).unwrap_or("");
        let target = caps.name("uid_ref").map(|m| m.as_str()).unwrap_or("");
        if actual_block != expected_block {
            return Err(KmError::Ref {
                reason: format!(
                    "enterprise reference {raw_ref:?} on {owner:?} targets block {actual_block:?}, expected {expected_block:?}"
                ),
                uid_ref: Some(owner.to_string()),
                next_action: None,
            });
        }
        let Some(&owner_block) = owners.get(target) else {
            return Err(KmError::Ref {
                reason: format!("unresolved enterprise reference {raw_ref:?} on {owner:?}"),
                uid_ref: Some(owner.to_string()),
                next_action: Some("declare the referenced uid_ref in the manifest".to_string()),
            });
        };
        if owner_block != expected_block {
            return Err(KmError::Ref {
                reason: format!(
                    "enterprise reference {raw_ref:?} on {owner:?} resolves to {owner_block:?}, expected {expected_block:?}"
                ),
                uid_ref: Some(owner.to_string()),
                next_action: None,
            });
        }
        Ok(target.to_string())
    };

    let mut edges: Vec<(String, String)> = Vec::new();
    let add_opt_edge = |edges: &mut Vec<(String, String)>,
                        owner: &str,
                        row: &Map<String, Value>,
                        field: &str,
                        expected_block: &str|
     -> Result<(), KmError> {
        if let Some(r) = non_empty_str(row, field) {
            let target = parse_and_check(owner, r, expected_block)?;
            edges.push((owner.to_string(), target));
        }
        Ok(())
    };
    let add_many_edges = |edges: &mut Vec<(String, String)>,
                          owner: &str,
                          row: &Map<String, Value>,
                          field: &str,
                          expected_block: &str,
                          record_edge: bool|
     -> Result<(), KmError> {
        if let Some(arr) = row.get(field).and_then(Value::as_array) {
            for item in arr {
                if let Some(r) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    let target = parse_and_check(owner, r, expected_block)?;
                    if record_edge {
                        edges.push((owner.to_string(), target));
                    }
                }
            }
        }
        Ok(())
    };

    for row in block_rows_from_val(doc, "nodes") {
        if row.get("external").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        if let Some(owner) = non_empty_str(&row, "uid_ref") {
            add_opt_edge(&mut edges, owner, &row, "parent_uid_ref", "nodes")?;
        }
    }
    for row in block_rows_from_val(doc, "users") {
        if let Some(owner) = non_empty_str(&row, "uid_ref") {
            add_opt_edge(&mut edges, owner, &row, "node_uid_ref", "nodes")?;
            add_many_edges(&mut edges, owner, &row, "role_uid_refs", "roles", false)?;
            add_many_edges(&mut edges, owner, &row, "team_uid_refs", "teams", false)?;
        }
    }
    for row in block_rows_from_val(doc, "roles") {
        if row.get("external").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        if let Some(owner) = non_empty_str(&row, "uid_ref") {
            add_opt_edge(&mut edges, owner, &row, "node_uid_ref", "nodes")?;
            add_many_edges(&mut edges, owner, &row, "user_uid_refs", "users", true)?;
            add_many_edges(&mut edges, owner, &row, "team_uid_refs", "teams", false)?;
            add_many_edges(&mut edges, owner, &row, "managed_node_uid_refs", "nodes", true)?;
        }
    }
    for row in block_rows_from_val(doc, "teams") {
        if let Some(owner) = non_empty_str(&row, "uid_ref") {
            add_opt_edge(&mut edges, owner, &row, "node_uid_ref", "nodes")?;
            add_many_edges(&mut edges, owner, &row, "role_uid_refs", "roles", true)?;
            add_many_edges(&mut edges, owner, &row, "user_uid_refs", "users", true)?;
        }
    }
    for row in block_rows_from_val(doc, "enforcements") {
        if let Some(owner) = non_empty_str(&row, "uid_ref") {
            add_opt_edge(&mut edges, owner, &row, "role_uid_ref", "roles")?;
        }
    }
    for row in block_rows_from_val(doc, "aliases") {
        if let Some(owner) = non_empty_str(&row, "uid_ref") {
            add_opt_edge(&mut edges, owner, &row, "user_uid_ref", "users")?;
        }
    }

    insertion_order_toposort(&nodes_in_order, &edges)
}

fn apply_enterprise_model_defaults(block: &str, mut row: Map<String, Value>) -> Map<String, Value> {
    row.remove("lock");
    match block {
        "users" => {
            row.entry("status".to_string())
                .or_insert_with(|| Value::String("active".to_string()));
            for f in ["role_uid_refs", "team_uid_refs", "aliases"] {
                row.entry(f.to_string()).or_insert_with(|| Value::Array(vec![]));
            }
        }
        "roles" => {
            for f in [
                "user_uid_refs",
                "team_uid_refs",
                "managed_node_uid_refs",
                "privileges",
            ] {
                row.entry(f.to_string()).or_insert_with(|| Value::Array(vec![]));
            }
            row.entry("enforcements".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
        }
        "teams" => {
            for f in ["user_uid_refs", "role_uid_refs"] {
                row.entry(f.to_string()).or_insert_with(|| Value::Array(vec![]));
            }
        }
        _ => {}
    }
    row
}

fn index_desired_enterprise(doc: &Value) -> Vec<(String, EnterpriseObject)> {
    let mut out = Vec::new();
    let mut pos: HashMap<String, usize> = HashMap::new();
    for &(block, rt) in ENTERPRISE_BLOCKS {
        for raw_row in block_rows_from_val(doc, block) {
            let row = apply_enterprise_model_defaults(block, raw_row);
            let obj = EnterpriseObject::from_row(block, rt, &row, "");
            if let Some(&idx) = pos.get(&obj.uid_ref) {
                out[idx] = (obj.uid_ref.clone(), obj);
            } else {
                pos.insert(obj.uid_ref.clone(), out.len());
                out.push((obj.uid_ref.clone(), obj));
            }
        }
    }
    out
}

#[allow(clippy::type_complexity)]
fn index_live_enterprise(
    live_state: &Value,
    manifest_name: &str,
) -> (
    Vec<(String, EnterpriseObject)>,
    BTreeMap<String, Vec<EnterpriseObject>>,
) {
    let mut order_keys = Vec::new();
    let mut grouped: HashMap<String, Vec<EnterpriseObject>> = HashMap::new();
    for &(block, rt) in ENTERPRISE_BLOCKS {
        for row in block_rows_from_val(live_state, block) {
            let obj = EnterpriseObject::from_row(block, rt, &row, manifest_name);
            if !grouped.contains_key(&obj.uid_ref) {
                order_keys.push(obj.uid_ref.clone());
            }
            grouped.entry(obj.uid_ref.clone()).or_default().push(obj);
        }
    }
    let mut live = Vec::new();
    let mut dups = BTreeMap::new();
    for key in order_keys {
        if let Some(mut rows) = grouped.remove(&key) {
            if rows.len() > 1 {
                dups.insert(key, rows);
            } else if let Some(single) = rows.pop() {
                live.push((key, single));
            }
        }
    }
    (live, dups)
}

fn index_enterprise_users_by_email(
    live: &[(String, EnterpriseObject)],
) -> HashMap<String, EnterpriseObject> {
    let mut by_email = HashMap::new();
    for (_, obj) in live {
        if obj.block != "users" {
            continue;
        }
        if let Some(email) = obj.payload.get("email").and_then(Value::as_str) {
            let key = email.trim().to_lowercase();
            if !key.is_empty() && !by_email.contains_key(&key) {
                by_email.insert(key, obj.clone());
            }
        }
    }
    by_email
}

fn index_enterprise_roles_by_name(
    live: &[(String, EnterpriseObject)],
) -> HashMap<String, Vec<EnterpriseObject>> {
    let mut by_name: HashMap<String, Vec<EnterpriseObject>> = HashMap::new();
    for (_, obj) in live {
        if obj.block != "roles" {
            continue;
        }
        if let Some(name) = obj.payload.get("name").and_then(Value::as_str) {
            let key = name.trim().to_lowercase();
            if !key.is_empty() {
                by_name.entry(key).or_default().push(obj.clone());
            }
        }
    }
    by_name
}

fn resolve_enterprise_user_match(
    desired_obj: &EnterpriseObject,
    live_obj: Option<EnterpriseObject>,
    live_user_by_email: &HashMap<String, EnterpriseObject>,
    matched_live_keys: &mut HashSet<String>,
    manifest_name: &str,
) -> (Option<EnterpriseObject>, Option<Change>) {
    if desired_obj.block != "users" {
        return (live_obj, None);
    }
    let email_key = desired_obj
        .payload
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let secondary = if email_key.is_empty() {
        None
    } else {
        live_user_by_email.get(&email_key)
    };
    if let (Some(lo), Some(sec)) = (&live_obj, secondary) {
        if sec.uid_ref != lo.uid_ref {
            matched_live_keys.insert(lo.uid_ref.clone());
            matched_live_keys.insert(sec.uid_ref.clone());
            let mut ch = Change::new(
                ChangeKind::Conflict,
                Some(desired_obj.uid_ref.clone()),
                desired_obj.resource_type,
                desired_obj.title.clone(),
            );
            ch.keeper_uid = lo.keeper_uid.clone();
            ch.before = json!({
                "primary_uid_ref": lo.uid_ref,
                "primary_keeper_uid": lo.keeper_uid,
                "secondary_uid_ref": sec.uid_ref,
                "secondary_keeper_uid": sec.keeper_uid,
            })
            .as_object()
            .cloned()
            .unwrap_or_default();
            ch.after = desired_obj.payload.clone();
            ch.reason = Some(format!(
                "identity ambiguity: manifest uid_ref '{}' matches live row '{}' but manifest email '{}' matches a different live row '{}'; reconcile before re-running",
                desired_obj.uid_ref,
                lo.uid_ref,
                desired_obj.payload.get("email").and_then(Value::as_str).unwrap_or(""),
                sec.uid_ref
            ));
            ch.manifest_name = Some(manifest_name.to_string());
            return (live_obj, Some(ch));
        }
    }
    if let Some(ref lo) = live_obj {
        matched_live_keys.insert(lo.uid_ref.clone());
    } else if let Some(sec) = secondary {
        if !matched_live_keys.contains(&sec.uid_ref) {
            matched_live_keys.insert(sec.uid_ref.clone());
            return (Some(sec.clone()), None);
        }
    }
    (live_obj, None)
}

fn resolve_enterprise_role_match(
    desired_obj: &EnterpriseObject,
    live_obj: Option<EnterpriseObject>,
    live_role_by_name: &HashMap<String, Vec<EnterpriseObject>>,
    matched_live_keys: &mut HashSet<String>,
    manifest_name: &str,
) -> (Option<EnterpriseObject>, Option<Change>) {
    if desired_obj.block != "roles" || desired_obj.is_external {
        return (live_obj, None);
    }
    let name_key = desired_obj
        .payload
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let candidates: Vec<&EnterpriseObject> = live_role_by_name
        .get(&name_key)
        .map(|v| {
            v.iter()
                .filter(|c| !matched_live_keys.contains(&c.uid_ref))
                .collect()
        })
        .unwrap_or_default();

    if candidates.len() > 1 {
        let uid_refs: Vec<String> = candidates.iter().map(|c| c.uid_ref.clone()).collect();
        for c in &candidates {
            matched_live_keys.insert(c.uid_ref.clone());
        }
        let mut ch = Change::new(
            ChangeKind::Conflict,
            Some(desired_obj.uid_ref.clone()),
            desired_obj.resource_type,
            desired_obj.title.clone(),
        );
        ch.keeper_uid = candidates[0].keeper_uid.clone();
        ch.before = json!({
            "name": desired_obj.payload.get("name"),
            "candidate_count": candidates.len(),
            "candidate_uid_refs": uid_refs,
        })
        .as_object()
        .cloned()
        .unwrap_or_default();
        ch.after = desired_obj.payload.clone();
        ch.reason = Some(format!(
            "duplicate live role names for '{}'; candidates: {:?}; reconcile duplicates before re-running",
            desired_obj.payload.get("name").and_then(Value::as_str).unwrap_or(""),
            uid_refs
        ));
        ch.manifest_name = Some(manifest_name.to_string());
        return (live_obj, Some(ch));
    }

    let secondary = candidates.first().copied();
    if let (Some(lo), Some(sec)) = (&live_obj, secondary) {
        if sec.uid_ref != lo.uid_ref {
            matched_live_keys.insert(lo.uid_ref.clone());
            matched_live_keys.insert(sec.uid_ref.clone());
            let mut ch = Change::new(
                ChangeKind::Conflict,
                Some(desired_obj.uid_ref.clone()),
                desired_obj.resource_type,
                desired_obj.title.clone(),
            );
            ch.keeper_uid = lo.keeper_uid.clone();
            ch.before = json!({
                "primary_uid_ref": lo.uid_ref,
                "primary_keeper_uid": lo.keeper_uid,
                "secondary_uid_ref": sec.uid_ref,
                "secondary_keeper_uid": sec.keeper_uid,
            })
            .as_object()
            .cloned()
            .unwrap_or_default();
            ch.after = desired_obj.payload.clone();
            ch.reason = Some(format!(
                "identity ambiguity: manifest uid_ref '{}' matches live row '{}' but manifest name '{}' matches different live row '{}'; reconcile before re-running",
                desired_obj.uid_ref,
                lo.uid_ref,
                desired_obj.payload.get("name").and_then(Value::as_str).unwrap_or(""),
                sec.uid_ref
            ));
            ch.manifest_name = Some(manifest_name.to_string());
            return (live_obj, Some(ch));
        }
    }
    if let Some(ref lo) = live_obj {
        matched_live_keys.insert(lo.uid_ref.clone());
    } else if let Some(sec) = secondary {
        matched_live_keys.insert(sec.uid_ref.clone());
        return (Some(sec.clone()), None);
    }
    (live_obj, None)
}

fn build_enterprise_node_ref_remap(
    desired: &[(String, EnterpriseObject)],
    live: &[(String, EnterpriseObject)],
) -> HashMap<String, String> {
    let mut live_nodes_by_name = HashMap::new();
    for (live_ref, obj) in live {
        if obj.block == "nodes" {
            if let Some(name) = obj.payload.get("name").and_then(Value::as_str) {
                let key = name.trim().to_lowercase();
                if !key.is_empty() {
                    live_nodes_by_name.insert(key, live_ref.clone());
                }
            }
        }
    }
    let mut remap = HashMap::new();
    for (manifest_ref, obj) in desired {
        if obj.block == "nodes" && obj.is_external {
            if let Some(name) = obj.payload.get("name").and_then(Value::as_str) {
                let key = name.trim().to_lowercase();
                if let Some(matched_live) = live_nodes_by_name.get(&key) {
                    remap.insert(
                        format!("keeper-enterprise:nodes:{matched_live}"),
                        format!("keeper-enterprise:nodes:{manifest_ref}"),
                    );
                }
            }
        }
    }
    remap
}

fn enterprise_change_with_live(
    desired_obj: &EnterpriseObject,
    live_obj: &EnterpriseObject,
    manifest_name: &str,
    node_ref_remap: &HashMap<String, String>,
) -> Change {
    if let Some(ref mgr) = live_obj.manager {
        if !is_supported_marker_manager_name(mgr) {
            let mut ch = Change::new(
                ChangeKind::Conflict,
                Some(desired_obj.uid_ref.clone()),
                desired_obj.resource_type,
                desired_obj.title.clone(),
            );
            ch.keeper_uid = live_obj.keeper_uid.clone();
            let mut b = live_obj.payload.clone();
            b.insert("manager".to_string(), Value::String(mgr.clone()));
            ch.before = b;
            ch.after = desired_obj.payload.clone();
            ch.reason = Some(format!(
                "managed by other manager '{mgr}'; expected '{MANAGER_NAME}'"
            ));
            ch.manifest_name = Some(manifest_name.to_string());
            return ch;
        }
    }

    let mut live_payload = live_obj.payload.clone();
    if let Some(nr) = live_payload.get("node_uid_ref").and_then(Value::as_str) {
        if let Some(mapped) = node_ref_remap.get(nr) {
            live_payload.insert("node_uid_ref".to_string(), Value::String(mapped.clone()));
        }
    }
    if desired_obj.block == "nodes" && !desired_obj.payload.contains_key("restrict_visibility") {
        live_payload.remove("restrict_visibility");
    }
    if desired_obj.block == "users" {
        for opt_key in ["full_name", "job_title"] {
            if !desired_obj.payload.contains_key(opt_key) {
                live_payload.remove(opt_key);
            }
        }
    }

    let (delta_before, delta_after) = enterprise_field_delta(&live_payload, &desired_obj.payload);
    if !delta_before.is_empty() || !delta_after.is_empty() {
        let mut ch = Change::new(
            ChangeKind::Update,
            Some(desired_obj.uid_ref.clone()),
            desired_obj.resource_type,
            desired_obj.title.clone(),
        );
        ch.keeper_uid = live_obj.keeper_uid.clone();
        ch.before = delta_before;
        ch.after = delta_after;
        ch.manifest_name = Some(manifest_name.to_string());
        return ch;
    }

    let mut ch = Change::new(
        ChangeKind::Noop,
        Some(desired_obj.uid_ref.clone()),
        desired_obj.resource_type,
        desired_obj.title.clone(),
    );
    ch.keeper_uid = live_obj.keeper_uid.clone();
    ch.before = live_payload;
    ch.after = desired_obj.payload.clone();
    ch.reason = Some("no drift".to_string());
    ch.manifest_name = Some(manifest_name.to_string());
    ch
}

fn enterprise_normalise_payload(raw: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in raw {
        if v.is_null()
            || matches!(
                k.as_str(),
                "keeper_uid"
                    | "manager"
                    | "marker"
                    | "_marker"
                    | "_ownership"
                    | "external"
                    | "lock"
                    | "is_root"
                    | "is_system_role"
                    | "is_current_user"
                    | "unmanaged_live"
                    | "protected"
            )
        {
            continue;
        }
        out.insert(k.clone(), normalise_value(v));
    }
    out
}

fn enterprise_manager_from_payload(raw: &Map<String, Value>) -> Option<String> {
    if let Some(marker) = raw.get("marker") {
        let m_obj = match marker {
            Value::Object(m) => Some(m.clone()),
            Value::String(s) => decode_marker(s),
            _ => None,
        };
        if let Some(m) = m_obj {
            if let Some(mgr) = non_empty_str(&m, "manager") {
                return Some(mgr.to_string());
            }
        }
    }
    non_empty_str(raw, "manager").map(ToOwned::to_owned)
}

fn enterprise_title_for(block: &str, payload: &Map<String, Value>, uid_ref: &str) -> String {
    let key = match block {
        "nodes" | "roles" | "teams" => "name",
        "users" | "aliases" => "email",
        "enforcements" => "key",
        _ => "",
    };
    if !key.is_empty() {
        if let Some(s) = non_empty_str(payload, key) {
            return s.to_string();
        }
    }
    uid_ref.to_string()
}

fn is_semantically_empty(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::Object(m)) => m.is_empty(),
        _ => false,
    }
}

fn enterprise_field_delta(
    live_payload: &Map<String, Value>,
    desired_payload: &Map<String, Value>,
) -> (Map<String, Value>, Map<String, Value>) {
    let keys: BTreeSet<&String> = live_payload.keys().chain(desired_payload.keys()).collect();
    let mut before = Map::new();
    let mut after = Map::new();
    for k in keys {
        if k == "uid_ref" {
            continue;
        }
        let lv = live_payload.get(k);
        let dv = desired_payload.get(k);
        if lv == dv {
            continue;
        }
        if k == "email" {
            if let (Some(Value::String(ls)), Some(Value::String(ds))) = (lv, dv) {
                if ls.trim().to_lowercase() == ds.trim().to_lowercase() {
                    continue;
                }
            }
        }
        if ENTERPRISE_DEFAULT_FALSE_FIELDS.contains(&k.as_str()) {
            let l_def = matches!(lv, None | Some(Value::Null) | Some(Value::Bool(false)));
            let d_def = matches!(dv, None | Some(Value::Null) | Some(Value::Bool(false)));
            if l_def && d_def {
                continue;
            }
        }
        if k == "enforcements" && (lv.is_some_and(Value::is_object) || dv.is_some_and(Value::is_object))
        {
            let empty = Map::new();
            let lm = lv.and_then(Value::as_object).unwrap_or(&empty);
            let dm = dv.and_then(Value::as_object).unwrap_or(&empty);
            let (eb, ea) = role_enforcement_delta(lm, dm);
            if !eb.is_empty() || !ea.is_empty() {
                before.insert(k.clone(), Value::Object(eb));
                after.insert(k.clone(), Value::Object(ea));
            }
            continue;
        }
        if is_semantically_empty(lv) && is_semantically_empty(dv) {
            continue;
        }
        before.insert(k.clone(), lv.cloned().unwrap_or(Value::Null));
        after.insert(k.clone(), dv.cloned().unwrap_or(Value::Null));
    }
    (before, after)
}

fn role_enforcement_delta(
    live_enf: &Map<String, Value>,
    desired_enf: &Map<String, Value>,
) -> (Map<String, Value>, Map<String, Value>) {
    let keys: BTreeSet<&String> = live_enf.keys().chain(desired_enf.keys()).collect();
    let mut before = Map::new();
    let mut after = Map::new();
    for k in keys {
        let lv = live_enf.get(k);
        let dv = desired_enf.get(k);
        if lv == dv {
            continue;
        }
        let l_bool = match lv {
            None | Some(Value::Null) => Some(false),
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        };
        let d_bool = match dv {
            None | Some(Value::Null) => Some(false),
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        };
        if let (Some(lb), Some(db)) = (l_bool, d_bool) {
            if lb == db {
                continue;
            }
        }
        if is_semantically_empty(lv) && is_semantically_empty(dv) {
            continue;
        }
        before.insert(k.clone(), lv.cloned().unwrap_or(Value::Null));
        if let Some(dval) = dv {
            after.insert(k.clone(), dval.clone());
        }
    }
    (before, after)
}

// ============================================================================
// 2. `keeper-enterprise-api-key.v1`
// ============================================================================

fn plan_enterprise_api_key(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = stem_or_doc_name(doc, file_stem, "keeper-enterprise-api-key");
    let rows = block_rows_from_val(doc, "api_keys");
    let uid_refs_raw: Vec<&str> = rows
        .iter()
        .filter_map(|r| non_empty_str(r, "uid_ref"))
        .collect();
    let dups = find_duplicates(uid_refs_raw.iter().copied());
    if !dups.is_empty() {
        return Err(KmError::schema(format!(
            "duplicate enterprise API key uid_ref values: {dups:?}"
        )));
    }
    let order: Vec<String> = uid_refs_raw.into_iter().map(ToOwned::to_owned).collect();

    let live_rows = extract_api_key_live_rows(live_state);
    let mut live_by_name: HashMap<String, Vec<Map<String, Value>>> = HashMap::new();
    for lr in &live_rows {
        let nk = lr
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_lowercase();
        if !nk.is_empty() {
            live_by_name.entry(nk).or_default().push(lr.clone());
        }
    }

    let mut desired_names: HashSet<String> = HashSet::new();
    let mut matched_names: HashSet<String> = HashSet::new();
    let mut changes = Vec::new();

    for row in &rows {
        let uid_ref = non_empty_str(row, "uid_ref").unwrap_or("").to_string();
        let name = non_empty_str(row, "name").unwrap_or("").to_string();
        let name_key = name.to_lowercase();
        desired_names.insert(name_key.clone());

        let external = row.get("external").and_then(Value::as_bool).unwrap_or(false);
        let expires = non_empty_str(row, "expires").unwrap_or("never").to_string();
        let mut desired_roles_val = Vec::new();
        let mut desired_role_tuples = Vec::new();
        if let Some(r_arr) = row.get("roles").and_then(Value::as_array) {
            for r_item in r_arr {
                if let Some(ro) = r_item.as_object() {
                    let rname = non_empty_str(ro, "name").unwrap_or("").to_uppercase();
                    let ract = normalise_role_action(ro.get("action"));
                    desired_roles_val.push(json!({ "name": rname, "action": ract }));
                    desired_role_tuples.push((rname, ract.to_string()));
                }
            }
        }
        desired_role_tuples.sort();

        let mut desired_payload = Map::new();
        desired_payload.insert("uid_ref".to_string(), Value::String(uid_ref.clone()));
        if let Some(ku) = non_empty_str(row, "keeper_uid") {
            desired_payload.insert("keeper_uid".to_string(), Value::String(ku.to_string()));
        }
        desired_payload.insert("name".to_string(), Value::String(name.clone()));
        desired_payload.insert("roles".to_string(), Value::Array(desired_roles_val));
        desired_payload.insert("expires".to_string(), Value::String(expires));
        desired_payload.insert("external".to_string(), Value::Bool(external));

        let candidates = live_by_name.get(&name_key).cloned().unwrap_or_default();
        if candidates.is_empty() {
            let mut ch = Change::new(
                if external {
                    ChangeKind::Noop
                } else {
                    ChangeKind::Create
                },
                Some(uid_ref),
                "enterprise_api_key",
                name,
            );
            ch.after = desired_payload;
            if external {
                ch.reason = Some("external: enterprise API key adopted by reference".to_string());
            }
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        }

        matched_names.insert(name_key);
        let live_row = &candidates[0];
        let keeper_uid = live_row
            .get("keeper_uid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        if candidates.len() > 1 {
            let mut ch = Change::new(
                ChangeKind::Conflict,
                Some(uid_ref),
                "enterprise_api_key",
                name.clone(),
            );
            ch.keeper_uid = Some(keeper_uid);
            ch.before.insert("candidate_count".to_string(), json!(candidates.len()));
            ch.before.insert("name".to_string(), Value::String(name.clone()));
            ch.after = desired_payload;
            ch.reason = Some(format!("duplicate live enterprise API keys named '{name}'"));
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        }

        let live_roles = parse_roles_tuples(live_row.get("roles"));
        let roles_json: Vec<Value> = live_roles
            .iter()
            .map(|(n, a)| json!({ "name": n, "action": a }))
            .collect();
        let mut before_map = live_row.clone();
        before_map.insert("roles".to_string(), Value::Array(roles_json));

        if live_roles != desired_role_tuples {
            let mut ch = Change::new(ChangeKind::Conflict, Some(uid_ref), "enterprise_api_key", name);
            ch.keeper_uid = Some(keeper_uid);
            ch.before = before_map;
            ch.after = desired_payload;
            ch.reason = Some("enterprise API key roles are immutable; revoke and recreate".to_string());
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        }

        let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref), "enterprise_api_key", name);
        ch.keeper_uid = Some(keeper_uid);
        ch.before = before_map;
        ch.after = desired_payload;
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    for lr in live_rows {
        let name = lr
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let nk = name.trim().to_lowercase();
        if nk.is_empty() || matched_names.contains(&nk) || desired_names.contains(&nk) {
            continue;
        }
        let uid_ref = lr
            .get("uid_ref")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&name)
            .to_string();
        let keeper_uid = lr
            .get("keeper_uid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let owned = row_owned_by_manifest(&lr, &manifest_name);
        let (kind, reason) = if !owned {
            (
                ChangeKind::Skip,
                Some(
                    "unmanaged enterprise API key (skipped; no matching manifest ownership marker)"
                        .to_string(),
                ),
            )
        } else if allow_delete {
            (ChangeKind::Delete, None)
        } else {
            (
                ChangeKind::Skip,
                Some(
                    "managed enterprise API key absent from manifest; pass allow_delete=True to revoke"
                        .to_string(),
                ),
            )
        };
        let mut ch = Change::new(kind, Some(uid_ref), "enterprise_api_key", name);
        ch.keeper_uid = Some(keeper_uid);
        ch.before = lr;
        ch.reason = reason;
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    let mut plan = Plan::new(manifest_name, changes, order);
    plan.allow_delete = allow_delete;
    Ok(plan)
}

fn extract_api_key_live_rows(live_state: &Value) -> Vec<Map<String, Value>> {
    let raw_rows: Vec<&Map<String, Value>> = match live_state {
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
        Value::Object(map) => ["api_keys", "tokens", "enterprise_api_keys"]
            .iter()
            .find_map(|k| map.get(*k).and_then(Value::as_array))
            .map(|arr| arr.iter().filter_map(Value::as_object).collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    };

    raw_rows
        .into_iter()
        .map(|row| {
            let token_id = row
                .get("token_id")
                .or_else(|| row.get("enterprisePublicApiTokenId"))
                .or_else(|| row.get("enterprise_public_api_token_id"))
                .or_else(|| row.get("keeper_uid"))
                .filter(|v| !v.is_null())
                .map(py_str_sort_key)
                .unwrap_or_default();
            let name = row
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let uid_ref = row
                .get("uid_ref")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&name)
                .to_string();
            let roles = row
                .get("roles")
                .or_else(|| row.get("integrations"))
                .cloned()
                .unwrap_or_else(|| Value::Array(vec![]));
            let mut m = Map::new();
            m.insert("uid_ref".to_string(), Value::String(uid_ref));
            m.insert("keeper_uid".to_string(), Value::String(token_id.clone()));
            m.insert("token_id".to_string(), Value::String(token_id));
            m.insert(
                "enterprise_id".to_string(),
                row.get("enterprise_id").cloned().unwrap_or(Value::Null),
            );
            m.insert("name".to_string(), Value::String(name));
            if let Some(mk) = row.get("marker") { m.insert("marker".to_string(), mk.clone()); }
            if let Some(mk) = row.get("_marker") { m.insert("_marker".to_string(), mk.clone()); }
            if let Some(mk) = row.get("_ownership") { m.insert("_ownership".to_string(), mk.clone()); }
            m.insert(
                "status".to_string(),
                row.get("status").cloned().unwrap_or(Value::Null),
            );
            m.insert(
                "issued_date".to_string(),
                row.get("issued_date")
                    .or_else(|| row.get("issuedDate"))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            m.insert(
                "expiration_date".to_string(),
                row.get("expiration_date")
                    .or_else(|| row.get("expirationDate"))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            m.insert("roles".to_string(), roles);
            m
        })
        .collect()
}

fn normalise_role_action(raw: Option<&Value>) -> &'static str {
    let text = match raw {
        None | Some(Value::Null) => "read".to_string(),
        Some(Value::String(s)) => s.trim().to_lowercase(),
        Some(other) => py_str_sort_key(other).trim().to_lowercase(),
    };
    if matches!(
        text.as_str(),
        "2" | "read_write" | "read-write" | "readwrite" | "rw"
    ) {
        "read_write"
    } else {
        "read"
    }
}

fn parse_roles_tuples(raw: Option<&Value>) -> Vec<(String, String)> {
    let items: Vec<Value> = match raw {
        None | Some(Value::Null) => return Vec::new(),
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| Value::String(p.to_string()))
            .collect(),
        Some(Value::Array(a)) => a.clone(),
        Some(other) => vec![other.clone()],
    };
    let mut out = Vec::new();
    for item in items {
        match item {
            Value::String(spec) => {
                let (n, a) = match spec.split_once(':') {
                    Some((l, r)) => (l.trim().to_uppercase(), normalise_role_action(Some(&Value::String(r.to_string())))),
                    None => (spec.trim().to_uppercase(), "read"),
                };
                if !n.is_empty() {
                    out.push((n, a.to_string()));
                }
            }
            Value::Object(m) => {
                let name = ["name", "role_name", "roleName", "api_integration_type_name", "apiIntegrationTypeName"]
                    .iter()
                    .find_map(|k| non_empty_str(&m, k))
                    .unwrap_or("")
                    .to_uppercase();
                let act_val = m
                    .get("action")
                    .or_else(|| m.get("action_type"))
                    .or_else(|| m.get("actionType"));
                if !name.is_empty() {
                    out.push((name, normalise_role_action(act_val).to_string()));
                }
            }
            _ => {}
        }
    }
    out.sort();
    out
}

// ============================================================================
// 3. `keeper-policy.v1`
// ============================================================================

struct PolicySpec {
    blocks: &'static [&'static str],
    resource_type: &'static str,
    policy_type: &'static str,
    fields: &'static [&'static str],
    enforcements: &'static [(&'static str, &'static str)],
}

const POLICY_BASE_FIELDS: &[&str] = &[
    "uid_ref",
    "name",
    "role_uid_ref",
    "description",
    "role_id",
    "role_name",
];

const POLICY_SPECS: &[PolicySpec] = &[
    PolicySpec {
        blocks: &["password_policies"],
        resource_type: "password_policy",
        policy_type: "password-policy",
        fields: &[
            "min_length",
            "min_digits",
            "min_uppercase",
            "min_lowercase",
            "min_special",
            "max_age_days",
            "reuse_restrict_days",
            "expired_as_of_epoch_ms",
            "allow_alternate_passwords",
            "mask_passwords_while_editing",
        ],
        enforcements: &[
            ("min_length", "master_password_minimum_length"),
            ("min_digits", "master_password_minimum_digits"),
            ("min_uppercase", "master_password_minimum_upper"),
            ("min_lowercase", "master_password_minimum_lower"),
            ("min_special", "master_password_minimum_special"),
            ("max_age_days", "master_password_maximum_days_before_change"),
            ("reuse_restrict_days", "master_password_restrict_days_before_reuse"),
            ("expired_as_of_epoch_ms", "master_password_expired_as_of"),
            ("allow_alternate_passwords", "allow_alternate_passwords"),
            ("mask_passwords_while_editing", "mask_passwords_while_editing"),
        ],
    },
    PolicySpec {
        blocks: &["sharing_policies"],
        resource_type: "sharing_policy",
        policy_type: "sharing-policy",
        fields: &[
            "restrict_all",
            "restrict_incoming",
            "restrict_outgoing",
            "restrict_enterprise",
            "restrict_enterprise_incoming",
            "restrict_enterprise_outgoing",
            "restrict_file_upload",
            "restrict_export",
            "restrict_create_shared_folder",
            "restrict_link_sharing",
            "restrict_record_share_attachments",
            "restrict_record_to_shared_folders",
            "restrict_shared_folder_record_removal",
            "restrict_shared_folder_folder_deletion",
            "restrict_can_edit_external_shares",
        ],
        enforcements: &[
            ("restrict_all", "restrict_sharing_all"),
            ("restrict_incoming", "restrict_sharing_all_incoming"),
            ("restrict_outgoing", "restrict_sharing_all_outgoing"),
            ("restrict_enterprise", "restrict_sharing_enterprise"),
            ("restrict_enterprise_incoming", "restrict_sharing_enterprise_incoming"),
            ("restrict_enterprise_outgoing", "restrict_sharing_enterprise_outgoing"),
            ("restrict_file_upload", "restrict_file_upload"),
            ("restrict_export", "restrict_export"),
            ("restrict_create_shared_folder", "restrict_create_shared_folder"),
            ("restrict_link_sharing", "restrict_link_sharing"),
            ("restrict_record_share_attachments", "restrict_sharing_record_with_attachments"),
            ("restrict_record_to_shared_folders", "restrict_sharing_record_to_shared_folders"),
            ("restrict_shared_folder_record_removal", "restrict_sf_record_removal"),
            ("restrict_shared_folder_folder_deletion", "restrict_sf_folder_deletion"),
            ("restrict_can_edit_external_shares", "restrict_can_edit_external_shares"),
        ],
    },
    PolicySpec {
        blocks: &["two_fa_policies", "two_factor_policies", "2fa_policies"],
        resource_type: "two_fa_policy",
        policy_type: "2FA-policy",
        fields: &[
            "require_two_factor",
            "duration_web",
            "duration_mobile",
            "duration_desktop",
            "restrict_text",
            "restrict_google",
            "restrict_duo",
            "restrict_rsa",
            "restrict_dna",
            "restrict_security_keys",
            "require_security_key_pin",
            "restrict_totp_field",
        ],
        enforcements: &[
            ("require_two_factor", "require_two_factor"),
            ("duration_web", "two_factor_duration_web"),
            ("duration_mobile", "two_factor_duration_mobile"),
            ("duration_desktop", "two_factor_duration_desktop"),
            ("restrict_text", "restrict_two_factor_channel_text"),
            ("restrict_google", "restrict_two_factor_channel_google"),
            ("restrict_duo", "restrict_two_factor_channel_duo"),
            ("restrict_rsa", "restrict_two_factor_channel_rsa"),
            ("restrict_dna", "restrict_two_factor_channel_dna"),
            ("restrict_security_keys", "restrict_two_factor_channel_security_keys"),
            ("require_security_key_pin", "require_security_key_pin"),
            ("restrict_totp_field", "restrict_totp_field"),
        ],
    },
    PolicySpec {
        blocks: &["ip_allowlist_policies"],
        resource_type: "ip_allowlist_policy",
        policy_type: "ip-allowlist-policy",
        fields: &[
            "login_ip_ranges",
            "vault_ip_ranges",
            "tip_zone_ip_ranges",
            "restrict_ip_autoapproval",
        ],
        enforcements: &[
            ("login_ip_ranges", "restrict_ip_addresses"),
            ("vault_ip_ranges", "restrict_vault_ip_addresses"),
            ("tip_zone_ip_ranges", "tip_zone_restrict_allowed_ip_ranges"),
            ("restrict_ip_autoapproval", "restrict_ip_autoapproval"),
        ],
    },
    PolicySpec {
        blocks: &["session_timeout_policies"],
        resource_type: "session_timeout_policy",
        policy_type: "session-timeout-policy",
        fields: &[
            "max_session_login_minutes",
            "logout_timer_web_minutes",
            "logout_timer_mobile_minutes",
            "logout_timer_desktop_minutes",
            "restrict_persistent_login",
            "stay_logged_in_default",
            "restrict_offline_access",
        ],
        enforcements: &[
            ("max_session_login_minutes", "max_session_login_time"),
            ("logout_timer_web_minutes", "logout_timer_web"),
            ("logout_timer_mobile_minutes", "logout_timer_mobile"),
            ("logout_timer_desktop_minutes", "logout_timer_desktop"),
            ("restrict_persistent_login", "restrict_persistent_login"),
            ("stay_logged_in_default", "stay_logged_in_default"),
            ("restrict_offline_access", "restrict_offline_access"),
        ],
    },
    PolicySpec {
        blocks: &["audit_policies"],
        resource_type: "audit_policy",
        policy_type: "audit-policy",
        fields: &[
            "send_breach_watch_events",
            "restrict_breach_watch",
            "retention_days",
            "export_events",
            "report_recipients",
        ],
        enforcements: &[],
    },
];

fn plan_policy(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Plan, KmError> {
    let manifest_name = doc_or_stem_name(doc, file_stem, "keeper-policy");
    let mut desired: Vec<(String, &'static str, String, Map<String, Value>)> = Vec::new();
    let mut order: Vec<String> = Vec::new();

    for spec in POLICY_SPECS {
        let rows = spec
            .blocks
            .iter()
            .map(|b| block_rows_from_val(doc, b))
            .find(|v| !v.is_empty())
            .unwrap_or_default();
        for row in rows {
            let uid_ref = non_empty_str(&row, "uid_ref").unwrap_or("").to_string();
            let title = non_empty_str(&row, "name").unwrap_or(&uid_ref).to_string();
            let mut payload = Map::new();
            for &k in POLICY_BASE_FIELDS.iter().chain(spec.fields.iter()) {
                if let Some(v) = row.get(k) {
                    if !v.is_null() {
                        payload.insert(k.to_string(), drop_nulls_deep(v));
                    }
                }
            }
            payload.insert(
                "policy_type".to_string(),
                Value::String(spec.policy_type.to_string()),
            );
            order.push(uid_ref.clone());
            desired.push((uid_ref, spec.resource_type, title, payload));
        }
    }

    let dups = find_duplicates(order.iter().map(String::as_str));
    if !dups.is_empty() {
        return Err(KmError::schema(format!(
            "duplicate policy uid_ref values: {dups:?}"
        )));
    }

    let mut changes: Vec<Change> = Vec::new();
    if is_semantically_empty(Some(live_state)) {
        for (uid_ref, rt, title, payload) in &desired {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref.clone()), *rt, title.clone());
            ch.after = payload.clone();
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    } else {
        let enf_by_role = extract_policy_enforcement_index(live_state);
        let live_rows = extract_live_policy_rows(live_state);
        let mut by_uid: HashMap<String, usize> = HashMap::new();
        let mut by_title: HashMap<(String, String), Vec<usize>> = HashMap::new();
        for (idx, lr) in live_rows.iter().enumerate() {
            if let Some(u) = non_empty_str(lr, "uid_ref") {
                by_uid.insert(u.to_string(), idx);
            }
            let rt = policy_row_resource_type(lr);
            let t = non_empty_str(lr, "name")
                .or_else(|| non_empty_str(lr, "title"))
                .unwrap_or("");
            by_title.entry((rt, t.to_string())).or_default().push(idx);
        }

        let mut matched_indices: HashSet<usize> = HashSet::new();
        for (uid_ref, rt, title, payload) in &desired {
            let mut matched_idx = by_uid.get(uid_ref).copied();
            if matched_idx.is_none() {
                if let Some(cands) = by_title.get(&(rt.to_string(), title.clone())) {
                    if cands.len() > 1 {
                        for &ci in cands {
                            matched_indices.insert(ci);
                        }
                        let mut ch = Change::new(
                            ChangeKind::Conflict,
                            Some(uid_ref.clone()),
                            *rt,
                            title.clone(),
                        );
                        ch.after = payload.clone();
                        ch.reason = Some(format!(
                            "ambiguous live policy title match for '{title}' ({} candidates)",
                            cands.len()
                        ));
                        ch.manifest_name = Some(manifest_name.clone());
                        changes.push(ch);
                        continue;
                    }
                    matched_idx = cands.first().copied();
                }
            }

            if matched_idx.is_none() && !enf_by_role.is_empty() {
                let role_id = policy_role_identifier(payload);
                if let Some(enf_row) = enf_by_role.get(&role_id) {
                    let mut before = Map::new();
                    before.insert("uid_ref".to_string(), Value::String(uid_ref.clone()));
                    before.insert("name".to_string(), Value::String(title.clone()));
                    before.insert(
                        "role_uid_ref".to_string(),
                        payload
                            .get("role_uid_ref")
                            .cloned()
                            .unwrap_or_else(|| Value::String(String::new())),
                    );
                    before.insert(
                        "policy_type".to_string(),
                        payload
                            .get("policy_type")
                            .cloned()
                            .unwrap_or_else(|| Value::String(String::new())),
                    );
                    for (k, v) in payload {
                        if let Some(ev) = enf_row.get(k) {
                            before.insert(k.clone(), ev.clone());
                        } else if !before.contains_key(k) {
                            before.insert(k.clone(), v.clone());
                        }
                    }
                    let same = drop_nulls_deep(&Value::Object(before.clone()))
                        == drop_nulls_deep(&Value::Object(payload.clone()));
                    let kind = if same {
                        ChangeKind::Noop
                    } else {
                        ChangeKind::Update
                    };
                    let mut ch = Change::new(kind, Some(uid_ref.clone()), *rt, title.clone());
                    ch.keeper_uid = Some(role_id);
                    ch.before = before;
                    ch.after = payload.clone();
                    if kind == ChangeKind::Noop {
                        ch.reason = Some("no drift".to_string());
                    }
                    ch.manifest_name = Some(manifest_name.clone());
                    changes.push(ch);
                    continue;
                }
            }

            let Some(idx) = matched_idx else {
                let mut ch =
                    Change::new(ChangeKind::Create, Some(uid_ref.clone()), *rt, title.clone());
                ch.after = payload.clone();
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
                continue;
            };

            matched_indices.insert(idx);
            let lr = &live_rows[idx];
            let before = normalise_live_policy_payload(lr);
            let same = drop_nulls_deep(&Value::Object(before.clone()))
                == drop_nulls_deep(&Value::Object(payload.clone()));
            let kind = if same {
                ChangeKind::Noop
            } else {
                ChangeKind::Update
            };
            let mut ch = Change::new(kind, Some(uid_ref.clone()), *rt, title.clone());
            ch.keeper_uid = Some(
                lr.get("keeper_uid")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            ch.before = before;
            ch.after = payload.clone();
            if kind == ChangeKind::Noop {
                ch.reason = Some("no drift".to_string());
            }
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }

        for (idx, lr) in live_rows.iter().enumerate() {
            if matched_indices.contains(&idx) {
                continue;
            }
            let rt = policy_row_resource_type(lr);
            if !POLICY_SPECS.iter().any(|s| s.resource_type == rt) {
                continue;
            }
            let title = non_empty_str(lr, "name")
                .or_else(|| non_empty_str(lr, "title"))
                .or_else(|| non_empty_str(lr, "uid_ref"))
                .unwrap_or(&rt)
                .to_string();
            let uid_ref = lr
                .get("uid_ref")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let owned = row_owned_by_manifest(lr, &manifest_name);
            let (kind, reason) = if !owned {
                (
                    ChangeKind::Skip,
                    Some(
                        "unmanaged policy (skipped; no matching manifest ownership marker)"
                            .to_string(),
                    ),
                )
            } else if allow_delete {
                (ChangeKind::Delete, None)
            } else {
                (
                    ChangeKind::Skip,
                    Some("delete requires --allow-delete".to_string()),
                )
            };
            let mut ch = Change::new(kind, Some(uid_ref), rt, title);
            ch.keeper_uid = Some(
                lr.get("keeper_uid")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            ch.before = normalise_live_policy_payload(lr);
            ch.reason = reason;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    }

    if is_live_provider {
        for (_, rt, title, _) in desired.iter().rev() {
            if *rt == "audit_policy" {
                let mut conflict = Change::new(
                    ChangeKind::Conflict,
                    None,
                    "capability",
                    "unsupported-by-provider",
                );
                conflict.reason = Some(format!(
                    "audit-policy '{title}' is upstream-gap on Commander 18.0.0 (no `keeper enforcement` / `keeper role-enforcements` writer for audit retention, export, or report-recipient policy)"
                ));
                conflict.manifest_name = Some(manifest_name.clone());
                changes.insert(0, conflict);
            }
        }
    }

    let mut plan = Plan::new(manifest_name, changes, order);
    plan.allow_delete = allow_delete;
    Ok(plan)
}

fn policy_row_resource_type(row: &Map<String, Value>) -> String {
    let raw = non_empty_str(row, "resource_type")
        .or_else(|| non_empty_str(row, "type"))
        .or_else(|| non_empty_str(row, "policy_type"))
        .unwrap_or("");
    for spec in POLICY_SPECS {
        if spec.policy_type == raw || spec.resource_type == raw {
            return spec.resource_type.to_string();
        }
    }
    raw.to_string()
}

fn normalise_live_policy_payload(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in row {
        if !matches!(k.as_str(), "keeper_uid" | "marker" | "resource_type" | "type") {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

fn extract_live_policy_rows(live_state: &Value) -> Vec<Map<String, Value>> {
    match live_state {
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).cloned().collect(),
        Value::Object(_) => {
            let mut rows = Vec::new();
            for spec in POLICY_SPECS {
                for &b in spec.blocks {
                    for mut r in block_rows_from_val(live_state, b) {
                        r.entry("resource_type".to_string())
                            .or_insert_with(|| Value::String(spec.resource_type.to_string()));
                        rows.push(r);
                    }
                }
            }
            rows.extend(block_rows_from_val(live_state, "policies"));
            rows
        }
        _ => Vec::new(),
    }
}

fn extract_policy_enforcement_index(live_state: &Value) -> HashMap<String, Map<String, Value>> {
    let Some(map) = live_state.as_object() else {
        return HashMap::new();
    };
    let is_enf = !map.is_empty()
        && map.values().all(Value::is_object)
        && map.values().any(|v| {
            v.as_object().is_some_and(|m| {
                m.keys().any(|k| {
                    k.starts_with("master_password_")
                        || k.starts_with("restrict_")
                        || k.starts_with("two_factor_")
                        || matches!(
                            k.as_str(),
                            "allow_alternate_passwords" | "mask_passwords_while_editing"
                        )
                })
            })
        });
    if !is_enf {
        return HashMap::new();
    }
    let mut out = HashMap::new();
    for (role_id, flags_val) in map {
        let Some(flags) = flags_val.as_object() else {
            continue;
        };
        let mut row = Map::new();
        row.insert("role_id".to_string(), Value::String(role_id.clone()));
        for spec in POLICY_SPECS {
            for &(local_name, cmd_key) in spec.enforcements {
                if let Some(val) = flags.get(cmd_key) {
                    row.insert(local_name.to_string(), val.clone());
                }
            }
        }
        out.insert(role_id.clone(), row);
    }
    out
}

fn policy_role_identifier(payload: &Map<String, Value>) -> String {
    let raw = non_empty_str(payload, "role_id")
        .or_else(|| non_empty_str(payload, "role_name"))
        .or_else(|| non_empty_str(payload, "role_uid_ref"))
        .unwrap_or("");
    raw.strip_prefix("keeper-enterprise:roles:")
        .or_else(|| raw.strip_prefix("enterprise:roles:"))
        .unwrap_or(raw)
        .to_string()
}

// ============================================================================
// 4. `device-approval.v1`
// ============================================================================

fn plan_device_approval(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
) -> Result<Plan, KmError> {
    let manifest_name = stem_or_doc_name(doc, file_stem, "device-approval");
    let approvals = block_rows_from_val(doc, "approvals");
    let uid_refs_raw: Vec<&str> = approvals
        .iter()
        .filter_map(|r| non_empty_str(r, "uid_ref"))
        .collect();
    let dups = find_duplicates(uid_refs_raw.iter().copied());
    if !dups.is_empty() {
        return Err(KmError::schema(format!(
            "duplicate device approval uid_ref values: {dups:?}"
        )));
    }
    let order: Vec<String> = uid_refs_raw.into_iter().map(ToOwned::to_owned).collect();

    let live_map = live_state.as_object();
    let nested_approvals = live_map
        .and_then(|m| m.get("approvals"))
        .and_then(Value::as_object);
    let mut changes = Vec::new();

    for entry in approvals {
        let uid_ref = non_empty_str(&entry, "uid_ref").unwrap_or("").to_string();
        let email = non_empty_str(&entry, "email").unwrap_or("").to_string();
        let mut payload = Map::new();
        payload.insert("uid_ref".to_string(), Value::String(uid_ref.clone()));
        payload.insert("email".to_string(), Value::String(email.clone()));
        for opt_k in ["device_id", "note"] {
            if let Some(v) = entry.get(opt_k) {
                if !v.is_null() {
                    payload.insert(opt_k.to_string(), v.clone());
                }
            }
        }

        let live_row = live_map
            .and_then(|m| m.get(&uid_ref))
            .and_then(Value::as_object)
            .or_else(|| nested_approvals.and_then(|m| m.get(&uid_ref)).and_then(Value::as_object));
        let approved = live_row
            .and_then(|lr| lr.get("approved"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut ch = Change::new(
            if approved {
                ChangeKind::Noop
            } else {
                ChangeKind::Create
            },
            Some(uid_ref),
            "device_approval",
            email,
        );
        if let Some(lr) = live_row.filter(|_| approved) {
            ch.before = lr.clone();
            ch.reason = Some("device already approved".to_string());
        }
        ch.after = payload;
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 5. `keeper-scim.v1`
// ============================================================================

struct LiveScimRow {
    uid: String,
    key_val: String,
    parent_id: String,
    uid_ref: Option<String>,
}

fn scim_val_str(row: &Map<String, Value>, keys: &[&str]) -> String {
    for k in keys {
        if let Some(v) = row.get(*k).filter(|v| !v.is_null()) {
            let s = py_str_sort_key(v).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    String::new()
}

fn scim_is_root_node(row: &Map<String, Value>) -> bool {
    if row.get("is_root").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    let pid = scim_val_str(row, &["parent_id", "parent_node_id"]);
    pid.is_empty() || pid == "0"
}

fn scim_parent_matches(
    parent_ref: Option<&str>,
    live_parent_id: &str,
    live_nodes_by_id: &HashMap<String, &LiveScimRow>,
    live_nodes_by_name: &HashMap<String, Vec<&LiveScimRow>>,
    root_ids: &HashSet<String>,
    manifest_nodes_by_ref: &HashMap<String, &Map<String, Value>>,
) -> Result<(), String> {
    let Some(pref) = parent_ref.map(str::trim).filter(|s| !s.is_empty()) else {
        // No parent_ref declared: must live under root node (or have empty/root parent_id).
        if live_parent_id.is_empty()
            || live_parent_id == "0"
            || root_ids.contains(live_parent_id)
        {
            return Ok(());
        }
        return Err(format!(
            "expected root parent, found live parent_id '{live_parent_id}'"
        ));
    };

    let mut target_node_id: Option<String> = None;
    if let Some(manifest_parent) = manifest_nodes_by_ref.get(pref) {
        let pname = non_empty_str(manifest_parent, "name").unwrap_or("");
        if let Some(matches) = live_nodes_by_name.get(pname) {
            let bound: Vec<&&LiveScimRow> = matches
                .iter()
                .filter(|r| r.uid_ref.as_deref() == Some(pref) && !r.uid.is_empty())
                .collect();
            if bound.len() == 1 {
                target_node_id = Some(bound[0].uid.clone());
            } else if matches.len() == 1 && !matches[0].uid.is_empty() {
                target_node_id = Some(matches[0].uid.clone());
            } else if matches.len() > 1 {
                return Err(format!(
                    "parent ref '{pref}' matches ambiguous live nodes named '{pname}'"
                ));
            }
        }
        if target_node_id.is_none() {
            return Err(format!(
                "declared parent node '{pref}' is not uniquely resolved in live state"
            ));
        }
    } else if live_nodes_by_id.contains_key(pref) {
        target_node_id = Some(pref.to_string());
    } else if let Some(matches) = live_nodes_by_name.get(pref) {
        if matches.len() == 1 && !matches[0].uid.is_empty() {
            target_node_id = Some(matches[0].uid.clone());
        } else {
            return Err(format!(
                "parent ref '{pref}' is ambiguous or missing stable node_id"
            ));
        }
    } else {
        return Err(format!(
            "parent ref '{pref}' does not match any live enterprise node"
        ));
    }

    if let Some(expected_pid) = target_node_id {
        if live_parent_id == expected_pid {
            return Ok(());
        }
        return Err(format!(
            "expected parent_id '{expected_pid}' (for '{pref}'), found '{live_parent_id}'"
        ));
    }
    Err(format!("unable to resolve parent ref '{pref}'"))
}

#[allow(clippy::too_many_arguments)]
fn classify_scim_structural(
    uid_ref: &str,
    resource_type: &str,
    label: &str,
    match_key: &str,
    title: String,
    after: Map<String, Value>,
    parent_ref: Option<&str>,
    live_rows: &[LiveScimRow],
    id_field_name: &str,
    key_field_name: &str,
    parent_field_name: &str,
    manifest_name: &str,
    live_nodes_by_id: &HashMap<String, &LiveScimRow>,
    live_nodes_by_name: &HashMap<String, Vec<&LiveScimRow>>,
    root_ids: &HashSet<String>,
    manifest_nodes_by_ref: &HashMap<String, &Map<String, Value>>,
) -> Change {
    if live_rows.is_empty() {
        let mut ch = Change::new(ChangeKind::Create, Some(uid_ref.to_string()), resource_type, title);
        ch.after = after;
        ch.manifest_name = Some(manifest_name.to_string());
        return ch;
    }
    if live_rows.len() > 1 {
        let mut ch =
            Change::new(ChangeKind::Conflict, Some(uid_ref.to_string()), resource_type, title);
        ch.after = after;
        ch.reason = Some(format!(
            "ambiguous live enterprise {label}s share {key_field_name} '{match_key}' ({} matches) (C328)",
            live_rows.len()
        ));
        ch.manifest_name = Some(manifest_name.to_string());
        return ch;
    }
    let row = &live_rows[0];
    let mut before = Map::new();
    before.insert(id_field_name.to_string(), Value::String(row.uid.clone()));
    before.insert(key_field_name.to_string(), Value::String(row.key_val.clone()));
    before.insert(
        parent_field_name.to_string(),
        Value::String(row.parent_id.clone()),
    );

    if row.uid.is_empty() {
        let mut ch =
            Change::new(ChangeKind::Conflict, Some(uid_ref.to_string()), resource_type, title);
        ch.before = before;
        ch.after = after;
        ch.reason = Some(format!(
            "existing enterprise {label} '{match_key}' is missing a stable {id_field_name} (C328)"
        ));
        ch.manifest_name = Some(manifest_name.to_string());
        return ch;
    }
    if let Some(live_ref) = row.uid_ref.as_deref().filter(|s| !s.is_empty()) {
        if live_ref != uid_ref {
            let mut ch =
                Change::new(ChangeKind::Conflict, Some(uid_ref.to_string()), resource_type, title);
            ch.keeper_uid = Some(row.uid.clone());
            ch.before = before;
            ch.after = after;
            ch.reason = Some(format!(
                "existing enterprise {label} '{match_key}' carries mismatched uid_ref binding '{live_ref}' (expected '{uid_ref}') (C328)"
            ));
            ch.manifest_name = Some(manifest_name.to_string());
            return ch;
        }
    }
    if let Err(parent_err) = scim_parent_matches(
        parent_ref,
        &row.parent_id,
        live_nodes_by_id,
        live_nodes_by_name,
        root_ids,
        manifest_nodes_by_ref,
    ) {
        let mut ch =
            Change::new(ChangeKind::Conflict, Some(uid_ref.to_string()), resource_type, title);
        ch.keeper_uid = Some(row.uid.clone());
        ch.before = before;
        ch.after = after;
        ch.reason = Some(format!(
            "existing same-{key_field_name} enterprise {label} '{match_key}' has wrong parent: {parent_err} (C328)"
        ));
        ch.manifest_name = Some(manifest_name.to_string());
        return ch;
    }
    if row.uid_ref.as_deref().is_none_or(str::is_empty) {
        let mut ch =
            Change::new(ChangeKind::Conflict, Some(uid_ref.to_string()), resource_type, title);
        ch.keeper_uid = Some(row.uid.clone());
        ch.before = before;
        ch.after = after;
        ch.reason = Some(format!(
            "existing same-{key_field_name} enterprise {label} '{match_key}' has no uid_ref binding (expected '{uid_ref}'); refusing silent adoption without exact binding (C328)"
        ));
        ch.manifest_name = Some(manifest_name.to_string());
        return ch;
    }

    let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref.to_string()), resource_type, title);
    ch.keeper_uid = Some(row.uid.clone());
    ch.before = before;
    ch.after = after;
    ch.reason = Some(format!(
        "enterprise {label} matches desired {key_field_name}, uid_ref binding, and parent"
    ));
    ch.manifest_name = Some(manifest_name.to_string());
    ch
}

fn index_live_scim_rows(
    raw_items: Option<&Vec<Value>>,
    id_keys: &[&str],
    key_keys: &[&str],
    parent_keys: &[&str],
    casefold_key: bool,
) -> (Vec<LiveScimRow>, HashMap<String, Vec<usize>>) {
    let mut rows = Vec::new();
    let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
    for item in raw_items.into_iter().flatten() {
        let Some(m) = item.as_object() else {
            continue;
        };
        let uid = scim_val_str(m, id_keys);
        let key_val = scim_val_str(m, key_keys);
        let parent_id = scim_val_str(m, parent_keys);
        let uid_ref = non_empty_str(m, "uid_ref").map(ToOwned::to_owned);
        if key_val.is_empty() && uid.is_empty() {
            continue;
        }
        let idx = rows.len();
        if !key_val.is_empty() {
            let norm = if casefold_key {
                key_val.to_lowercase()
            } else {
                key_val.clone()
            };
            by_key.entry(norm).or_default().push(idx);
        }
        rows.push(LiveScimRow {
            uid,
            key_val,
            parent_id,
            uid_ref,
        });
    }
    (rows, by_key)
}

fn collect_live_scim_matches(rows: &[LiveScimRow], indices: Option<&Vec<usize>>) -> Vec<LiveScimRow> {
    indices
        .into_iter()
        .flatten()
        .filter_map(|&idx| rows.get(idx))
        .map(|r| LiveScimRow {
            uid: r.uid.clone(),
            key_val: r.key_val.clone(),
            parent_id: r.parent_id.clone(),
            uid_ref: r.uid_ref.clone(),
        })
        .collect()
}

fn plan_scim(doc: &Value, live_state: &Value, file_stem: &str) -> Result<Plan, KmError> {
    let manifest_name = doc_or_stem_name(doc, file_stem, "keeper-scim");
    let nodes = block_rows_from_val(doc, "nodes");
    let roles = block_rows_from_val(doc, "roles");
    let teams = block_rows_from_val(doc, "teams");
    let users = block_rows_from_val(doc, "users");
    let endpoints = block_rows_from_val(doc, "endpoints");

    let mut declared_uids: Vec<&str> = Vec::new();
    for coll in [&nodes, &roles, &teams, &users, &endpoints] {
        for r in coll {
            if let Some(u) = non_empty_str(r, "uid_ref") {
                declared_uids.push(u);
            }
        }
    }
    let dups = find_duplicates(declared_uids);
    if !dups.is_empty() {
        return Err(KmError::schema(format!(
            "duplicate SCIM uid_ref values: {dups:?}"
        )));
    }

    let live_obj = live_state.as_object();
    let (live_nodes_vec, live_node_idx_by_name) = index_live_scim_rows(
        live_obj.and_then(|m| m.get("nodes")).and_then(Value::as_array),
        &["node_id", "id"],
        &["name"],
        &["parent_id", "parent_node_id"],
        false,
    );
    let mut root_ids: HashSet<String> = HashSet::new();
    for item in live_obj
        .and_then(|m| m.get("nodes"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(m) = item.as_object() {
            if scim_is_root_node(m) {
                let nid = scim_val_str(m, &["node_id", "id"]);
                if !nid.is_empty() {
                    root_ids.insert(nid);
                }
            }
        }
    }
    let mut live_nodes_by_id: HashMap<String, &LiveScimRow> = HashMap::new();
    let mut live_nodes_by_name: HashMap<String, Vec<&LiveScimRow>> = HashMap::new();
    for row in &live_nodes_vec {
        if !row.uid.is_empty() {
            live_nodes_by_id.insert(row.uid.clone(), row);
        }
        if !row.key_val.is_empty() {
            live_nodes_by_name
                .entry(row.key_val.clone())
                .or_default()
                .push(row);
        }
    }
    let (live_roles_vec, live_roles_by_name) = index_live_scim_rows(
        live_obj.and_then(|m| m.get("roles")).and_then(Value::as_array),
        &["role_id", "id"],
        &["name"],
        &["node_id"],
        false,
    );
    let (live_teams_vec, live_teams_by_name) = index_live_scim_rows(
        live_obj.and_then(|m| m.get("teams")).and_then(Value::as_array),
        &["team_uid", "team_id", "id"],
        &["name"],
        &["node_id"],
        false,
    );
    let (live_users_vec, live_users_by_email) = index_live_scim_rows(
        live_obj.and_then(|m| m.get("users")).and_then(Value::as_array),
        &["enterprise_user_id", "user_id", "id"],
        &["email", "username"],
        &["node_id"],
        true,
    );

    let mut manifest_nodes_by_ref: HashMap<String, &Map<String, Value>> = HashMap::new();
    for node in &nodes {
        if let Some(u) = non_empty_str(node, "uid_ref") {
            manifest_nodes_by_ref.insert(u.to_string(), node);
        }
    }

    let mut order: Vec<String> = Vec::new();
    let mut changes: Vec<Change> = Vec::new();

    for node in &nodes {
        let uid = non_empty_str(node, "uid_ref").unwrap_or("").to_string();
        let name = non_empty_str(node, "name").unwrap_or(&uid).to_string();
        order.push(uid.clone());
        let mut after = Map::new();
        after.insert("uid_ref".to_string(), Value::String(uid.clone()));
        after.insert("name".to_string(), Value::String(name.clone()));
        let parent_ref = non_empty_str(node, "parent_uid_ref");
        if let Some(p) = parent_ref {
            after.insert("parent_uid_ref".to_string(), Value::String(p.to_string()));
        }
        let matches = collect_live_scim_matches(&live_nodes_vec, live_node_idx_by_name.get(&name));
        changes.push(classify_scim_structural(
            &uid,
            "scim_node",
            "node",
            &name,
            name.clone(),
            after,
            parent_ref,
            &matches,
            "node_id",
            "name",
            "parent_id",
            &manifest_name,
            &live_nodes_by_id,
            &live_nodes_by_name,
            &root_ids,
            &manifest_nodes_by_ref,
        ));
    }

    for role in &roles {
        let uid = non_empty_str(role, "uid_ref").unwrap_or("").to_string();
        let name = non_empty_str(role, "name").unwrap_or(&uid).to_string();
        order.push(uid.clone());
        let mut after = Map::new();
        after.insert("uid_ref".to_string(), Value::String(uid.clone()));
        after.insert("name".to_string(), Value::String(name.clone()));
        let node_ref = non_empty_str(role, "node_uid_ref");
        if let Some(n) = node_ref {
            after.insert("node_uid_ref".to_string(), Value::String(n.to_string()));
        }
        for bf in ["enforce_2fa", "restrict_vault_ip", "disable_offline_mode"] {
            let b = role.get(bf).and_then(Value::as_bool).unwrap_or(false);
            after.insert(bf.to_string(), Value::Bool(b));
        }
        let matches = collect_live_scim_matches(&live_roles_vec, live_roles_by_name.get(&name));
        changes.push(classify_scim_structural(
            &uid,
            "scim_role",
            "role",
            &name,
            name.clone(),
            after,
            node_ref,
            &matches,
            "role_id",
            "name",
            "node_id",
            &manifest_name,
            &live_nodes_by_id,
            &live_nodes_by_name,
            &root_ids,
            &manifest_nodes_by_ref,
        ));
    }

    for team in &teams {
        let uid = non_empty_str(team, "uid_ref").unwrap_or("").to_string();
        let name = non_empty_str(team, "name").unwrap_or(&uid).to_string();
        order.push(uid.clone());
        let mut after = Map::new();
        after.insert("uid_ref".to_string(), Value::String(uid.clone()));
        after.insert("name".to_string(), Value::String(name.clone()));
        let node_ref = non_empty_str(team, "node_uid_ref");
        if let Some(n) = node_ref {
            after.insert("node_uid_ref".to_string(), Value::String(n.to_string()));
        }
        after.insert(
            "member_uid_refs".to_string(),
            team.get("member_uid_refs")
                .filter(|v| v.is_array())
                .cloned()
                .unwrap_or_else(|| Value::Array(vec![])),
        );
        for bf in ["restrict_edit", "restrict_share", "restrict_view"] {
            let b = team.get(bf).and_then(Value::as_bool).unwrap_or(false);
            after.insert(bf.to_string(), Value::Bool(b));
        }
        let matches = collect_live_scim_matches(&live_teams_vec, live_teams_by_name.get(&name));
        changes.push(classify_scim_structural(
            &uid,
            "scim_team",
            "team",
            &name,
            name.clone(),
            after,
            node_ref,
            &matches,
            "team_uid",
            "name",
            "node_id",
            &manifest_name,
            &live_nodes_by_id,
            &live_nodes_by_name,
            &root_ids,
            &manifest_nodes_by_ref,
        ));
    }

    for user in &users {
        let uid = non_empty_str(user, "uid_ref").unwrap_or("").to_string();
        let email = non_empty_str(user, "email").unwrap_or("").to_string();
        let display = non_empty_str(user, "display_name")
            .unwrap_or(&email)
            .to_string();
        order.push(uid.clone());
        let mut after = Map::new();
        after.insert("uid_ref".to_string(), Value::String(uid.clone()));
        after.insert("email".to_string(), Value::String(email.clone()));
        if let Some(dn) = non_empty_str(user, "display_name") {
            after.insert("display_name".to_string(), Value::String(dn.to_string()));
        }
        for af in ["role_uid_refs", "team_uid_refs"] {
            after.insert(
                af.to_string(),
                user.get(af)
                    .filter(|v| v.is_array())
                    .cloned()
                    .unwrap_or_else(|| Value::Array(vec![])),
            );
        }
        let node_ref = non_empty_str(user, "node_uid_ref");
        if let Some(n) = node_ref {
            after.insert("node_uid_ref".to_string(), Value::String(n.to_string()));
        }
        let email_key = email.to_lowercase();
        let matches =
            collect_live_scim_matches(&live_users_vec, live_users_by_email.get(&email_key));
        changes.push(classify_scim_structural(
            &uid,
            "scim_user",
            "user",
            &email,
            display,
            after,
            node_ref,
            &matches,
            "enterprise_user_id",
            "email",
            "node_id",
            &manifest_name,
            &live_nodes_by_id,
            &live_nodes_by_name,
            &root_ids,
            &manifest_nodes_by_ref,
        ));
    }

    let endpoint_source = live_obj.and_then(|lm| {
        lm.get("endpoints")
            .and_then(Value::as_object)
            .or(Some(lm))
    });
    type LiveEndpointEntry = (String, Map<String, Value>);
    let mut live_by_node: HashMap<String, Vec<LiveEndpointEntry>> = HashMap::new();
    if let Some(lm) = endpoint_source {
        for (scim_id, val) in lm {
            if let Some(rm) = val.as_object() {
                if let Some(nid_v) = rm.get("node_id").filter(|v| !v.is_null()) {
                    let nid_s = py_str_sort_key(nid_v);
                    if !nid_s.is_empty() {
                        live_by_node
                            .entry(nid_s)
                            .or_default()
                            .push((scim_id.clone(), rm.clone()));
                    }
                }
            }
        }
    }

    for ep in &endpoints {
        let node_id_val = ep.get("node_id").cloned().unwrap_or_else(|| json!(""));
        let node_id_str = py_str_sort_key(&node_id_val);
        let uid = non_empty_str(ep, "uid_ref")
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("scim.push:{node_id_str}"));
        order.push(uid.clone());

        let mut after = Map::new();
        after.insert("node_id".to_string(), node_id_val);
        after.insert(
            "push_type".to_string(),
            Value::String(non_empty_str(ep, "push_type").unwrap_or("all").to_string()),
        );
        if let Some(px) = non_empty_str(ep, "prefix") {
            after.insert("prefix".to_string(), Value::String(px.to_string()));
        }
        if let Some(u) = non_empty_str(ep, "uid_ref") {
            after.insert("uid_ref".to_string(), Value::String(u.to_string()));
        }
        after.insert(
            "source".to_string(),
            Value::String(non_empty_str(ep, "source").unwrap_or("record").to_string()),
        );
        if let Some(cr) = non_empty_str(ep, "creds_record_uid") {
            after.insert("creds_record_uid".to_string(), Value::String(cr.to_string()));
        }
        for (k, v) in ep {
            if !v.is_null() && k != "lock" && !after.contains_key(k) {
                after.insert(k.clone(), v.clone());
            }
        }

        let title = format!("scim push {node_id_str}");
        match live_by_node.get(&node_id_str).map(Vec::as_slice) {
            Some(matches) if matches.len() > 1 => {
                let mut ch = Change::new(ChangeKind::Conflict, Some(uid), "scim_push", title);
                ch.after = after;
                ch.reason = Some(format!(
                    "ambiguous live scim_push endpoints match node_id '{node_id_str}' ({} matches) (C328)",
                    matches.len()
                ));
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            }
            Some([(keeper_uid, live_row)]) => {
                if let Some(live_ref) = non_empty_str(live_row, "uid_ref") {
                    if live_ref != uid {
                        let mut ch =
                            Change::new(ChangeKind::Conflict, Some(uid.clone()), "scim_push", title);
                        ch.keeper_uid = Some(keeper_uid.clone());
                        ch.after = after;
                        ch.reason = Some(format!(
                            "existing scim_push endpoint for node_id '{node_id_str}' carries mismatched uid_ref '{live_ref}' (expected '{uid}') (C328)"
                        ));
                        ch.manifest_name = Some(manifest_name.clone());
                        changes.push(ch);
                        continue;
                    }
                }
                let mut before = Map::new();
                if live_row.contains_key("node_id") {
                    before.insert("node_id".to_string(), Value::String(node_id_str.clone()));
                }
                if let Some(lp) = live_row.get("prefix") {
                    before.insert("prefix".to_string(), lp.clone());
                }
                let active = scim_endpoint_active(live_row);
                if let Some(act) = active {
                    before.insert("active".to_string(), Value::Bool(act));
                }
                let desired_prefix = non_empty_str(ep, "prefix").unwrap_or("");
                let live_prefix = before
                    .get("prefix")
                    .filter(|v| !v.is_null())
                    .map(py_str_sort_key)
                    .unwrap_or_default();
                let kind = if live_prefix == desired_prefix && active != Some(false) {
                    ChangeKind::Noop
                } else {
                    ChangeKind::Update
                };
                let mut ch = Change::new(kind, Some(uid), "scim_push", title);
                ch.keeper_uid = Some(keeper_uid.clone());
                ch.before = before;
                ch.after = after;
                if kind == ChangeKind::Noop {
                    ch.reason = Some("no drift".to_string());
                }
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            }
            _ => {
                // C328: Never emit blind Update when live_by_node misses.
                let mut ch = Change::new(ChangeKind::Create, Some(uid), "scim_push", title);
                ch.after = after;
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
            }
        }
    }

    Ok(Plan::new(manifest_name, changes, order))
}

fn scim_endpoint_active(row: &Map<String, Value>) -> Option<bool> {
    let raw = row
        .get("active")
        .or_else(|| row.get("enabled"))
        .or_else(|| row.get("status"))?;
    match raw {
        Value::Null => None,
        Value::Bool(b) => Some(*b),
        other => match py_str_sort_key(other).trim().to_lowercase().as_str() {
            "active" | "enabled" | "true" | "1" | "yes" | "on" => Some(true),
            "inactive" | "disabled" | "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        },
    }
}

// ============================================================================
// 6. `msp-environment.v1`
// ============================================================================

pub const MSP_UNLIMITED_SEATS: i64 = 1_000_000_000;
const MSP_DELETE_SKIP_REASON: &str = "unmanaged managed_company; pass allow_delete=True to remove";
const MSP_UNOWNED_DELETE_SKIP_REASON: &str =
    "live managed_company has no keeper-manifest ownership marker (unmanaged); never deleted (no marker = no edit)";

fn plan_msp_environment(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = doc_or_stem_name(doc, file_stem, MSP_ENVIRONMENT_FAMILY);
    let manifest_manager = doc
        .as_object()
        .and_then(|o| non_empty_str(o, "manager"))
        .unwrap_or(&manifest_name)
        .to_string();

    let mc_rows = block_rows_from_val(doc, "managed_companies");
    let mut seen_names: HashMap<String, String> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut desired_list: Vec<(String, Map<String, Value>, bool)> = Vec::new();

    for row in &mc_rows {
        let Some(name) = non_empty_str(row, "name") else {
            continue;
        };
        let key = name.to_lowercase();
        if let Some(prev) = seen_names.get(&key) {
            return Err(KmError::Schema {
                reason: format!(
                    "managed_companies has duplicate name case-insensitively: '{prev}' and '{name}'"
                ),
                next_action: Some(
                    "rename one managed_company; names must be unique case-insensitively"
                        .to_string(),
                ),
            });
        }
        seen_names.insert(key.clone(), name.to_string());
        order.push(name.to_string());
        let allow_addon_removal = row
            .get("allow_addon_removal")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        desired_list.push((key, normalise_msp_mc(row, false), allow_addon_removal));
    }

    let raw_live_rows: Vec<Map<String, Value>> = match live_state {
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).cloned().collect(),
        Value::Object(_) => block_rows_from_val(live_state, "managed_companies"),
        _ => Vec::new(),
    };

    let mut live_order_keys = Vec::new();
    let mut live_grouped: HashMap<String, Vec<Map<String, Value>>> = HashMap::new();
    for lr in raw_live_rows {
        let Some(n) = non_empty_str(&lr, "name") else {
            continue;
        };
        let k = n.to_lowercase();
        if !live_grouped.contains_key(&k) {
            live_order_keys.push(k.clone());
        }
        live_grouped.entry(k).or_default().push(lr);
    }

    let mut live_by_key: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut live_single_order: Vec<String> = Vec::new();
    let mut dup_live: Vec<(String, Vec<Map<String, Value>>)> = Vec::new();
    for k in live_order_keys {
        if let Some(mut rows) = live_grouped.remove(&k) {
            if rows.len() > 1 {
                dup_live.push((k, rows));
            } else if let Some(single) = rows.pop() {
                live_by_key.insert(k.clone(), normalise_msp_mc(&single, true));
                live_single_order.push(k);
            }
        }
    }
    let dup_key_set: HashSet<&str> = dup_live.iter().map(|(k, _)| k.as_str()).collect();
    let desired_key_set: HashSet<&str> = desired_list.iter().map(|(k, _, _)| k.as_str()).collect();

    let mut changes: Vec<Change> = Vec::new();
    for (key, desired, allow_addon_removal) in &desired_list {
        if dup_key_set.contains(key.as_str()) {
            continue;
        }
        let d_name = desired
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let Some(live) = live_by_key.get(key) else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(d_name.clone()),
                "managed_company",
                d_name,
            );
            ch.after = desired.clone();
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        };

        let keeper_uid = live
            .get("mc_enterprise_id")
            .filter(|v| !v.is_null())
            .map(py_str_sort_key);
        if let Some(lmgr) = non_empty_str(live, "manager") {
            let marker_matches = row_owned_by_manifest(live, &manifest_name)
                && is_supported_marker_manager_name(lmgr);
            if !marker_matches && lmgr != manifest_manager {
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(d_name.clone()),
                    "managed_company",
                    d_name,
                );
                ch.keeper_uid = keeper_uid;
                ch.before = live.clone();
                ch.after = desired.clone();
                ch.reason = Some(format!(
                    "managed by other manager '{lmgr}'; expected '{manifest_manager}'"
                ));
                ch.manifest_name = Some(manifest_name.clone());
                changes.push(ch);
                continue;
            }
        }

        let drifted = msp_has_drift(live, desired, *allow_addon_removal);
        let mut ch = Change::new(
            if drifted {
                ChangeKind::Update
            } else {
                ChangeKind::Noop
            },
            Some(d_name.clone()),
            "managed_company",
            d_name,
        );
        ch.keeper_uid = keeper_uid;
        ch.before = live.clone();
        ch.after = desired.clone();
        if !drifted {
            ch.reason = Some("no drift".to_string());
        }
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    for k in &live_single_order {
        if desired_key_set.contains(k.as_str()) || dup_key_set.contains(k.as_str()) {
            continue;
        }
        let live = &live_by_key[k];
        let l_name = live
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let keeper_uid = live
            .get("mc_enterprise_id")
            .filter(|v| !v.is_null())
            .map(py_str_sort_key);
        let has_marker_key = live.contains_key("marker")
            || live.contains_key("_marker")
            || live.contains_key("_ownership");
        let owned = if has_marker_key {
            row_owned_by_manifest(live, &manifest_name)
        } else {
            let mm = manifest_manager.trim();
            !mm.is_empty()
                && !is_supported_marker_manager_name(mm)
                && non_empty_str(live, "manager") == Some(mm)
        };
        if !owned {
            let mut ch = Change::new(
                ChangeKind::Skip,
                Some(l_name.clone()),
                "managed_company",
                l_name,
            );
            ch.keeper_uid = keeper_uid;
            ch.before = live.clone();
            ch.reason = Some(MSP_UNOWNED_DELETE_SKIP_REASON.to_string());
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        }
        let mut ch = Change::new(
            if allow_delete {
                ChangeKind::Delete
            } else {
                ChangeKind::Skip
            },
            Some(l_name.clone()),
            "managed_company",
            l_name,
        );
        ch.keeper_uid = keeper_uid;
        ch.before = live.clone();
        if !allow_delete {
            ch.reason = Some(MSP_DELETE_SKIP_REASON.to_string());
        }
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    for (_, rows) in dup_live {
        let names: Vec<String> = rows
            .iter()
            .map(|r| r.get("name").and_then(Value::as_str).unwrap_or("").to_string())
            .collect();
        let mut sorted_names = names.clone();
        sorted_names.sort_by_key(|s| s.to_lowercase());
        let display = sorted_names.first().cloned().unwrap_or_default();
        let mut ch = Change::new(
            ChangeKind::Conflict,
            Some(display.clone()),
            "managed_company",
            display.clone(),
        );
        ch.before.insert("names".to_string(), json!(names));
        ch.reason = Some(format!("duplicate live managed_company name: {display}"));
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    changes.sort_by(|a, b| {
        (kind_rank(a.kind), a.title.to_lowercase())
            .cmp(&(kind_rank(b.kind), b.title.to_lowercase()))
    });

    let mut plan = Plan::new(manifest_name, changes, order);
    plan.allow_delete = allow_delete;
    Ok(plan)
}

/// Normalise MSP `file_plan` numeric IDs (`4`/`7`/`8`), display labels (`100GB`/`1TB`/`10TB`),
/// or canonical slugs (`STORAGE_*`), matching Python `_msp_file_plan_slug` (`MSP_FILE_PLANS`).
pub fn normalise_msp_file_plan(v: Option<&Value>) -> Value {
    match v {
        None | Some(Value::Null) => Value::Null,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(4) => Value::String("STORAGE_100GB".to_string()),
            Some(7) => Value::String("STORAGE_1TB".to_string()),
            Some(8) => Value::String("STORAGE_10TB".to_string()),
            _ => Value::String(n.to_string()),
        },
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Value::Null;
            }
            if let Ok(id) = trimmed.parse::<i64>() {
                return match id {
                    4 => Value::String("STORAGE_100GB".to_string()),
                    7 => Value::String("STORAGE_1TB".to_string()),
                    8 => Value::String("STORAGE_10TB".to_string()),
                    _ => Value::String(trimmed.to_string()),
                };
            }
            match trimmed.to_ascii_uppercase().as_str() {
                "100GB" | "STORAGE_100GB" => Value::String("STORAGE_100GB".to_string()),
                "1TB" | "1000GB" | "STORAGE_1TB" | "STORAGE_1000GB" => {
                    Value::String("STORAGE_1TB".to_string())
                }
                "10TB" | "10000GB" | "STORAGE_10TB" | "STORAGE_10000GB" => {
                    Value::String("STORAGE_10TB".to_string())
                }
                _ => Value::String(trimmed.to_string()),
            }
        }
        Some(other) => Value::String(py_str_sort_key(other)),
    }
}

fn normalise_msp_mc(row: &Map<String, Value>, include_live_id: bool) -> Map<String, Value> {
    let name = non_empty_str(row, "name").unwrap_or("").to_string();
    let plan = normalise_msp_plan(row.get("plan"));
    let seats = canonical_msp_seats(row.get("seats"));
    let file_plan = normalise_msp_file_plan(row.get("file_plan"));
    let mut addons: Vec<(String, Value)> = row
        .get("addons")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_object)
                .map(|a| {
                    let aname = non_empty_str(a, "name").unwrap_or("").to_string();
                    let aseats = canonical_msp_seats(a.get("seats"));
                    (
                        aname.to_lowercase(),
                        json!({ "name": aname, "seats": aseats }),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    addons.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Map::new();
    out.insert("name".to_string(), Value::String(name));
    out.insert("plan".to_string(), Value::String(plan));
    out.insert("seats".to_string(), json!(seats));
    out.insert("file_plan".to_string(), file_plan);
    out.insert(
        "addons".to_string(),
        Value::Array(addons.into_iter().map(|(_, v)| v).collect()),
    );
    if include_live_id {
        if let Some(mc_id) = row.get("mc_enterprise_id").filter(|v| !v.is_null()) {
            out.insert("mc_enterprise_id".to_string(), mc_id.clone());
        }
        if let Some(mgr) = non_empty_str(row, "manager") {
            out.insert("manager".to_string(), Value::String(mgr.to_string()));
        }
        for mk_key in ["marker", "_marker", "_ownership"] {
            if let Some(mk) = row.get(mk_key).filter(|v| !v.is_null()) {
                out.insert(mk_key.to_string(), mk.clone());
            }
        }
    }
    out
}

fn normalise_msp_plan(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(1) => "business".to_string(),
            Some(2) => "businessPlus".to_string(),
            Some(3) => "businessStarter".to_string(),
            Some(10) => "enterprise".to_string(),
            Some(11) => "enterprisePlus".to_string(),
            _ => n.to_string(),
        },
        Some(Value::String(s)) => match s.trim() {
            "Business" => "business".to_string(),
            "Business Plus" | "business_plus" => "businessPlus".to_string(),
            "Business Starter" | "business_starter" => "businessStarter".to_string(),
            "Enterprise" => "enterprise".to_string(),
            "Enterprise Plus" | "enterprise_plus" => "enterprisePlus".to_string(),
            other => other.to_string(),
        },
        Some(other) => py_str_sort_key(other),
    }
}

fn canonical_msp_seats(v: Option<&Value>) -> i64 {
    let raw = match v {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    };
    if raw == -1 || raw >= MSP_UNLIMITED_SEATS {
        MSP_UNLIMITED_SEATS
    } else {
        raw
    }
}

/// Non-seat-bearing / org-wide flat-rate MSP add-ons whose live Keeper sync
/// always reports `seats: 0` regardless of the seat count declared in a manifest.
fn is_flat_rate_msp_addon(addon_name_lower: &str) -> bool {
    matches!(
        addon_name_lower,
        "compliance_report"
            | "secrets_manager"
            | "chat"
            | "enterprise_audit_and_reporting"
            | "consumer_breach_watch"
            | "enterprise_breach_watch"
            | "password_rotation"
            | "remote_browser_isolation"
            | "msp_service_and_support"
            | "professional_services_silver_add_on"
            | "gold_professional_services_add_on"
            | "platinum_professional_services_add_on"
    )
}

fn msp_has_drift(
    live: &Map<String, Value>,
    desired: &Map<String, Value>,
    allow_addon_removal: bool,
) -> bool {
    for f in ["plan", "seats"] {
        if live.get(f) != desired.get(f) {
            return true;
        }
    }
    // When desired omits `file_plan` (Null), tolerate Keeper's auto-assigned tier default storage plan.
    if let Some(dfp) = desired.get("file_plan").filter(|v| !v.is_null()) {
        if live.get("file_plan") != Some(dfp) {
            return true;
        }
    }
    let live_addons: HashMap<String, i64> = live
        .get("addons")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_object)
                .map(|a| {
                    (
                        non_empty_str(a, "name").unwrap_or("").to_lowercase(),
                        canonical_msp_seats(a.get("seats")),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let desired_addons: HashMap<String, i64> = desired
        .get("addons")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_object)
                .map(|a| {
                    (
                        non_empty_str(a, "name").unwrap_or("").to_lowercase(),
                        canonical_msp_seats(a.get("seats")),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    for (k, d_seats) in &desired_addons {
        match live_addons.get(k) {
            None => return true,
            Some(&l_seats) if l_seats == *d_seats => {}
            Some(&0) if *d_seats >= 0 && is_flat_rate_msp_addon(k) => {}
            Some(_) => return true,
        }
    }
    if allow_addon_removal && live_addons.keys().any(|k| !desired_addons.contains_key(k)) {
        return true;
    }
    false
}

// ============================================================================
// 7. `msp-target-admin-bootstrap.v1` (+ `scrub_password_fields`)
// ============================================================================

/// Return a deep-cloned [`Change`] with any password-bearing keys (`*password*`)
/// stripped recursively from `before` and `after`.
pub fn scrub_password_fields(change: &Change) -> Change {
    let mut cleaned = change.clone();
    cleaned.before = scrub_password_map(&cleaned.before);
    cleaned.after = scrub_password_map(&cleaned.after);
    cleaned
}

fn scrub_password_map(map: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in map {
        if k.to_ascii_lowercase().contains("password") {
            continue;
        }
        out.insert(k.clone(), scrub_password_val(v));
    }
    out
}

fn scrub_password_val(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(scrub_password_map(m)),
        Value::Array(arr) => Value::Array(arr.iter().map(scrub_password_val).collect()),
        other => other.clone(),
    }
}

fn plan_msp_target_admin_bootstrap(doc: &Value, live_state: &Value) -> Result<Plan, KmError> {
    let manifest_name = MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY.to_string();
    let rows = block_rows_from_val(doc, "admin_bootstraps");

    let uid_dups = find_duplicates(rows.iter().filter_map(|r| non_empty_str(r, "uid_ref")));
    if !uid_dups.is_empty() {
        return Err(KmError::schema(format!(
            "duplicate admin_bootstraps uid_ref values: {uid_dups:?}"
        )));
    }
    let email_lower: Vec<String> = rows
        .iter()
        .filter_map(|r| non_empty_str(r, "email"))
        .map(|s| s.to_lowercase())
        .collect();
    let email_dups = find_duplicates(email_lower.iter().map(String::as_str));
    if !email_dups.is_empty() {
        return Err(KmError::schema(format!(
            "duplicate admin_bootstraps email values: {email_dups:?}"
        )));
    }

    let live_users: Vec<Map<String, Value>> = match live_state {
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).cloned().collect(),
        Value::Object(_) => {
            let u = block_rows_from_val(live_state, "users");
            if !u.is_empty() {
                u
            } else {
                block_rows_from_val(live_state, "admin_bootstraps")
            }
        }
        _ => Vec::new(),
    };

    let mut live_by_email: HashMap<String, Vec<Map<String, Value>>> = HashMap::new();
    for lu in live_users {
        if let Some(em) = non_empty_str(&lu, "email") {
            live_by_email.entry(em.to_lowercase()).or_default().push(lu);
        }
    }

    let mut order: Vec<String> = Vec::new();
    let mut changes: Vec<Change> = Vec::new();

    for row in &rows {
        let uid_ref = non_empty_str(row, "uid_ref").unwrap_or("").to_string();
        let email = non_empty_str(row, "email").unwrap_or("").to_string();
        order.push(uid_ref.clone());

        let opt_str_or_null = |k: &str| -> Value {
            non_empty_str(row, k)
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null)
        };
        let mut after = Map::new();
        after.insert("uid_ref".to_string(), Value::String(uid_ref.clone()));
        after.insert("email".to_string(), Value::String(email.clone()));
        after.insert("name".to_string(), opt_str_or_null("name"));
        after.insert("node".to_string(), opt_str_or_null("node"));
        after.insert("folder".to_string(), opt_str_or_null("folder"));
        after.insert(
            "verbose".to_string(),
            Value::Bool(row.get("verbose").and_then(Value::as_bool).unwrap_or(false)),
        );
        after.insert(
            "admin".to_string(),
            Value::Bool(row.get("admin").and_then(Value::as_bool).unwrap_or(true)),
        );
        after.insert(
            "enrol_totp".to_string(),
            Value::Bool(row.get("enrol_totp").and_then(Value::as_bool).unwrap_or(true)),
        );
        after.insert(
            "totp_issuer".to_string(),
            Value::String(
                non_empty_str(row, "totp_issuer")
                    .unwrap_or("Keeper Manifest")
                    .to_string(),
            ),
        );
        after.insert("keeper_uid".to_string(), opt_str_or_null("keeper_uid"));
        after.insert(
            "stashed_record_uid".to_string(),
            opt_str_or_null("stashed_record_uid"),
        );

        let matches = live_by_email
            .get(&email.to_lowercase())
            .cloned()
            .unwrap_or_default();
        let resolve_kuid = |m: &Map<String, Value>| -> Option<String> {
            m.get("keeper_uid")
                .or_else(|| m.get("user_id"))
                .or_else(|| m.get("id"))
                .filter(|v| !v.is_null())
                .map(py_str_sort_key)
                .filter(|s| !s.is_empty())
        };

        let raw_change = if matches.is_empty() {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(uid_ref),
                "msp_target_admin_bootstrap",
                email,
            );
            ch.after = after;
            ch.manifest_name = Some(manifest_name.clone());
            ch
        } else if matches.len() > 1 {
            let dup_uids: Vec<Value> = matches
                .iter()
                .map(|m| resolve_kuid(m).map(Value::String).unwrap_or(Value::Null))
                .collect();
            let mut ch = Change::new(
                ChangeKind::Conflict,
                Some(uid_ref),
                "msp_target_admin_bootstrap",
                email.clone(),
            );
            ch.before
                .insert("duplicate_live_keeper_uids".to_string(), Value::Array(dup_uids));
            ch.after = after;
            ch.reason = Some(format!(
                "duplicate live tenant users share email '{email}'; manifest row maps to multiple live identities - reconcile before re-running"
            ));
            ch.manifest_name = Some(manifest_name.clone());
            ch
        } else {
            let live = &matches[0];
            let kuid = resolve_kuid(live);
            let mut before = Map::new();
            for k in ["email", "status"] {
                if let Some(v) = live.get(k).filter(|v| !v.is_null()) {
                    before.insert(k.to_string(), v.clone());
                }
            }
            before.insert(
                "keeper_uid".to_string(),
                kuid.clone().map(Value::String).unwrap_or(Value::Null),
            );
            let kuid_repr = match &kuid {
                Some(s) => format!("'{s}'"),
                None => "None".to_string(),
            };
            let mut ch = Change::new(
                ChangeKind::Noop,
                Some(uid_ref),
                "msp_target_admin_bootstrap",
                email.clone(),
            );
            ch.keeper_uid = kuid;
            ch.before = before;
            ch.after = after;
            ch.reason = Some(format!(
                "email match: live tenant already has user '{email}' (keeper_uid={kuid_repr}); bootstrap is a no-op"
            ));
            ch.manifest_name = Some(manifest_name.clone());
            ch
        };

        changes.push(scrub_password_fields(&raw_change));
    }

    Ok(Plan::new(manifest_name, changes, order))
}

// ============================================================================
// 9. `keeper-siem.v1`
// ============================================================================

const SIEM_BLOCKS: &[(&str, &str)] = &[
    ("sinks", "siem_sink"),
    ("routes", "siem_route"),
    ("alerts", "siem_alert"),
];

const SIEM_DELETE_SKIP_REASON: &str =
    "managed SIEM object absent from manifest; pass allow_delete=True to remove";

#[derive(Debug, Clone)]
struct SiemObject {
    resource_type: &'static str,
    key: String,
    uid_ref: String,
    title: String,
    keeper_uid: Option<String>,
    owned: bool,
    payload: Map<String, Value>,
}

impl SiemObject {
    fn from_row(
        block: &'static str,
        resource_type: &'static str,
        raw: &Map<String, Value>,
        owned: bool,
    ) -> Self {
        let keeper_uid = raw
            .get("keeper_uid")
            .filter(|v| !v.is_null())
            .map(py_str_sort_key);
        let payload = siem_normalise_payload(block, raw);
        let uid_ref = payload
            .get("uid_ref")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let title = non_empty_str(&payload, "name")
            .unwrap_or(&uid_ref)
            .to_string();
        let key = format!("{block}:{uid_ref}");
        Self {
            resource_type,
            key,
            uid_ref,
            title,
            keeper_uid,
            owned,
            payload,
        }
    }
}

fn plan_siem(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let sinks = block_rows_from_val(doc, "sinks");
    let routes = block_rows_from_val(doc, "routes");
    let alerts = block_rows_from_val(doc, "alerts");

    let mut all_uids: Vec<&str> = Vec::new();
    let mut sink_uids: HashSet<&str> = HashSet::new();
    for s in &sinks {
        if let Some(u) = non_empty_str(s, "uid_ref") {
            all_uids.push(u);
            sink_uids.insert(u);
        }
        if let Some(ev_arr) = s
            .get("filter")
            .and_then(Value::as_object)
            .and_then(|f| f.get("event_types"))
            .and_then(Value::as_array)
        {
            let dups = find_duplicates(ev_arr.iter().filter_map(Value::as_str));
            if !dups.is_empty() {
                return Err(KmError::schema(format!(
                    "duplicate sink filter event_types: {dups:?}"
                )));
            }
        }
    }
    for r in &routes {
        if let Some(u) = non_empty_str(r, "uid_ref") {
            all_uids.push(u);
        }
        if let Some(pats) = r.get("event_type_patterns").and_then(Value::as_array) {
            let dups = find_duplicates(pats.iter().filter_map(Value::as_str));
            if !dups.is_empty() {
                return Err(KmError::schema(format!(
                    "duplicate route event_type_patterns: {dups:?}"
                )));
            }
        }
        if let Some(srefs) = r.get("sink_uid_refs").and_then(Value::as_array) {
            let sref_strs: Vec<&str> = srefs.iter().filter_map(Value::as_str).collect();
            let dups = find_duplicates(sref_strs.iter().copied());
            if !dups.is_empty() {
                return Err(KmError::schema(format!(
                    "duplicate route sink_uid_refs: {dups:?}"
                )));
            }
            for sr in sref_strs {
                if !sink_uids.contains(sr) {
                    return Err(KmError::schema(format!(
                        "route references unknown sink uid_ref '{sr}'"
                    )));
                }
            }
        }
    }
    let mut alert_names: Vec<&str> = Vec::new();
    for a in &alerts {
        if let Some(u) = non_empty_str(a, "uid_ref") {
            all_uids.push(u);
        }
        if let Some(n) = non_empty_str(a, "name") {
            alert_names.push(n);
        }
    }
    let uid_dups = find_duplicates(all_uids.iter().copied());
    if !uid_dups.is_empty() {
        return Err(KmError::schema(format!(
            "duplicate SIEM uid_ref values: {uid_dups:?}"
        )));
    }
    let alert_name_dups = find_duplicates(alert_names);
    if !alert_name_dups.is_empty() {
        return Err(KmError::schema(format!(
            "duplicate SIEM alert names: {alert_name_dups:?}"
        )));
    }

    let order: Vec<String> = all_uids.into_iter().map(ToOwned::to_owned).collect();
    let has_explicit_name = doc
        .as_object()
        .and_then(|o| non_empty_str(o, "name"))
        .is_some();
    let manifest_name = doc
        .as_object()
        .and_then(|o| non_empty_str(o, "name"))
        .unwrap_or(SIEM_FAMILY)
        .to_string();

    let mut desired: Vec<(String, SiemObject)> = Vec::new();
    let mut desired_pos: HashMap<String, usize> = HashMap::new();
    for &(block, rt) in SIEM_BLOCKS {
        for row in block_rows_from_val(doc, block) {
            let obj = SiemObject::from_row(block, rt, &row, false);
            if let Some(&idx) = desired_pos.get(&obj.key) {
                desired[idx] = (obj.key.clone(), obj);
            } else {
                desired_pos.insert(obj.key.clone(), desired.len());
                desired.push((obj.key.clone(), obj));
            }
        }
    }

    let normalised_live_doc: Value = if let Some(lm) = live_state.as_object() {
        if !lm.is_empty() && !SIEM_BLOCKS.iter().any(|(b, _)| lm.contains_key(*b)) {
            json!({ "alerts": lm.values().cloned().collect::<Vec<_>>() })
        } else {
            live_state.clone()
        }
    } else {
        Value::Null
    };

    let mut live_order_keys = Vec::new();
    let mut live_grouped: HashMap<String, Vec<SiemObject>> = HashMap::new();
    for &(block, rt) in SIEM_BLOCKS {
        for row in block_rows_from_val(&normalised_live_doc, block) {
            let owned = row_owned_by_manifest(&row, &manifest_name)
                || (!has_explicit_name && row_owned_by_manifest(&row, file_stem));
            let obj = SiemObject::from_row(block, rt, &row, owned);
            if !live_grouped.contains_key(&obj.key) {
                live_order_keys.push(obj.key.clone());
            }
            live_grouped.entry(obj.key.clone()).or_default().push(obj);
        }
    }

    let mut live_map: HashMap<String, SiemObject> = HashMap::new();
    let mut live_single_keys: Vec<String> = Vec::new();
    let mut dup_live: Vec<(String, Vec<SiemObject>)> = Vec::new();
    for k in live_order_keys {
        if let Some(mut rows) = live_grouped.remove(&k) {
            if rows.len() > 1 {
                dup_live.push((k, rows));
            } else if let Some(single) = rows.pop() {
                live_map.insert(k.clone(), single);
                live_single_keys.push(k);
            }
        }
    }
    let dup_keys: HashSet<&str> = dup_live.iter().map(|(k, _)| k.as_str()).collect();
    let desired_keys: HashSet<&str> = desired.iter().map(|(k, _)| k.as_str()).collect();

    let mut changes = Vec::new();
    for (key, d_obj) in &desired {
        if dup_keys.contains(key.as_str()) {
            continue;
        }
        let Some(l_obj) = live_map.get(key) else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(d_obj.uid_ref.clone()),
                d_obj.resource_type,
                d_obj.title.clone(),
            );
            ch.after = d_obj.payload.clone();
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        };

        let (before, after) = field_delta_simple(&l_obj.payload, &d_obj.payload, "uid_ref");
        if !before.is_empty() || !after.is_empty() {
            let mut ch = Change::new(
                ChangeKind::Update,
                Some(d_obj.uid_ref.clone()),
                d_obj.resource_type,
                d_obj.title.clone(),
            );
            ch.keeper_uid = l_obj.keeper_uid.clone();
            ch.before = before;
            ch.after = after;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        } else {
            let mut ch = Change::new(
                ChangeKind::Noop,
                Some(d_obj.uid_ref.clone()),
                d_obj.resource_type,
                d_obj.title.clone(),
            );
            ch.keeper_uid = l_obj.keeper_uid.clone();
            ch.before = l_obj.payload.clone();
            ch.after = d_obj.payload.clone();
            ch.reason = Some("no drift".to_string());
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    }

    for k in &live_single_keys {
        if desired_keys.contains(k.as_str()) || dup_keys.contains(k.as_str()) {
            continue;
        }
        let l_obj = &live_map[k];
        let (kind, reason) = if !l_obj.owned {
            (
                ChangeKind::Skip,
                Some(
                    "unmanaged SIEM object (skipped; no matching manifest ownership marker)"
                        .to_string(),
                ),
            )
        } else if allow_delete {
            (ChangeKind::Delete, None)
        } else {
            (ChangeKind::Skip, Some(SIEM_DELETE_SKIP_REASON.to_string()))
        };
        let mut ch = Change::new(
            kind,
            Some(l_obj.uid_ref.clone()),
            l_obj.resource_type,
            l_obj.title.clone(),
        );
        ch.keeper_uid = l_obj.keeper_uid.clone();
        ch.before = l_obj.payload.clone();
        ch.reason = reason;
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    for (_, rows) in dup_live {
        let first = &rows[0];
        let mut ch = Change::new(
            ChangeKind::Conflict,
            Some(first.uid_ref.clone()),
            first.resource_type,
            first.title.clone(),
        );
        ch.before.insert("key".to_string(), Value::String(first.key.clone()));
        ch.before.insert("count".to_string(), json!(rows.len()));
        ch.reason = Some(format!("duplicate live SIEM object key: {}", first.key));
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    changes.sort_by(|a, b| {
        let ba = SIEM_BLOCKS
            .iter()
            .position(|(_, rt)| *rt == a.resource_type)
            .unwrap_or(SIEM_BLOCKS.len());
        let bb = SIEM_BLOCKS
            .iter()
            .position(|(_, rt)| *rt == b.resource_type)
            .unwrap_or(SIEM_BLOCKS.len());
        let ka = a.uid_ref.as_deref().unwrap_or(&a.title);
        let kb = b.uid_ref.as_deref().unwrap_or(&b.title);
        (kind_rank(a.kind), ba, ka).cmp(&(kind_rank(b.kind), bb, kb))
    });

    let mut plan = Plan::new(manifest_name, changes, order);
    plan.allow_delete = allow_delete;
    Ok(plan)
}

fn siem_normalise_payload(block: &str, raw: &Map<String, Value>) -> Map<String, Value> {
    let mut prepared = raw.clone();
    prepared.remove("lock");
    prepared.remove("keeper_uid");
    prepared.remove("marker");
    prepared.remove("_marker");
    prepared.remove("_ownership");

    if block == "sinks" {
        if let Some(Value::Object(fm)) = prepared.get_mut("filter") {
            fm.entry("event_types".to_string())
                .or_insert_with(|| Value::Array(vec![]));
        }
    }
    if block == "alerts" {
        for live_only in [
            "id",
            "alertUid",
            "alert_uid",
            "events",
            "occurrences",
            "alerts_sent",
            "last_sent",
        ] {
            prepared.remove(live_only);
        }
        if let Some(Value::Array(recs)) = prepared.get_mut("recipients") {
            for r in recs {
                if let Value::Object(rm) = r {
                    rm.entry("cert_errors".to_string())
                        .or_insert_with(|| Value::String("enforce".to_string()));
                    rm.entry("generate_token".to_string())
                        .or_insert_with(|| Value::Bool(false));
                }
            }
        }
    }

    let mut out = Map::new();
    for (k, v) in &prepared {
        if !v.is_null() {
            out.insert(k.clone(), normalise_value(v));
        }
    }

    if block == "sinks" {
        out.entry("batch_size".to_string()).or_insert_with(|| json!(500));
        out.entry("flush_interval_sec".to_string())
            .or_insert_with(|| json!(30));
    }
    if block == "alerts" {
        out.entry("active".to_string())
            .or_insert_with(|| Value::Bool(true));
        out.entry("frequency".to_string())
            .or_insert_with(|| Value::String("1:event".to_string()));
        out.entry("audit_events".to_string())
            .or_insert_with(|| Value::Array(vec![]));
        out.entry("recipients".to_string())
            .or_insert_with(|| Value::Array(vec![]));
    }
    out
}

// ============================================================================
// 10. `keeper-integrations-events.v1`
// ============================================================================

const EVENTS_BLOCKS: &[(&str, &str)] = &[
    ("automation_rules", "events_automation_rule"),
    ("audit_alerts", "events_audit_alert"),
    ("api_keys", "events_api_key"),
    ("event_routes", "events_event_route"),
];

const EVENTS_DELETE_SKIP_REASON: &str =
    "managed events object absent from manifest; pass allow_delete=True to remove";

#[derive(Debug, Clone)]
struct EventsObject {
    block: &'static str,
    resource_type: &'static str,
    key: String,
    uid_ref: String,
    title: String,
    keeper_uid: Option<String>,
    owned: bool,
    payload: Map<String, Value>,
}

impl EventsObject {
    fn from_row(
        block: &'static str,
        resource_type: &'static str,
        raw: &Map<String, Value>,
        owned: bool,
    ) -> Self {
        let keeper_uid = raw
            .get("keeper_uid")
            .or_else(|| raw.get("id"))
            .or_else(|| raw.get("alert_id"))
            .or_else(|| raw.get("token_id"))
            .filter(|v| !v.is_null())
            .map(py_str_sort_key);
        let payload = events_normalise_payload(block, raw);
        let uid_ref = payload
            .get("uid_ref")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let title = non_empty_str(&payload, "name")
            .unwrap_or(&uid_ref)
            .to_string();
        let key = format!("{block}:{uid_ref}");
        Self {
            block,
            resource_type,
            key,
            uid_ref,
            title,
            keeper_uid,
            owned,
            payload,
        }
    }
}

fn plan_integrations_events(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
) -> Result<Plan, KmError> {
    let manifest_name = doc_or_stem_name(doc, file_stem, INTEGRATIONS_EVENTS_FAMILY);

    let mut all_uids: Vec<String> = Vec::new();
    for &(block, _) in EVENTS_BLOCKS {
        for row in block_rows_from_val(doc, block) {
            if let Some(u) = non_empty_str(&row, "uid_ref") {
                all_uids.push(u.to_string());
            }
            if block == "event_routes" {
                if let Some(ets) = row.get("event_types").and_then(Value::as_array) {
                    let dups = find_duplicates(ets.iter().filter_map(Value::as_str));
                    if !dups.is_empty() {
                        return Err(KmError::schema(format!(
                            "duplicate event_route event_types: {dups:?}"
                        )));
                    }
                }
            }
        }
    }
    let uid_dups = find_duplicates(all_uids.iter().map(String::as_str));
    if !uid_dups.is_empty() {
        return Err(KmError::schema(format!(
            "duplicate integrations events uid_ref values: {uid_dups:?}"
        )));
    }

    let mut desired: Vec<(String, EventsObject)> = Vec::new();
    let mut desired_pos: HashMap<String, usize> = HashMap::new();
    for &(block, rt) in EVENTS_BLOCKS {
        for row in block_rows_from_val(doc, block) {
            let obj = EventsObject::from_row(block, rt, &row, false);
            if let Some(&idx) = desired_pos.get(&obj.key) {
                desired[idx] = (obj.key.clone(), obj);
            } else {
                desired_pos.insert(obj.key.clone(), desired.len());
                desired.push((obj.key.clone(), obj));
            }
        }
    }

    let mut live_order_keys = Vec::new();
    let mut live_grouped: HashMap<String, Vec<EventsObject>> = HashMap::new();
    for &(block, rt) in EVENTS_BLOCKS {
        for row in block_rows_from_val(live_state, block) {
            let owned = row_owned_by_manifest(&row, &manifest_name);
            let obj = EventsObject::from_row(block, rt, &row, owned);
            if !live_grouped.contains_key(&obj.key) {
                live_order_keys.push(obj.key.clone());
            }
            live_grouped.entry(obj.key.clone()).or_default().push(obj);
        }
    }

    let mut live_list: Vec<(String, EventsObject)> = Vec::new();
    let mut live_by_key: HashMap<String, usize> = HashMap::new();
    let mut dup_live: Vec<(String, Vec<EventsObject>)> = Vec::new();
    for k in live_order_keys {
        if let Some(mut rows) = live_grouped.remove(&k) {
            if rows.len() > 1 {
                dup_live.push((k, rows));
            } else if let Some(single) = rows.pop() {
                live_by_key.insert(k.clone(), live_list.len());
                live_list.push((k, single));
            }
        }
    }
    let dup_keys: HashSet<&str> = dup_live.iter().map(|(k, _)| k.as_str()).collect();
    let desired_keys: HashSet<&str> = desired.iter().map(|(k, _)| k.as_str()).collect();
    let mut used_live_keys: HashSet<String> = HashSet::new();
    let mut changes: Vec<Change> = Vec::new();

    for (key, d_obj) in &desired {
        if dup_keys.contains(key.as_str()) {
            continue;
        }
        let matched_live = live_by_key
            .get(key)
            .map(|&idx| &live_list[idx].1)
            .or_else(|| find_events_live_match(d_obj, &live_list, &used_live_keys));

        let Some(l_obj) = matched_live else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(d_obj.uid_ref.clone()),
                d_obj.resource_type,
                d_obj.title.clone(),
            );
            ch.after = d_obj.payload.clone();
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        };

        used_live_keys.insert(l_obj.key.clone());
        let live_payload = events_payload_for_delta(l_obj, d_obj);
        let (before, after) = field_delta_simple(&live_payload, &d_obj.payload, "uid_ref");
        if !before.is_empty() || !after.is_empty() {
            let mut ch = Change::new(
                ChangeKind::Update,
                Some(d_obj.uid_ref.clone()),
                d_obj.resource_type,
                d_obj.title.clone(),
            );
            ch.keeper_uid = l_obj.keeper_uid.clone();
            ch.before = before;
            ch.after = after;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        } else {
            let mut ch = Change::new(
                ChangeKind::Noop,
                Some(d_obj.uid_ref.clone()),
                d_obj.resource_type,
                d_obj.title.clone(),
            );
            ch.keeper_uid = l_obj.keeper_uid.clone();
            ch.before = live_payload;
            ch.after = d_obj.payload.clone();
            ch.reason = Some("no drift".to_string());
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
        }
    }

    for (key, l_obj) in &live_list {
        if desired_keys.contains(key.as_str())
            || dup_keys.contains(key.as_str())
            || used_live_keys.contains(key)
        {
            continue;
        }
        let (kind, reason) = if !l_obj.owned {
            (
                ChangeKind::Skip,
                Some(
                    "unmanaged events object (skipped; no matching manifest ownership marker)"
                        .to_string(),
                ),
            )
        } else if allow_delete {
            (ChangeKind::Delete, None)
        } else {
            (ChangeKind::Skip, Some(EVENTS_DELETE_SKIP_REASON.to_string()))
        };
        let mut ch = Change::new(
            kind,
            Some(l_obj.uid_ref.clone()),
            l_obj.resource_type,
            l_obj.title.clone(),
        );
        ch.keeper_uid = l_obj.keeper_uid.clone();
        ch.before = l_obj.payload.clone();
        ch.reason = reason;
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    for (_, rows) in dup_live {
        let first = &rows[0];
        let mut ch = Change::new(
            ChangeKind::Conflict,
            Some(first.uid_ref.clone()),
            first.resource_type,
            first.title.clone(),
        );
        ch.before.insert("key".to_string(), Value::String(first.key.clone()));
        ch.before.insert("count".to_string(), json!(rows.len()));
        ch.reason = Some(format!("duplicate live events object key: {}", first.key));
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    changes.sort_by(|a, b| {
        let ba = EVENTS_BLOCKS
            .iter()
            .position(|(_, rt)| *rt == a.resource_type)
            .unwrap_or(EVENTS_BLOCKS.len());
        let bb = EVENTS_BLOCKS
            .iter()
            .position(|(_, rt)| *rt == b.resource_type)
            .unwrap_or(EVENTS_BLOCKS.len());
        let ka = a.uid_ref.as_deref().unwrap_or(&a.title);
        let kb = b.uid_ref.as_deref().unwrap_or(&b.title);
        (kind_rank(a.kind), ba, ka).cmp(&(kind_rank(b.kind), bb, kb))
    });

    let mut plan = Plan::new(manifest_name, changes, all_uids);
    plan.allow_delete = allow_delete;
    Ok(plan)
}

fn events_normalise_payload(block: &str, raw: &Map<String, Value>) -> Map<String, Value> {
    let mut prepared = raw.clone();
    prepared.remove("lock");
    prepared.remove("keeper_uid");
    prepared.remove("marker");
    prepared.remove("_marker");
    prepared.remove("_ownership");

    if block == "api_keys" {
        if let Some(Value::Array(r_arr)) = prepared.get_mut("roles") {
            for r in r_arr {
                if let Value::Object(rm) = r {
                    rm.entry("action".to_string())
                        .or_insert_with(|| Value::String("read".to_string()));
                }
            }
        }
    }

    let mut out = Map::new();
    for (k, v) in &prepared {
        if !v.is_null() {
            out.insert(k.clone(), normalise_value(v));
        }
    }

    if !out.contains_key("event_types") {
        if let Some(ev) = out.get("events").cloned() {
            out.insert(
                "event_types".to_string(),
                normalise_value(&event_types_from_readback(&ev)),
            );
        }
    }
    if !out.contains_key("roles") {
        if let Some(integ) = out.get("integration") {
            let tuples = parse_roles_tuples(Some(integ));
            let roles_val: Vec<Value> = tuples
                .into_iter()
                .map(|(n, a)| json!({ "action": a, "name": n }))
                .collect();
            out.insert("roles".to_string(), normalise_value(&Value::Array(roles_val)));
        }
    }

    match block {
        "automation_rules" => {
            out.entry("filter_tags".to_string())
                .or_insert_with(|| Value::Array(vec![]));
        }
        "audit_alerts" => {
            out.entry("severity".to_string())
                .or_insert_with(|| Value::String("medium".to_string()));
        }
        "api_keys" => {
            out.entry("scopes".to_string())
                .or_insert_with(|| Value::Array(vec![]));
            out.entry("ip_allowlist".to_string())
                .or_insert_with(|| Value::Array(vec![]));
            out.entry("roles".to_string())
                .or_insert_with(|| json!([{ "action": "read", "name": "SIEM" }]));
            out.entry("expires".to_string())
                .or_insert_with(|| Value::String("never".to_string()));
        }
        "event_routes" => {
            out.entry("event_types".to_string())
                .or_insert_with(|| Value::Array(vec![]));
            out.entry("cert_errors".to_string())
                .or_insert_with(|| Value::String("enforce".to_string()));
            out.entry("frequency".to_string())
                .or_insert_with(|| Value::String("1:event".to_string()));
            out.entry("active".to_string())
                .or_insert_with(|| Value::Bool(true));
        }
        _ => {}
    }
    out
}

fn event_types_from_readback(v: &Value) -> Value {
    match v {
        Value::Null => Value::Array(vec![]),
        Value::String(s) => Value::Array(
            s.replace('\n', ",")
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(|p| Value::String(p.to_string()))
                .collect(),
        ),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(py_str_sort_key)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(Value::String)
                .collect(),
        ),
        other => Value::Array(vec![Value::String(py_str_sort_key(other))]),
    }
}

fn events_has_readback_only_fields(payload: &Map<String, Value>) -> bool {
    [
        "id",
        "alert_id",
        "token_id",
        "status",
        "issued_date",
        "expiration_date",
        "occurrences",
        "alerts_sent",
        "last_sent",
        "events",
        "integration",
    ]
    .iter()
    .any(|k| payload.contains_key(*k))
}

fn find_events_live_match<'a>(
    desired_obj: &EventsObject,
    live: &'a [(String, EventsObject)],
    used_live_keys: &HashSet<String>,
) -> Option<&'a EventsObject> {
    let desired_name = non_empty_str(&desired_obj.payload, "name")
        .unwrap_or("")
        .to_lowercase();
    if desired_name.is_empty() {
        return None;
    }
    for (_, l_obj) in live {
        if used_live_keys.contains(&l_obj.key) {
            continue;
        }
        let block_ok = l_obj.block == desired_obj.block
            || (desired_obj.block == "event_routes" && l_obj.block == "audit_alerts");
        if !block_ok {
            continue;
        }
        let lname = non_empty_str(&l_obj.payload, "name")
            .unwrap_or("")
            .to_lowercase();
        let luid = l_obj.uid_ref.to_lowercase();
        if desired_name == lname || desired_name == luid {
            return Some(l_obj);
        }
    }
    None
}

fn events_payload_for_delta(live_obj: &EventsObject, desired_obj: &EventsObject) -> Map<String, Value> {
    if live_obj.block == desired_obj.block && !events_has_readback_only_fields(&live_obj.payload) {
        return live_obj.payload.clone();
    }
    let mut trimmed = Map::new();
    for (k, v) in &live_obj.payload {
        if desired_obj.payload.contains_key(k) || k == "uid_ref" || k == "name" {
            trimmed.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in &desired_obj.payload {
        trimmed.entry(k.clone()).or_insert_with(|| v.clone());
    }
    trimmed.insert(
        "uid_ref".to_string(),
        Value::String(desired_obj.uid_ref.clone()),
    );
    events_normalise_payload(desired_obj.block, &trimmed)
}

// ============================================================================
// 11. `nhi-agent.v1`
// ============================================================================

const NHI_DELETE_SKIP_REASON: &str =
    "managed NHI resource absent from manifest; pass allow_delete=True to remove";

fn plan_nhi_agent(
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Plan, KmError> {
    let manifest_name = stem_or_doc_name(doc, file_stem, "nhi-agent");
    let rows = block_rows_from_val(doc, "resources");

    let uid_refs_raw: Vec<&str> = rows
        .iter()
        .filter_map(|r| non_empty_str(r, "uid_ref"))
        .collect();
    let dups = find_duplicates(uid_refs_raw.iter().copied());
    if !dups.is_empty() {
        return Err(KmError::schema(format!(
            "duplicate uid_ref values: {dups:?}"
        )));
    }
    for row in &rows {
        if row
            .get("require_expiration")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && non_empty_str(row, "expiration").is_none()
        {
            return Err(KmError::Schema {
                reason: "require_expiration is True but expiration is missing or empty".to_string(),
                next_action: Some("set a non-empty expiration on the NHI resource".to_string()),
            });
        }
    }

    let order: Vec<String> = uid_refs_raw.into_iter().map(ToOwned::to_owned).collect();
    let (live_rows, live_index) = extract_nhi_live_collection(live_state)?;
    let mut matched_live_indices: HashSet<usize> = HashSet::new();
    let mut changes: Vec<Change> = Vec::new();

    for row in &rows {
        let uid_ref = non_empty_str(row, "uid_ref").unwrap_or("").to_string();
        let name = non_empty_str(row, "name").unwrap_or(&uid_ref).to_string();
        let payload = build_nhi_desired_payload(row);

        let matched_idx = live_index
            .get(&uid_ref)
            .copied()
            .or_else(|| live_index.get(&name).copied());

        let Some(idx) = matched_idx else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "nhi_agent", name);
            ch.after = payload;
            ch.manifest_name = Some(manifest_name.clone());
            changes.push(ch);
            continue;
        };

        matched_live_indices.insert(idx);
        let live_row = &live_rows[idx];
        let keeper_uid = ["keeper_uid", "record_uid", "app_uid", "uid"]
            .iter()
            .find_map(|k| non_empty_str(live_row, k))
            .map(ToOwned::to_owned);

        let matches = payload
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "uid_ref" | "mode"))
            .all(|(k, dv)| live_row.get(k) == Some(dv));

        let mut ch = Change::new(
            if matches {
                ChangeKind::Noop
            } else {
                ChangeKind::Update
            },
            Some(uid_ref),
            "nhi_agent",
            name,
        );
        ch.keeper_uid = keeper_uid;
        ch.before = live_row.clone();
        ch.after = payload;
        if matches {
            ch.reason = Some("no drift".to_string());
        }
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    for (idx, lr) in live_rows.iter().enumerate() {
        if matched_live_indices.contains(&idx) {
            continue;
        }
        let uid_ref = non_empty_str(lr, "uid_ref")
            .or_else(|| non_empty_str(lr, "name"))
            .unwrap_or("")
            .to_string();
        if uid_ref.is_empty() {
            continue;
        }
        let title = non_empty_str(lr, "name").unwrap_or(&uid_ref).to_string();
        let keeper_uid = ["keeper_uid", "record_uid", "app_uid", "uid"]
            .iter()
            .find_map(|k| non_empty_str(lr, k))
            .map(ToOwned::to_owned);
        let owned = row_owned_by_manifest(lr, &manifest_name);
        let (kind, reason) = if !owned {
            (
                ChangeKind::Skip,
                Some(
                    "unmanaged NHI resource (skipped; no matching manifest ownership marker)"
                        .to_string(),
                ),
            )
        } else if allow_delete {
            (ChangeKind::Delete, None)
        } else {
            (ChangeKind::Skip, Some(NHI_DELETE_SKIP_REASON.to_string()))
        };
        let mut ch = Change::new(kind, Some(uid_ref), "nhi_agent", title);
        ch.keeper_uid = keeper_uid;
        ch.before = lr.clone();
        ch.reason = reason;
        ch.manifest_name = Some(manifest_name.clone());
        changes.push(ch);
    }

    if is_live_provider
        && changes
            .iter()
            .any(|c| matches!(c.kind, ChangeKind::Update | ChangeKind::Delete))
    {
        return Err(KmError::Capability {
            reason: "nhi UPDATE/DELETE lifecycle lacks verified native identity/readback"
                .to_string(),
            uid_ref: None,
            resource_type: Some(NHI_AGENT_FAMILY.to_string()),
            next_action: Some(
                "use keeper-ksm.v1 for managed client lifecycle or mock mode for offline rehearsal"
                    .to_string(),
            ),
        });
    }

    let mut plan = Plan::new(manifest_name, changes, order);
    plan.allow_delete = allow_delete;
    Ok(plan)
}

fn build_nhi_desired_payload(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for req_str in ["uid_ref", "name", "type"] {
        if let Some(s) = non_empty_str(row, req_str) {
            out.insert(req_str.to_string(), Value::String(s.to_string()));
        }
    }
    let purpose = row
        .get("purpose")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    out.insert("purpose".to_string(), Value::String(purpose.to_string()));
    out.insert(
        "scope".to_string(),
        row.get("scope")
            .filter(|v| v.is_array())
            .cloned()
            .unwrap_or_else(|| Value::Array(vec![])),
    );
    out.insert(
        "allowed_tools".to_string(),
        row.get("allowed_tools")
            .filter(|v| v.is_array())
            .cloned()
            .unwrap_or_else(|| Value::Array(vec![])),
    );
    for opt_early in ["expiration", "credential_ref"] {
        if let Some(v) = row.get(opt_early).filter(|v| !v.is_null()) {
            out.insert(opt_early.to_string(), v.clone());
        }
    }
    out.insert(
        "tags".to_string(),
        row.get("tags")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new())),
    );
    if let Some(v) = row.get("max_rotation_age_days").filter(|v| !v.is_null()) {
        out.insert("max_rotation_age_days".to_string(), v.clone());
    }
    out.insert(
        "require_expiration".to_string(),
        Value::Bool(
            row.get("require_expiration")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ),
    );
    if let Some(v) = row.get("max_scope_count").filter(|v| !v.is_null()) {
        out.insert("max_scope_count".to_string(), v.clone());
    }
    out.insert(
        "privilege_review_required".to_string(),
        Value::Bool(
            row.get("privilege_review_required")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ),
    );
    out.insert(
        "caep_enabled".to_string(),
        Value::Bool(row.get("caep_enabled").and_then(Value::as_bool).unwrap_or(false)),
    );
    for mrd_field in [
        "nhi_type",
        "source_provider",
        "owner_email",
        "secret_age_days",
        "last_used_at",
        "rotation_status",
        "risk_level",
        "inventory_source",
        "gateway_uid_ref",
    ] {
        if let Some(v) = row.get(mrd_field).filter(|v| !v.is_null()) {
            out.insert(mrd_field.to_string(), v.clone());
        }
    }
    out
}

#[allow(clippy::type_complexity)]
fn extract_nhi_live_collection(
    live_state: &Value,
) -> Result<(Vec<Map<String, Value>>, HashMap<String, usize>), KmError> {
    if is_semantically_empty(Some(live_state)) {
        return Ok((Vec::new(), HashMap::new()));
    }
    let mut rows: Vec<Map<String, Value>> = Vec::new();
    match live_state {
        Value::Array(arr) => {
            rows.extend(arr.iter().filter_map(Value::as_object).cloned());
        }
        Value::Object(map) => {
            if !map.contains_key("resources") && !map.contains_key("agents") {
                return Err(KmError::Capability {
                    reason: "nhi-agent.v1 live readback requires Commander NHI lifecycle/readback commands - pass live=None"
                        .to_string(),
                    uid_ref: None,
                    resource_type: Some(NHI_AGENT_FAMILY.to_string()),
                    next_action: None,
                });
            }
            for k in ["resources", "agents"] {
                rows.extend(block_rows_from_val(live_state, k));
            }
        }
        _ => {
            return Err(KmError::Capability {
                reason: "nhi-agent.v1 live readback requires Commander NHI lifecycle/readback commands - pass live=None"
                    .to_string(),
                uid_ref: None,
                resource_type: Some(NHI_AGENT_FAMILY.to_string()),
                next_action: None,
            });
        }
    }

    let mut index: HashMap<String, usize> = HashMap::new();
    for (idx, row) in rows.iter().enumerate() {
        for id_key in ["uid_ref", "name", "uid", "record_uid"] {
            if let Some(val) = non_empty_str(row, id_key) {
                index.insert(val.to_string(), idx);
            }
        }
    }
    Ok((rows, index))
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_family_returns_none() {
        let res =
            compute_slice2_family_plan("keeper-vault.v1", &json!({}), &Value::Null, "vault", false, false)
                .unwrap();
        assert!(res.is_none());
    }

    #[test]
    fn enterprise_toposort_and_convergence() {
        let doc = json!({
            "schema": "keeper-enterprise.v1",
            "nodes": [
                { "uid_ref": "node.root", "name": "Root" },
                { "uid_ref": "node.sec", "name": "Security", "parent_uid_ref": "keeper-enterprise:nodes:node.root" }
            ],
            "users": [
                { "uid_ref": "user.alice", "email": "alice@example.com", "node_uid_ref": "keeper-enterprise:nodes:node.sec" }
            ]
        });
        let p1 = compute_slice2_family_plan(
            ENTERPRISE_FAMILY,
            &doc,
            &Value::Null,
            "acme-enterprise-setup",
            false,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(p1.manifest_name, "acme-enterprise-setup");
        assert_eq!(p1.order, vec!["node.root", "node.sec", "user.alice"]);
        assert_eq!(p1.creates().len(), 3);

        let live = json!({
            "nodes": [
                { "uid_ref": "node.root", "name": "Root", "keeper_uid": "100" },
                { "uid_ref": "node.sec", "name": "Security", "parent_uid_ref": "keeper-enterprise:nodes:node.root", "keeper_uid": "101" },
                { "uid_ref": "node.orphan", "name": "Orphan", "keeper_uid": "102" }
            ],
            "users": [
                { "uid_ref": "user.999", "email": "ALICE@example.com", "node_uid_ref": "keeper-enterprise:nodes:node.sec", "status": "active", "role_uid_refs": [], "team_uid_refs": [], "aliases": [], "keeper_uid": "201" }
            ]
        });
        let p_unmarked =
            compute_slice2_family_plan(ENTERPRISE_FAMILY, &doc, &live, "ent", true, false)
                .unwrap()
                .unwrap();
        assert_eq!(p_unmarked.noops().len(), 3);
        assert!(p_unmarked.deletes().is_empty());
        assert_eq!(p_unmarked.skips().len(), 1);

        let live_marked = json!({
            "nodes": [
                { "uid_ref": "node.root", "name": "Root", "keeper_uid": "100" },
                { "uid_ref": "node.sec", "name": "Security", "parent_uid_ref": "keeper-enterprise:nodes:node.root", "keeper_uid": "101" },
                {
                    "uid_ref": "node.orphan",
                    "name": "Orphan",
                    "keeper_uid": "102",
                    "marker": crate::encode_marker("node.orphan", "acme-enterprise-setup", "enterprise_node", None)
                }
            ],
            "users": [
                { "uid_ref": "user.999", "email": "ALICE@example.com", "node_uid_ref": "keeper-enterprise:nodes:node.sec", "status": "active", "role_uid_refs": [], "team_uid_refs": [], "aliases": [], "keeper_uid": "201" }
            ]
        });
        let p_skip =
            compute_slice2_family_plan(ENTERPRISE_FAMILY, &doc, &live_marked, "ent", false, false)
                .unwrap()
                .unwrap();
        assert_eq!(p_skip.noops().len(), 3);
        assert_eq!(p_skip.skips().len(), 1);

        let p_del =
            compute_slice2_family_plan(ENTERPRISE_FAMILY, &doc, &live_marked, "ent", true, false)
                .unwrap()
                .unwrap();
        assert_eq!(p_del.deletes().len(), 0); assert_eq!(p_del.skips().len(), 1);
    }

    #[test]
    fn msp_unmarked_live_row_never_deleted() {
        let doc = json!({
            "schema": "msp-environment.v1",
            "name": "partner-msp",
            "managed_companies": [
                { "name": "Acme FinTech", "plan": "Enterprise", "seats": 5 }
            ]
        });
        let live = json!([
            { "name": "acme fintech", "plan": 10, "seats": 5, "mc_enterprise_id": 42, "manager": "partner-msp" },
            { "name": "Legacy Unmarked MC", "plan": "Business", "seats": 10, "mc_enterprise_id": 99 },
            { "name": "Old Managed MC", "plan": "Business", "seats": 10, "mc_enterprise_id": 100, "manager": "partner-msp" }
        ]);
        let plan =
            compute_slice2_family_plan(MSP_ENVIRONMENT_FAMILY, &doc, &live, "msp", true, false)
                .unwrap()
                .unwrap();
        assert_eq!(plan.noops().len(), 1);
        assert_eq!(plan.deletes().len(), 1);
        assert_eq!(plan.deletes()[0].title, "Old Managed MC");
        assert_eq!(plan.skips().len(), 1);
        assert_eq!(plan.skips()[0].title, "Legacy Unmarked MC");
    }

    #[test]
    fn admin_bootstrap_scrubs_password_fields() {
        let mut ch = Change::new(
            ChangeKind::Noop,
            Some("boot-1".to_string()),
            "msp_target_admin_bootstrap",
            "admin@example.com",
        );
        ch.before.insert("temp_password".to_string(), json!("s3cr3t"));
        ch.before.insert("email".to_string(), json!("admin@example.com"));
        ch.after.insert("master_password".to_string(), json!("p@ss"));
        let cleaned = scrub_password_fields(&ch);
        assert!(!cleaned.before.contains_key("temp_password"));
        assert_eq!(cleaned.before.get("email"), Some(&json!("admin@example.com")));
        assert!(!cleaned.after.contains_key("master_password"));
    }

    #[test]
    fn envelope_orders_msp_before_vault() {
        let doc = json!({
            "schema": "keeper-manifest-apply-envelope.v1",
            "name": "acme-msp-vault-envelope",
            "contexts": [
                {
                    "name": "vault",
                    "manifest": {
                        "schema": "keeper-vault.v1",
                        "records": [
                            { "uid_ref": "example-note", "type": "generalNote", "title": "Example vault note" }
                        ]
                    }
                },
                {
                    "name": "msp",
                    "manifest": {
                        "schema": "msp-environment.v1",
                        "name": "acme-msp",
                        "managed_companies": [
                            { "name": "Acme FinTech", "plan": "Enterprise", "seats": 5 }
                        ]
                    }
                }
            ]
        });
        let ctxs = ordered_envelope_contexts(&doc).unwrap();
        assert_eq!(ctxs.len(), 2);
        assert_eq!(ctxs[0].get("name"), Some(&json!("msp")));
        assert_eq!(ctxs[1].get("name"), Some(&json!("vault")));

        let plan = compute_slice2_family_plan(
            APPLY_ENVELOPE_FAMILY,
            &doc,
            &Value::Null,
            "msp-vault-envelope",
            false,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan.manifest_name, "acme-msp-vault-envelope");
        assert_eq!(plan.order, vec!["Acme FinTech", "example-note"]);
        assert_eq!(plan.creates().len(), 2);

        let rendered = render_apply_envelope_plan_json(
            &doc,
            &Value::Null,
            "msp-vault-envelope",
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(rendered.get("context_order"), Some(&json!(["msp", "vault"])));
        assert_eq!(
            rendered["plans"]["vault"]["manifest_name"],
            json!("msp-vault-envelope-vault")
        );
    }

    #[test]
    fn nhi_live_provider_refuses_update_and_delete() {
        let doc = json!({
            "schema": "nhi-agent.v1",
            "resources": [
                {
                    "uid_ref": "nhi.bot",
                    "name": "CI Bot",
                    "type": "ai_agent",
                    "purpose": "updated purpose"
                }
            ]
        });
        let live = json!({
            "resources": [
                {
                    "uid_ref": "nhi.bot",
                    "name": "CI Bot",
                    "type": "ai_agent",
                    "purpose": "old purpose",
                    "scope": [],
                    "allowed_tools": [],
                    "tags": {},
                    "require_expiration": false,
                    "privilege_review_required": false,
                    "caep_enabled": false,
                    "keeper_uid": "rec-1"
                }
            ]
        });

        let mock_plan =
            compute_slice2_family_plan(NHI_AGENT_FAMILY, &doc, &live, "acme-agents", false, false)
                .unwrap()
                .unwrap();
        assert_eq!(mock_plan.updates().len(), 1);

        let err =
            compute_slice2_family_plan(NHI_AGENT_FAMILY, &doc, &live, "acme-agents", false, true)
                .unwrap_err();
        assert!(matches!(err, KmError::Capability { .. }));
    }

    #[test]
    fn msp_flat_rate_addons_zero_live_seats_produce_zero_drift() {
        let doc = json!({
            "schema": MSP_ENVIRONMENT_FAMILY,
            "name": "msp-mc-test",
            "managed_companies": [
                {
                    "name": "epm-dogfood-20261123",
                    "plan": "enterprisePlus",
                    "seats": 25,
                    "addons": [
                        { "name": "compliance_report", "seats": 25 },
                        { "name": "secrets_manager", "seats": 25 },
                        { "name": "privileged_access_manager", "seats": 25 },
                        { "name": "keeper_endpoint_privilege_manager", "seats": 25 }
                    ]
                }
            ]
        });
        let live = json!({
            "managed_companies": [
                {
                    "mc_enterprise_id": 999001,
                    "name": "epm-dogfood-20261123",
                    "plan": "enterprisePlus",
                    "seats": 25,
                    "addons": [
                        { "name": "compliance_report", "seats": 0 },
                        { "name": "secrets_manager", "seats": 0 },
                        { "name": "privileged_access_manager", "seats": 25 },
                        { "name": "keeper_endpoint_privilege_manager", "seats": 25 }
                    ]
                }
            ]
        });
        let plan = compute_slice2_family_plan(
            MSP_ENVIRONMENT_FAMILY,
            &doc,
            &live,
            "msp-mc-test",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan.updates().len(), 0);
        assert_eq!(plan.noops().len(), 1);

        // Seat-bearing addon mismatch (PAM 0 vs 25) MUST still report drift!
        let live_pam_drift = json!({
            "managed_companies": [
                {
                    "mc_enterprise_id": 999001,
                    "name": "epm-dogfood-20261123",
                    "plan": "enterprisePlus",
                    "seats": 25,
                    "addons": [
                        { "name": "compliance_report", "seats": 0 },
                        { "name": "secrets_manager", "seats": 0 },
                        { "name": "privileged_access_manager", "seats": 0 },
                        { "name": "keeper_endpoint_privilege_manager", "seats": 25 }
                    ]
                }
            ]
        });
        let drift_plan = compute_slice2_family_plan(
            MSP_ENVIRONMENT_FAMILY,
            &doc,
            &live_pam_drift,
            "msp-mc-test",
            false,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(drift_plan.updates().len(), 1);
    }
}
