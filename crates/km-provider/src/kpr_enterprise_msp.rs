//! Live `keeper-sdk` (`KprProvider`) discovery and apply handlers for Domain Slice 2:
//! - `keeper-enterprise.v1` (nodes, users, roles, teams, role enforcements, user aliases)
//! - `keeper-enterprise-api-key.v1`
//! - `keeper-policy.v1`
//! - `device-approval.v1`
//! - `keeper-scim.v1`
//! - `msp-environment.v1`
//! - `msp-target-admin-bootstrap.v1`
//! - `keeper-siem.v1`
//! - `keeper-integrations-events.v1`
//! - `nhi-agent.v1`

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use keeper_api::proto::public_api::{
    ActionType, GenerateTokenRequest, IntegrationRequest, PublicApiTokenResponse,
};
use keeper_api::tls::TlsConfig;
use keeper_api::transport::{Transport, TransportConfig};
use keeper_core::entities::{AppClientType, Uid as KeeperUid};
use keeper_sdk::enterprise::{
    AccessLevel, AlertFrequency, ApiKeyExpiration, AuditAlert, AuditAlertInput,
    AuditAlertRecipientInput, FrequencyUnit, IntegrationType, McAddOnInput, ProvisionActiveInput,
};
use keeper_sdk::{
    AddClientParams, AddShareParams, ApplicationDetail, ErrorKind, Keeper, NhiCategory, Record,
};
use prost::Message;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use km_core::domains_enterprise_msp::{
    DEVICE_APPROVAL_FAMILY, ENTERPRISE_API_KEY_FAMILY, ENTERPRISE_FAMILY,
    INTEGRATIONS_EVENTS_FAMILY, MSP_ENVIRONMENT_FAMILY, MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    NHI_AGENT_FAMILY, POLICY_FAMILY, SCIM_FAMILY, SIEM_FAMILY,
};
use km_core::{
    ApplyOutcome, ChangeKind, MANAGER_NAME, MARKER_FIELD_LABEL, Plan, decode_marker,
    encode_marker, is_reserved_marker_label, redact_str, serialize_marker, stable_uid,
    utc_timestamp,
};
use crate::kpr_common::{make_outcome, ordered_plan_changes, record_in_scope, sidecar_get_marker};
use km_schema::{KmError, commander_vault_record_type};

const SLICE2_FAMILIES: &[&str] = &[
    ENTERPRISE_FAMILY,
    ENTERPRISE_API_KEY_FAMILY,
    POLICY_FAMILY,
    DEVICE_APPROVAL_FAMILY,
    SCIM_FAMILY,
    MSP_ENVIRONMENT_FAMILY,
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    SIEM_FAMILY,
    INTEGRATIONS_EVENTS_FAMILY,
    NHI_AGENT_FAMILY,
];

/// Discover live Keeper state for any of the 10 Slice 2 enterprise/MSP families.
/// Returns `Ok(None)` when `family` does not belong to Slice 2.
pub async fn discover_slice2_live(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    manifest_name: &str,
) -> Result<Option<Value>, KmError> {
    if !SLICE2_FAMILIES.contains(&family) {
        return Ok(None);
    }
    let state = match family {
        ENTERPRISE_FAMILY => discover_enterprise(keeper, doc, manifest_name).await?,
        ENTERPRISE_API_KEY_FAMILY => discover_enterprise_api_keys(keeper, doc).await?,
        POLICY_FAMILY => discover_policy(keeper, folder_uid, doc, manifest_name).await?,
        DEVICE_APPROVAL_FAMILY => discover_device_approval(keeper, doc).await?,
        SCIM_FAMILY => discover_scim(keeper, folder_uid, doc, manifest_name).await?,
        MSP_ENVIRONMENT_FAMILY => {
            discover_msp_environment(keeper, folder_uid, doc, manifest_name).await?
        }
        MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY => {
            discover_msp_bootstrap(keeper, folder_uid, doc, manifest_name).await?
        }
        SIEM_FAMILY => discover_siem(keeper, folder_uid, doc, manifest_name).await?,
        INTEGRATIONS_EVENTS_FAMILY => {
            discover_integrations_events(keeper, folder_uid, doc, manifest_name).await?
        }
        NHI_AGENT_FAMILY => discover_nhi_agent(keeper, folder_uid, doc, manifest_name).await?,
        _ => return Ok(None),
    };
    Ok(Some(state))
}

/// Apply a computed [`Plan`] against live Keeper APIs for any of the 10 Slice 2 families.
/// Returns `Ok(None)` when `family` does not belong to Slice 2.
pub async fn apply_slice2_live(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Option<Vec<ApplyOutcome>>, KmError> {
    if !SLICE2_FAMILIES.contains(&family) {
        return Ok(None);
    }
    let write_scope = crate::write_gate::derive_provider_scope(keeper, folder_uid, None, false);
    crate::write_gate::validate_apply_scope_before_mutation(
        &write_scope,
        folder_uid,
        doc.get("target_mc"),
        &write_scope.tenant_id,
        &write_scope.mc_context_id,
    )?;
    let outcomes = match family {
        ENTERPRISE_FAMILY => apply_enterprise(keeper, doc, plan, dry_run).await?,
        ENTERPRISE_API_KEY_FAMILY => apply_enterprise_api_keys(keeper, plan, dry_run).await?,
        POLICY_FAMILY => apply_policy(keeper, folder_uid, plan, dry_run).await?,
        DEVICE_APPROVAL_FAMILY => apply_device_approval(keeper, doc, plan, dry_run).await?,
        SCIM_FAMILY => apply_scim(keeper, doc, plan, dry_run).await?,
        MSP_ENVIRONMENT_FAMILY => {
            apply_msp_environment(keeper, folder_uid, doc, plan, dry_run).await?
        }
        MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY => {
            apply_msp_bootstrap(keeper, folder_uid, doc, plan, dry_run).await?
        }
        SIEM_FAMILY => apply_siem(keeper, folder_uid, plan, dry_run).await?,
        INTEGRATIONS_EVENTS_FAMILY => {
            apply_integrations_events(keeper, folder_uid, plan, dry_run).await?
        }
        NHI_AGENT_FAMILY => apply_nhi_agent(keeper, folder_uid, doc, plan, dry_run).await?,
        _ => return Ok(None),
    };
    Ok(Some(outcomes))
}

// ============================================================================
// Shared Helpers & Marked Vault Storage
// ============================================================================

fn sdk_to_km_error(err: keeper_sdk::Error) -> KmError {
    let msg = redact_str(&err.to_string());
    let next_action = match err.kind() {
        ErrorKind::Config
        | ErrorKind::ConfigNotFound
        | ErrorKind::InvalidCredentials
        | ErrorKind::SessionExpired
        | ErrorKind::PermissionDenied
        | ErrorKind::NotEnterprise => Some(
            "verify Keeper enterprise admin credentials and node/role permissions".into(),
        ),
        _ => None,
    };
    KmError::Capability {
        reason: msg,
        uid_ref: None,
        resource_type: None,
        next_action,
    }
}

fn non_empty_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn strip_enterprise_ref(raw: &str) -> &str {
    for prefix in [
        "keeper-enterprise:nodes:",
        "keeper-enterprise:roles:",
        "keeper-enterprise:teams:",
        "keeper-enterprise:users:",
        "enterprise:nodes:",
        "enterprise:roles:",
        "enterprise:teams:",
        "enterprise:users:",
    ] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            return rest;
        }
    }
    raw
}

async fn read_marked_vault_rows(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    manifest_name: &str,
    expected_rtype: &str,
) -> Result<Vec<Map<String, Value>>, KmError> {
    if folder_uid.is_none() {
        return Ok(Vec::new());
    }
    if let Err(err) = keeper.vault().sync().await {
        // Tolerate sync error to allow offline discovery from local cache.
        eprintln!("warning: failed to sync vault before reading marked rows: {}", redact_str(&err.to_string()));
    }
    let records = keeper
        .vault()
        .records()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    let mut rows = Vec::new();
    for rec in &records {
        if !rec.owner || !record_in_scope(rec, folder_uid) {
            continue;
        }
        let marker = rec.custom_fields.iter().find_map(|cf| {
            if is_reserved_marker_label(&cf.label) || is_reserved_marker_label(&cf.field_type) {
                cf.first_value_str().and_then(decode_marker)
            } else {
                None
            }
        });
        let Some(m) = marker else { continue };
        let mgr = m.get("manager").and_then(Value::as_str).unwrap_or("");
        if !km_core::is_supported_marker_manager_name(mgr) {
            continue;
        }
        let mf = m.get("manifest").and_then(Value::as_str).unwrap_or("");
        if !manifest_name.trim().is_empty() && mf != manifest_name {
            continue;
        }
        if m.get("resource_type").and_then(Value::as_str) != Some(expected_rtype) {
            continue;
        }
        let Some(uid_ref) = m.get("uid_ref").and_then(Value::as_str) else {
            continue;
        };
        let mut payload = rec
            .notes
            .as_deref()
            .and_then(|n| serde_json::from_str::<Value>(n).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        payload.insert("marker".to_string(), Value::Object(m.clone()));
        payload.insert("keeper_uid".to_string(), Value::String(rec.uid.clone()));
        payload.insert("uid_ref".to_string(), Value::String(uid_ref.to_string()));
        rows.push(payload);
    }
    Ok(rows)
}

#[allow(clippy::too_many_arguments)]
async fn write_marked_vault_row(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    existing_kuid: Option<&str>,
    title: &str,
    uid_ref: &str,
    manifest_name: &str,
    resource_type: &str,
    payload: &Map<String, Value>,
) -> Result<String, KmError> {
    let mut clean = payload.clone();
    clean.remove("keeper_uid");
    clean.remove("marker");
    clean.remove("_marker");
    clean.remove("_ownership");
    let notes = serde_json::to_string(&clean).unwrap_or_else(|_| "{}".to_string());
    let now = utc_timestamp();
    let marker = encode_marker(uid_ref, manifest_name, resource_type, Some(&now));
    let marker_val = Value::String(serialize_marker(&marker));

    if let Some(kuid) = existing_kuid.filter(|s| !s.trim().is_empty()) {
        keeper
            .vault()
            .records()
            .update(kuid)
            .title(title)
            .notes(&notes)
            .set_custom_field_value("text", MARKER_FIELD_LABEL, marker_val)
            .save()
            .await
            .map_err(sdk_to_km_error)?;
        return Ok(kuid.to_string());
    }
    let target_folder = folder_uid.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        KmError::capability(
            format!("creating Vault-backed '{resource_type}' requires --folder-uid or KEEPER_DECLARATIVE_FOLDER"),
            Some("pass --folder-uid <FOLDER_UID>".into()),
        )
    })?;
    if let Err(err) = keeper.vault().sync().await {
        // Tolerate sync error to allow offline discovery from local cache.
        eprintln!("warning: failed to sync vault before reading marked rows: {}", redact_str(&err.to_string()));
    }
    let sdk_rt = commander_vault_record_type("generalNote");
    let rec = keeper
        .vault()
        .records()
        .create()
        .title(title)
        .record_type(&sdk_rt)
        .folder(target_folder)
        .notes(&notes)
        .set_custom_field_value("text", MARKER_FIELD_LABEL, marker_val)
        .save()
        .await
        .map_err(sdk_to_km_error)?;
    Ok(rec.uid)
}

async fn delete_marked_vault_row(keeper: &Keeper, kuid: &str) -> Result<(), KmError> {
    let trimmed = kuid.trim();
    if trimmed.is_empty() {
        return Err(KmError::Ownership {
            reason: "refusing vault record delete with empty keeper_uid".to_string(),
            uid_ref: None,
            next_action: None,
        });
    }
    let rec = keeper
        .vault()
        .records()
        .get(trimmed)
        .await
        .map_err(sdk_to_km_error)?;
    if !rec.owner {
        return Err(KmError::Ownership {
            reason: format!(
                "refusing vault record delete on '{trimmed}': current session is not the native record owner"
            ),
            uid_ref: None,
            next_action: None,
        });
    }
    let scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
    let ev = crate::write_gate::ProviderWriteEvidence::from_sdk_record(
        &scope,
        &rec,
        "marked_vault_row",
    );
    let intent = serde_json::json!({ "keeper_uid": trimmed });
    crate::write_gate::execute_record_delete(
        &scope,
        &ev,
        trimmed,
        Some(crate::write_gate::sdk_rev_to_i64(rec.revision)),
        &intent,
        || async {
            keeper
                .vault()
                .records()
                .delete(trimmed)
                .await
                .map_err(sdk_to_km_error)
        },
    )
    .await?;
    Ok(())
}

// ============================================================================
// 1. `keeper-enterprise.v1`
// ============================================================================

const ENTERPRISE_SIDECAR_PREFIX: &str = "__km_enterprise_sidecar__:";

#[derive(Debug, Clone, Default)]
struct EnterpriseSidecarIndex {
    record_uid: Option<String>,
    entries: BTreeMap<String, Map<String, Value>>,
}

impl EnterpriseSidecarIndex {
    async fn load(keeper: &Keeper, title: &str) -> Result<Self, KmError> {
        let (records, _, _) = keeper.vault().sync().await.map_err(sdk_to_km_error)?;
        for rec in &records {
            if rec.title != title {
                continue;
            }
            let entries = rec
                .notes
                .as_deref()
                .and_then(|n| serde_json::from_str::<Value>(n).ok())
                .and_then(|v| v.get("entries").and_then(Value::as_object).cloned())
                .map(|m| {
                    m.into_iter()
                        .filter_map(|(k, v)| v.as_object().cloned().map(|o| (k, o)))
                        .collect()
                })
                .unwrap_or_default();
            return Ok(Self {
                record_uid: Some(rec.uid.clone()),
                entries,
            });
        }
        Ok(Self::default())
    }

    fn put(&mut self, key: String, uid_ref: &str, manifest_name: &str, resource_type: &str) {
        let marker = encode_marker(uid_ref, manifest_name, resource_type, None);
        self.entries.insert(key, marker);
    }

    fn remove(&mut self, key: &str) {
        self.entries.remove(key);
    }

    fn get_marker(&self, key: &str) -> Option<(String, Map<String, Value>)> {
        sidecar_get_marker(&self.entries, key)
    }

    async fn persist(
        &self,
        keeper: &Keeper,
        title: &str,
        manifest_name: &str,
    ) -> Result<(), KmError> {
        let notes = serde_json::to_string(&json!({ "entries": self.entries }))
            .unwrap_or_else(|_| "{\"entries\":{}}".to_string());
        let marker = encode_marker(title, manifest_name, "km_sidecar_index", None);
        let marker_str = Value::String(serialize_marker(&marker));
        if let Some(ref ruid) = self.record_uid {
            if self.entries.is_empty() {
                keeper
                    .vault()
                    .records()
                    .delete(ruid)
                    .await
                    .map_err(sdk_to_km_error)?;
            } else {
                keeper
                    .vault()
                    .records()
                    .update(ruid)
                    .title(title)
                    .notes(&notes)
                    .set_custom_field_value("text", MARKER_FIELD_LABEL, marker_str)
                    .save()
                    .await
                    .map_err(sdk_to_km_error)?;
            }
        } else if !self.entries.is_empty() {
            let rtype = commander_vault_record_type("general");
            keeper
                .vault()
                .records()
                .create()
                .title(title)
                .record_type(&rtype)
                .notes(&notes)
                .set_custom_field_value("text", MARKER_FIELD_LABEL, marker_str)
                .save()
                .await
                .map_err(sdk_to_km_error)?;
        }
        Ok(())
    }
}

fn enterprise_sidecar_title(root_node_id: i64, doc: &Value, manifest_name: &str) -> String {
    let eff = doc
        .as_object()
        .and_then(|o| non_empty_str(o, "name"))
        .unwrap_or(manifest_name);
    format!("{ENTERPRISE_SIDECAR_PREFIX}{root_node_id}:{eff}")
}

async fn discover_enterprise(keeper: &Keeper, doc: &Value, manifest_name: &str) -> Result<Value, KmError> {
    keeper
        .enterprise()
        .sync_data()
        .await
        .map_err(sdk_to_km_error)?;
    let nodes = keeper.enterprise().nodes().list().await.map_err(sdk_to_km_error)?;
    let users = keeper.enterprise().users_api().list().await.map_err(sdk_to_km_error)?;
    let roles = keeper.enterprise().roles_api().list().await.map_err(sdk_to_km_error)?;
    let teams = keeper.enterprise().teams_api().list().await.map_err(sdk_to_km_error)?;

    let root_node_id = nodes
        .iter()
        .find(|n| n.is_root || n.parent_id == 0)
        .map(|n| n.node_id)
        .unwrap_or(0);
    let sidecar_title = enterprise_sidecar_title(root_node_id, doc, manifest_name);
    let sidecar = EnterpriseSidecarIndex::load(keeper, &sidecar_title).await?;

    // Build doc uid_ref lookup tables and per-block declared-property maps for clean reconciliation
    let doc_name_map = |block: &str, field: &str| -> HashMap<String, String> {
        let mut m = HashMap::new();
        if let Some(arr) = doc.get(block).and_then(Value::as_array) {
            for item in arr {
                if let Some(o) = item.as_object() {
                    if let (Some(u), Some(v)) =
                        (non_empty_str(o, "uid_ref"), non_empty_str(o, field))
                    {
                        m.insert(v.to_lowercase(), u.to_string());
                    }
                }
            }
        }
        m
    };
    let doc_row_by_key = |block: &str, field: &str| -> HashMap<String, Map<String, Value>> {
        let mut m = HashMap::new();
        if let Some(arr) = doc.get(block).and_then(Value::as_array) {
            for item in arr {
                if let Some(o) = item.as_object() {
                    if let Some(v) = non_empty_str(o, field) {
                        m.insert(v.to_lowercase(), o.clone());
                    }
                    if let Some(u) = non_empty_str(o, "uid_ref") {
                        m.insert(u.to_lowercase(), o.clone());
                    }
                }
            }
        }
        m
    };
    let doc_node_refs = doc_name_map("nodes", "name");
    let doc_user_refs = doc_name_map("users", "email");
    let doc_role_refs = doc_name_map("roles", "name");
    let doc_team_refs = doc_name_map("teams", "name");

    let doc_node_rows = doc_row_by_key("nodes", "name");
    let doc_user_rows = doc_row_by_key("users", "email");
    let doc_role_rows = doc_row_by_key("roles", "name");
    let doc_team_rows = doc_row_by_key("teams", "name");

    // Match explicit `external: true` root node declaration if present
    let external_root_ref: Option<String> = doc
        .get("nodes")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter().filter_map(Value::as_object).find_map(|o| {
                let is_ext = o.get("external").and_then(Value::as_bool).unwrap_or(false);
                let u = non_empty_str(o, "uid_ref")?;
                let nm = non_empty_str(o, "name").unwrap_or("");
                if is_ext
                    && (nm.eq_ignore_ascii_case("root")
                        || u.eq_ignore_ascii_case("node.root")
                        || u.eq_ignore_ascii_case("root"))
                {
                    Some(u.to_string())
                } else {
                    None
                }
            })
        });

    let mut node_ref_by_id: HashMap<i64, String> = HashMap::new();
    for n in &nodes {
        let uref = if (n.is_root || n.parent_id == 0) && external_root_ref.is_some() {
            external_root_ref.clone().unwrap()
        } else if let Some(u) = doc_node_refs.get(&n.display_name.to_lowercase()) {
            u.clone()
        } else if let Some((u, _)) = sidecar.get_marker(&format!("node:{}", n.node_id)) {
            u
        } else {
            format!("node.{}", n.node_id)
        };
        node_ref_by_id.insert(n.node_id, uref);
    }

    let mut user_ref_by_email: HashMap<String, String> = HashMap::new();
    for u in &users {
        let uref = doc_user_refs
            .get(&u.username.to_lowercase())
            .cloned()
            .or_else(|| {
                sidecar
                    .get_marker(&format!("user:{}", u.enterprise_user_id))
                    .map(|(r, _)| r)
            })
            .unwrap_or_else(|| format!("user.{}", u.enterprise_user_id));
        km_core::insert_unique(
            &mut user_ref_by_email,
            u.username.to_lowercase(),
            uref,
            "enterprise user_ref_by_email",
        )?;
    }

    let mut team_ref_by_name: HashMap<String, String> = HashMap::new();
    for t in &teams {
        let tref = doc_team_refs
            .get(&t.name.to_lowercase())
            .cloned()
            .or_else(|| {
                sidecar
                    .get_marker(&format!("team:{}", t.team_uid))
                    .map(|(r, _)| r)
            })
            .unwrap_or_else(|| format!("team.{}", t.team_uid));
        insert_unique_name_and_id(
            &mut team_ref_by_name,
            &t.name.to_lowercase(),
            &t.team_uid.to_lowercase(),
            tref,
            "enterprise team_ref_by_name",
        )?;
    }

    let mut role_ref_by_name: HashMap<String, String> = HashMap::new();
    for r in &roles {
        let rref = doc_role_refs
            .get(&r.display_name.to_lowercase())
            .cloned()
            .or_else(|| {
                sidecar
                    .get_marker(&format!("role:{}", r.role_id))
                    .map(|(r, _)| r)
            })
            .unwrap_or_else(|| format!("role.{}", r.role_id));
        insert_unique_name_and_id(
            &mut role_ref_by_name,
            &r.display_name.to_lowercase(),
            &r.role_id.to_string(),
            rref,
            "enterprise role_ref_by_name",
        )?;
    }

    let session_user_lc = keeper
        .session_data()
        .ok()
        .map(|sd| sd.username.trim().to_lowercase())
        .unwrap_or_default();

    let mut nodes_out = Vec::with_capacity(nodes.len());
    for n in &nodes {
        let uref = node_ref_by_id
            .get(&n.node_id)
            .cloned()
            .unwrap_or_else(|| n.node_id.to_string());
        let doc_nrow = doc_node_rows
            .get(&n.display_name.to_lowercase())
            .or_else(|| doc_node_rows.get(&uref.to_lowercase()));
        let mut row = Map::new();
        row.insert("keeper_uid".to_string(), Value::String(n.node_id.to_string()));
        row.insert("uid_ref".to_string(), Value::String(uref.clone()));
        row.insert("name".to_string(), Value::String(n.display_name.clone()));
        row.insert(
            "restrict_visibility".to_string(),
            Value::Bool(n.restrict_visibility),
        );
        if n.is_root || n.parent_id == 0 {
            row.insert("is_root".to_string(), Value::Bool(true));
        } else if let Some(pref) = node_ref_by_id.get(&n.parent_id) {
            // RS-02: Omit implicit root parent_uid_ref when the manifest's desired node omits it.
            let desired_omits_parent = doc_nrow.is_some_and(|dn| {
                dn.get("parent_uid_ref").is_none_or(Value::is_null)
            });
            let is_implicit_root_parent = n.parent_id == root_node_id && desired_omits_parent;
            if !is_implicit_root_parent {
                row.insert(
                    "parent_uid_ref".to_string(),
                    Value::String(format!("keeper-enterprise:nodes:{pref}")),
                );
            }
        }
        let sidecar_hit = sidecar.get_marker(&format!("node:{}", n.node_id));
        if let Some((_, marker)) = sidecar_hit {
            row.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            row.insert("marker".to_string(), Value::Object(marker));
        } else {
            row.insert("unmanaged_live".to_string(), Value::Bool(true));
        }
        nodes_out.push(Value::Object(row));
    }

    let mut users_out = Vec::with_capacity(users.len());
    for u in &users {
        let uref = user_ref_by_email
            .get(&u.username.to_lowercase())
            .cloned()
            .unwrap_or_else(|| u.username.clone());
        let doc_urow = doc_user_rows
            .get(&u.username.to_lowercase())
            .or_else(|| doc_user_rows.get(&uref.to_lowercase()));
        let mut row = Map::new();
        row.insert(
            "keeper_uid".to_string(),
            Value::String(u.enterprise_user_id.to_string()),
        );
        row.insert("uid_ref".to_string(), Value::String(uref.clone()));
        row.insert("email".to_string(), Value::String(u.username.clone()));
        row.insert(
            "status".to_string(),
            Value::String(format!("{:?}", u.status).to_lowercase()),
        );
        if !session_user_lc.is_empty() && u.username.trim().eq_ignore_ascii_case(&session_user_lc) {
            row.insert("is_current_user".to_string(), Value::Bool(true));
        }
        if let Some(nref) = node_ref_by_id.get(&u.node_id) {
            row.insert(
                "node_uid_ref".to_string(),
                Value::String(format!("keeper-enterprise:nodes:{nref}")),
            );
        }
        if let Some(ref fnm) = u.full_name {
            if !fnm.is_empty() {
                row.insert("full_name".to_string(), Value::String(fnm.clone()));
            }
        }
        if let Some(ref jt) = u.job_title {
            if !jt.is_empty() {
                row.insert("job_title".to_string(), Value::String(jt.clone()));
            }
        }
        if let Some(du) = doc_urow {
            let wants_roles = du
                .get("role_uid_refs")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            let wants_teams = du
                .get("team_uid_refs")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            if wants_roles || wants_teams {
                if let Ok(udetail) = keeper.enterprise().users_api().get(&u.username).await {
                    if wants_roles {
                        let mut rrefs: Vec<String> = udetail
                            .roles
                            .iter()
                            .map(|rn| {
                                let rr = role_ref_by_name
                                    .get(&rn.to_lowercase())
                                    .cloned()
                                    .unwrap_or_else(|| rn.clone());
                                format!("keeper-enterprise:roles:{rr}")
                            })
                            .collect();
                        rrefs.sort();
                        rrefs.dedup();
                        row.insert(
                            "role_uid_refs".to_string(),
                            Value::Array(rrefs.into_iter().map(Value::String).collect()),
                        );
                    }
                    if wants_teams {
                        let mut trefs: Vec<String> = udetail
                            .teams
                            .iter()
                            .map(|tn| {
                                let tr = team_ref_by_name
                                    .get(&tn.to_lowercase())
                                    .cloned()
                                    .unwrap_or_else(|| tn.clone());
                                format!("keeper-enterprise:teams:{tr}")
                            })
                            .collect();
                        trefs.sort();
                        trefs.dedup();
                        row.insert(
                            "team_uid_refs".to_string(),
                            Value::Array(trefs.into_iter().map(Value::String).collect()),
                        );
                    }
                }
            }
        }
        if let Some((_, marker)) = sidecar.get_marker(&format!("user:{}", u.enterprise_user_id)) {
            row.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            row.insert("marker".to_string(), Value::Object(marker));
        } else {
            row.insert("unmanaged_live".to_string(), Value::Bool(true));
        }
        users_out.push(Value::Object(row));
    }

    let mut roles_out = Vec::with_capacity(roles.len());
    let mut enforcements_out = Vec::new();
    let mut roles_by_team_lc: HashMap<String, Vec<String>> = HashMap::new();
    let declared_enf_keys: HashMap<(String, String), String> = doc
        .get("enforcements")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_object)
                .filter_map(|o| {
                    let u = non_empty_str(o, "uid_ref")?.to_string();
                    let r = strip_enterprise_ref(non_empty_str(o, "role_uid_ref")?).to_lowercase();
                    let k = non_empty_str(o, "key")
                        .or_else(|| non_empty_str(o, "enforcement"))?
                        .to_lowercase();
                    Some(((r, k), u))
                })
                .collect()
        })
        .unwrap_or_default();

    for r in &roles {
        let uref = role_ref_by_name
            .get(&r.display_name.to_lowercase())
            .cloned()
            .unwrap_or_else(|| r.role_id.to_string());
        let doc_rrow = doc_role_rows
            .get(&r.display_name.to_lowercase())
            .or_else(|| doc_role_rows.get(&uref.to_lowercase()));
        let mut row = Map::new();
        row.insert("keeper_uid".to_string(), Value::String(r.role_id.to_string()));
        row.insert("uid_ref".to_string(), Value::String(uref.clone()));
        row.insert("name".to_string(), Value::String(r.display_name.clone()));
        row.insert("visible_below".to_string(), Value::Bool(r.visible_below));
        row.insert(
            "new_user_inherit".to_string(),
            Value::Bool(r.new_user_inherit),
        );
        if let Some(nref) = node_ref_by_id.get(&r.node_id) {
            row.insert(
                "node_uid_ref".to_string(),
                Value::String(format!("keeper-enterprise:nodes:{nref}")),
            );
        }
        if let Ok(detail) = keeper
            .enterprise()
            .roles_api()
            .get(&r.role_id.to_string())
            .await
        {
            let mut mn_refs: Vec<String> = detail
                .managed_nodes
                .iter()
                .map(|mn| {
                    let nref = node_ref_by_id
                        .get(&mn.node_id)
                        .cloned()
                        .unwrap_or_else(|| mn.node_id.to_string());
                    format!("keeper-enterprise:nodes:{nref}")
                })
                .collect();
            mn_refs.sort();
            mn_refs.dedup();
            row.insert(
                "managed_node_uid_refs".to_string(),
                Value::Array(mn_refs.into_iter().map(Value::String).collect()),
            );

            let mut privs: Vec<String> = detail
                .privileges
                .iter()
                .map(|p| match p.privilege.trim().to_ascii_lowercase().as_str() {
                    "manage users" | "manage_users" => "manage_user".to_string(),
                    other => other.replace(' ', "_"),
                })
                .filter(|s| !s.is_empty())
                .collect();
            privs.sort();
            privs.dedup();
            row.insert(
                "privileges".to_string(),
                Value::Array(privs.into_iter().map(Value::String).collect()),
            );

            for tn in &detail.teams {
                roles_by_team_lc
                    .entry(tn.to_lowercase())
                    .or_default()
                    .push(format!("keeper-enterprise:roles:{uref}"));
            }

            if doc_rrow.is_some_and(|dr| dr.contains_key("user_uid_refs")) {
                let mut urefs: Vec<String> = detail
                    .users
                    .iter()
                    .map(|em| {
                        let ur = user_ref_by_email
                            .get(&em.to_lowercase())
                            .cloned()
                            .unwrap_or_else(|| em.clone());
                        format!("keeper-enterprise:users:{ur}")
                    })
                    .collect();
                urefs.sort();
                urefs.dedup();
                row.insert(
                    "user_uid_refs".to_string(),
                    Value::Array(urefs.into_iter().map(Value::String).collect()),
                );
            }

            if doc_rrow.is_some_and(|dr| dr.contains_key("team_uid_refs")) {
                let mut trefs: Vec<String> = detail
                    .teams
                    .iter()
                    .map(|tn| {
                        let tr = team_ref_by_name
                            .get(&tn.to_lowercase())
                            .cloned()
                            .unwrap_or_else(|| tn.clone());
                        format!("keeper-enterprise:teams:{tr}")
                    })
                    .collect();
                trefs.sort();
                trefs.dedup();
                row.insert(
                    "team_uid_refs".to_string(),
                    Value::Array(trefs.into_iter().map(Value::String).collect()),
                );
            }

            let mut unmatched_enfs = Map::new();
            for enf in &detail.enforcements {
                let ekey_lc = enf.enforcement_type.to_lowercase();
                let val = if enf.value.is_empty() {
                    json!(true)
                } else {
                    json!(enf.value)
                };
                if let Some(e_uid_ref) = declared_enf_keys
                    .get(&(uref.to_lowercase(), ekey_lc.clone()))
                    .or_else(|| {
                        declared_enf_keys.get(&(r.display_name.to_lowercase(), ekey_lc.clone()))
                    })
                {
                    enforcements_out.push(json!({
                        "keeper_uid": format!("{}:{}", r.role_id, enf.enforcement_type),
                        "uid_ref": e_uid_ref,
                        "role_uid_ref": format!("keeper-enterprise:roles:{uref}"),
                        "key": enf.enforcement_type,
                        "value": val,
                        "manager": MANAGER_NAME,
                    }));
                } else {
                    unmatched_enfs.insert(enf.enforcement_type.clone(), val);
                }
            }
            // MSP-05 parity with Python: surface unmanaged live role enforcements
            // as an `enforcement.<role_uid_ref>` entry so Python/Rust skip parity matches.
            if !unmatched_enfs.is_empty() {
                enforcements_out.push(json!({
                    "uid_ref": format!("enforcement.{uref}"),
                    "role_uid_ref": format!("keeper-enterprise:roles:{uref}"),
                    "enforcements": Value::Object(unmatched_enfs),
                    "unmanaged_live": true,
                }));
            }
        }
        let is_system_role = matches!(
            r.display_name.trim().to_ascii_lowercase().as_str(),
            "keeper administrator" | "all users"
        );
        if is_system_role {
            row.insert("is_system_role".to_string(), Value::Bool(true));
        }
        if let Some((_, marker)) = sidecar.get_marker(&format!("role:{}", r.role_id)) {
            row.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            row.insert("marker".to_string(), Value::Object(marker));
        } else {
            row.insert("unmanaged_live".to_string(), Value::Bool(true));
        }
        roles_out.push(Value::Object(row));
    }

    let mut teams_out = Vec::with_capacity(teams.len());
    for t in &teams {
        let uref = team_ref_by_name
            .get(&t.name.to_lowercase())
            .cloned()
            .unwrap_or_else(|| t.team_uid.clone());
        let doc_trow = doc_team_rows
            .get(&t.name.to_lowercase())
            .or_else(|| doc_team_rows.get(&uref.to_lowercase()));
        let mut row = Map::new();
        row.insert("keeper_uid".to_string(), Value::String(t.team_uid.clone()));
        row.insert("uid_ref".to_string(), Value::String(uref.clone()));
        row.insert("name".to_string(), Value::String(t.name.clone()));
        row.insert("restrict_edit".to_string(), Value::Bool(t.restrict_edit));
        row.insert(
            "restrict_share".to_string(),
            Value::Bool(t.restrict_sharing),
        );
        row.insert("restrict_view".to_string(), Value::Bool(t.restrict_view));
        if let Some(nref) = node_ref_by_id.get(&t.node_id) {
            row.insert(
                "node_uid_ref".to_string(),
                Value::String(format!("keeper-enterprise:nodes:{nref}")),
            );
        }
        if let Some(dt) = doc_trow {
            let wants_users = dt.contains_key("user_uid_refs") || dt.contains_key("member_uid_refs");
            if wants_users {
                if let Ok(tdetail) = keeper.enterprise().teams_api().get(&t.team_uid).await {
                    let mut urefs: Vec<String> = tdetail
                        .users
                        .iter()
                        .map(|m| {
                            let ur = user_ref_by_email
                                .get(&m.username.to_lowercase())
                                .cloned()
                                .unwrap_or_else(|| m.username.clone());
                            format!("keeper-enterprise:users:{ur}")
                        })
                        .collect();
                    urefs.sort();
                    urefs.dedup();
                    let val = Value::Array(urefs.into_iter().map(Value::String).collect());
                    if dt.contains_key("member_uid_refs") && !dt.contains_key("user_uid_refs") {
                        row.insert("member_uid_refs".to_string(), val);
                    } else {
                        row.insert("user_uid_refs".to_string(), val);
                    }
                }
            }
            if dt.contains_key("role_uid_refs") {
                let mut rrefs = roles_by_team_lc
                    .get(&t.name.to_lowercase())
                    .cloned()
                    .unwrap_or_default();
                rrefs.sort();
                rrefs.dedup();
                row.insert(
                    "role_uid_refs".to_string(),
                    Value::Array(rrefs.into_iter().map(Value::String).collect()),
                );
            }
        }
        if let Some((_, marker)) = sidecar.get_marker(&format!("team:{}", t.team_uid)) {
            row.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            row.insert("marker".to_string(), Value::Object(marker));
        } else {
            row.insert("unmanaged_live".to_string(), Value::Bool(true));
        }
        teams_out.push(Value::Object(row));
    }

    Ok(json!({
        "nodes": nodes_out,
        "users": users_out,
        "roles": roles_out,
        "teams": teams_out,
        "enforcements": enforcements_out,
        "aliases": [],
    }))
}

async fn apply_enterprise(
    keeper: &Keeper,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let eff_manifest_name = doc
        .as_object()
        .and_then(|o| non_empty_str(o, "name"))
        .unwrap_or(&plan.manifest_name)
        .to_string();
    let (sidecar_title, mut sidecar) = if dry_run {
        (String::new(), EnterpriseSidecarIndex::default())
    } else {
        let root_node_id = keeper
            .enterprise()
            .nodes()
            .list()
            .await
            .ok()
            .and_then(|ns| {
                ns.into_iter()
                    .find(|n| n.is_root || n.parent_id == 0)
                    .map(|n| n.node_id)
            })
            .unwrap_or(0);
        let st = enterprise_sidecar_title(root_node_id, doc, &eff_manifest_name);
        let sc = EnterpriseSidecarIndex::load(keeper, &st).await?;
        (st, sc)
    };
    let mut sidecar_dirty = false;

    let mut node_id_by_ref: HashMap<String, String> = HashMap::new();
    let mut role_id_by_ref: HashMap<String, String> = HashMap::new();
    let mut team_uid_by_ref: HashMap<String, String> = HashMap::new();
    let mut user_email_by_ref: HashMap<String, String> = HashMap::new();

    if let Some(arr) = doc.get("users").and_then(Value::as_array) {
        for item in arr {
            if let Some(o) = item.as_object() {
                if let (Some(u), Some(em)) =
                    (non_empty_str(o, "uid_ref"), non_empty_str(o, "email"))
                {
                    user_email_by_ref
                        .insert(strip_enterprise_ref(u).to_string(), em.to_string());
                }
            }
        }
    }

    for c in &plan.changes {
        if let (Some(u), Some(k)) = (&c.uid_ref, &c.keeper_uid) {
            let leaf = strip_enterprise_ref(u).to_string();
            match c.resource_type.as_str() {
                "enterprise_node" => {
                    node_id_by_ref.insert(leaf, k.clone());
                }
                "enterprise_role" => {
                    role_id_by_ref.insert(leaf, k.clone());
                }
                "enterprise_team" => {
                    team_uid_by_ref.insert(leaf, k.clone());
                }
                "enterprise_user" => {
                    if let Some(em) = non_empty_str(&c.after, "email")
                        .or_else(|| non_empty_str(&c.before, "email"))
                    {
                        user_email_by_ref.insert(leaf, em.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    let mut outcomes = Vec::new();
    let mut ordered_changes = ordered_plan_changes(plan);
    // Compute parent depth among nodes being deleted so child nodes are deleted before parents.
    let del_node_parent: HashMap<String, String> = ordered_changes
        .iter()
        .filter(|c| c.kind == ChangeKind::Delete && c.resource_type == "enterprise_node")
        .filter_map(|c| {
            let key = c.uid_ref.as_deref().map(strip_enterprise_ref)?.to_string();
            let p = non_empty_str(&c.before, "parent_uid_ref")
                .map(strip_enterprise_ref)?
                .to_string();
            Some((key, p))
        })
        .collect();
    let del_node_depth = |uid_ref: Option<&str>| -> usize {
        let Some(mut cur) = uid_ref.map(strip_enterprise_ref) else {
            return 0;
        };
        let mut depth = 0usize;
        while depth < 32 {
            if let Some(parent) = del_node_parent.get(cur) {
                depth += 1;
                cur = parent.as_str();
            } else {
                break;
            }
        }
        depth
    };
    // Ensure deletes execute after creates/updates and in reverse dependency order
    // (enforcements/aliases -> users -> teams -> roles -> child nodes -> parent nodes).
    ordered_changes.sort_by_key(|c| {
        if c.kind != ChangeKind::Delete {
            (0usize, 0usize, 0usize)
        } else {
            let phase = match c.resource_type.as_str() {
                "enterprise_enforcement" | "enterprise_alias" => 10,
                "enterprise_user" => 20,
                "enterprise_team" => 30,
                "enterprise_role" => 40,
                "enterprise_node" => 50,
                _ => 45,
            };
            let inv_depth = if c.resource_type == "enterprise_node" {
                usize::MAX - del_node_depth(c.uid_ref.as_deref())
            } else {
                0
            };
            (1usize, phase, inv_depth)
        }
    });
    for change in ordered_changes {
        match change.kind {
            ChangeKind::Skip => continue,
            ChangeKind::Noop => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    dry_run,
                ));
            }
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    dry_run,
                ));
            }
            ChangeKind::Create | ChangeKind::Update => {
                let is_create = change.kind == ChangeKind::Create;
                let action = if is_create { "create" } else { "update" };
                let uid_ref = change.uid_ref.clone().unwrap_or_default();
                let leaf = strip_enterprise_ref(&uid_ref).to_string();
                let mut merged = change.before.clone();
                for (k, v) in &change.after {
                    merged.insert(k.clone(), v.clone());
                }

                let resolve_node_arg = |raw_opt: Option<&str>,
                                        map: &HashMap<String, String>|
                 -> Option<String> {
                    let raw = strip_enterprise_ref(raw_opt?);
                    Some(map.get(raw).cloned().unwrap_or_else(|| raw.to_string()))
                };

                match change.resource_type.as_str() {
                    "enterprise_node" => {
                        let name = non_empty_str(&merged, "name")
                            .unwrap_or(&change.title)
                            .to_string();
                        let parent_arg = resolve_node_arg(
                            non_empty_str(&merged, "parent_uid_ref"),
                            &node_id_by_ref,
                        );
                        let want_isolated = merged
                            .get("restrict_visibility")
                            .or_else(|| merged.get("isolated"))
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-node:{uid_ref}")))
                        } else if is_create {
                            let nid = keeper
                                .enterprise()
                                .nodes()
                                .create(&name, parent_arg.as_deref())
                                .await
                                .map_err(sdk_to_km_error)?;
                            if want_isolated {
                                keeper
                                    .enterprise()
                                    .nodes()
                                    .toggle_isolated(nid)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            nid.to_string()
                        } else {
                            let kuid = change.keeper_uid.clone().unwrap_or_else(|| name.clone());
                            if change.after.contains_key("name")
                                && change.before.get("name") != change.after.get("name")
                            {
                                keeper
                                    .enterprise()
                                    .nodes()
                                    .rename(&kuid, &name)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            let before_rv = change
                                .before
                                .get("restrict_visibility")
                                .or_else(|| change.before.get("isolated"));
                            let after_rv = change
                                .after
                                .get("restrict_visibility")
                                .or_else(|| change.after.get("isolated"));
                            if before_rv != after_rv {
                                if let Some(want_rv) = after_rv.and_then(Value::as_bool) {
                                    if let Ok(ndetail) =
                                        keeper.enterprise().nodes().get(&kuid).await
                                    {
                                        if ndetail.restrict_visibility != want_rv {
                                            keeper
                                                .enterprise()
                                                .nodes()
                                                .toggle_isolated(ndetail.node_id)
                                                .await
                                                .map_err(sdk_to_km_error)?;
                                        }
                                    } else if let Ok(nid) = kuid.parse::<i64>() {
                                        keeper
                                            .enterprise()
                                            .nodes()
                                            .toggle_isolated(nid)
                                            .await
                                            .map_err(sdk_to_km_error)?;
                                    }
                                }
                            }
                            kuid
                        };
                        if !dry_run {
                            sidecar.put(
                                format!("node:{kuid}"),
                                &uid_ref,
                                &eff_manifest_name,
                                "enterprise_node",
                            );
                            sidecar_dirty = true;
                        }
                        node_id_by_ref.insert(leaf, kuid.clone());
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "enterprise_user" => {
                        let email = non_empty_str(&merged, "email")
                            .unwrap_or(&change.title)
                            .to_string();
                        let node_arg = resolve_node_arg(
                            non_empty_str(&merged, "node_uid_ref"),
                            &node_id_by_ref,
                        );
                        let full_name = non_empty_str(&merged, "full_name").map(ToOwned::to_owned);
                        let job_title = non_empty_str(&merged, "job_title").map(ToOwned::to_owned);
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-user:{email}")))
                        } else if is_create {
                            let uid = keeper
                                .enterprise()
                                .users_api()
                                .invite(
                                    &email,
                                    node_arg.as_deref(),
                                    full_name.as_deref(),
                                    job_title.as_deref(),
                                )
                                .await
                                .map_err(sdk_to_km_error)?;
                            reconcile_user_aliases(
                                keeper,
                                &email,
                                &change.before,
                                &change.after,
                                true,
                            )
                            .await?;
                            reconcile_user_memberships(
                                keeper,
                                &email,
                                &change.before,
                                &change.after,
                                true,
                                &role_id_by_ref,
                                &team_uid_by_ref,
                            )
                            .await?;
                            uid.to_string()
                        } else {
                            let kuid = change.keeper_uid.clone().unwrap_or_else(|| email.clone());
                            if change.after.contains_key("full_name")
                                || change.after.contains_key("job_title")
                            {
                                keeper
                                    .enterprise()
                                    .users_api()
                                    .update(&email, full_name.as_deref(), job_title.as_deref())
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            if change.after.contains_key("node_uid_ref")
                                && change.before.get("node_uid_ref")
                                    != change.after.get("node_uid_ref")
                            {
                                if let Some(ref tn) = node_arg {
                                    keeper
                                        .enterprise()
                                        .users_api()
                                        .transfer(&email, tn)
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                }
                            }
                            if let Some(st) = non_empty_str(&change.after, "status") {
                                if change.before.get("status") != change.after.get("status") {
                                    if st.eq_ignore_ascii_case("locked") {
                                        keeper
                                            .enterprise()
                                            .users_api()
                                            .lock(&email)
                                            .await
                                            .map_err(sdk_to_km_error)?;
                                    } else if st.eq_ignore_ascii_case("active") {
                                        keeper
                                            .enterprise()
                                            .users_api()
                                            .unlock(&email)
                                            .await
                                            .map_err(sdk_to_km_error)?;
                                    }
                                }
                            }
                            if change
                                .after
                                .get("expire_master_password")
                                .or_else(|| change.after.get("expire_password"))
                                .and_then(Value::as_bool)
                                == Some(true)
                            {
                                keeper
                                    .enterprise()
                                    .users_api()
                                    .expire_password(&email)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            if change
                                .after
                                .get("disable_2fa")
                                .or_else(|| change.after.get("disable_two_fa"))
                                .and_then(Value::as_bool)
                                == Some(true)
                            {
                                keeper
                                    .enterprise()
                                    .users_api()
                                    .disable_2fa(&email)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            if change
                                .after
                                .get("resend_invite")
                                .and_then(Value::as_bool)
                                == Some(true)
                            {
                                keeper
                                    .enterprise()
                                    .users_api()
                                    .resend_invite(&email)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            reconcile_user_aliases(
                                keeper,
                                &email,
                                &change.before,
                                &change.after,
                                false,
                            )
                            .await?;
                            reconcile_user_memberships(
                                keeper,
                                &email,
                                &change.before,
                                &change.after,
                                false,
                                &role_id_by_ref,
                                &team_uid_by_ref,
                            )
                            .await?;
                            kuid
                        };
                        if !dry_run {
                            sidecar.put(
                                format!("user:{kuid}"),
                                &uid_ref,
                                &eff_manifest_name,
                                "enterprise_user",
                            );
                            sidecar_dirty = true;
                        }
                        user_email_by_ref.insert(leaf, email);
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "enterprise_role" => {
                        let name = non_empty_str(&merged, "name")
                            .unwrap_or(&change.title)
                            .to_string();
                        let node_arg = resolve_node_arg(
                            non_empty_str(&merged, "node_uid_ref"),
                            &node_id_by_ref,
                        );
                        let vb = merged
                            .get("visible_below")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let nui = merged
                            .get("new_user_inherit")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-role:{uid_ref}")))
                        } else if is_create {
                            let mut attempt = 0u8;
                            let rid = loop {
                                attempt += 1;
                                match keeper
                                    .enterprise()
                                    .roles_api()
                                    .create(&name, node_arg.as_deref(), vb, nui)
                                    .await
                                {
                                    Ok(id) => break id,
                                    Err(e)
                                        if attempt < 4
                                            && e.to_string()
                                                .to_ascii_lowercase()
                                                .contains("out of range") =>
                                    {
                                        tokio::time::sleep(std::time::Duration::from_millis(1200))
                                            .await;
                                        if let Err(err) = keeper.enterprise().sync_data().await {
        // Tolerate sync error
        eprintln!("warning: failed to sync enterprise data: {}", redact_str(&err.to_string()));
    }
                                    }
                                    Err(e) => return Err(sdk_to_km_error(e)),
                                }
                            };
                            let rid_str = rid.to_string();
                            apply_role_links(
                                keeper,
                                &rid_str,
                                &change.before,
                                &change.after,
                                &merged,
                                true,
                                &node_id_by_ref,
                                &user_email_by_ref,
                                &team_uid_by_ref,
                            )
                            .await?;
                            rid_str
                        } else {
                            let kuid = change.keeper_uid.clone().unwrap_or_else(|| name.clone());
                            if change.after.contains_key("name")
                                && change.before.get("name") != change.after.get("name")
                            {
                                keeper
                                    .enterprise()
                                    .roles_api()
                                    .rename(&kuid, &name)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            if let Some(want_nui) =
                                change.after.get("new_user_inherit").and_then(Value::as_bool)
                            {
                                if change.before.get("new_user_inherit").and_then(Value::as_bool)
                                    != Some(want_nui)
                                {
                                    keeper
                                        .enterprise()
                                        .roles_api()
                                        .set_new_user_inherit(&kuid, want_nui)
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                }
                            }
                            apply_role_links(
                                keeper,
                                &kuid,
                                &change.before,
                                &change.after,
                                &merged,
                                false,
                                &node_id_by_ref,
                                &user_email_by_ref,
                                &team_uid_by_ref,
                            )
                            .await?;
                            kuid
                        };
                        if !dry_run {
                            sidecar.put(
                                format!("role:{kuid}"),
                                &uid_ref,
                                &eff_manifest_name,
                                "enterprise_role",
                            );
                            sidecar_dirty = true;
                        }
                        role_id_by_ref.insert(leaf, kuid.clone());
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "enterprise_team" => {
                        let name = non_empty_str(&merged, "name")
                            .unwrap_or(&change.title)
                            .to_string();
                        let node_arg = resolve_node_arg(
                            non_empty_str(&merged, "node_uid_ref"),
                            &node_id_by_ref,
                        );
                        let re = merged
                            .get("restrict_edit")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let rs = merged
                            .get("restrict_sharing")
                            .or_else(|| merged.get("restrict_share"))
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let rv = merged
                            .get("restrict_view")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-team:{uid_ref}")))
                        } else if is_create {
                            if let Err(err) = keeper
                                .enterprise()
                                .teams_api()
                                .approve_all_queued(re, rs, rv)
                                .await
                            {
                                // Tolerate queue approval failure.
                                eprintln!("warning: failed to approve all queued teams: {}", redact_str(&err.to_string()));
                            }
                            let tuid = match keeper
                                .enterprise()
                                .teams_api()
                                .create(&name, node_arg.as_deref(), re, rs, rv)
                                .await
                            {
                                Ok(uid) => uid,
                                Err(e)
                                    if e.to_string()
                                        .to_ascii_lowercase()
                                        .contains("already exists") =>
                                {
                                    keeper
                                        .enterprise()
                                        .teams_api()
                                        .get(&name)
                                        .await
                                        .map_err(sdk_to_km_error)?
                                        .team_uid
                                }
                                Err(e) => return Err(sdk_to_km_error(e)),
                            };
                            apply_team_members(
                                keeper,
                                &tuid,
                                &change.before,
                                &change.after,
                                &merged,
                                true,
                                &user_email_by_ref,
                                &role_id_by_ref,
                            )
                            .await?;
                            tuid
                        } else {
                            if let Err(err) = keeper
                                .enterprise()
                                .teams_api()
                                .approve_all_queued(re, rs, rv)
                                .await
                            {
                                // Tolerate queue approval failure.
                                eprintln!("warning: failed to approve all queued teams: {}", redact_str(&err.to_string()));
                            }
                            let kuid = change.keeper_uid.clone().unwrap_or_else(|| name.clone());
                            keeper
                                .enterprise()
                                .teams_api()
                                .update(&kuid, Some(&name), Some(re), Some(rs), Some(rv))
                                .await
                                .map_err(sdk_to_km_error)?;
                            apply_team_members(
                                keeper,
                                &kuid,
                                &change.before,
                                &change.after,
                                &merged,
                                false,
                                &user_email_by_ref,
                                &role_id_by_ref,
                            )
                            .await?;
                            kuid
                        };
                        if !dry_run {
                            sidecar.put(
                                format!("team:{kuid}"),
                                &uid_ref,
                                &eff_manifest_name,
                                "enterprise_team",
                            );
                            sidecar_dirty = true;
                        }
                        team_uid_by_ref.insert(leaf, kuid.clone());
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "enterprise_enforcement" => {
                        let role_raw = strip_enterprise_ref(
                            non_empty_str(&merged, "role_uid_ref").unwrap_or(""),
                        );
                        let role_target = role_id_by_ref
                            .get(role_raw)
                            .cloned()
                            .unwrap_or_else(|| role_raw.to_string());
                        let ekey = non_empty_str(&merged, "key")
                            .or_else(|| non_empty_str(&merged, "enforcement"))
                            .unwrap_or(&change.title)
                            .to_string();
                        let val_opt = policy_value_to_enforcement_opt(merged.get("value"));
                        let kuid = format!("{role_target}:{ekey}");
                        if !dry_run {
                            keeper
                                .enterprise()
                                .roles_api()
                                .set_enforcement(&role_target, &ekey, val_opt.as_deref())
                                .await
                                .map_err(sdk_to_km_error)?;
                        }
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "enterprise_alias" => {
                        let uref_raw = strip_enterprise_ref(
                            non_empty_str(&merged, "user_uid_ref")
                                .or_else(|| non_empty_str(&merged, "user_email"))
                                .unwrap_or(""),
                        );
                        let user_email = user_email_by_ref
                            .get(uref_raw)
                            .cloned()
                            .unwrap_or_else(|| uref_raw.to_string());
                        let alias = non_empty_str(&merged, "alias_email")
                            .or_else(|| non_empty_str(&merged, "alias"))
                            .or_else(|| non_empty_str(&merged, "email"))
                            .unwrap_or(&change.title)
                            .to_string();
                        let primary = merged
                            .get("primary")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let kuid = format!("{user_email}:{alias}");
                        if !dry_run {
                            if !is_create {
                                if let Some(prev_alias) = non_empty_str(&change.before, "alias_email")
                                    .or_else(|| non_empty_str(&change.before, "alias"))
                                    .or_else(|| non_empty_str(&change.before, "email"))
                                {
                                    if !prev_alias.eq_ignore_ascii_case(&alias) {
                                        ignore_already_absent(
                                            keeper
                                                .enterprise()
                                                .users_api()
                                                .delete_alias(&user_email, prev_alias)
                                                .await,
                                        )?;
                                    }
                                }
                            }
                            ignore_already_exists(
                                keeper
                                    .enterprise()
                                    .users_api()
                                    .add_alias(&user_email, &alias, primary)
                                    .await,
                            )?;
                        }
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    other => {
                        return Err(KmError::capability(
                            format!("unsupported enterprise resource_type '{other}'"),
                            None,
                        ));
                    }
                }
            }
            ChangeKind::Delete => {
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                if !dry_run {
                    match change.resource_type.as_str() {
                        "enterprise_node" if !kuid.is_empty() => {
                            let ent_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
                            let ent_ev = crate::write_gate::ProviderWriteEvidence::mint(
                                ent_scope.tenant_id.clone(),
                                ent_scope.mc_context_id.clone(),
                                "enterprise_node",
                                &kuid,
                                0,
                                true,
                                crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                            );
                            let ent_intent = serde_json::json!({ "title": change.title });
                            crate::write_gate::execute_record_delete(
                                &ent_scope,
                                &ent_ev,
                                &kuid,
                                Some(0),
                                &ent_intent,
                                || async {
                                    keeper
                                        .enterprise()
                                        .nodes()
                                        .delete(&kuid, false)
                                        .await
                                        .map_err(sdk_to_km_error)
                                },
                            )
                            .await?;
                            sidecar.remove(&format!("node:{kuid}"));
                            sidecar_dirty = true;
                        }
                        "enterprise_user" => {
                            let email =
                                non_empty_str(&change.before, "email").unwrap_or(&change.title);
                            if !email.is_empty() {
                                let ent_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
                                let ent_ev = crate::write_gate::ProviderWriteEvidence::mint(
                                    ent_scope.tenant_id.clone(),
                                    ent_scope.mc_context_id.clone(),
                                    "enterprise_user",
                                    email,
                                    0,
                                    true,
                                    crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                                );
                                let ent_intent = serde_json::json!({ "email": email });
                                crate::write_gate::execute_record_delete(
                                    &ent_scope,
                                    &ent_ev,
                                    email,
                                    Some(0),
                                    &ent_intent,
                                    || async {
                                        keeper
                                            .enterprise()
                                            .users_api()
                                            .delete(email)
                                            .await
                                            .map_err(sdk_to_km_error)
                                    },
                                )
                                .await?;
                            }
                            if !kuid.is_empty() {
                                sidecar.remove(&format!("user:{kuid}"));
                                sidecar_dirty = true;
                            }
                        }
                        "enterprise_role" if !kuid.is_empty() => {
                            let ent_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
                            let ent_ev = crate::write_gate::ProviderWriteEvidence::mint(
                                ent_scope.tenant_id.clone(),
                                ent_scope.mc_context_id.clone(),
                                "enterprise_role",
                                &kuid,
                                0,
                                true,
                                crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                            );
                            let ent_intent = serde_json::json!({ "title": change.title });
                            crate::write_gate::execute_record_delete(
                                &ent_scope,
                                &ent_ev,
                                &kuid,
                                Some(0),
                                &ent_intent,
                                || async {
                                    keeper
                                        .enterprise()
                                        .roles_api()
                                        .delete(&kuid)
                                        .await
                                        .map_err(sdk_to_km_error)
                                },
                            )
                            .await?;
                            sidecar.remove(&format!("role:{kuid}"));
                            sidecar_dirty = true;
                        }
                        "enterprise_team" if !kuid.is_empty() => {
                            let ent_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
                            let ent_ev = crate::write_gate::ProviderWriteEvidence::mint(
                                ent_scope.tenant_id.clone(),
                                ent_scope.mc_context_id.clone(),
                                "enterprise_team",
                                &kuid,
                                0,
                                true,
                                crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                            );
                            let ent_intent = serde_json::json!({ "title": change.title });
                            crate::write_gate::execute_record_delete(
                                &ent_scope,
                                &ent_ev,
                                &kuid,
                                Some(0),
                                &ent_intent,
                                || async {
                                    keeper
                                        .enterprise()
                                        .teams_api()
                                        .delete(&kuid)
                                        .await
                                        .map_err(sdk_to_km_error)
                                },
                            )
                            .await?;
                            sidecar.remove(&format!("team:{kuid}"));
                            sidecar_dirty = true;
                        }
                        "enterprise_enforcement" => {
                            if let Some((r, k)) = kuid.split_once(':') {
                                keeper
                                    .enterprise()
                                    .roles_api()
                                    .remove_enforcement(r, k)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                        }
                        "enterprise_alias" => {
                            if let Some((u, a)) = kuid.split_once(':') {
                                ignore_already_absent(
                                    keeper.enterprise().users_api().delete_alias(u, a).await,
                                )?;
                            } else {
                                let uref_raw = strip_enterprise_ref(
                                    non_empty_str(&change.before, "user_uid_ref")
                                        .or_else(|| non_empty_str(&change.before, "user_email"))
                                        .unwrap_or(""),
                                );
                                let u_email = user_email_by_ref
                                    .get(uref_raw)
                                    .map(String::as_str)
                                    .unwrap_or(uref_raw);
                                let alias = non_empty_str(&change.before, "alias_email")
                                    .or_else(|| non_empty_str(&change.before, "alias"))
                                    .or_else(|| non_empty_str(&change.before, "email"))
                                    .unwrap_or(&change.title);
                                if !u_email.is_empty() && !alias.is_empty() {
                                    ignore_already_absent(
                                        keeper
                                            .enterprise()
                                            .users_api()
                                            .delete_alias(u_email, alias)
                                            .await,
                                    )?;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
            }
        }
    }
    if sidecar_dirty && !dry_run && !sidecar_title.is_empty() {
        if let Err(err) = sidecar
            .persist(keeper, &sidecar_title, &eff_manifest_name)
            .await
        {
            eprintln!(
                "warning: failed to persist enterprise ownership sidecar: {}",
                redact_str(&err.to_string())
            );
        }
    }
    Ok(outcomes)
}

fn ignore_already_exists(res: Result<(), keeper_sdk::Error>) -> Result<(), KmError> {
    match res {
        Ok(()) => Ok(()),
        Err(e) => {
            let low = e.to_string().to_ascii_lowercase();
            if low.contains("already exists")
                || low.contains("already a member")
                || low.contains("already assigned")
                || low.contains("duplicate")
            {
                Ok(())
            } else {
                Err(sdk_to_km_error(e))
            }
        }
    }
}

fn ignore_already_absent(res: Result<(), keeper_sdk::Error>) -> Result<(), KmError> {
    match res {
        Ok(()) => Ok(()),
        Err(e) => {
            let low = e.to_string().to_ascii_lowercase();
            if matches!(e.kind(), ErrorKind::NotFound)
                || low.contains("not found")
                || low.contains("does not exist")
                || low.contains("doesnt_exist")
                || low.contains("not a member")
            {
                Ok(())
            } else {
                Err(sdk_to_km_error(e))
            }
        }
    }
}

fn extract_str_set(map: &Map<String, Value>, key: &str) -> BTreeSet<String> {
    map.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

async fn reconcile_user_aliases(
    keeper: &Keeper,
    user_email: &str,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    is_create: bool,
) -> Result<(), KmError> {
    if !after.contains_key("aliases") {
        return Ok(());
    }
    let desired_aliases = extract_str_set(after, "aliases");
    let previous_aliases = if is_create {
        BTreeSet::new()
    } else {
        extract_str_set(before, "aliases")
    };
    let desired_lc: HashSet<String> = desired_aliases.iter().map(|s| s.to_lowercase()).collect();
    let previous_lc: HashSet<String> = previous_aliases.iter().map(|s| s.to_lowercase()).collect();

    if !is_create {
        for old_alias in &previous_aliases {
            if !desired_lc.contains(&old_alias.to_lowercase()) {
                ignore_already_absent(
                    keeper
                        .enterprise()
                        .users_api()
                        .delete_alias(user_email, old_alias)
                        .await,
                )?;
            }
        }
    }
    for alias in &desired_aliases {
        if is_create || !previous_lc.contains(&alias.to_lowercase()) {
            ignore_already_exists(
                keeper
                    .enterprise()
                    .users_api()
                    .add_alias(user_email, alias, false)
                    .await,
            )?;
        }
    }
    Ok(())
}

async fn reconcile_user_memberships(
    keeper: &Keeper,
    user_email: &str,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    is_create: bool,
    role_id_by_ref: &HashMap<String, String>,
    team_uid_by_ref: &HashMap<String, String>,
) -> Result<(), KmError> {
    if after.contains_key("role_uid_refs") {
        let desired_roles: BTreeSet<String> = extract_str_set(after, "role_uid_refs")
            .into_iter()
            .map(|r| {
                let leaf = strip_enterprise_ref(&r);
                role_id_by_ref
                    .get(leaf)
                    .cloned()
                    .unwrap_or_else(|| leaf.to_string())
            })
            .collect();
        let prev_roles: BTreeSet<String> = if is_create {
            BTreeSet::new()
        } else {
            extract_str_set(before, "role_uid_refs")
                .into_iter()
                .map(|r| {
                    let leaf = strip_enterprise_ref(&r);
                    role_id_by_ref
                        .get(leaf)
                        .cloned()
                        .unwrap_or_else(|| leaf.to_string())
                })
                .collect()
        };
        if !is_create {
            for old_r in prev_roles.difference(&desired_roles) {
                ignore_already_absent(
                    keeper
                        .enterprise()
                        .roles_api()
                        .remove_user(old_r, user_email)
                        .await,
                )?;
            }
        }
        for r in desired_roles.difference(&prev_roles) {
            ignore_already_exists(
                keeper
                    .enterprise()
                    .roles_api()
                    .add_user(r, user_email)
                    .await,
            )?;
        }
    }

    if after.contains_key("team_uid_refs") {
        let desired_teams: BTreeSet<String> = extract_str_set(after, "team_uid_refs")
            .into_iter()
            .map(|t| {
                let leaf = strip_enterprise_ref(&t);
                team_uid_by_ref
                    .get(leaf)
                    .cloned()
                    .unwrap_or_else(|| leaf.to_string())
            })
            .collect();
        let prev_teams: BTreeSet<String> = if is_create {
            BTreeSet::new()
        } else {
            extract_str_set(before, "team_uid_refs")
                .into_iter()
                .map(|t| {
                    let leaf = strip_enterprise_ref(&t);
                    team_uid_by_ref
                        .get(leaf)
                        .cloned()
                        .unwrap_or_else(|| leaf.to_string())
                })
                .collect()
        };
        if !is_create {
            for old_t in prev_teams.difference(&desired_teams) {
                ignore_already_absent(
                    keeper
                        .enterprise()
                        .teams_api()
                        .remove_user(old_t, user_email)
                        .await,
                )?;
            }
        }
        for t in desired_teams.difference(&prev_teams) {
            ignore_already_exists(
                keeper
                    .enterprise()
                    .teams_api()
                    .add_user(t, user_email)
                    .await,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn apply_role_links(
    keeper: &Keeper,
    role_id_or_name: &str,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    merged: &Map<String, Value>,
    is_create: bool,
    node_id_by_ref: &HashMap<String, String>,
    user_email_by_ref: &HashMap<String, String>,
    team_uid_by_ref: &HashMap<String, String>,
) -> Result<(), KmError> {
    let resolve_node = |raw: &str| -> String {
        let leaf = strip_enterprise_ref(raw);
        node_id_by_ref
            .get(leaf)
            .cloned()
            .unwrap_or_else(|| leaf.to_string())
    };
    let resolve_user = |raw: &str| -> String {
        let leaf = strip_enterprise_ref(raw);
        user_email_by_ref
            .get(leaf)
            .cloned()
            .unwrap_or_else(|| leaf.to_string())
    };
    let resolve_team = |raw: &str| -> String {
        let leaf = strip_enterprise_ref(raw);
        team_uid_by_ref
            .get(leaf)
            .cloned()
            .unwrap_or_else(|| leaf.to_string())
    };

    let desired_mns: Vec<String> = extract_str_set(merged, "managed_node_uid_refs")
        .into_iter()
        .map(|s| resolve_node(&s))
        .collect();
    let desired_mn_set: BTreeSet<String> = desired_mns.iter().cloned().collect();

    if !is_create && after.contains_key("managed_node_uid_refs") {
        let prev_mn_set: BTreeSet<String> = extract_str_set(before, "managed_node_uid_refs")
            .into_iter()
            .map(|s| resolve_node(&s))
            .collect();
        for old_nid in prev_mn_set.difference(&desired_mn_set) {
            ignore_already_absent(
                keeper
                    .enterprise()
                    .roles_api()
                    .remove_managed_node(role_id_or_name, old_nid)
                    .await,
            )?;
        }
    }

    let cascade = merged
        .get("cascade_node_management")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    for nid in &desired_mns {
        ignore_already_exists(
            keeper
                .enterprise()
                .roles_api()
                .add_managed_node(role_id_or_name, nid, cascade)
                .await,
        )?;
    }

    let desired_privs: BTreeSet<String> = extract_str_set(merged, "privileges");
    let target_nids: Vec<String> = if !desired_mns.is_empty() {
        desired_mns.clone()
    } else if (!desired_privs.is_empty() || (!is_create && after.contains_key("privileges")))
        && non_empty_str(merged, "node_uid_ref").is_some()
    {
        let nid = resolve_node(non_empty_str(merged, "node_uid_ref").unwrap_or(""));
        if !desired_privs.is_empty() {
            ignore_already_exists(
                keeper
                    .enterprise()
                    .roles_api()
                    .add_managed_node(role_id_or_name, &nid, cascade)
                    .await
            )?;
        }
        vec![nid]
    } else {
        Vec::new()
    };

    if !is_create && after.contains_key("privileges") {
        let prev_privs = extract_str_set(before, "privileges");
        for old_priv in prev_privs.difference(&desired_privs) {
            for nid in &target_nids {
                ignore_already_absent(
                    keeper
                        .enterprise()
                        .roles_api()
                        .revoke_privilege(role_id_or_name, nid, old_priv)
                        .await,
                )?;
            }
        }
    }
    for nid in &target_nids {
        for pname in &desired_privs {
            ignore_already_exists(
                keeper
                    .enterprise()
                    .roles_api()
                    .grant_privilege(role_id_or_name, nid, pname)
                    .await,
            )?;
        }
    }

    if !is_create && after.contains_key("user_uid_refs") {
        let prev_users: BTreeSet<String> = extract_str_set(before, "user_uid_refs")
            .into_iter()
            .map(|s| resolve_user(&s))
            .collect();
        let cur_users: BTreeSet<String> = extract_str_set(after, "user_uid_refs")
            .into_iter()
            .map(|s| resolve_user(&s))
            .collect();
        let cur_lc: HashSet<String> = cur_users.iter().map(|s| s.to_lowercase()).collect();
        for old_email in &prev_users {
            if !cur_lc.contains(&old_email.to_lowercase()) {
                ignore_already_absent(
                    keeper
                        .enterprise()
                        .roles_api()
                        .remove_user(role_id_or_name, old_email)
                        .await,
                )?;
            }
        }
    }
    for uraw in extract_str_set(merged, "user_uid_refs") {
        let email = resolve_user(&uraw);
        ignore_already_exists(
            keeper
                .enterprise()
                .roles_api()
                .add_user(role_id_or_name, &email)
                .await,
        )?;
    }

    if !is_create && after.contains_key("team_uid_refs") {
        let prev_teams: BTreeSet<String> = extract_str_set(before, "team_uid_refs")
            .into_iter()
            .map(|s| resolve_team(&s))
            .collect();
        let cur_teams: BTreeSet<String> = extract_str_set(after, "team_uid_refs")
            .into_iter()
            .map(|s| resolve_team(&s))
            .collect();
        for old_tuid in prev_teams.difference(&cur_teams) {
            ignore_already_absent(
                keeper
                    .enterprise()
                    .roles_api()
                    .remove_team(role_id_or_name, old_tuid)
                    .await,
            )?;
        }
    }
    for traw in extract_str_set(merged, "team_uid_refs") {
        let tuid = resolve_team(&traw);
        ignore_already_exists(
            keeper
                .enterprise()
                .roles_api()
                .add_team(role_id_or_name, &tuid)
                .await,
        )?;
    }

    let mut removed_enfs: std::collections::HashSet<String> = std::collections::HashSet::new();
    if !is_create {
        if let Some(prev_enfs) = before.get("enforcements").and_then(Value::as_object) {
            let cur_enfs = after.get("enforcements").and_then(Value::as_object);
            for (ek, _) in prev_enfs {
                let removed = cur_enfs.is_some_and(|ce| {
                    !ce.contains_key(ek)
                        || ce.get(ek) == Some(&Value::Bool(false))
                        || ce.get(ek).is_some_and(Value::is_null)
                });
                if removed {
                    keeper
                        .enterprise()
                        .roles_api()
                        .remove_enforcement(role_id_or_name, ek)
                        .await
                        .map_err(sdk_to_km_error)?;
                    removed_enfs.insert(ek.clone());
                }
            }
        }
    }
    if let Some(enfs) = merged.get("enforcements").and_then(Value::as_object) {
        for (ek, ev) in enfs {
            if ev == &Value::Bool(false) || ev.is_null() {
                if !removed_enfs.contains(ek) {
                    keeper
                        .enterprise()
                        .roles_api()
                        .remove_enforcement(role_id_or_name, ek)
                        .await
                        .map_err(sdk_to_km_error)?;
                }
            } else {
                let val_opt = policy_value_to_enforcement_opt(Some(ev));
                keeper
                    .enterprise()
                    .roles_api()
                    .set_enforcement(role_id_or_name, ek, val_opt.as_deref())
                    .await
                    .map_err(sdk_to_km_error)?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn apply_team_members(
    keeper: &Keeper,
    team_uid: &str,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    merged: &Map<String, Value>,
    is_create: bool,
    user_email_by_ref: &HashMap<String, String>,
    role_id_by_ref: &HashMap<String, String>,
) -> Result<(), KmError> {
    let resolve_user = |raw: &str| -> String {
        let leaf = strip_enterprise_ref(raw);
        user_email_by_ref
            .get(leaf)
            .cloned()
            .unwrap_or_else(|| leaf.to_string())
    };
    let resolve_role = |raw: &str| -> String {
        let leaf = strip_enterprise_ref(raw);
        role_id_by_ref
            .get(leaf)
            .cloned()
            .unwrap_or_else(|| leaf.to_string())
    };

    for key in ["user_uid_refs", "member_uid_refs"] {
        if !is_create && after.contains_key(key) {
            let prev_users: BTreeSet<String> = extract_str_set(before, key)
                .into_iter()
                .map(|s| resolve_user(&s))
                .collect();
            let cur_users: BTreeSet<String> = extract_str_set(after, key)
                .into_iter()
                .map(|s| resolve_user(&s))
                .collect();
            let cur_lc: HashSet<String> = cur_users.iter().map(|s| s.to_lowercase()).collect();
            for old_email in &prev_users {
                if !cur_lc.contains(&old_email.to_lowercase()) {
                    ignore_already_absent(
                        keeper
                            .enterprise()
                            .teams_api()
                            .remove_user(team_uid, old_email)
                            .await,
                    )?;
                }
            }
        }
        for uraw in extract_str_set(merged, key) {
            let email = resolve_user(&uraw);
            ignore_already_exists(
                keeper
                    .enterprise()
                    .teams_api()
                    .add_user(team_uid, &email)
                    .await,
            )?;
        }
    }

    if !is_create && after.contains_key("role_uid_refs") {
        let prev_roles: BTreeSet<String> = extract_str_set(before, "role_uid_refs")
            .into_iter()
            .map(|s| resolve_role(&s))
            .collect();
        let cur_roles: BTreeSet<String> = extract_str_set(after, "role_uid_refs")
            .into_iter()
            .map(|s| resolve_role(&s))
            .collect();
        for old_r in prev_roles.difference(&cur_roles) {
            if let Ok(rid) = old_r.parse::<i64>() {
                ignore_already_absent(
                    keeper
                        .enterprise()
                        .teams_api()
                        .remove_role(team_uid, rid)
                        .await,
                )?;
            } else {
                ignore_already_absent(
                    keeper
                        .enterprise()
                        .roles_api()
                        .remove_team(old_r, team_uid)
                        .await,
                )?;
            }
        }
    }
    for rraw in extract_str_set(merged, "role_uid_refs") {
        let r_resolved = resolve_role(&rraw);
        if let Ok(rid) = r_resolved.parse::<i64>() {
            ignore_already_exists(
                keeper
                    .enterprise()
                    .teams_api()
                    .add_role(team_uid, rid)
                    .await,
            )?;
        } else {
            ignore_already_exists(
                keeper
                    .enterprise()
                    .roles_api()
                    .add_team(&r_resolved, team_uid)
                    .await,
            )?;
        }
    }
    Ok(())
}

// ============================================================================
// 2. `keeper-enterprise-api-key.v1`
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedApiKeyRole {
    integration_type_id: i32,
    action_type: i32,
}

fn parse_role_name_to_id(raw: &str) -> Option<i32> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "SIEM" | "1" => Some(1),
        "BILLING" | "2" => Some(2),
        "CSPM" | "3" => Some(3),
        _ => None,
    }
}

fn parse_role_action_to_id(raw: Option<&str>) -> i32 {
    match raw.unwrap_or("read").trim().to_ascii_lowercase().as_str() {
        "read_write" | "read-write" | "readwrite" | "rw" | "write" | "2" => {
            ActionType::ReadWrite as i32
        }
        _ => ActionType::Read as i32,
    }
}

fn parse_api_key_roles_and_expiration(
    payload: &Map<String, Value>,
) -> (Vec<ParsedApiKeyRole>, ApiKeyExpiration) {
    let mut by_type: BTreeMap<i32, i32> = BTreeMap::new();
    let mut push_role = |type_id: i32, action_id: i32| {
        by_type
            .entry(type_id)
            .and_modify(|cur| *cur = (*cur).max(action_id))
            .or_insert(action_id);
    };

    let parse_str_token = |token: &str, push: &mut dyn FnMut(i32, i32)| {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Some((rname, ract)) = trimmed.split_once(':') {
            if let Some(tid) = parse_role_name_to_id(rname) {
                push(tid, parse_role_action_to_id(Some(ract)));
            }
        } else if let Some(tid) = parse_role_name_to_id(trimmed) {
            push(tid, ActionType::Read as i32);
        }
    };

    if let Some(roles_val) = payload.get("roles") {
        match roles_val {
            Value::Array(arr) => {
                for item in arr {
                    if let Some(rm) = item.as_object() {
                        if let Some(rname) = non_empty_str(rm, "name")
                            .or_else(|| non_empty_str(rm, "integration_type"))
                            .or_else(|| non_empty_str(rm, "role"))
                        {
                            if let Some(tid) = parse_role_name_to_id(rname) {
                                let act = parse_role_action_to_id(
                                    non_empty_str(rm, "action")
                                        .or_else(|| non_empty_str(rm, "access")),
                                );
                                push_role(tid, act);
                            }
                        }
                    } else if let Some(s) = item.as_str() {
                        for part in s.split(',') {
                            parse_str_token(part, &mut push_role);
                        }
                    }
                }
            }
            Value::String(s) => {
                for part in s.split(',') {
                    parse_str_token(part, &mut push_role);
                }
            }
            Value::Object(rm) => {
                if let Some(rname) = non_empty_str(rm, "name") {
                    if let Some(tid) = parse_role_name_to_id(rname) {
                        push_role(tid, parse_role_action_to_id(non_empty_str(rm, "action")));
                    }
                }
            }
            _ => {}
        }
    }

    if by_type.is_empty() {
        by_type.insert(1, ActionType::Read as i32);
    }

    let roles = by_type
        .into_iter()
        .map(|(integration_type_id, action_type)| ParsedApiKeyRole {
            integration_type_id,
            action_type,
        })
        .collect();

    let exp = match non_empty_str(payload, "expires")
        .or_else(|| non_empty_str(payload, "expiration"))
        .unwrap_or("never")
        .to_ascii_lowercase()
        .as_str()
    {
        "24h" | "1d" | "hours24" => ApiKeyExpiration::Hours24,
        "7d" | "days7" => ApiKeyExpiration::Days7,
        "30d" | "days30" => ApiKeyExpiration::Days30,
        "1y" | "365d" | "year1" => ApiKeyExpiration::Year1,
        _ => ApiKeyExpiration::Never,
    };

    (roles, exp)
}

async fn generate_multi_role_api_key(
    keeper: &Keeper,
    name: &str,
    roles: &[ParsedApiKeyRole],
    expiration: ApiKeyExpiration,
) -> Result<(), KmError> {
    let sd = keeper.session_data().map_err(sdk_to_km_error)?;
    let session_token = Zeroizing::new(sd.session_token_bytes().map_err(sdk_to_km_error)?);

    let tls = if sd.tls.insecure_skip_tls_verify {
        TlsConfig::insecure_skip_verify()
    } else if let Some(pem) = sd.tls.ca_cert.as_deref() {
        TlsConfig::with_ca_pem(pem)
            .map_err(|e| KmError::capability(format!("invalid TLS CA PEM: {e}"), None))?
    } else {
        TlsConfig::default()
    };

    let server_public_key = sd
        .server_public_key
        .as_deref()
        .map(keeper_api::server_keys::parse_ec_public_key)
        .transpose()
        .map_err(|e| KmError::capability(format!("invalid server_public_key: {e}"), None))?;

    let mut tc = TransportConfig::default();
    tc.server = sd.server;
    tc.server_key_id = sd.server_key_id;
    tc.server_public_key = server_public_key;
    tc.router_url = sd.router_url;
    tc.tls = tls;
    let transport = Transport::with_config(tc);

    let now_ms = chrono::Utc::now().timestamp_millis();
    let expires_ms = match expiration {
        ApiKeyExpiration::Hours24 => now_ms + 24 * 60 * 60 * 1000,
        ApiKeyExpiration::Days7 => now_ms + 7 * 24 * 60 * 60 * 1000,
        ApiKeyExpiration::Days30 => now_ms + 30 * 24 * 60 * 60 * 1000,
        ApiKeyExpiration::Year1 => now_ms + 365 * 24 * 60 * 60 * 1000,
        ApiKeyExpiration::Never => 0,
    };

    let integration_requests: Vec<IntegrationRequest> = roles
        .iter()
        .map(|r| IntegrationRequest {
            api_integration_type_id: r.integration_type_id,
            action_type: r.action_type,
        })
        .collect();

    let request = GenerateTokenRequest {
        roles: Vec::new(),
        token_name: name.to_string(),
        issued_date: now_ms,
        expiration_date: expires_ms,
        integration_requests,
    };

    let resp_bytes = transport
        .execute_rest(
            "public_api/generate_token",
            &request.encode_to_vec(),
            Some(session_token.as_slice()),
        )
        .await
        .map_err(|e| {
            KmError::capability(
                format!("generate API key failed: {}", redact_str(&e.to_string())),
                None,
            )
        })?;

    let resp = PublicApiTokenResponse::decode(resp_bytes.as_ref()).map_err(|e| {
        KmError::capability(
            format!("decode API key response failed: {}", redact_str(&e.to_string())),
            None,
        )
    })?;
    let _redacted_secret = Zeroizing::new(resp.token);
    Ok(())
}

async fn discover_enterprise_api_keys(keeper: &Keeper, doc: &Value) -> Result<Value, KmError> {
    let keys = keeper
        .enterprise()
        .api_keys()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    let mut uid_by_name: HashMap<String, String> = HashMap::new();
    if let Some(arr) = doc.get("api_keys").and_then(Value::as_array) {
        for it in arr {
            if let Some(m) = it.as_object() {
                if let (Some(u), Some(n)) = (non_empty_str(m, "uid_ref"), non_empty_str(m, "name"))
                {
                    uid_by_name.insert(n.to_lowercase(), u.to_string());
                }
            }
        }
    }

    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        let uref = uid_by_name
            .get(&k.name.to_lowercase())
            .cloned()
            .unwrap_or_else(|| k.name.clone());
        let roles: Vec<Value> = k
            .integrations
            .iter()
            .map(|i| {
                let act = if i.action_type.eq_ignore_ascii_case("READ_WRITE") {
                    "read_write"
                } else {
                    "read"
                };
                json!({
                    "name": i.integration_type.to_uppercase(),
                    "action": act,
                })
            })
            .collect();
        out.push(json!({
            "uid_ref": uref,
            "keeper_uid": k.name,
            "token_id": k.name,
            "name": k.name,
            "status": k.status,
            "issued_date": k.issued_date_ms,
            "expiration_date": k.expiration_date_ms,
            "roles": roles,
        }));
    }
    Ok(json!({ "api_keys": out }))
}

async fn apply_enterprise_api_keys(
    keeper: &Keeper,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let mut outcomes = Vec::new();
    for change in ordered_plan_changes(plan) {
        match change.kind {
            ChangeKind::Skip => continue,
            ChangeKind::Noop => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    dry_run,
                ));
            }
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    dry_run,
                ));
            }
            ChangeKind::Create | ChangeKind::Update => {
                let is_create = change.kind == ChangeKind::Create;
                let action = if is_create { "create" } else { "update" };
                let mut merged = change.before.clone();
                for (k, v) in &change.after {
                    merged.insert(k.clone(), v.clone());
                }
                let name = non_empty_str(&merged, "name")
                    .unwrap_or(&change.title)
                    .to_string();
                let (roles, exp) = parse_api_key_roles_and_expiration(&merged);
                let role_count = roles.len();
                if !dry_run {
                    if !is_create {
                        let prev = change
                            .keeper_uid
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                KmError::capability(
                                    format!(
                                        "enterprise_api_key update '{}' missing keeper_uid",
                                        change.title
                                    ),
                                    None,
                                )
                            })?;
                        let key_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
                        let key_ev = crate::write_gate::ProviderWriteEvidence::mint(
                            key_scope.tenant_id.clone(),
                            key_scope.mc_context_id.clone(),
                            "enterprise_api_key",
                            prev,
                            0,
                            true,
                            crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                        );
                        let key_intent = serde_json::json!({ "name": name, "rotate": true });
                        crate::write_gate::execute_record_delete(
                            &key_scope,
                            &key_ev,
                            prev,
                            Some(0),
                            &key_intent,
                            || async {
                                keeper
                                    .enterprise()
                                    .api_keys()
                                    .revoke(prev)
                                    .await
                                    .map_err(sdk_to_km_error)
                            },
                        )
                        .await?;
                    }
                    if roles.len() == 1 && matches!(roles[0].integration_type_id, 1 | 2) {
                        let integ = if roles[0].integration_type_id == 2 {
                            IntegrationType::Billing
                        } else {
                            IntegrationType::Siem
                        };
                        let access = if roles[0].action_type == ActionType::ReadWrite as i32 {
                            AccessLevel::ReadWrite
                        } else {
                            AccessLevel::Read
                        };
                        let secret_token = keeper
                            .enterprise()
                            .api_keys()
                            .generate(&name, integ, access, exp)
                            .await
                            .map_err(sdk_to_km_error)?;
                        let _redacted_secret = Zeroizing::new(secret_token);
                    } else {
                        generate_multi_role_api_key(keeper, &name, &roles, exp).await?;
                    }
                }
                let mut outcome = make_outcome(&change, name, action, dry_run);
                outcome
                    .details
                    .insert("token_redacted".to_string(), Value::Bool(true));
                outcome
                    .details
                    .insert("roles_granted".to_string(), json!(role_count));
                outcomes.push(outcome);
            }
            ChangeKind::Delete => {
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                if !dry_run {
                    let target = kuid.trim();
                    if target.is_empty() {
                        return Err(KmError::capability(
                            format!(
                                "enterprise_api_key delete '{}' missing keeper_uid",
                                change.title
                            ),
                            None,
                        ));
                    }
                    let key_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
                    let key_ev = crate::write_gate::ProviderWriteEvidence::mint(
                        key_scope.tenant_id.clone(),
                        key_scope.mc_context_id.clone(),
                        "enterprise_api_key",
                        target,
                        0,
                        true,
                        crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                    );
                    let key_intent = serde_json::json!({ "title": change.title });
                    crate::write_gate::execute_record_delete(
                        &key_scope,
                        &key_ev,
                        target,
                        Some(0),
                        &key_intent,
                        || async {
                            keeper
                                .enterprise()
                                .api_keys()
                                .revoke(target)
                                .await
                                .map_err(sdk_to_km_error)
                        },
                    )
                    .await?;
                }
                outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
            }
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 3. `keeper-policy.v1`
// ============================================================================

struct LivePolicyMapping {
    blocks: &'static [&'static str],
    resource_type: &'static str,
    policy_type: &'static str,
    enforcements: &'static [(&'static str, &'static str)],
}

const LIVE_POLICY_MAPPINGS: &[LivePolicyMapping] = &[
    LivePolicyMapping {
        blocks: &["password_policies"],
        resource_type: "password_policy",
        policy_type: "password-policy",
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
    LivePolicyMapping {
        blocks: &["sharing_policies"],
        resource_type: "sharing_policy",
        policy_type: "sharing-policy",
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
    LivePolicyMapping {
        blocks: &["two_fa_policies", "two_factor_policies", "2fa_policies"],
        resource_type: "two_fa_policy",
        policy_type: "2FA-policy",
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
    LivePolicyMapping {
        blocks: &["ip_allowlist_policies"],
        resource_type: "ip_allowlist_policy",
        policy_type: "ip-allowlist-policy",
        enforcements: &[
            ("login_ip_ranges", "restrict_ip_addresses"),
            ("vault_ip_ranges", "restrict_vault_ip_addresses"),
            ("tip_zone_ip_ranges", "tip_zone_restrict_allowed_ip_ranges"),
            ("restrict_ip_autoapproval", "restrict_ip_autoapproval"),
        ],
    },
    LivePolicyMapping {
        blocks: &["session_timeout_policies"],
        resource_type: "session_timeout_policy",
        policy_type: "session-timeout-policy",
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
];

fn policy_value_to_enforcement_opt(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::Null | Value::Bool(_) => None,
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) if s.trim().is_empty() => None,
        Value::String(s) => Some(s.trim().to_string()),
        Value::Array(arr) => {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(ToOwned::to_owned)
                .collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(","))
            }
        }
        other => serde_json::to_string(other).ok(),
    }
}

fn enforcement_wire_to_json(raw: &str, desired_hint: Option<&Value>) -> Value {
    match desired_hint {
        Some(Value::Bool(_)) => Value::Bool(raw.is_empty() || raw.eq_ignore_ascii_case("true")),
        Some(Value::Number(_)) => raw
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(raw.to_string())),
        Some(Value::Array(_)) => Value::Array(
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_string()))
                .collect(),
        ),
        _ if raw.is_empty() => Value::Bool(true),
        _ => raw
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(raw.to_string())),
    }
}

async fn discover_policy(
    keeper: &Keeper,
    _folder_uid: Option<&str>,
    doc: &Value,
    _manifest_name: &str,
) -> Result<Value, KmError> {
    let roles = keeper
        .enterprise()
        .roles_api()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    let mut role_enfs: HashMap<String, (String, HashMap<String, String>)> = HashMap::new();
    for r in &roles {
        let rid_str = r.role_id.to_string();
        if let Ok(detail) = keeper.enterprise().roles_api().get(&rid_str).await {
            let emap: HashMap<String, String> = detail
                .enforcements
                .into_iter()
                .map(|e| (e.enforcement_type.to_lowercase(), e.value))
                .collect();
            insert_role_enfs_unique(
                &mut role_enfs,
                rid_str,
                &r.display_name,
                emap,
            )?;
        }
    }

    let mut policies_out = Vec::new();
    for spec in LIVE_POLICY_MAPPINGS {
        let empty = Vec::new();
        let rows = spec
            .blocks
            .iter()
            .find_map(|b| doc.get(*b).and_then(Value::as_array))
            .unwrap_or(&empty);
        for item in rows {
            let Some(obj) = item.as_object() else { continue };
            let uid_ref = non_empty_str(obj, "uid_ref").unwrap_or("").to_string();
            let role_raw = non_empty_str(obj, "role_id")
                .or_else(|| non_empty_str(obj, "role_name"))
                .or_else(|| non_empty_str(obj, "role_uid_ref"))
                .map(strip_enterprise_ref)
                .unwrap_or("");
            let Some((rid_str, emap)) = role_enfs
                .get(role_raw)
                .or_else(|| role_enfs.get(&role_raw.to_lowercase()))
            else {
                continue;
            };
            let any_present = spec
                .enforcements
                .iter()
                .any(|(_, ck)| emap.contains_key(&ck.to_lowercase()));
            if !any_present {
                continue;
            }
            let mut row = Map::new();
            row.insert("keeper_uid".to_string(), Value::String(rid_str.clone()));
            row.insert(
                "resource_type".to_string(),
                Value::String(spec.resource_type.to_string()),
            );
            row.insert(
                "policy_type".to_string(),
                Value::String(spec.policy_type.to_string()),
            );
            row.insert("uid_ref".to_string(), Value::String(uid_ref));
            for base_k in ["name", "description", "role_id", "role_name", "role_uid_ref"] {
                if let Some(v) = obj.get(base_k).filter(|v| !v.is_null()) {
                    row.insert(base_k.to_string(), v.clone());
                }
            }
            for &(field_k, cmd_k) in spec.enforcements {
                if let Some(raw_val) = emap.get(&cmd_k.to_lowercase()) {
                    row.insert(
                        field_k.to_string(),
                        enforcement_wire_to_json(raw_val, obj.get(field_k)),
                    );
                } else if obj.get(field_k) == Some(&Value::Bool(false)) {
                    row.insert(field_k.to_string(), Value::Bool(false));
                }
            }
            policies_out.push(Value::Object(row));
        }
    }
    Ok(json!({ "policies": policies_out }))
}

async fn apply_policy(
    keeper: &Keeper,
    _folder_uid: Option<&str>,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let mut outcomes = Vec::new();
    for change in ordered_plan_changes(plan) {
        match change.kind {
            ChangeKind::Skip => continue,
            ChangeKind::Noop => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    dry_run,
                ));
            }
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    dry_run,
                ));
            }
            ChangeKind::Create | ChangeKind::Update => {
                let action = if change.kind == ChangeKind::Create {
                    "create"
                } else {
                    "update"
                };
                let mut merged = change.before.clone();
                for (k, v) in &change.after {
                    merged.insert(k.clone(), v.clone());
                }
                let role_target = change
                    .keeper_uid
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| non_empty_str(&merged, "role_id"))
                    .or_else(|| non_empty_str(&merged, "role_name"))
                    .or_else(|| non_empty_str(&merged, "role_uid_ref"))
                    .map(strip_enterprise_ref)
                    .ok_or_else(|| {
                        KmError::capability("policy missing target role identifier", None)
                    })?
                    .to_string();

                let Some(spec) = LIVE_POLICY_MAPPINGS
                    .iter()
                    .find(|s| s.resource_type == change.resource_type)
                else {
                    return Err(KmError::capability(
                        format!("unsupported live policy resource_type '{}'", change.resource_type),
                        None,
                    ));
                };

                if !dry_run {
                    for &(field_k, cmd_k) in spec.enforcements {
                        let Some(fval) = merged.get(field_k) else {
                            continue;
                        };
                        if fval == &Value::Bool(false) || fval.is_null() {
                            keeper
                                .enterprise()
                                .roles_api()
                                .remove_enforcement(&role_target, cmd_k)
                                .await
                                .map_err(sdk_to_km_error)?;
                        } else {
                            let val_opt = policy_value_to_enforcement_opt(Some(fval));
                            keeper
                                .enterprise()
                                .roles_api()
                                .set_enforcement(&role_target, cmd_k, val_opt.as_deref())
                                .await
                                .map_err(sdk_to_km_error)?;
                        }
                    }
                }
                outcomes.push(make_outcome(&change, role_target, action, dry_run));
            }
            ChangeKind::Delete => {
                let role_target = change.keeper_uid.clone().unwrap_or_default();
                if !dry_run && !role_target.is_empty() {
                    if let Some(spec) = LIVE_POLICY_MAPPINGS
                        .iter()
                        .find(|s| s.resource_type == change.resource_type)
                    {
                        for &(field_k, cmd_k) in spec.enforcements {
                            if change.before.contains_key(field_k) {
                                keeper
                                    .enterprise()
                                    .roles_api()
                                    .remove_enforcement(&role_target, cmd_k)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                        }
                    }
                }
                outcomes.push(make_outcome(&change, role_target, "delete", dry_run));
            }
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 4. `device-approval.v1`
// ============================================================================

fn is_device_deny_entry(map: &Map<String, Value>) -> bool {
    if let Some(act) = non_empty_str(map, "action") {
        if matches!(act.to_ascii_lowercase().as_str(), "deny" | "denied" | "reject" | "rejected") {
            return true;
        }
    }
    if map.get("approved").and_then(Value::as_bool) == Some(false) {
        return true;
    }
    map.get("deny").and_then(Value::as_bool) == Some(true)
}

async fn discover_device_approval(keeper: &Keeper, doc: &Value) -> Result<Value, KmError> {
    let pending = keeper
        .enterprise()
        .devices()
        .list_pending()
        .await
        .map_err(sdk_to_km_error)?;
    let users = keeper
        .enterprise()
        .users_api()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    let active_emails: HashSet<String> = users
        .into_iter()
        .map(|u| u.username.to_lowercase())
        .collect();

    let mut approvals_map = Map::new();
    if let Some(arr) = doc.get("approvals").and_then(Value::as_array) {
        for item in arr {
            let Some(obj) = item.as_object() else { continue };
            let Some(uid_ref) = non_empty_str(obj, "uid_ref") else {
                continue;
            };
            let email = non_empty_str(obj, "email").unwrap_or("");
            let email_lc = email.to_lowercase();
            let wanted_dev_id = obj
                .get("device_id")
                .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())));

            let has_pending = pending.iter().any(|p| {
                let email_ok = p.email.eq_ignore_ascii_case(email)
                    || p.username.eq_ignore_ascii_case(email);
                let id_ok = wanted_dev_id.is_none_or(|wid| p.device_id == wid);
                email_ok && id_ok
            });
            let settled = if is_device_deny_entry(obj) {
                !has_pending
            } else {
                !has_pending && active_emails.contains(&email_lc)
            };
            approvals_map.insert(
                uid_ref.to_string(),
                json!({
                    "uid_ref": uid_ref,
                    "email": email,
                    "approved": settled,
                }),
            );
        }
    }
    Ok(json!({ "approvals": approvals_map }))
}

async fn apply_device_approval(
    keeper: &Keeper,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let pending = if dry_run {
        Vec::new()
    } else {
        keeper
            .enterprise()
            .devices()
            .list_pending()
            .await
            .map_err(sdk_to_km_error)?
    };

    let mut doc_by_uid: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut doc_by_email: HashMap<String, Map<String, Value>> = HashMap::new();
    if let Some(arr) = doc.get("approvals").and_then(Value::as_array) {
        for item in arr {
            if let Some(obj) = item.as_object() {
                if let Some(u) = non_empty_str(obj, "uid_ref") {
                    doc_by_uid.insert(u.to_string(), obj.clone());
                }
                if let Some(em) = non_empty_str(obj, "email") {
                    doc_by_email.insert(em.to_lowercase(), obj.clone());
                }
            }
        }
    }

    let mut outcomes = Vec::new();
    for change in ordered_plan_changes(plan) {
        match change.kind {
            ChangeKind::Skip => continue,
            ChangeKind::Noop => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    dry_run,
                ));
            }
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    dry_run,
                ));
            }
            ChangeKind::Create | ChangeKind::Update => {
                let action = if change.kind == ChangeKind::Create {
                    "create"
                } else {
                    "update"
                };
                let email = non_empty_str(&change.after, "email")
                    .unwrap_or(&change.title)
                    .to_string();
                let doc_entry = change
                    .uid_ref
                    .as_deref()
                    .and_then(|u| doc_by_uid.get(u))
                    .or_else(|| doc_by_email.get(&email.to_lowercase()));
                let want_deny = is_device_deny_entry(&change.after)
                    || doc_entry.is_some_and(is_device_deny_entry);
                let raw_dev_val = change
                    .after
                    .get("device_id")
                    .or_else(|| doc_entry.and_then(|d| d.get("device_id")));
                let wanted_dev_id = match raw_dev_val {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let parsed = v
                            .as_i64()
                            .or_else(|| v.as_str().map(str::trim).filter(|s| !s.is_empty()).and_then(|s| s.parse::<i64>().ok()));
                        match parsed {
                            Some(id) => Some(id),
                            None => {
                                return Err(KmError::capability(
                                    format!(
                                        "device-approval entry '{}' has invalid device_id; refusing match-all approval",
                                        change.title
                                    ),
                                    None,
                                ));
                            }
                        }
                    }
                };

                let mut kuid = email.clone();
                if !dry_run {
                    let matched: Vec<_> = pending
                        .iter()
                        .filter(|p| {
                            let email_ok = p.email.eq_ignore_ascii_case(&email)
                                || p.username.eq_ignore_ascii_case(&email);
                            let id_ok = wanted_dev_id.is_none_or(|wid| p.device_id == wid);
                            email_ok && id_ok
                        })
                        .cloned()
                        .collect();
                    if wanted_dev_id.is_none() && matched.len() > 1 {
                        return Err(KmError::capability(
                            format!(
                                "device-approval for '{email}' matched {} pending devices without explicit device_id; refusing bulk action",
                                matched.len()
                            ),
                            None,
                        ));
                    }
                    if !matched.is_empty() {
                        let results = if want_deny {
                            keeper
                                .enterprise()
                                .devices()
                                .deny(&matched)
                                .await
                                .map_err(sdk_to_km_error)?
                        } else {
                            keeper
                                .enterprise()
                                .devices()
                                .approve(&matched)
                                .await
                                .map_err(sdk_to_km_error)?
                        };
                        if let Some(failed) = results.iter().find(|r| !r.success) {
                            let verb = if want_deny { "denial" } else { "approval" };
                            return Err(KmError::capability(
                                format!(
                                    "device {verb} failed for '{email}': {}",
                                    redact_str(&failed.message)
                                ),
                                None,
                            ));
                        }
                        if let Some(did) = results.first().and_then(|r| r.device_id) {
                            kuid = did.to_string();
                        }
                    }
                }
                let mut outcome = make_outcome(&change, kuid, action, dry_run);
                outcome.details.insert(
                    "decision".to_string(),
                    Value::String(if want_deny { "deny" } else { "approve" }.to_string()),
                );
                outcomes.push(outcome);
            }
            ChangeKind::Delete => {
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
            }
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 5. `keeper-scim.v1`
// ============================================================================

const SCIM_ROLE_ENFORCEMENT_MAP: &[(&str, &str)] = &[
    ("enforce_2fa", "require_two_factor"),
    ("restrict_vault_ip", "restrict_vault_ip_addresses"),
    ("disable_offline_mode", "restrict_offline_access"),
];

async fn apply_scim_role_enforcements(
    keeper: &Keeper,
    role_id_or_name: &str,
    merged: &Map<String, Value>,
) -> Result<(), KmError> {
    for &(field_k, cmd_k) in SCIM_ROLE_ENFORCEMENT_MAP {
        let Some(val) = merged.get(field_k) else {
            continue;
        };
        match val {
            Value::Bool(true) => {
                keeper
                    .enterprise()
                    .roles_api()
                    .set_enforcement(role_id_or_name, cmd_k, None)
                    .await
                    .map_err(sdk_to_km_error)?;
            }
            Value::Bool(false) | Value::Null => {
                keeper
                    .enterprise()
                    .roles_api()
                    .remove_enforcement(role_id_or_name, cmd_k)
                    .await
                    .map_err(sdk_to_km_error)?;
            }
            other => {
                let val_opt = policy_value_to_enforcement_opt(Some(other));
                if let Some(ref v_str) = val_opt {
                    keeper
                        .enterprise()
                        .roles_api()
                        .set_enforcement(role_id_or_name, cmd_k, Some(v_str))
                        .await
                        .map_err(sdk_to_km_error)?;
                }
            }
        }
    }
    Ok(())
}

async fn discover_scim(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    keeper
        .enterprise()
        .sync_data()
        .await
        .map_err(sdk_to_km_error)?;
    let endpoints = keeper
        .enterprise()
        .scim()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    let nodes = keeper.enterprise().nodes().list().await.map_err(sdk_to_km_error)?;
    let roles = keeper.enterprise().roles_api().list().await.map_err(sdk_to_km_error)?;
    let teams = keeper.enterprise().teams_api().list().await.map_err(sdk_to_km_error)?;
    let users = keeper.enterprise().users_api().list().await.map_err(sdk_to_km_error)?;

    let sidecar_rows = read_marked_vault_rows(keeper, folder_uid, manifest_name, "scim_entity")
        .await
        .unwrap_or_default();
    let mut marked_uid_refs: HashSet<String> = HashSet::new();
    for sr in &sidecar_rows {
        if let Some(u) = non_empty_str(sr, "entity_uid_ref").or_else(|| non_empty_str(sr, "uid_ref"))
        {
            marked_uid_refs.insert(u.to_lowercase());
        }
    }

    let doc_name_map = |block: &str, field: &str| -> HashMap<String, String> {
        let mut m = HashMap::new();
        if let Some(arr) = doc.get(block).and_then(Value::as_array) {
            for item in arr {
                if let Some(o) = item.as_object() {
                    if let (Some(u), Some(v)) =
                        (non_empty_str(o, "uid_ref"), non_empty_str(o, field))
                    {
                        m.insert(v.to_lowercase(), u.to_string());
                    }
                }
            }
        }
        m
    };
    let doc_node_refs = doc_name_map("nodes", "name");
    let doc_role_refs = doc_name_map("roles", "name");
    let doc_team_refs = doc_name_map("teams", "name");
    let doc_user_refs = doc_name_map("users", "email");

    let mut doc_ep_uid_by_node: HashMap<String, String> = HashMap::new();
    if let Some(arr) = doc.get("endpoints").and_then(Value::as_array) {
        for item in arr {
            if let Some(o) = item.as_object() {
                if let Some(u) = non_empty_str(o, "uid_ref") {
                    if let Some(nv) = o.get("node_id") {
                        let ns = match nv {
                            Value::Number(n) => n.to_string(),
                            Value::String(s) => s.trim().to_string(),
                            _ => String::new(),
                        };
                        if !ns.is_empty() {
                            doc_ep_uid_by_node.insert(ns, u.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut scim_node_ids: HashSet<i64> = HashSet::new();
    let mut scim_prefixes: Vec<String> = Vec::new();
    let mut out = Map::new();
    let mut endpoints_out = Vec::with_capacity(endpoints.len());

    for ep in &endpoints {
        if ep.node_id > 0 {
            scim_node_ids.insert(ep.node_id);
        }
        let pfx = ep.role_prefix.trim();
        if !pfx.is_empty() {
            scim_prefixes.push(pfx.to_lowercase());
        }
        let ep_uid_ref = doc_ep_uid_by_node
            .get(&ep.node_id.to_string())
            .cloned()
            .unwrap_or_else(|| format!("scim.push:{}", ep.node_id));
        let ep_obj = json!({
            "keeper_uid": ep.scim_id.to_string(),
            "uid_ref": ep_uid_ref,
            "scim_id": ep.scim_id,
            "node_id": ep.node_id,
            "prefix": ep.role_prefix,
            "status": ep.status,
            "unique_groups": ep.unique_groups,
        });
        out.insert(ep.scim_id.to_string(), ep_obj.clone());
        endpoints_out.push(ep_obj);
    }

    let mut node_ref_by_id: HashMap<i64, String> = HashMap::new();
    for n in &nodes {
        let uref = doc_node_refs
            .get(&n.display_name.to_lowercase())
            .cloned()
            .unwrap_or_else(|| n.node_id.to_string());
        node_ref_by_id.insert(n.node_id, uref);
    }

    let mut user_ref_by_email: HashMap<String, String> = HashMap::new();
    for u in &users {
        let uref = doc_user_refs
            .get(&u.username.to_lowercase())
            .cloned()
            .unwrap_or_else(|| u.username.clone());
        km_core::insert_unique(
            &mut user_ref_by_email,
            u.username.to_lowercase(),
            uref,
            "scim user_ref_by_email",
        )?;
    }

    let mut role_ref_by_name: HashMap<String, String> = HashMap::new();
    for r in &roles {
        let rref = doc_role_refs
            .get(&r.display_name.to_lowercase())
            .cloned()
            .unwrap_or_else(|| r.role_id.to_string());
        km_core::insert_unique(
            &mut role_ref_by_name,
            r.display_name.to_lowercase(),
            rref,
            "scim role_ref_by_name",
        )?;
    }

    let mut team_ref_by_name: HashMap<String, String> = HashMap::new();
    for t in &teams {
        let tref = doc_team_refs
            .get(&t.name.to_lowercase())
            .cloned()
            .unwrap_or_else(|| t.team_uid.clone());
        km_core::insert_unique(
            &mut team_ref_by_name,
            t.name.to_lowercase(),
            tref,
            "scim team_ref_by_name",
        )?;
    }

    let mut nodes_out = Vec::new();
    for n in &nodes {
        let name_lc = n.display_name.to_lowercase();
        let uref = node_ref_by_id
            .get(&n.node_id)
            .cloned()
            .unwrap_or_else(|| n.node_id.to_string());
        let managed = doc_node_refs.contains_key(&name_lc)
            || marked_uid_refs.contains(&uref.to_lowercase())
            || (!n.is_root && scim_node_ids.contains(&n.node_id));
        if !managed {
            continue;
        }
        let mut row = Map::new();
        row.insert("keeper_uid".to_string(), Value::String(n.node_id.to_string()));
        row.insert("uid_ref".to_string(), Value::String(uref.clone()));
        row.insert("name".to_string(), Value::String(n.display_name.clone()));
        if !n.is_root && n.parent_id != 0 {
            if let Some(pref) = node_ref_by_id.get(&n.parent_id) {
                row.insert("parent_uid_ref".to_string(), Value::String(pref.clone()));
            }
        }
        if marked_uid_refs.contains(&uref.to_lowercase()) {
            row.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            let mut m = Map::new();
            m.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            if !manifest_name.trim().is_empty() {
                m.insert("manifest".to_string(), Value::String(manifest_name.to_string()));
            }
            row.insert("marker".to_string(), Value::Object(m));
        } else {
            row.insert("unmanaged_live".to_string(), Value::Bool(true));
        }
        nodes_out.push(Value::Object(row));
    }

    let mut roles_out = Vec::new();
    for r in &roles {
        let name_lc = r.display_name.to_lowercase();
        let uref = role_ref_by_name
            .get(&name_lc)
            .cloned()
            .unwrap_or_else(|| r.role_id.to_string());
        let has_scim_prefix = scim_prefixes.iter().any(|p| name_lc.starts_with(p));
        let managed = doc_role_refs.contains_key(&name_lc)
            || marked_uid_refs.contains(&uref.to_lowercase())
            || has_scim_prefix;
        if !managed {
            continue;
        }
        let mut enforce_2fa = false;
        let mut restrict_vault_ip = false;
        let mut disable_offline_mode = false;
        if let Ok(detail) = keeper
            .enterprise()
            .roles_api()
            .get(&r.role_id.to_string())
            .await
        {
            for enf in &detail.enforcements {
                match enf.enforcement_type.to_ascii_lowercase().as_str() {
                    "require_two_factor" => enforce_2fa = true,
                    "restrict_vault_ip_addresses" => restrict_vault_ip = true,
                    "restrict_offline_access" => disable_offline_mode = true,
                    _ => {}
                }
            }
        }
        let mut row = Map::new();
        row.insert("keeper_uid".to_string(), Value::String(r.role_id.to_string()));
        row.insert("uid_ref".to_string(), Value::String(uref.clone()));
        row.insert("name".to_string(), Value::String(r.display_name.clone()));
        if let Some(nref) = node_ref_by_id.get(&r.node_id) {
            row.insert("node_uid_ref".to_string(), Value::String(nref.clone()));
        }
        row.insert("enforce_2fa".to_string(), Value::Bool(enforce_2fa));
        row.insert(
            "restrict_vault_ip".to_string(),
            Value::Bool(restrict_vault_ip),
        );
        row.insert(
            "disable_offline_mode".to_string(),
            Value::Bool(disable_offline_mode),
        );
        if marked_uid_refs.contains(&uref.to_lowercase()) {
            row.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            let mut m = Map::new();
            m.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            if !manifest_name.trim().is_empty() {
                m.insert("manifest".to_string(), Value::String(manifest_name.to_string()));
            }
            row.insert("marker".to_string(), Value::Object(m));
        } else {
            row.insert("unmanaged_live".to_string(), Value::Bool(true));
        }
        roles_out.push(Value::Object(row));
    }

    let mut teams_out = Vec::new();
    for t in &teams {
        let name_lc = t.name.to_lowercase();
        let uref = team_ref_by_name
            .get(&name_lc)
            .cloned()
            .unwrap_or_else(|| t.team_uid.clone());
        let managed = doc_team_refs.contains_key(&name_lc)
            || marked_uid_refs.contains(&uref.to_lowercase())
            || scim_node_ids.contains(&t.node_id);
        if !managed {
            continue;
        }
        let mut member_refs: Vec<String> = Vec::new();
        if let Ok(tdetail) = keeper.enterprise().teams_api().get(&t.team_uid).await {
            for m in &tdetail.users {
                let ur = user_ref_by_email
                    .get(&m.username.to_lowercase())
                    .cloned()
                    .unwrap_or_else(|| m.username.clone());
                member_refs.push(ur);
            }
            member_refs.sort();
            member_refs.dedup();
        }
        let mut row = Map::new();
        row.insert("keeper_uid".to_string(), Value::String(t.team_uid.clone()));
        row.insert("uid_ref".to_string(), Value::String(uref.clone()));
        row.insert("name".to_string(), Value::String(t.name.clone()));
        if let Some(nref) = node_ref_by_id.get(&t.node_id) {
            row.insert("node_uid_ref".to_string(), Value::String(nref.clone()));
        }
        row.insert(
            "member_uid_refs".to_string(),
            Value::Array(member_refs.into_iter().map(Value::String).collect()),
        );
        row.insert("restrict_edit".to_string(), Value::Bool(t.restrict_edit));
        row.insert(
            "restrict_share".to_string(),
            Value::Bool(t.restrict_sharing),
        );
        row.insert("restrict_view".to_string(), Value::Bool(t.restrict_view));
        if marked_uid_refs.contains(&uref.to_lowercase()) {
            row.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            let mut m = Map::new();
            m.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            if !manifest_name.trim().is_empty() {
                m.insert("manifest".to_string(), Value::String(manifest_name.to_string()));
            }
            row.insert("marker".to_string(), Value::Object(m));
        } else {
            row.insert("unmanaged_live".to_string(), Value::Bool(true));
        }
        teams_out.push(Value::Object(row));
    }

    let mut users_out = Vec::new();
    for u in &users {
        let email_lc = u.username.to_lowercase();
        let uref = user_ref_by_email
            .get(&email_lc)
            .cloned()
            .unwrap_or_else(|| u.username.clone());
        let managed = doc_user_refs.contains_key(&email_lc)
            || marked_uid_refs.contains(&uref.to_lowercase())
            || scim_node_ids.contains(&u.node_id);
        if !managed {
            continue;
        }
        let mut role_refs = Vec::new();
        let mut team_refs = Vec::new();
        if let Ok(udetail) = keeper.enterprise().users_api().get(&u.username).await {
            for rn in &udetail.roles {
                let rr = role_ref_by_name
                    .get(&rn.to_lowercase())
                    .cloned()
                    .unwrap_or_else(|| rn.clone());
                role_refs.push(rr);
            }
            role_refs.sort();
            role_refs.dedup();
            for tn in &udetail.teams {
                let tr = team_ref_by_name
                    .get(&tn.to_lowercase())
                    .cloned()
                    .unwrap_or_else(|| tn.clone());
                team_refs.push(tr);
            }
            team_refs.sort();
            team_refs.dedup();
        }
        let mut row = Map::new();
        row.insert(
            "keeper_uid".to_string(),
            Value::String(u.enterprise_user_id.to_string()),
        );
        row.insert("uid_ref".to_string(), Value::String(uref.clone()));
        row.insert("email".to_string(), Value::String(u.username.clone()));
        if let Some(ref fnm) = u.full_name {
            if !fnm.is_empty() {
                row.insert("display_name".to_string(), Value::String(fnm.clone()));
            }
        } else if !u.display_name.is_empty() && !u.display_name.eq_ignore_ascii_case(&u.username) {
            row.insert(
                "display_name".to_string(),
                Value::String(u.display_name.clone()),
            );
        }
        if let Some(nref) = node_ref_by_id.get(&u.node_id) {
            row.insert("node_uid_ref".to_string(), Value::String(nref.clone()));
        }
        row.insert(
            "role_uid_refs".to_string(),
            Value::Array(role_refs.into_iter().map(Value::String).collect()),
        );
        row.insert(
            "team_uid_refs".to_string(),
            Value::Array(team_refs.into_iter().map(Value::String).collect()),
        );
        if marked_uid_refs.contains(&uref.to_lowercase()) {
            row.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            let mut m = Map::new();
            m.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
            if !manifest_name.trim().is_empty() {
                m.insert("manifest".to_string(), Value::String(manifest_name.to_string()));
            }
            row.insert("marker".to_string(), Value::Object(m));
        } else {
            row.insert("unmanaged_live".to_string(), Value::Bool(true));
        }
        users_out.push(Value::Object(row));
    }

    out.insert("endpoints".to_string(), Value::Array(endpoints_out));
    out.insert("nodes".to_string(), Value::Array(nodes_out));
    out.insert("roles".to_string(), Value::Array(roles_out));
    out.insert("teams".to_string(), Value::Array(teams_out));
    out.insert("users".to_string(), Value::Array(users_out));
    Ok(Value::Object(out))
}

async fn apply_scim(
    keeper: &Keeper,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let mut node_id_by_ref: HashMap<String, i64> = HashMap::new();
    let mut role_id_by_ref: HashMap<String, String> = HashMap::new();
    let mut team_uid_by_ref: HashMap<String, String> = HashMap::new();
    let mut user_email_by_ref: HashMap<String, String> = HashMap::new();

    let mut live_node_by_name: HashMap<String, i64> = HashMap::new();
    let mut dup_node_names: HashSet<String> = HashSet::new();
    let mut live_role_by_name: HashMap<String, i64> = HashMap::new();
    let mut dup_role_names: HashSet<String> = HashSet::new();
    let mut live_team_by_name: HashMap<String, String> = HashMap::new();
    let mut dup_team_names: HashSet<String> = HashSet::new();
    let mut live_user_by_email: HashMap<String, i64> = HashMap::new();

    if let Some(arr) = doc.get("users").and_then(Value::as_array) {
        for item in arr {
            if let Some(o) = item.as_object() {
                if let (Some(u), Some(em)) =
                    (non_empty_str(o, "uid_ref"), non_empty_str(o, "email"))
                {
                    user_email_by_ref
                        .insert(strip_enterprise_ref(u).to_string(), em.to_string());
                }
            }
        }
    }

    if !dry_run {
        keeper.enterprise().sync_data().await.map_err(sdk_to_km_error)?;
        let nodes = keeper.enterprise().nodes().list().await.map_err(sdk_to_km_error)?;
        for n in nodes {
            let key = n.display_name.to_lowercase();
            if live_node_by_name.insert(key.clone(), n.node_id).is_some() {
                dup_node_names.insert(key);
            }
        }
        let roles = keeper.enterprise().roles_api().list().await.map_err(sdk_to_km_error)?;
        for r in roles {
            let key = r.display_name.to_lowercase();
            if live_role_by_name.insert(key.clone(), r.role_id).is_some() {
                dup_role_names.insert(key);
            }
        }
        let teams = keeper.enterprise().teams_api().list().await.map_err(sdk_to_km_error)?;
        for t in teams {
            let key = t.name.to_lowercase();
            if live_team_by_name.insert(key.clone(), t.team_uid).is_some() {
                dup_team_names.insert(key);
            }
        }
        let users = keeper.enterprise().users_api().list().await.map_err(sdk_to_km_error)?;
        for u in users {
            km_core::insert_unique(
                &mut live_user_by_email,
                u.username.to_lowercase(),
                u.enterprise_user_id,
                "scim live_user_by_email",
            )?;
        }
    }

    for c in &plan.changes {
        if let (Some(u), Some(k)) = (&c.uid_ref, &c.keeper_uid) {
            let leaf = strip_enterprise_ref(u).to_string();
            match c.resource_type.as_str() {
                "scim_node" => {
                    if let Ok(nid) = k.parse::<i64>() {
                        node_id_by_ref.insert(leaf, nid);
                    }
                }
                "scim_role" => {
                    role_id_by_ref.insert(leaf, k.clone());
                }
                "scim_team" => {
                    team_uid_by_ref.insert(leaf, k.clone());
                }
                "scim_user" => {
                    if let Some(em) = non_empty_str(&c.after, "email")
                        .or_else(|| non_empty_str(&c.before, "email"))
                    {
                        user_email_by_ref.insert(leaf, em.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    let mut outcomes = Vec::new();

    for change in ordered_plan_changes(plan) {
        match change.kind {
            ChangeKind::Skip => continue,
            ChangeKind::Noop => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    dry_run,
                ));
            }
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    dry_run,
                ));
            }
            ChangeKind::Create | ChangeKind::Update => {
                let is_create = change.kind == ChangeKind::Create;
                let action = if is_create { "create" } else { "update" };
                let uid_ref = change.uid_ref.clone().unwrap_or_default();
                let leaf = strip_enterprise_ref(&uid_ref).to_string();
                let mut merged = change.before.clone();
                for (k, v) in &change.after {
                    merged.insert(k.clone(), v.clone());
                }

                match change.resource_type.as_str() {
                    "scim_node" => {
                        let name = non_empty_str(&merged, "name")
                            .unwrap_or(&change.title)
                            .to_string();
                        let parent = non_empty_str(&merged, "parent_uid_ref")
                            .map(strip_enterprise_ref)
                            .map(|p| {
                                node_id_by_ref
                                    .get(p)
                                    .map(i64::to_string)
                                    .unwrap_or_else(|| p.to_string())
                            });
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-scim-node:{uid_ref}")))
                        } else if !is_create {
                            let target_kuid = change
                                .keeper_uid
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    KmError::capability(
                                        format!("scim_node update '{}' missing keeper_uid", change.title),
                                        None,
                                    )
                                })?
                                .to_string();
                            if let Ok(nid) = target_kuid.parse::<i64>() {
                                ensure_scim_unique_id(
                                    &live_node_by_name,
                                    &name.to_lowercase(),
                                    &nid,
                                    "scim_node live_node_by_name",
                                )?;
                            }
                            if change.after.contains_key("name")
                                && change.before.get("name") != change.after.get("name")
                            {
                                keeper
                                    .enterprise()
                                    .nodes()
                                    .rename(&target_kuid, &name)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            if let Ok(nid) = target_kuid.parse::<i64>() {
                                node_id_by_ref.insert(leaf.clone(), nid);
                                km_core::insert_unique_or_same(
                                    &mut live_node_by_name,
                                    name.to_lowercase(),
                                    nid,
                                    "scim_node live_node_by_name",
                                )?;
                            }
                            target_kuid
                        } else if dup_node_names.contains(&name.to_lowercase()) {
                            return Err(KmError::capability(
                                format!("ambiguous live scim_node name '{name}'; multiple nodes share this name"),
                                None,
                            ));
                        } else if let Some(&existing_nid) =
                            live_node_by_name.get(&name.to_lowercase())
                        {
                            node_id_by_ref.insert(leaf.clone(), existing_nid);
                            existing_nid.to_string()
                        } else {
                            let nid = keeper
                                .enterprise()
                                .nodes()
                                .create(&name, parent.as_deref())
                                .await
                                .map_err(sdk_to_km_error)?;
                            node_id_by_ref.insert(leaf.clone(), nid);
                            live_node_by_name.insert(name.to_lowercase(), nid);
                            nid.to_string()
                        };
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "scim_role" => {
                        let name = non_empty_str(&merged, "name")
                            .unwrap_or(&change.title)
                            .to_string();
                        let node_arg = non_empty_str(&merged, "node_uid_ref")
                            .map(strip_enterprise_ref)
                            .map(|n| {
                                node_id_by_ref
                                    .get(n)
                                    .map(i64::to_string)
                                    .unwrap_or_else(|| n.to_string())
                            });
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-scim-role:{uid_ref}")))
                        } else if !is_create {
                            let target_kuid = change
                                .keeper_uid
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    KmError::capability(
                                        format!("scim_role update '{}' missing keeper_uid", change.title),
                                        None,
                                    )
                                })?
                                .to_string();
                            if let Ok(rid) = target_kuid.parse::<i64>() {
                                ensure_scim_unique_id(
                                    &live_role_by_name,
                                    &name.to_lowercase(),
                                    &rid,
                                    "scim_role live_role_by_name",
                                )?;
                            }
                            if change.after.contains_key("name")
                                && change.before.get("name") != change.after.get("name")
                            {
                                keeper
                                    .enterprise()
                                    .roles_api()
                                    .rename(&target_kuid, &name)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            apply_scim_role_enforcements(keeper, &target_kuid, &merged).await?;
                            if let Ok(rid) = target_kuid.parse::<i64>() {
                                km_core::insert_unique_or_same(
                                    &mut live_role_by_name,
                                    name.to_lowercase(),
                                    rid,
                                    "scim_role live_role_by_name",
                                )?;
                            }
                            target_kuid
                        } else if dup_role_names.contains(&name.to_lowercase()) {
                            return Err(KmError::capability(
                                format!("ambiguous live scim_role name '{name}'; multiple roles share this name"),
                                None,
                            ));
                        } else if let Some(&existing_rid) =
                            live_role_by_name.get(&name.to_lowercase())
                        {
                            let rid_str = existing_rid.to_string();
                            apply_scim_role_enforcements(keeper, &rid_str, &merged).await?;
                            rid_str
                        } else {
                            let rid = keeper
                                .enterprise()
                                .roles_api()
                                .create(&name, node_arg.as_deref(), false, false)
                                .await
                                .map_err(sdk_to_km_error)?;
                            let rid_str = rid.to_string();
                            apply_scim_role_enforcements(keeper, &rid_str, &merged).await?;
                            live_role_by_name.insert(name.to_lowercase(), rid);
                            rid_str
                        };
                        role_id_by_ref.insert(leaf, kuid.clone());
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "scim_team" => {
                        let name = non_empty_str(&merged, "name")
                            .unwrap_or(&change.title)
                            .to_string();
                        let node_arg = non_empty_str(&merged, "node_uid_ref")
                            .map(strip_enterprise_ref)
                            .map(|n| {
                                node_id_by_ref
                                    .get(n)
                                    .map(i64::to_string)
                                    .unwrap_or_else(|| n.to_string())
                            });
                        let re = merged
                            .get("restrict_edit")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let rs = merged
                            .get("restrict_share")
                            .or_else(|| merged.get("restrict_sharing"))
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let rv = merged
                            .get("restrict_view")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-scim-team:{uid_ref}")))
                        } else if !is_create {
                            let target_kuid = change
                                .keeper_uid
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    KmError::capability(
                                        format!("scim_team update '{}' missing keeper_uid", change.title),
                                        None,
                                    )
                                })?
                                .to_string();
                            ensure_scim_unique_id(
                                &live_team_by_name,
                                &name.to_lowercase(),
                                &target_kuid,
                                "scim_team live_team_by_name",
                            )?;
                            keeper
                                .enterprise()
                                .teams_api()
                                .update(&target_kuid, Some(&name), Some(re), Some(rs), Some(rv))
                                .await
                                .map_err(sdk_to_km_error)?;
                            apply_team_members(
                                keeper,
                                &target_kuid,
                                &change.before,
                                &change.after,
                                &merged,
                                false,
                                &user_email_by_ref,
                                &role_id_by_ref,
                            )
                            .await?;
                            km_core::insert_unique_or_same(
                                &mut live_team_by_name,
                                name.to_lowercase(),
                                target_kuid.clone(),
                                "scim_team live_team_by_name",
                            )?;
                            target_kuid
                        } else if dup_team_names.contains(&name.to_lowercase()) {
                            return Err(KmError::capability(
                                format!("ambiguous live scim_team name '{name}'; multiple teams share this name"),
                                None,
                            ));
                        } else if let Some(existing_tuid) =
                            live_team_by_name.get(&name.to_lowercase()).cloned()
                        {
                            keeper
                                .enterprise()
                                .teams_api()
                                .update(&existing_tuid, Some(&name), Some(re), Some(rs), Some(rv))
                                .await
                                .map_err(sdk_to_km_error)?;
                            apply_team_members(
                                keeper,
                                &existing_tuid,
                                &change.before,
                                &change.after,
                                &merged,
                                true,
                                &user_email_by_ref,
                                &role_id_by_ref,
                            )
                            .await?;
                            existing_tuid
                        } else {
                            if let Err(err) = keeper
                                .enterprise()
                                .teams_api()
                                .approve_all_queued(re, rs, rv)
                                .await
                            {
                                // Tolerate queue approval failure.
                                eprintln!("warning: failed to approve all queued teams: {}", redact_str(&err.to_string()));
                            }
                            let tuid = keeper
                                .enterprise()
                                .teams_api()
                                .create(&name, node_arg.as_deref(), re, rs, rv)
                                .await
                                .map_err(sdk_to_km_error)?;
                            apply_team_members(
                                keeper,
                                &tuid,
                                &change.before,
                                &change.after,
                                &merged,
                                true,
                                &user_email_by_ref,
                                &role_id_by_ref,
                            )
                            .await?;
                            live_team_by_name.insert(name.to_lowercase(), tuid.clone());
                            tuid
                        };
                        team_uid_by_ref.insert(leaf, kuid.clone());
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "scim_user" => {
                        let email = non_empty_str(&merged, "email")
                            .unwrap_or(&change.title)
                            .to_string();
                        let display = non_empty_str(&merged, "display_name")
                            .or_else(|| non_empty_str(&merged, "full_name"))
                            .map(ToOwned::to_owned);
                        let job_title = non_empty_str(&merged, "job_title").map(ToOwned::to_owned);
                        let node_arg = non_empty_str(&merged, "node_uid_ref")
                            .map(strip_enterprise_ref)
                            .map(|n| {
                                node_id_by_ref
                                    .get(n)
                                    .map(i64::to_string)
                                    .unwrap_or_else(|| n.to_string())
                            });
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-scim-user:{email}")))
                        } else if !is_create {
                            let target_kuid = change
                                .keeper_uid
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    KmError::capability(
                                        format!("scim_user update '{}' missing keeper_uid", change.title),
                                        None,
                                    )
                                })?
                                .to_string();
                            keeper
                                .enterprise()
                                .users_api()
                                .update(&email, display.as_deref(), job_title.as_deref())
                                .await
                                .map_err(sdk_to_km_error)?;
                            if change.after.contains_key("node_uid_ref")
                                && change.before.get("node_uid_ref")
                                    != change.after.get("node_uid_ref")
                            {
                                if let Some(ref tn) = node_arg {
                                    keeper
                                        .enterprise()
                                        .users_api()
                                        .transfer(&email, tn)
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                }
                            }
                            reconcile_user_memberships(
                                keeper,
                                &email,
                                &change.before,
                                &change.after,
                                false,
                                &role_id_by_ref,
                                &team_uid_by_ref,
                            )
                            .await?;
                            target_kuid
                        } else if let Some(&existing_uid) =
                            live_user_by_email.get(&email.to_lowercase())
                        {
                            if display.is_some() || job_title.is_some() {
                                keeper
                                    .enterprise()
                                    .users_api()
                                    .update(&email, display.as_deref(), job_title.as_deref())
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            reconcile_user_memberships(
                                keeper,
                                &email,
                                &change.before,
                                &change.after,
                                true,
                                &role_id_by_ref,
                                &team_uid_by_ref,
                            )
                            .await?;
                            existing_uid.to_string()
                        } else {
                            let created_uid = keeper
                                .enterprise()
                                .users_api()
                                .invite(
                                    &email,
                                    node_arg.as_deref(),
                                    display.as_deref(),
                                    job_title.as_deref(),
                                )
                                .await
                                .map_err(sdk_to_km_error)?;
                            reconcile_user_memberships(
                                keeper,
                                &email,
                                &change.before,
                                &change.after,
                                true,
                                &role_id_by_ref,
                                &team_uid_by_ref,
                            )
                            .await?;
                            live_user_by_email.insert(email.to_lowercase(), created_uid);
                            created_uid.to_string()
                        };
                        user_email_by_ref.insert(leaf, email);
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "scim_push" => {
                        let prefix = non_empty_str(&merged, "prefix").unwrap_or("");
                        let unique_groups = merged
                            .get("unique_groups")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let node_id = merged
                            .get("node_id")
                            .and_then(|v| {
                                v.as_i64().or_else(|| {
                                    v.as_str().and_then(|s| {
                                        s.parse::<i64>().ok().or_else(|| {
                                            node_id_by_ref.get(strip_enterprise_ref(s)).copied()
                                        })
                                    })
                                })
                            })
                            .unwrap_or(0);

                        let mut token_redacted = false;
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-scim:{uid_ref}")))
                        } else if let Some(existing_id) =
                            change.keeper_uid.as_deref().and_then(|s| s.parse::<i64>().ok())
                        {
                            keeper
                                .enterprise()
                                .scim()
                                .edit(existing_id, Some(prefix), Some(unique_groups))
                                .await
                                .map_err(sdk_to_km_error)?;
                            existing_id.to_string()
                        } else {
                            if node_id <= 0 {
                                return Err(KmError::capability(
                                    "scim_push create requires a valid numeric node_id",
                                    None,
                                ));
                            }
                            let (scim_id, provisioning_token) = keeper
                                .enterprise()
                                .scim()
                                .create(node_id, prefix, unique_groups)
                                .await
                                .map_err(sdk_to_km_error)?;
                            let _redacted_secret = Zeroizing::new(provisioning_token);
                            token_redacted = true;
                            scim_id.to_string()
                        };
                        let mut outcome = make_outcome(&change, kuid, action, dry_run);
                        if token_redacted {
                            outcome.details.insert(
                                "provisioning_token_redacted".to_string(),
                                Value::Bool(true),
                            );
                        }
                        outcomes.push(outcome);
                    }
                    other => {
                        return Err(KmError::capability(
                            format!("unsupported SCIM resource_type '{other}'"),
                            None,
                        ));
                    }
                }
            }
            ChangeKind::Delete => {
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                if !dry_run {
                    match change.resource_type.as_str() {
                        "scim_push" => {
                            let scim_id = kuid.trim().parse::<i64>().map_err(|_| {
                                KmError::capability(
                                    format!(
                                        "scim_push delete '{}' requires valid numeric keeper_uid",
                                        change.title
                                    ),
                                    None,
                                )
                            })?;
                            keeper
                                .enterprise()
                                .scim()
                                .delete(scim_id)
                                .await
                                .map_err(sdk_to_km_error)?;
                        }
                        "scim_node" => {
                            let target = kuid.trim();
                            if target.is_empty() {
                                return Err(KmError::capability(
                                    format!("scim_node delete '{}' missing keeper_uid", change.title),
                                    None,
                                ));
                            }
                            keeper
                                .enterprise()
                                .nodes()
                                .delete(target, false)
                                .await
                                .map_err(sdk_to_km_error)?;
                        }
                        "scim_role" => {
                            let target = kuid.trim();
                            if target.is_empty() {
                                return Err(KmError::capability(
                                    format!("scim_role delete '{}' missing keeper_uid", change.title),
                                    None,
                                ));
                            }
                            keeper
                                .enterprise()
                                .roles_api()
                                .delete(target)
                                .await
                                .map_err(sdk_to_km_error)?;
                        }
                        "scim_team" => {
                            let target = kuid.trim();
                            if target.is_empty() {
                                return Err(KmError::capability(
                                    format!("scim_team delete '{}' missing keeper_uid", change.title),
                                    None,
                                ));
                            }
                            let live_teams = keeper
                                .enterprise()
                                .teams_api()
                                .list()
                                .await
                                .map_err(sdk_to_km_error)?;
                            if !live_teams.iter().any(|t| t.team_uid == target) {
                                return Err(KmError::Ownership {
                                    reason: format!(
                                        "scim_team '{target}' no longer exists by exact team_uid; refusing name fallback delete"
                                    ),
                                    uid_ref: change.uid_ref.clone(),
                                    next_action: Some("re-run plan to refresh enterprise state".to_string()),
                                });
                            }
                            keeper
                                .enterprise()
                                .teams_api()
                                .delete(target)
                                .await
                                .map_err(sdk_to_km_error)?;
                        }
                        "scim_user" => {
                            let email = non_empty_str(&change.before, "email").ok_or_else(|| {
                                KmError::capability(
                                    format!("scim_user delete '{}' missing before.email", change.title),
                                    None,
                                )
                            })?;
                            keeper
                                .enterprise()
                                .users_api()
                                .delete(email)
                                .await
                                .map_err(sdk_to_km_error)?;
                        }
                        other => {
                            return Err(KmError::capability(
                                format!("unsupported SCIM delete resource_type '{other}'"),
                                None,
                            ));
                        }
                    }
                }
                outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
            }
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 6. `msp-environment.v1` & 7. `msp-target-admin-bootstrap.v1`
// ============================================================================

fn parse_msp_addons(payload: &Map<String, Value>) -> Vec<McAddOnInput> {
    payload
        .get("addons")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_object)
                .filter_map(|a| {
                    let name = non_empty_str(a, "name")?.to_string();
                    let seats = a
                        .get("seats")
                        .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                        .map(|n| {
                            if n >= km_core::domains_enterprise_msp::MSP_UNLIMITED_SEATS {
                                -1
                            } else {
                                n as i32
                            }
                        })
                        .filter(|&n| n != 0);
                    Some(McAddOnInput { name, seats })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Extract an explicit managed-company paused/active intent from a manifest row.
/// Returns `Some(true)` for `"paused"` / `"suspended"` / `paused: true`,
/// `Some(false)` for `"active"` / `"resumed"` / `paused: false`, or `None` when omitted.
fn desired_mc_paused_state(payload: &Map<String, Value>) -> Option<bool> {
    if let Some(b) = payload.get("paused").and_then(Value::as_bool) {
        return Some(b);
    }
    for key in ["status", "state"] {
        if let Some(raw) = non_empty_str(payload, key) {
            match raw.to_ascii_lowercase().as_str() {
                "paused" | "pause" | "suspended" | "expired" => return Some(true),
                "active" | "resumed" | "resume" | "enabled" => return Some(false),
                _ => {}
            }
        }
    }
    None
}

fn record_has_km_marker(rec: &Record) -> bool {
    rec.custom_fields.iter().any(|cf| {
        if is_reserved_marker_label(&cf.label) || is_reserved_marker_label(&cf.field_type) {
            cf.first_value_str()
                .and_then(decode_marker)
                .and_then(|m| {
                    m.get("manager")
                        .and_then(Value::as_str)
                        .map(km_core::is_supported_marker_manager_name)
                })
                .unwrap_or(false)
        } else {
            false
        }
    })
}

/// Delete all `__km_mc:<mc_id>` Vault sidecar ownership markers in `folder_uid`
/// so managed-company removal leaves zero leaked Vault records.
async fn cleanup_mc_sidecar_markers(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    mc_id: i32,
) {
    if folder_uid.is_none() {
        return;
    }
    let expected_title = format!("__km_mc:{mc_id}");
    let expected_uid_ref = format!("mc:{mc_id}");
    let mut uids_to_delete: BTreeSet<String> = BTreeSet::new();

    if let Ok(rows) = read_marked_vault_rows(keeper, folder_uid, "", "msp_mc_ownership").await {
        for r in rows {
            let matches_id =
                r.get("mc_enterprise_id").and_then(Value::as_i64) == Some(i64::from(mc_id));
            let matches_ref = non_empty_str(&r, "uid_ref")
                .is_some_and(|u| u.eq_ignore_ascii_case(&expected_uid_ref));
            if matches_id || matches_ref {
                if let Some(sidecar_uid) = non_empty_str(&r, "keeper_uid") {
                    uids_to_delete.insert(sidecar_uid.to_string());
                }
            }
        }
    }

    if let Ok(records) = keeper.vault().records().list().await {
        for rec in &records {
            if !record_in_scope(rec, folder_uid) {
                continue;
            }
            if rec.title.trim().eq_ignore_ascii_case(&expected_title) && record_has_km_marker(rec) {
                uids_to_delete.insert(rec.uid.clone());
            }
        }
    }

    for uid in uids_to_delete {
        if let Err(err) = delete_marked_vault_row(keeper, &uid).await {
            // Tolerate delete failure
            eprintln!("warning: failed to delete marked vault row: {}", redact_str(&err.to_string()));
        }
    }
}

async fn discover_msp_environment(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    _doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let companies = keeper
        .enterprise()
        .msp()
        .list_companies()
        .await
        .map_err(sdk_to_km_error)?;
    let ownership_rows =
        read_marked_vault_rows(keeper, folder_uid, manifest_name, "msp_mc_ownership").await?;
    let mut marker_by_mc_id: HashMap<i32, Map<String, Value>> = HashMap::new();
    for r in ownership_rows {
        if let Some(mc_id) = r.get("mc_enterprise_id").and_then(Value::as_i64) {
            if let Some(m) = r.get("marker").and_then(Value::as_object) {
                marker_by_mc_id.insert(mc_id as i32, m.clone());
            } else {
                let mgr = non_empty_str(&r, "manager")
                    .unwrap_or(MANAGER_NAME)
                    .to_string();
                let mut fallback = Map::new();
                fallback.insert("manager".to_string(), Value::String(mgr));
                marker_by_mc_id.insert(mc_id as i32, fallback);
            }
        }
    }

    let mut out = Vec::with_capacity(companies.len());
    for c in companies {
        let addons: Vec<Value> = c
            .add_ons
            .iter()
            .filter(|a| a.is_enabled && !a.included_in_product)
            .map(|a| json!({ "name": a.name, "seats": a.seats }))
            .collect();
        let file_plan = if c.file_plan_type.trim().is_empty() {
            Value::Null
        } else {
            Value::String(c.file_plan_type)
        };
        let status = if c.is_expired { "paused" } else { "active" };
        let mut row = Map::new();
        row.insert("mc_enterprise_id".to_string(), json!(c.mc_enterprise_id));
        row.insert("name".to_string(), Value::String(c.name));
        row.insert("plan".to_string(), Value::String(c.product_id));
        row.insert("seats".to_string(), json!(c.number_of_seats));
        row.insert("file_plan".to_string(), file_plan);
        row.insert("status".to_string(), Value::String(status.to_string()));
        row.insert("addons".to_string(), Value::Array(addons));
        if let Some(marker) = marker_by_mc_id.get(&c.mc_enterprise_id) {
            row.insert("marker".to_string(), Value::Object(marker.clone()));
            if let Some(mgr) = marker.get("manager") {
                row.insert("manager".to_string(), mgr.clone());
            }
        }
        out.push(Value::Object(row));
    }
    Ok(json!({ "managed_companies": out }))
}

fn resolve_live_mc_state(
    live_state_by_mc_id: &HashMap<i32, (bool, i32)>,
    mc_id: i32,
) -> Result<(bool, i32), KmError> {
    live_state_by_mc_id.get(&mc_id).copied().ok_or_else(|| {
        KmError::capability(
            format!("managed_company {mc_id} absent from live list_companies() response; refusing pause/resume"),
            None,
        )
    })
}

async fn apply_msp_environment(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let manifest_manager = doc
        .as_object()
        .and_then(|o| non_empty_str(o, "manager"))
        .unwrap_or(MANAGER_NAME)
        .to_string();

    let mut raw_mc_by_name: HashMap<String, Map<String, Value>> = HashMap::new();
    if let Some(arr) = doc.get("managed_companies").and_then(Value::as_array) {
        for item in arr {
            if let Some(obj) = item.as_object() {
                if let Some(n) = non_empty_str(obj, "name") {
                    raw_mc_by_name.insert(n.to_lowercase(), obj.clone());
                }
            }
        }
    }

    let ordered = ordered_plan_changes(plan);
    let needs_live_pause_map = !dry_run
        && ordered.iter().any(|c| {
            matches!(c.kind, ChangeKind::Update | ChangeKind::Noop)
                && (desired_mc_paused_state(&c.after).is_some()
                    || raw_mc_by_name
                        .get(
                            &non_empty_str(&c.after, "name")
                                .unwrap_or(&c.title)
                                .to_lowercase(),
                        )
                        .and_then(desired_mc_paused_state)
                        .is_some())
        });
    let mut live_state_by_mc_id: HashMap<i32, (bool, i32)> = HashMap::new();
    if needs_live_pause_map {
        let companies = keeper
            .enterprise()
            .msp()
            .list_companies()
            .await
            .map_err(sdk_to_km_error)?;
        for c in companies {
            live_state_by_mc_id
                .insert(c.mc_enterprise_id, (c.is_expired, c.number_of_seats));
        }
    }

    let mut outcomes = Vec::new();
    for change in ordered {
        match change.kind {
            ChangeKind::Skip => continue,
            ChangeKind::Noop => {
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                let name = non_empty_str(&change.after, "name")
                    .unwrap_or(&change.title)
                    .to_string();
                let desired_pause = desired_mc_paused_state(&change.after).or_else(|| {
                    raw_mc_by_name
                        .get(&name.to_lowercase())
                        .and_then(desired_mc_paused_state)
                });
                let mut transition: Option<&'static str> = None;
                if let (false, Some(want_paused), Ok(mc_id)) =
                    (dry_run, desired_pause, kuid.parse::<i32>())
                {
                    let (currently_paused, live_seats) =
                        resolve_live_mc_state(&live_state_by_mc_id, mc_id)?;
                    if want_paused && !currently_paused {
                        keeper
                            .enterprise()
                            .msp()
                            .pause_company(mc_id)
                            .await
                            .map_err(sdk_to_km_error)?;
                        live_state_by_mc_id.insert(mc_id, (true, live_seats));
                        transition = Some("paused");
                    } else if !want_paused && currently_paused {
                        let seats_opt = change
                            .after
                            .get("seats")
                            .and_then(Value::as_i64)
                            .map(|n| {
                                if n >= km_core::domains_enterprise_msp::MSP_UNLIMITED_SEATS {
                                    -1
                                } else {
                                    n as i32
                                }
                            })
                            .or(Some(live_seats));
                        keeper
                            .enterprise()
                            .msp()
                            .resume_company(mc_id, seats_opt)
                            .await
                            .map_err(sdk_to_km_error)?;
                        live_state_by_mc_id.insert(mc_id, (false, seats_opt.unwrap_or(live_seats)));
                        transition = Some("resumed");
                    }
                }
                let action = if transition.is_some() { "update" } else { "noop" };
                let mut outcome = make_outcome(&change, kuid, action, dry_run);
                if let Some(tr) = transition {
                    outcome
                        .details
                        .insert("state_transition".to_string(), Value::String(tr.to_string()));
                }
                outcomes.push(outcome);
            }
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    dry_run,
                ));
            }
            ChangeKind::Create | ChangeKind::Update => {
                let is_create = change.kind == ChangeKind::Create;
                let action = if is_create { "create" } else { "update" };
                let mut merged = change.before.clone();
                for (k, v) in &change.after {
                    merged.insert(k.clone(), v.clone());
                }
                let name = non_empty_str(&merged, "name")
                    .unwrap_or(&change.title)
                    .to_string();
                let desired_pause = desired_mc_paused_state(&merged).or_else(|| {
                    raw_mc_by_name
                        .get(&name.to_lowercase())
                        .and_then(desired_mc_paused_state)
                });
                let product_id = non_empty_str(&merged, "plan").unwrap_or("business");
                let seats_i64 = merged
                    .get("seats")
                    .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                    .unwrap_or(1);
                let seats = if seats_i64 >= km_core::domains_enterprise_msp::MSP_UNLIMITED_SEATS {
                    -1
                } else {
                    seats_i64 as i32
                };
                let norm_fp = km_core::domains_enterprise_msp::normalise_msp_file_plan(
                    merged.get("file_plan"),
                );
                let file_plan = norm_fp.as_str().filter(|s| !s.is_empty());
                let addons = parse_msp_addons(&merged);

                let mut transition: Option<&'static str> = None;
                let kuid = if dry_run {
                    change
                        .keeper_uid
                        .clone()
                        .unwrap_or_else(|| stable_uid(&format!("dry-mc:{name}")))
                } else if is_create {
                    let mc_id = keeper
                        .enterprise()
                        .msp()
                        .add_company(&name, None, product_id, seats, file_plan, &addons)
                        .await
                        .map_err(sdk_to_km_error)?;
                    if desired_pause == Some(true) {
                        keeper
                            .enterprise()
                            .msp()
                            .pause_company(mc_id)
                            .await
                            .map_err(sdk_to_km_error)?;
                        transition = Some("paused");
                    }
                    if folder_uid.is_some() {
                        let mut marker_payload = Map::new();
                        marker_payload.insert("mc_enterprise_id".to_string(), json!(mc_id));
                        marker_payload.insert(
                            "manager".to_string(),
                            Value::String(manifest_manager.clone()),
                        );
                        write_marked_vault_row(
                            keeper,
                            folder_uid,
                            None,
                            &format!("__km_mc:{mc_id}"),
                            &format!("mc:{mc_id}"),
                            &plan.manifest_name,
                            "msp_mc_ownership",
                            &marker_payload,
                        )
                        .await?;
                    }
                    if let Err(err) = keeper.enterprise().sync_data().await {
        // Tolerate sync error
        eprintln!("warning: failed to sync enterprise data: {}", redact_str(&err.to_string()));
    }
                    mc_id.to_string()
                } else {
                    let mc_id = change
                        .keeper_uid
                        .as_deref()
                        .and_then(|s| s.parse::<i32>().ok())
                        .ok_or_else(|| {
                            KmError::capability(
                                "managed_company update missing numeric mc_enterprise_id",
                                None,
                            )
                        })?;
                    keeper
                        .enterprise()
                        .msp()
                        .update_company(
                            mc_id,
                            Some(&name),
                            Some(product_id),
                            Some(seats),
                            file_plan,
                            None,
                            Some(&addons),
                        )
                        .await
                        .map_err(sdk_to_km_error)?;
                    if let Some(want_paused) = desired_pause {
                        let currently_paused = live_state_by_mc_id
                            .get(&mc_id)
                            .map(|(exp, _)| *exp)
                            .unwrap_or(!want_paused);
                        if want_paused && !currently_paused {
                            keeper
                                .enterprise()
                                .msp()
                                .pause_company(mc_id)
                                .await
                                .map_err(sdk_to_km_error)?;
                            live_state_by_mc_id.insert(mc_id, (true, seats));
                            transition = Some("paused");
                        } else if !want_paused && currently_paused {
                            keeper
                                .enterprise()
                                .msp()
                                .resume_company(mc_id, Some(seats))
                                .await
                                .map_err(sdk_to_km_error)?;
                            live_state_by_mc_id.insert(mc_id, (false, seats));
                            transition = Some("resumed");
                        }
                    }
                    if folder_uid.is_some() {
                        let existing_sidecar =
                            read_marked_vault_rows(keeper, folder_uid, "", "msp_mc_ownership")
                                .await
                                .ok()
                                .and_then(|rows| {
                                    rows.into_iter().find_map(|r| {
                                        if r.get("mc_enterprise_id").and_then(Value::as_i64)
                                            == Some(i64::from(mc_id))
                                        {
                                            non_empty_str(&r, "keeper_uid").map(ToOwned::to_owned)
                                        } else {
                                            None
                                        }
                                    })
                                });
                        let mut marker_payload = Map::new();
                        marker_payload.insert("mc_enterprise_id".to_string(), json!(mc_id));
                        marker_payload.insert(
                            "manager".to_string(),
                            Value::String(manifest_manager.clone()),
                        );
                        write_marked_vault_row(
                            keeper,
                            folder_uid,
                            existing_sidecar.as_deref(),
                            &format!("__km_mc:{mc_id}"),
                            &format!("mc:{mc_id}"),
                            &plan.manifest_name,
                            "msp_mc_ownership",
                            &marker_payload,
                        )
                        .await?;
                    }
                    if let Err(err) = keeper.enterprise().sync_data().await {
        // Tolerate sync error
        eprintln!("warning: failed to sync enterprise data: {}", redact_str(&err.to_string()));
    }
                    mc_id.to_string()
                };
                let mut outcome = make_outcome(&change, kuid, action, dry_run);
                if let Some(tr) = transition {
                    outcome
                        .details
                        .insert("state_transition".to_string(), Value::String(tr.to_string()));
                }
                outcomes.push(outcome);
            }
            ChangeKind::Delete => {
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                if !dry_run {
                    if let Ok(mc_id) = kuid.parse::<i32>() {
                        keeper
                            .enterprise()
                            .msp()
                            .remove_company(mc_id)
                            .await
                            .map_err(sdk_to_km_error)?;
                        cleanup_mc_sidecar_markers(keeper, folder_uid, mc_id).await;
                        if let Err(err) = keeper.enterprise().sync_data().await {
        // Tolerate sync error
        eprintln!("warning: failed to sync enterprise data: {}", redact_str(&err.to_string()));
    }
                    }
                }
                outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
            }
        }
    }
    Ok(outcomes)
}

const BOOTSTRAP_STASH_RTYPE: &str = "msp_target_admin_bootstrap";

/// RFC 4648 unpadded Base32 encoder for TOTP `otpauth://` seed formatting.
fn encode_base32_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn percent_encode_totp_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'@' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn extract_bootstrap_target_mc_spec(
    doc: &Value,
    row: Option<&Map<String, Value>>,
) -> Option<String> {
    let from_val = |v: &Value| -> Option<String> {
        match v {
            Value::String(s) => {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_string())
            }
            Value::Number(n) => n.as_i64().map(|i| i.to_string()),
            _ => None,
        }
    };
    if let Some(r) = row {
        for k in ["target_mc", "mc_enterprise_id", "mc_id"] {
            if let Some(v) = r.get(k).and_then(from_val) {
                return Some(v);
            }
        }
    }
    if let Some(obj) = doc.as_object() {
        for k in ["target_mc", "mc_enterprise_id", "mc_id"] {
            if let Some(v) = obj.get(k).and_then(from_val) {
                return Some(v);
            }
        }
    }
    None
}

fn resolve_bootstrap_entity_by_spec<Id: Copy + Eq + std::fmt::Display + std::str::FromStr>(
    entries: &[(Id, &str)],
    spec: &str,
    entity_label: &str,
    not_found_msg: String,
    not_found_hint: Option<String>,
) -> Result<Id, KmError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(KmError::capability(not_found_msg, not_found_hint));
    }
    let parsed_id = (!trimmed.starts_with('+'))
        .then(|| trimmed.parse::<Id>().ok())
        .flatten();

    let id_matches: Vec<(Id, &str)> = entries
        .iter()
        .copied()
        .filter(|(id, _)| parsed_id.is_some_and(|want| *id == want))
        .collect();
    let name_matches: Vec<(Id, &str)> = entries
        .iter()
        .copied()
        .filter(|(_, name)| name.trim().eq_ignore_ascii_case(trimmed))
        .collect();

    if id_matches.len() == 1 {
        let (matched_id, _) = id_matches[0];
        if let Some((other_id, other_name)) = name_matches.iter().find(|(id, _)| *id != matched_id) {
            return Err(KmError::capability(
                format!(
                    "ambiguous {entity_label} '{trimmed}': numeric ID {matched_id} collides with {entity_label} '{other_name}' (ID {other_id})"
                ),
                Some(format!(
                    "rename the colliding {entity_label} or remove the duplicate identifier"
                )),
            ));
        }
        return Ok(matched_id);
    }
    if id_matches.len() > 1 {
        return Err(KmError::capability(
            format!("ambiguous {entity_label} '{trimmed}': multiple entries share numeric ID"),
            None,
        ));
    }
    if name_matches.len() == 1 {
        return Ok(name_matches[0].0);
    }
    if name_matches.len() > 1 {
        let ids = name_matches
            .iter()
            .map(|(id, _)| id.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(KmError::capability(
            format!("ambiguous {entity_label} '{trimmed}': duplicate name matches IDs [{ids}]"),
            Some(format!("specify an unambiguous numeric {entity_label} ID")),
        ));
    }
    Err(KmError::capability(not_found_msg, not_found_hint))
}

fn resolve_bootstrap_mc(companies: &[(i32, &str)], spec: &str) -> Result<i32, KmError> {
    let trimmed = spec.trim();
    resolve_bootstrap_entity_by_spec(
        companies,
        trimmed,
        "managed company",
        format!("managed company '{trimmed}' not found under parent MSP"),
        Some("create the managed company first via msp-environment.v1".into()),
    )
}

fn resolve_bootstrap_role(roles: &[(i64, &str)], spec: &str) -> Result<i64, KmError> {
    let trimmed = spec.trim();
    resolve_bootstrap_entity_by_spec(
        roles,
        trimmed,
        "bootstrap role",
        format!("requested bootstrap role '{trimmed}' not found in target Managed Company"),
        None,
    )
}

/// Resolve the target Managed Company `Keeper` session when `keeper` is an unswitched
/// parent MSP session, or reuse `keeper` directly when already scoped to the target MC.
async fn resolve_bootstrap_mc_keeper(
    keeper: &Keeper,
    doc: &Value,
    row: Option<&Map<String, Value>>,
) -> Result<(Option<Keeper>, Option<i32>), KmError> {
    let Some(spec) = extract_bootstrap_target_mc_spec(doc, row) else {
        return Ok((None, None));
    };
    if spec.eq_ignore_ascii_case("msp") {
        return Ok((None, None));
    }
    let parsed_id = (!spec.trim().starts_with('+'))
        .then(|| spec.trim().parse::<i32>().ok())
        .flatten();

    match keeper.enterprise().msp().list_companies().await {
        Ok(companies) => {
            let mc_entries: Vec<(i32, &str)> = companies
                .iter()
                .map(|c| (c.mc_enterprise_id, c.name.as_str()))
                .collect();
            let mc_id = resolve_bootstrap_mc(&mc_entries, &spec)?;
            let mc_keeper = keeper
                .enterprise()
                .msp()
                .login_to_mc(mc_id)
                .await
                .map_err(sdk_to_km_error)?;
            Ok((Some(mc_keeper), Some(mc_id)))
        }
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::InvalidOperation | ErrorKind::NotEnterprise
            ) =>
        {
            // `keeper` is already scoped to the target Managed Company (e.g. via KprProvider::with_target_mc).
            Ok((None, parsed_id))
        }
        Err(err) => Err(sdk_to_km_error(err)),
    }
}

fn find_desired_bootstrap_row<'a>(
    doc: &'a Value,
    uid_ref: &str,
    email: &str,
) -> Option<&'a Map<String, Value>> {
    let arr = doc.get("admin_bootstraps").and_then(Value::as_array)?;
    arr.iter().filter_map(Value::as_object).find(|r| {
        (!uid_ref.is_empty() && non_empty_str(r, "uid_ref") == Some(uid_ref))
            || (!email.is_empty()
                && non_empty_str(r, "email")
                    .is_some_and(|e| e.eq_ignore_ascii_case(email)))
    })
}

fn bootstrap_desired_role_spec(row: &Map<String, Value>) -> Option<String> {
    for k in ["role_name", "role"] {
        if let Some(v) = row.get(k) {
            match v {
                Value::String(s) if !s.trim().is_empty() => return Some(s.trim().to_string()),
                Value::Number(n) => {
                    if let Some(id) = n.as_i64() {
                        return Some(id.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// Grant the target admin role in `mc_keeper` to `email` (matching `role_name` / `role`
/// if specified, otherwise `"Keeper Administrator"` case-insensitively or the first admin role).
/// Returns `(role_granted, role_display_name, role_id_str)`.
async fn grant_bootstrap_admin_role(
    mc_keeper: &Keeper,
    email: &str,
    desired_role_spec: Option<&str>,
    want_admin: bool,
) -> Result<(bool, Option<String>, Option<String>), KmError> {
    if !want_admin && desired_role_spec.is_none() {
        return Ok((false, None, None));
    }

    mc_keeper
        .enterprise()
        .sync_data()
        .await
        .map_err(sdk_to_km_error)?;
    let roles = mc_keeper
        .enterprise()
        .roles_api()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    if roles.is_empty() {
        return Err(KmError::capability(
            "target Managed Company has no enterprise roles available for admin bootstrap",
            None,
        ));
    }

    let chosen_role = if let Some(spec) = desired_role_spec {
        let role_entries: Vec<(i64, &str)> = roles
            .iter()
            .map(|r| (r.role_id, r.display_name.as_str()))
            .collect();
        let chosen_id = resolve_bootstrap_role(&role_entries, spec)?;
        roles
            .iter()
            .find(|r| r.role_id == chosen_id)
            .cloned()
            .ok_or_else(|| {
                KmError::capability(
                    format!("requested bootstrap role '{spec}' not found in target Managed Company"),
                    None,
                )
            })?
    } else if let Some(ka) = roles
        .iter()
        .find(|r| r.display_name.trim().eq_ignore_ascii_case("Keeper Administrator"))
    {
        ka.clone()
    } else {
        let mut first_admin = None;
        for r in &roles {
            let rid = r.role_id.to_string();
            if let Ok(detail) = mc_keeper.enterprise().roles_api().get(&rid).await {
                if !detail.managed_nodes.is_empty() || !detail.privileges.is_empty() {
                    first_admin = Some(r.clone());
                    break;
                }
            }
        }
        first_admin
            .or_else(|| {
                roles
                    .iter()
                    .find(|r| r.display_name.to_ascii_lowercase().contains("admin"))
                    .cloned()
            })
            .ok_or_else(|| {
                KmError::capability(
                    "target Managed Company has no administrator role; refusing fallback to non-admin role",
                    Some("specify an explicit role_name or role ID in admin_bootstraps".to_string()),
                )
            })?
    };

    let role_id_str = chosen_role.role_id.to_string();
    let role_name = chosen_role.display_name.clone();
    let already_member = mc_keeper
        .enterprise()
        .roles_api()
        .get(&role_id_str)
        .await
        .map(|d| d.users.iter().any(|u| u.eq_ignore_ascii_case(email)))
        .unwrap_or(false);

    if !already_member {
        mc_keeper
            .enterprise()
            .roles_api()
            .add_user(&role_id_str, email)
            .await
            .map_err(sdk_to_km_error)?;
    }

    Ok((true, Some(role_name), Some(role_id_str)))
}

fn insert_unique_name_and_id(
    map: &mut HashMap<String, String>,
    name_lc: &str,
    id_key: &str,
    uref: String,
    context: &str,
) -> Result<(), KmError> {
    km_core::insert_unique(map, name_lc.to_string(), uref.clone(), context)?;
    if id_key != name_lc {
        km_core::insert_unique(map, id_key.to_string(), uref, context)?;
    }
    Ok(())
}

fn insert_role_enfs_unique(
    role_enfs: &mut HashMap<String, (String, HashMap<String, String>)>,
    rid_str: String,
    display_name: &str,
    emap: HashMap<String, String>,
) -> Result<(), KmError> {
    let disp_lc = display_name.to_lowercase();
    km_core::insert_unique(
        role_enfs,
        rid_str.clone(),
        (rid_str.clone(), emap.clone()),
        "policy role_enfs (role_id)",
    )?;
    if disp_lc != rid_str {
        km_core::insert_unique(
            role_enfs,
            disp_lc,
            (rid_str, emap),
            "policy role_enfs (display_name)",
        )?;
    }
    Ok(())
}

fn ensure_scim_unique_id<V: PartialEq>(
    map: &HashMap<String, V>,
    key: &str,
    id: &V,
    context: &str,
) -> Result<(), KmError> {
    if let Some(existing) = map.get(key) {
        if existing != id {
            return Err(KmError::Collision {
                reason: format!("conflicting duplicate key {:?} in {context}", key),
                uid_ref: None,
                next_action: Some(
                    "disambiguate conflicting live resource names and retry".to_string(),
                ),
            });
        }
    }
    Ok(())
}

fn insert_bootstrap_stash_email(
    by_email: &mut HashMap<String, String>,
    email: &str,
    rec_uid: String,
) -> Result<(), KmError> {
    km_core::insert_unique(
        by_email,
        email.to_lowercase(),
        rec_uid,
        "bootstrap_stash by_email",
    )
}

/// Read existing Vault credential stash records in `parent_keeper` indexed by
/// `(lowercase_email -> record_uid, uid_ref -> record_uid)`.
async fn read_bootstrap_stash_index(
    parent_keeper: &Keeper,
    folder_uid: Option<&str>,
) -> Result<(HashMap<String, String>, HashMap<String, String>), KmError> {
    let mut by_email = HashMap::new();
    let mut by_ref = HashMap::new();
    let Ok(records) = parent_keeper.vault().records().list().await else {
        return Ok((by_email, by_ref));
    };
    for rec in &records {
        if !rec.owner || !record_in_scope(rec, folder_uid) {
            continue;
        }
        let marker = rec.custom_fields.iter().find_map(|cf| {
            if is_reserved_marker_label(&cf.label) || is_reserved_marker_label(&cf.field_type) {
                cf.first_value_str().and_then(decode_marker)
            } else {
                None
            }
        });
        let Some(m) = marker else { continue };
        if !m
            .get("manager")
            .and_then(Value::as_str)
            .is_some_and(km_core::is_supported_marker_manager_name)
        {
            continue;
        }
        if m.get("resource_type").and_then(Value::as_str) != Some(BOOTSTRAP_STASH_RTYPE) {
            continue;
        }
        if let Some(uref) = m.get("uid_ref").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            by_ref.insert(uref.to_string(), rec.uid.clone());
        }
        if let Some(login) = rec.login.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            insert_bootstrap_stash_email(&mut by_email, login, rec.uid.clone())?;
        } else if let Some(em) = rec
            .notes
            .as_deref()
            .and_then(|n| serde_json::from_str::<Value>(n).ok())
            .and_then(|v| v.get("email").and_then(Value::as_str).map(ToOwned::to_owned))
        {
            insert_bootstrap_stash_email(&mut by_email, &em, rec.uid.clone())?;
        }
    }
    Ok((by_email, by_ref))
}

/// Create or update the parent MSP Vault `login` credential stash record for a
/// provisioned target MC admin without ever exposing secrets in outcomes or logs.
#[allow(clippy::too_many_arguments)]
async fn persist_bootstrap_stash_record(
    parent_keeper: &Keeper,
    target_folder: Option<&str>,
    existing_stash_uid: Option<&str>,
    uid_ref: &str,
    manifest_name: &str,
    email: &str,
    custom_title: Option<&str>,
    generated_password: Option<&keeper_core::secure::SecureString>,
    enrol_totp: bool,
    totp_issuer: &str,
    mc_id: Option<i32>,
    enterprise_user_id: i64,
    role_granted: Option<&str>,
) -> Result<Option<String>, KmError> {
    let clean_folder = target_folder.map(str::trim).filter(|s| !s.is_empty());
    let mut resolved_existing = existing_stash_uid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if resolved_existing.is_none() && clean_folder.is_some() {
        if let Err(err) = parent_keeper.vault().sync().await {
            // Tolerate sync error
            eprintln!("warning: failed to sync parent keeper vault: {}", redact_str(&err.to_string()));
        }
        let (by_email, by_ref) = read_bootstrap_stash_index(parent_keeper, clean_folder).await?;
        resolved_existing = by_ref
            .get(uid_ref)
            .cloned()
            .or_else(|| by_email.get(&email.to_lowercase()).cloned());
    }

    if resolved_existing.is_none() && clean_folder.is_none() {
        return Ok(None);
    }

    let title = custom_title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("MSP Target Admin \u{2014} {email}"));

    let mut notes_obj = Map::new();
    notes_obj.insert("uid_ref".to_string(), Value::String(uid_ref.to_string()));
    notes_obj.insert("email".to_string(), Value::String(email.to_string()));
    notes_obj.insert("enterprise_user_id".to_string(), json!(enterprise_user_id));
    if let Some(id) = mc_id {
        notes_obj.insert("mc_id".to_string(), json!(id));
    }
    if let Some(rname) = role_granted {
        notes_obj.insert("role_granted".to_string(), Value::String(rname.to_string()));
    }
    notes_obj.insert(
        "admin_role_granted".to_string(),
        Value::Bool(role_granted.is_some()),
    );
    let notes_json = serde_json::to_string(&notes_obj).unwrap_or_else(|_| "{}".to_string());

    let now = utc_timestamp();
    let marker = encode_marker(uid_ref, manifest_name, BOOTSTRAP_STASH_RTYPE, Some(&now));
    let marker_val = Value::String(serialize_marker(&marker));

    if let Some(kuid) = resolved_existing {
        let mut builder = parent_keeper
            .vault()
            .records()
            .update(&kuid)
            .title(&title)
            .username(email)
            .notes(&notes_json)
            .set_custom_field_value("text", MARKER_FIELD_LABEL, marker_val);
        if let Some(pw) = generated_password {
            builder = builder.password(pw.expose_secret());
        }
        builder.save().await.map_err(sdk_to_km_error)?;
        return Ok(Some(kuid));
    }

    let folder = clean_folder.expect("checked Some above when resolved_existing is None");
    let sdk_rt = commander_vault_record_type("login");
    let mut builder = parent_keeper
        .vault()
        .records()
        .create()
        .title(&title)
        .record_type(&sdk_rt)
        .folder(folder)
        .username(email)
        .notes(&notes_json)
        .set_custom_field_value("text", MARKER_FIELD_LABEL, marker_val);
    if let Some(pw) = generated_password {
        builder = builder.password(pw.expose_secret());
    }
    if enrol_totp {
        let seed_bytes = Zeroizing::new(keeper_crypto::random_bytes(20));
        let secret_b32 = Zeroizing::new(encode_base32_nopad(&seed_bytes));
        let iss_enc = percent_encode_totp_component(totp_issuer);
        let acct_enc = percent_encode_totp_component(email);
        let otpauth_uri = Zeroizing::new(format!(
            "otpauth://totp/{iss_enc}:{acct_enc}?secret={}&issuer={iss_enc}&algorithm=SHA1&digits=6&period=30",
            secret_b32.as_str()
        ));
        builder = builder.set_totp(otpauth_uri.as_str());
    }
    let rec = builder.save().await.map_err(sdk_to_km_error)?;
    Ok(Some(rec.uid))
}

async fn delete_bootstrap_stash_records(
    parent_keeper: &Keeper,
    folder_uid: Option<&str>,
    explicit_stash_uid: Option<&str>,
    uid_ref: &str,
    email: &str,
) -> Result<bool, KmError> {
    let mut to_delete: BTreeSet<String> = BTreeSet::new();
    if let Some(uid) = explicit_stash_uid.map(str::trim).filter(|s| !s.is_empty()) {
        to_delete.insert(uid.to_string());
    }
    if folder_uid.is_some() {
        if let Err(err) = parent_keeper.vault().sync().await {
            // Tolerate sync error
            eprintln!("warning: failed to sync parent keeper vault: {}", redact_str(&err.to_string()));
        }
        let (by_email, by_ref) = read_bootstrap_stash_index(parent_keeper, folder_uid).await?;
        if !uid_ref.is_empty() {
            if let Some(u) = by_ref.get(uid_ref) {
                to_delete.insert(u.clone());
            }
        }
        if !email.is_empty() {
            if let Some(u) = by_email.get(&email.to_lowercase()) {
                to_delete.insert(u.clone());
            }
        }
    }
    let mut deleted_any = false;
    for uid in to_delete {
        if delete_marked_vault_row(parent_keeper, &uid).await.is_ok() {
            deleted_any = true;
        }
    }
    Ok(deleted_any)
}

async fn discover_msp_bootstrap(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    _manifest_name: &str,
) -> Result<Value, KmError> {
    let desired_rows: Vec<&Map<String, Value>> = doc
        .get("admin_bootstraps")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    let first_row = desired_rows.first().copied();

    let (mc_keeper_opt, _mc_id) = resolve_bootstrap_mc_keeper(keeper, doc, first_row).await?;
    let mc_keeper = mc_keeper_opt.as_ref().unwrap_or(keeper);

    mc_keeper
        .enterprise()
        .sync_data()
        .await
        .map_err(sdk_to_km_error)?;
    let users = mc_keeper
        .enterprise()
        .users_api()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    let roles = mc_keeper
        .enterprise()
        .roles_api()
        .list()
        .await
        .map_err(sdk_to_km_error)?;

    // Build user -> roles membership map and identify admin roles in target MC.
    let mut roles_by_email: HashMap<String, Vec<(i64, String, bool)>> = HashMap::new();
    for r in &roles {
        let rid_str = r.role_id.to_string();
        if let Ok(detail) = mc_keeper.enterprise().roles_api().get(&rid_str).await {
            let is_admin_role = r
                .display_name
                .trim()
                .eq_ignore_ascii_case("Keeper Administrator")
                || !detail.managed_nodes.is_empty()
                || !detail.privileges.is_empty();
            for u_email in detail.users {
                roles_by_email.entry(u_email.to_lowercase()).or_default().push((
                    r.role_id,
                    r.display_name.clone(),
                    is_admin_role,
                ));
            }
        }
    }

    let stash_lookup = if folder_uid.is_some() {
        if let Err(err) = keeper.vault().sync().await {
        // Tolerate sync error to allow offline discovery from local cache.
        eprintln!("warning: failed to sync vault before reading marked rows: {}", redact_str(&err.to_string()));
    }
        read_bootstrap_stash_index(keeper, folder_uid).await?.0
    } else {
        HashMap::new()
    };

    let mut out: Vec<Value> = Vec::with_capacity(users.len());
    for u in users {
        let email_lc = u.username.to_lowercase();
        let assigned = roles_by_email.get(&email_lc);
        let has_any_admin_role = assigned
            .map(|list| list.iter().any(|(_, _, is_adm)| *is_adm))
            .unwrap_or(false);

        // Check if this user corresponds to a manifest bootstrap row whose required
        // admin role has NOT yet been granted; if incomplete, omit from live `users`
        // so `plan` emits `Create` to finish granting the role + stash record.
        if let Some(d_row) = desired_rows.iter().copied().find(|r| {
            non_empty_str(r, "email").is_some_and(|e| e.eq_ignore_ascii_case(&u.username))
        }) {
            let want_admin = d_row.get("admin").and_then(Value::as_bool).unwrap_or(true);
            let role_spec = bootstrap_desired_role_spec(d_row);
            let role_satisfied = if let Some(ref spec) = role_spec {
                assigned
                    .map(|list| {
                        list.iter().any(|(rid, rname, _)| {
                            rid.to_string() == *spec
                                || rname.trim().eq_ignore_ascii_case(spec)
                        })
                    })
                    .unwrap_or(false)
            } else if want_admin {
                has_any_admin_role
            } else {
                true
            };

            if !role_satisfied {
                continue;
            }
        }

        let role_names: Vec<Value> = assigned
            .map(|list| {
                list.iter()
                    .map(|(_, rname, _)| Value::String(rname.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let mut user_obj = Map::new();
        user_obj.insert("email".to_string(), Value::String(u.username));
        user_obj.insert(
            "keeper_uid".to_string(),
            Value::String(u.enterprise_user_id.to_string()),
        );
        user_obj.insert(
            "status".to_string(),
            Value::String(format!("{:?}", u.status).to_lowercase()),
        );
        user_obj.insert(
            "admin_role_granted".to_string(),
            Value::Bool(has_any_admin_role),
        );
        user_obj.insert("roles".to_string(), Value::Array(role_names));
        if let Some(stash_uid) = stash_lookup.get(&email_lc) {
            user_obj.insert(
                "stash_record_uid".to_string(),
                Value::String(stash_uid.clone()),
            );
        }
        out.push(Value::Object(user_obj));
    }

    Ok(json!({ "users": out }))
}

async fn apply_msp_bootstrap(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let mut outcomes = Vec::new();
    for change in ordered_plan_changes(plan) {
        match change.kind {
            ChangeKind::Skip => continue,
            ChangeKind::Noop => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    dry_run,
                ));
            }
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    dry_run,
                ));
            }
            ChangeKind::Create | ChangeKind::Update => {
                let action = if change.kind == ChangeKind::Create {
                    "create"
                } else {
                    "update"
                };
                let uid_ref = change.uid_ref.clone().unwrap_or_default();
                let mut merged = change.before.clone();
                for (k, v) in &change.after {
                    merged.insert(k.clone(), v.clone());
                }
                let email = non_empty_str(&merged, "email")
                    .unwrap_or(&change.title)
                    .to_string();
                let raw_row = find_desired_bootstrap_row(doc, &uid_ref, &email);
                if let Some(r) = raw_row {
                    for (k, v) in r {
                        merged.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }

                let full_name = non_empty_str(&merged, "name").map(ToOwned::to_owned);
                let node = non_empty_str(&merged, "node").map(ToOwned::to_owned);
                let job_title = non_empty_str(&merged, "job_title").map(ToOwned::to_owned);
                let want_admin = merged.get("admin").and_then(Value::as_bool).unwrap_or(true);
                let desired_role_spec = bootstrap_desired_role_spec(&merged);
                let enrol_totp = merged
                    .get("enrol_totp")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let totp_issuer = non_empty_str(&merged, "totp_issuer")
                    .unwrap_or("Keeper Manifest")
                    .to_string();
                let stash_folder = non_empty_str(&merged, "stash_folder_uid")
                    .or_else(|| non_empty_str(&merged, "folder"))
                    .or(folder_uid);
                let stash_title = non_empty_str(&merged, "stash_record_title")
                    .or_else(|| non_empty_str(&merged, "record_title"));
                let explicit_stash_uid = non_empty_str(&merged, "stashed_record_uid")
                    .or_else(|| non_empty_str(&merged, "stash_record_uid"));

                if dry_run {
                    let kuid = change
                        .keeper_uid
                        .clone()
                        .unwrap_or_else(|| stable_uid(&format!("dry-bootstrap:{email}")));
                    let mut outcome = make_outcome(&change, kuid, action, true);
                    outcome.details.insert(
                        "admin_role_granted".to_string(),
                        Value::Bool(want_admin || desired_role_spec.is_some()),
                    );
                    outcomes.push(outcome);
                } else {
                    let (mc_keeper_opt, mc_id) =
                        resolve_bootstrap_mc_keeper(keeper, doc, Some(&merged)).await?;
                    let mc_keeper = mc_keeper_opt.as_ref().unwrap_or(keeper);

                    let res = mc_keeper
                        .enterprise()
                        .users_api()
                        .provision_active(ProvisionActiveInput {
                            email: email.clone(),
                            full_name,
                            node,
                            job_title,
                        })
                        .await
                        .map_err(sdk_to_km_error)?;

                    let generated_pw = res.generated_password;
                    let has_generated_pw = generated_pw.is_some();

                    let (admin_role_granted, role_granted_name, _role_id) =
                        grant_bootstrap_admin_role(
                            mc_keeper,
                            &email,
                            desired_role_spec.as_deref(),
                            want_admin,
                        )
                        .await?;

                    let stash_uid = persist_bootstrap_stash_record(
                        keeper,
                        stash_folder,
                        explicit_stash_uid,
                        if uid_ref.is_empty() { &email } else { &uid_ref },
                        &plan.manifest_name,
                        &email,
                        stash_title,
                        generated_pw.as_ref(),
                        enrol_totp,
                        &totp_issuer,
                        mc_id,
                        res.enterprise_user_id,
                        role_granted_name.as_deref(),
                    )
                    .await?;
                    drop(generated_pw);

                    let mut outcome = make_outcome(
                        &change,
                        res.enterprise_user_id.to_string(),
                        action,
                        false,
                    );
                    outcome.details.insert(
                        "already_existed".to_string(),
                        Value::Bool(res.already_existed),
                    );
                    outcome.details.insert(
                        "password_redacted".to_string(),
                        Value::Bool(has_generated_pw),
                    );
                    outcome.details.insert(
                        "admin_role_granted".to_string(),
                        Value::Bool(admin_role_granted),
                    );
                    if let Some(rname) = role_granted_name {
                        outcome
                            .details
                            .insert("role_granted".to_string(), Value::String(rname));
                    }
                    if let Some(suid) = stash_uid {
                        outcome
                            .details
                            .insert("stash_record_uid".to_string(), Value::String(suid));
                    }
                    outcomes.push(outcome);
                }
            }
            ChangeKind::Delete => {
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                let uid_ref = change.uid_ref.clone().unwrap_or_default();
                let mut merged = change.before.clone();
                for (k, v) in &change.after {
                    merged.insert(k.clone(), v.clone());
                }
                let raw_email = non_empty_str(&merged, "email")
                    .unwrap_or(&change.title)
                    .to_string();
                let raw_row = find_desired_bootstrap_row(doc, &uid_ref, &raw_email);
                if let Some(r) = raw_row {
                    for (k, v) in r {
                        merged.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
                let stash_folder = non_empty_str(&merged, "stash_folder_uid")
                    .or_else(|| non_empty_str(&merged, "folder"))
                    .or(folder_uid);
                let explicit_stash_uid = non_empty_str(&merged, "stashed_record_uid")
                    .or_else(|| non_empty_str(&merged, "stash_record_uid"));

                let mut user_deprovisioned = false;
                let mut stash_deleted = false;
                if !dry_run {
                    let (mc_keeper_opt, _mc_id) =
                        resolve_bootstrap_mc_keeper(keeper, doc, Some(&merged)).await?;
                    let mc_keeper = mc_keeper_opt.as_ref().unwrap_or(keeper);
                    if let Err(err) = mc_keeper.enterprise().sync_data().await {
                        // Tolerate sync error
                        eprintln!("warning: failed to sync mc_keeper enterprise data: {}", redact_str(&err.to_string()));
                    }

                    let resolved_email = if !raw_email.is_empty() && raw_email.contains('@') {
                        Some(raw_email.clone())
                    } else if !kuid.is_empty() {
                        mc_keeper
                            .enterprise()
                            .users_api()
                            .get(&kuid)
                            .await
                            .ok()
                            .map(|u| u.username)
                    } else {
                        None
                    };

                    if let Some(ref target_email) = resolved_email {
                        if plan.allow_delete {
                            match mc_keeper.enterprise().users_api().delete(target_email).await {
                                Ok(()) => user_deprovisioned = true,
                                Err(e) if e.kind() == ErrorKind::NotFound => {}
                                Err(_) => {
                                    // Active accounts cannot always be hard-deleted immediately; lock them cleanly.
                                    match mc_keeper.enterprise().users_api().lock(target_email).await
                                    {
                                        Ok(()) => user_deprovisioned = true,
                                        Err(le) if le.kind() == ErrorKind::NotFound => {}
                                        Err(le) => return Err(sdk_to_km_error(le)),
                                    }
                                }
                            }
                        } else {
                            match mc_keeper.enterprise().users_api().lock(target_email).await {
                                Ok(()) => user_deprovisioned = true,
                                Err(e) if e.kind() == ErrorKind::NotFound => {}
                                Err(e) => return Err(sdk_to_km_error(e)),
                            }
                        }
                    }

                    if plan.allow_delete {
                        stash_deleted = delete_bootstrap_stash_records(
                            keeper,
                            stash_folder,
                            explicit_stash_uid,
                            &uid_ref,
                            resolved_email.as_deref().unwrap_or(&raw_email),
                        )
                        .await?;
                    }
                }

                let mut outcome = make_outcome(&change, kuid, "delete", dry_run);
                if !dry_run {
                    outcome.details.insert(
                        "user_deprovisioned".to_string(),
                        Value::Bool(user_deprovisioned),
                    );
                    if stash_deleted {
                        outcome
                            .details
                            .insert("stash_deleted".to_string(), Value::Bool(true));
                    }
                }
                outcomes.push(outcome);
            }
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 8. `keeper-siem.v1` & 9. `keeper-integrations-events.v1`
// ============================================================================

fn parse_alert_frequency(val: Option<&Value>) -> AlertFrequency {
    let Some(v) = val else {
        return AlertFrequency::EveryOccurrence;
    };
    if let Some(obj) = v.as_object() {
        if let Ok(freq) = serde_json::from_value::<AlertFrequency>(Value::Object(obj.clone())) {
            return freq;
        }
    }
    let Some(raw) = v.as_str() else {
        return AlertFrequency::EveryOccurrence;
    };
    let text = raw.trim();
    if let Some((cnt_s, unit_s)) = text.split_once(':') {
        let count = cnt_s.trim().parse::<u32>().unwrap_or(1).max(1);
        match unit_s.trim().to_ascii_lowercase().as_str() {
            "event" | "events" | "occurrence" => {
                if count <= 1 {
                    AlertFrequency::EveryOccurrence
                } else {
                    AlertFrequency::EveryNOccurrences(count)
                }
            }
            "minute" | "minutes" | "min" => AlertFrequency::Every {
                count,
                unit: FrequencyUnit::Minutes,
            },
            "hour" | "hours" => AlertFrequency::Every {
                count,
                unit: FrequencyUnit::Hour,
            },
            "day" | "days" => AlertFrequency::Every {
                count,
                unit: FrequencyUnit::Day,
            },
            _ => AlertFrequency::EveryOccurrence,
        }
    } else {
        AlertFrequency::EveryOccurrence
    }
}

fn format_alert_frequency(freq: &AlertFrequency) -> String {
    match freq {
        AlertFrequency::EveryOccurrence => "1:event".to_string(),
        AlertFrequency::EveryNOccurrences(n) => format!("{n}:event"),
        AlertFrequency::Every { count, unit } => {
            let u = match unit {
                FrequencyUnit::Minutes => "minutes",
                FrequencyUnit::Hour => "hour",
                FrequencyUnit::Day => "day",
            };
            format!("{count}:{u}")
        }
    }
}

fn build_audit_alert_input(
    payload: &Map<String, Value>,
    fallback_name: &str,
) -> Result<AuditAlertInput, KmError> {
    let name = non_empty_str(payload, "name")
        .or_else(|| non_empty_str(payload, "uid_ref"))
        .unwrap_or(fallback_name)
        .to_string();
    let event_names: Vec<String> = ["audit_events", "event_types", "events"]
        .iter()
        .find_map(|k| payload.get(*k).and_then(Value::as_array))
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let mut recipients: Vec<AuditAlertRecipientInput> = Vec::new();
    if let Some(recs) = payload.get("recipients").and_then(Value::as_array) {
        for (idx, r) in recs.iter().enumerate() {
            if let Some(rm) = r.as_object() {
                let rname = non_empty_str(rm, "name")
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("recipient-{}", idx + 1));
                let email = non_empty_str(rm, "email").map(ToOwned::to_owned);
                let webhook_url = non_empty_str(rm, "webhook_url")
                    .or_else(|| non_empty_str(rm, "destination_url"))
                    .or_else(|| non_empty_str(rm, "url"))
                    .map(ToOwned::to_owned);
                let token_opt = non_empty_str(rm, "webhook_token")
                    .or_else(|| non_empty_str(rm, "auth_header"))
                    .or_else(|| non_empty_str(rm, "token"));
                let rec_json = json!({
                    "name": rname,
                    "email": email,
                    "webhook_url": webhook_url,
                    "webhook_token": token_opt,
                    "disabled": rm.get("disabled").and_then(Value::as_bool).unwrap_or(false),
                });
                let parsed: AuditAlertRecipientInput =
                    serde_json::from_value(rec_json).map_err(|e| {
                        KmError::capability(
                            format!(
                                "invalid audit alert recipient spec: {}",
                                redact_str(&e.to_string())
                            ),
                            None,
                        )
                    })?;
                recipients.push(parsed);
            } else if let Some(em) = r.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let parsed: AuditAlertRecipientInput = serde_json::from_value(json!({
                    "name": em,
                    "email": em,
                    "webhook_url": Value::Null,
                    "webhook_token": Value::Null,
                    "disabled": false,
                }))
                .map_err(|e| KmError::capability(redact_str(&e.to_string()), None))?;
                recipients.push(parsed);
            }
        }
    } else {
        if let Some(emails_arr) = payload.get("notify_emails").and_then(Value::as_array) {
            for item in emails_arr {
                let em_opt = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| item.as_object().and_then(|o| non_empty_str(o, "email")));
                if let Some(em) = em_opt {
                    let parsed: AuditAlertRecipientInput = serde_json::from_value(json!({
                        "name": em,
                        "email": em,
                        "webhook_url": Value::Null,
                        "webhook_token": Value::Null,
                        "disabled": false,
                    }))
                    .map_err(|e| KmError::capability(redact_str(&e.to_string()), None))?;
                    recipients.push(parsed);
                }
            }
        }
        if let Some(url) = non_empty_str(payload, "webhook_url")
            .or_else(|| non_empty_str(payload, "destination_url"))
            .or_else(|| non_empty_str(payload, "url"))
        {
            let token_opt = non_empty_str(payload, "webhook_token")
                .or_else(|| non_empty_str(payload, "auth_header"))
                .or_else(|| non_empty_str(payload, "token"));
            let parsed: AuditAlertRecipientInput = serde_json::from_value(json!({
                "name": name,
                "email": Value::Null,
                "webhook_url": url,
                "webhook_token": token_opt,
                "disabled": false,
            }))
            .map_err(|e| KmError::capability(redact_str(&e.to_string()), None))?;
            recipients.push(parsed);
        }
    }

    let send_to_originator = payload
        .get("send_to_originator")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let frequency = parse_alert_frequency(payload.get("frequency"));

    Ok(AuditAlertInput {
        name,
        event_names,
        recipients,
        send_to_originator,
        frequency,
    })
}

fn alert_to_siem_row(alert: &AuditAlert, uid_by_name: &HashMap<String, String>) -> Value {
    let uref = uid_by_name
        .get(&alert.name.to_lowercase())
        .cloned()
        .unwrap_or_else(|| alert.name.clone());
    let recs: Vec<Value> = alert
        .recipients
        .iter()
        .map(|r| {
            let mut m = Map::new();
            m.insert("name".to_string(), Value::String(r.name.clone()));
            if let Some(ref em) = r.email {
                m.insert("email".to_string(), Value::String(em.clone()));
            }
            if let Some(ref wu) = r.webhook_url {
                m.insert("webhook_url".to_string(), Value::String(wu.clone()));
            }
            Value::Object(m)
        })
        .collect();
    json!({
        "keeper_uid": alert.id.to_string(),
        "uid_ref": uref,
        "name": alert.name,
        "active": alert.enabled,
        "frequency": format_alert_frequency(&alert.frequency),
        "audit_events": alert.event_names,
        "recipients": recs,
    })
}

const EVENTS_ROUTE_SIDECAR_RTYPE: &str = "events_event_route_meta";

#[derive(Debug, Clone)]
struct DesiredEventsAlertSpec {
    uid_ref: String,
    name: Option<String>,
    url_key: &'static str,
    has_recipients: bool,
}

fn parse_desired_events_specs(doc: &Value, block: &str) -> Vec<DesiredEventsAlertSpec> {
    let Some(arr) = doc.get(block).and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(Value::as_object)
        .filter_map(|m| {
            let name = non_empty_str(m, "name").map(ToOwned::to_owned);
            let uid_ref = non_empty_str(m, "uid_ref")
                .map(ToOwned::to_owned)
                .or_else(|| name.clone())?;
            let url_key = if m.contains_key("destination_url") {
                "destination_url"
            } else if m.contains_key("url") {
                "url"
            } else {
                "webhook_url"
            };
            Some(DesiredEventsAlertSpec {
                uid_ref,
                name,
                url_key,
                has_recipients: m.contains_key("recipients"),
            })
        })
        .collect()
}

/// Partition live Keeper `AuditAlert` entries back into `(audit_alerts, event_routes)`
/// for `keeper-integrations-events.v1` so webhook routes created via `event_routes[]`
/// round-trip into `"event_routes"` on discover with `0` drift after `apply`.
fn reconstruct_integrations_events_alerts(
    alerts: &[AuditAlert],
    doc: &Value,
    route_sidecars: &[Map<String, Value>],
) -> (Vec<Value>, Vec<Value>) {
    let desired_alerts = parse_desired_events_specs(doc, "audit_alerts");
    let desired_routes = parse_desired_events_specs(doc, "event_routes");

    let mut sidecar_by_alert_id: HashMap<i64, &Map<String, Value>> = HashMap::new();
    let mut sidecar_by_ref_lc: HashMap<String, &Map<String, Value>> = HashMap::new();
    for sc in route_sidecars {
        if let Some(aid) = sc.get("alert_id").and_then(Value::as_i64) {
            sidecar_by_alert_id.insert(aid, sc);
        }
        if let Some(uref) = non_empty_str(sc, "uid_ref") {
            sidecar_by_ref_lc.insert(uref.to_lowercase(), sc);
        }
    }

    let mut used_alert_specs: HashSet<usize> = HashSet::new();
    let mut used_route_specs: HashSet<usize> = HashSet::new();
    let mut audit_alerts_out: Vec<Value> = Vec::new();
    let mut event_routes_out: Vec<Value> = Vec::new();

    for alert in alerts {
        let name_lc = alert.name.trim().to_lowercase();
        let webhook_urls: Vec<String> = alert
            .recipients
            .iter()
            .filter_map(|r| r.webhook_url.as_deref().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let emails: Vec<String> = alert
            .recipients
            .iter()
            .filter_map(|r| r.email.as_deref().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let is_webhook_only = !webhook_urls.is_empty() && emails.is_empty();

        let matched_sidecar = sidecar_by_alert_id
            .get(&alert.id)
            .copied()
            .or_else(|| sidecar_by_ref_lc.get(&name_lc).copied());

        let find_spec = |specs: &[DesiredEventsAlertSpec], used: &HashSet<usize>| -> Option<usize> {
            specs.iter().enumerate().find_map(|(idx, sp)| {
                if used.contains(&idx) {
                    return None;
                }
                let matches_name = sp
                    .name
                    .as_deref()
                    .is_some_and(|n| n.trim().eq_ignore_ascii_case(&alert.name));
                let matches_ref = sp.uid_ref.trim().eq_ignore_ascii_case(&alert.name)
                    || matched_sidecar
                        .and_then(|sc| non_empty_str(sc, "uid_ref"))
                        .is_some_and(|u| sp.uid_ref.trim().eq_ignore_ascii_case(u));
                (matches_name || matches_ref).then_some(idx)
            })
        };

        let route_idx = find_spec(&desired_routes, &used_route_specs);
        let alert_idx = find_spec(&desired_alerts, &used_alert_specs);

        #[allow(clippy::if_same_then_else)]
        let classify_as_route = if matched_sidecar.is_some() {
            true
        } else if route_idx.is_some() && (alert_idx.is_none() || is_webhook_only) {
            true
        } else if alert_idx.is_some() {
            false
        } else {
            is_webhook_only
        };

        let recipients_json: Vec<Value> = alert
            .recipients
            .iter()
            .map(|r| {
                let mut m = Map::new();
                m.insert("name".to_string(), Value::String(r.name.clone()));
                if let Some(ref em) = r.email {
                    m.insert("email".to_string(), Value::String(em.clone()));
                }
                if let Some(ref wu) = r.webhook_url {
                    m.insert("webhook_url".to_string(), Value::String(wu.clone()));
                }
                Value::Object(m)
            })
            .collect();

        if classify_as_route {
            let matched_spec = route_idx.map(|idx| {
                used_route_specs.insert(idx);
                &desired_routes[idx]
            });
            let uref = matched_spec
                .map(|s| s.uid_ref.clone())
                .or_else(|| {
                    matched_sidecar
                        .and_then(|sc| non_empty_str(sc, "uid_ref"))
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| alert.name.clone());
            let include_name = matched_spec.map(|s| s.name.is_some()).unwrap_or(true);
            let url_key = matched_spec
                .map(|s| s.url_key)
                .or_else(|| {
                    matched_sidecar
                        .and_then(|sc| non_empty_str(sc, "url_key"))
                        .and_then(|k| match k {
                            "destination_url" => Some("destination_url"),
                            "url" => Some("url"),
                            "webhook_url" => Some("webhook_url"),
                            _ => None,
                        })
                })
                .unwrap_or("webhook_url");

            let mut row = Map::new();
            row.insert("keeper_uid".to_string(), Value::String(alert.id.to_string()));
            row.insert("alert_id".to_string(), json!(alert.id));
            row.insert("uid_ref".to_string(), Value::String(uref));
            if include_name {
                row.insert("name".to_string(), Value::String(alert.name.clone()));
            }
            row.insert("active".to_string(), Value::Bool(alert.enabled));
            row.insert(
                "frequency".to_string(),
                Value::String(format_alert_frequency(&alert.frequency)),
            );
            row.insert("event_types".to_string(), json!(alert.event_names));
            if let Some(first_url) = webhook_urls.first() {
                row.insert(url_key.to_string(), Value::String(first_url.clone()));
            }
            if matched_spec.is_some_and(|s| s.has_recipients) {
                row.insert("recipients".to_string(), Value::Array(recipients_json));
            }
            event_routes_out.push(Value::Object(row));
        } else {
            let matched_spec = alert_idx.map(|idx| {
                used_alert_specs.insert(idx);
                &desired_alerts[idx]
            });
            let uref = matched_spec
                .map(|s| s.uid_ref.clone())
                .unwrap_or_else(|| alert.name.clone());
            let include_name = matched_spec.map(|s| s.name.is_some()).unwrap_or(true);

            let mut row = Map::new();
            row.insert("keeper_uid".to_string(), Value::String(alert.id.to_string()));
            row.insert("alert_id".to_string(), json!(alert.id));
            row.insert("uid_ref".to_string(), Value::String(uref));
            if include_name {
                row.insert("name".to_string(), Value::String(alert.name.clone()));
            }
            row.insert("active".to_string(), Value::Bool(alert.enabled));
            row.insert(
                "frequency".to_string(),
                Value::String(format_alert_frequency(&alert.frequency)),
            );
            row.insert("event_types".to_string(), json!(alert.event_names));
            if !emails.is_empty() {
                row.insert(
                    "notify_emails".to_string(),
                    Value::Array(emails.into_iter().map(Value::String).collect()),
                );
            }
            if matched_spec.is_some_and(|s| s.has_recipients) {
                row.insert("recipients".to_string(), Value::Array(recipients_json));
            }
            audit_alerts_out.push(Value::Object(row));
        }
    }

    (audit_alerts_out, event_routes_out)
}

async fn discover_siem(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let alerts = keeper
        .enterprise()
        .audit_alerts()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    let mut uid_by_name: HashMap<String, String> = HashMap::new();
    if let Some(arr) = doc.get("alerts").and_then(Value::as_array) {
        for it in arr {
            if let Some(m) = it.as_object() {
                if let (Some(u), Some(n)) = (non_empty_str(m, "uid_ref"), non_empty_str(m, "name"))
                {
                    uid_by_name.insert(n.to_lowercase(), u.to_string());
                }
            }
        }
    }
    let alerts_out: Vec<Value> = alerts
        .iter()
        .map(|a| alert_to_siem_row(a, &uid_by_name))
        .collect();
    let sinks_out: Vec<Value> = read_marked_vault_rows(keeper, folder_uid, manifest_name, "siem_sink")
        .await?
        .into_iter()
        .map(Value::Object)
        .collect();
    let routes_out: Vec<Value> = read_marked_vault_rows(keeper, folder_uid, manifest_name, "siem_route")
        .await?
        .into_iter()
        .map(Value::Object)
        .collect();

    Ok(json!({
        "sinks": sinks_out,
        "routes": routes_out,
        "alerts": alerts_out,
    }))
}

async fn apply_siem(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let mut outcomes = Vec::new();
    for change in ordered_plan_changes(plan) {
        match change.kind {
            ChangeKind::Skip => continue,
            ChangeKind::Noop => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    dry_run,
                ));
            }
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    dry_run,
                ));
            }
            ChangeKind::Create | ChangeKind::Update => {
                let is_create = change.kind == ChangeKind::Create;
                let action = if is_create { "create" } else { "update" };
                let uid_ref = change.uid_ref.clone().unwrap_or_default();
                let mut merged = change.before.clone();
                for (k, v) in &change.after {
                    merged.insert(k.clone(), v.clone());
                }

                let kuid = if dry_run {
                    change
                        .keeper_uid
                        .clone()
                        .unwrap_or_else(|| stable_uid(&format!("dry-siem:{uid_ref}")))
                } else if change.resource_type == "siem_alert" {
                    let input = build_audit_alert_input(&merged, &change.title)?;
                    let enabled = merged.get("active").and_then(Value::as_bool).unwrap_or(true);
                    if is_create {
                        let created = keeper
                            .enterprise()
                            .audit_alerts()
                            .create(input)
                            .await
                            .map_err(sdk_to_km_error)?;
                        if !enabled {
                            keeper
                                .enterprise()
                                .audit_alerts()
                                .set_enabled(created.id, false)
                                .await
                                .map_err(sdk_to_km_error)?;
                        }
                        created.id.to_string()
                    } else {
                        let id = change
                            .keeper_uid
                            .as_deref()
                            .and_then(|s| s.parse::<i64>().ok())
                            .ok_or_else(|| {
                                KmError::capability("siem_alert update missing numeric id", None)
                            })?;
                        keeper
                            .enterprise()
                            .audit_alerts()
                            .update(id, input)
                            .await
                            .map_err(sdk_to_km_error)?;
                        keeper
                            .enterprise()
                            .audit_alerts()
                            .set_enabled(id, enabled)
                            .await
                            .map_err(sdk_to_km_error)?;
                        id.to_string()
                    }
                } else {
                    write_marked_vault_row(
                        keeper,
                        folder_uid,
                        if is_create {
                            None
                        } else {
                            change.keeper_uid.as_deref()
                        },
                        &change.title,
                        &uid_ref,
                        &plan.manifest_name,
                        &change.resource_type,
                        &merged,
                    )
                    .await?
                };
                outcomes.push(make_outcome(&change, kuid, action, dry_run));
            }
            ChangeKind::Delete => {
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                if !dry_run {
                    if change.resource_type == "siem_alert" {
                        let id = kuid.trim().parse::<i64>().map_err(|_| {
                            KmError::capability(
                                format!(
                                    "siem_alert delete '{}' requires valid numeric keeper_uid",
                                    change.title
                                ),
                                None,
                            )
                        })?;
                        keeper
                            .enterprise()
                            .audit_alerts()
                            .delete(id)
                            .await
                            .map_err(sdk_to_km_error)?;
                    } else {
                        delete_marked_vault_row(keeper, &kuid).await?;
                    }
                }
                outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
            }
        }
    }
    Ok(outcomes)
}

async fn discover_integrations_events(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let alerts = keeper
        .enterprise()
        .audit_alerts()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    let route_sidecars =
        read_marked_vault_rows(keeper, folder_uid, manifest_name, EVENTS_ROUTE_SIDECAR_RTYPE)
            .await?;
    let (audit_alerts_out, event_routes_out) =
        reconstruct_integrations_events_alerts(&alerts, doc, &route_sidecars);

    let api_keys_val = discover_enterprise_api_keys(keeper, doc).await?;
    let api_keys_out = api_keys_val
        .get("api_keys")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));

    let rules_out: Vec<Value> =
        read_marked_vault_rows(keeper, folder_uid, manifest_name, "events_automation_rule")
            .await?
            .into_iter()
            .map(Value::Object)
            .collect();

    Ok(json!({
        "automation_rules": rules_out,
        "audit_alerts": audit_alerts_out,
        "api_keys": api_keys_out,
        "event_routes": event_routes_out,
    }))
}

async fn apply_integrations_events(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let existing_route_sidecars = if !dry_run && folder_uid.is_some() {
        read_marked_vault_rows(
            keeper,
            folder_uid,
            &plan.manifest_name,
            EVENTS_ROUTE_SIDECAR_RTYPE,
        )
        .await
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut outcomes = Vec::new();
    for change in ordered_plan_changes(plan) {
        match change.resource_type.as_str() {
            "events_api_key" => {
                let single = Plan::new(
                    plan.manifest_name.clone(),
                    vec![change.clone()],
                    Vec::new(),
                );
                outcomes.extend(apply_enterprise_api_keys(keeper, &single, dry_run).await?);
            }
            "events_audit_alert" => {
                let mut as_siem = change.clone();
                as_siem.resource_type = "siem_alert".to_string();
                let single = Plan::new(plan.manifest_name.clone(), vec![as_siem], Vec::new());
                outcomes.extend(apply_siem(keeper, folder_uid, &single, dry_run).await?);
            }
            "events_event_route" => {
                let mut as_siem = change.clone();
                as_siem.resource_type = "siem_alert".to_string();
                let single = Plan::new(plan.manifest_name.clone(), vec![as_siem], Vec::new());
                let step_outcomes = apply_siem(keeper, folder_uid, &single, dry_run).await?;
                if !dry_run && folder_uid.is_some() {
                    let uref = change.uid_ref.as_deref().unwrap_or(&change.title);
                    match change.kind {
                        ChangeKind::Create | ChangeKind::Update => {
                            if let Some(first_out) = step_outcomes.first() {
                                if let Ok(alert_id) = first_out.keeper_uid.parse::<i64>() {
                                    let existing_sc_uid =
                                        existing_route_sidecars.iter().find_map(|sc| {
                                            let id_match = sc
                                                .get("alert_id")
                                                .and_then(Value::as_i64)
                                                == Some(alert_id);
                                            let ref_match = non_empty_str(sc, "uid_ref")
                                                .is_some_and(|u| u.eq_ignore_ascii_case(uref));
                                            if id_match || ref_match {
                                                non_empty_str(sc, "keeper_uid")
                                                    .map(ToOwned::to_owned)
                                            } else {
                                                None
                                            }
                                        });
                                    let url_key = if change.after.contains_key("destination_url")
                                        || change.before.contains_key("destination_url")
                                    {
                                        "destination_url"
                                    } else if change.after.contains_key("url")
                                        || change.before.contains_key("url")
                                    {
                                        "url"
                                    } else {
                                        "webhook_url"
                                    };
                                    let mut meta = Map::new();
                                    meta.insert("alert_id".to_string(), json!(alert_id));
                                    meta.insert(
                                        "url_key".to_string(),
                                        Value::String(url_key.to_string()),
                                    );
                                    write_marked_vault_row(
                                        keeper,
                                        folder_uid,
                                        existing_sc_uid.as_deref(),
                                        &format!("__km_event_route:{alert_id}"),
                                        uref,
                                        &plan.manifest_name,
                                        EVENTS_ROUTE_SIDECAR_RTYPE,
                                        &meta,
                                    )
                                    .await?;
                                }
                            }
                        }
                        ChangeKind::Delete => {
                            let target_id = change
                                .keeper_uid
                                .as_deref()
                                .and_then(|s| s.parse::<i64>().ok());
                            for sc in &existing_route_sidecars {
                                let id_match = target_id.is_some()
                                    && sc.get("alert_id").and_then(Value::as_i64) == target_id;
                                let ref_match = !uref.is_empty()
                                    && non_empty_str(sc, "uid_ref")
                                        .is_some_and(|u| u.eq_ignore_ascii_case(uref));
                                if id_match || ref_match {
                                    if let Some(sc_uid) = non_empty_str(sc, "keeper_uid") {
                                        if let Err(err) = delete_marked_vault_row(keeper, sc_uid).await {
                                            // Tolerate delete failure
                                            eprintln!("warning: failed to delete marked vault row: {}", redact_str(&err.to_string()));
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                outcomes.extend(step_outcomes);
            }
            _ => {
                let single = Plan::new(
                    plan.manifest_name.clone(),
                    vec![change.clone()],
                    Vec::new(),
                );
                outcomes.extend(apply_siem(keeper, folder_uid, &single, dry_run).await?);
            }
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 10. `nhi-agent.v1`
// ============================================================================

const NHI_DEFAULT_WINDOW_MS: i64 = 30 * 24 * 60 * 60 * 1000;
const NHI_CLIENT_PREFIX: &str = "nhi-agent:";

#[derive(Debug, Clone, PartialEq, Eq)]
struct NhiKsmTargetCandidate {
    target: String,
    explicit_ksm: bool,
}

fn strip_nhi_cross_ref(raw: &str) -> &str {
    let trimmed = raw.trim();
    let segments: Vec<&str> = trimmed.split(':').collect();
    if segments.len() >= 3
        && segments[..segments.len() - 1]
            .iter()
            .all(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
    {
        if let Some(last) = segments.last().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return last;
        }
    }
    trimmed
}

fn extract_nhi_ksm_target_candidate(
    primary: &Map<String, Value>,
    fallback: Option<&Map<String, Value>>,
) -> Option<NhiKsmTargetCandidate> {
    for key in [
        "ksm_app_uid",
        "application_uid",
        "app_uid",
        "ksm_app_uid_ref",
    ] {
        if let Some(raw) = non_empty_str(primary, key)
            .or_else(|| fallback.and_then(|fb| non_empty_str(fb, key)))
        {
            let cleaned = strip_nhi_cross_ref(raw);
            if !cleaned.is_empty() {
                return Some(NhiKsmTargetCandidate {
                    target: cleaned.to_string(),
                    explicit_ksm: true,
                });
            }
        }
    }

    if let Some(raw) = non_empty_str(primary, "credential_ref")
        .or_else(|| fallback.and_then(|fb| non_empty_str(fb, "credential_ref")))
    {
        let raw_trimmed = raw.trim();
        let explicit_ksm = raw_trimmed.starts_with("keeper-ksm:apps:")
            || raw_trimmed.starts_with("ksm:apps:");
        let cleaned = strip_nhi_cross_ref(raw_trimmed);
        if !cleaned.is_empty() {
            return Some(NhiKsmTargetCandidate {
                target: cleaned.to_string(),
                explicit_ksm,
            });
        }
    }
    None
}

fn nhi_agent_name_and_client_label(
    primary: &Map<String, Value>,
    fallback: Option<&Map<String, Value>>,
    title: &str,
    uid_ref: &str,
) -> (String, String) {
    let agent_name = non_empty_str(primary, "name")
        .or_else(|| fallback.and_then(|fb| non_empty_str(fb, "name")))
        .or_else(|| {
            let t = title.trim();
            (!t.is_empty()).then_some(t)
        })
        .or_else(|| {
            let u = uid_ref.trim();
            (!u.is_empty()).then_some(u)
        })
        .unwrap_or("agent")
        .to_string();
    let client_label = format!("{NHI_CLIENT_PREFIX}{agent_name}");
    (agent_name, client_label)
}

fn extract_nhi_scope_share_uids(
    primary: &Map<String, Value>,
    fallback: Option<&Map<String, Value>>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if let Some(arr) = primary
        .get("scope_refs")
        .or_else(|| fallback.and_then(|fb| fb.get("scope_refs")))
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(raw) = item.as_str() {
                let cleaned = strip_nhi_cross_ref(raw);
                if !cleaned.is_empty() && seen.insert(cleaned.to_string()) {
                    out.push(cleaned.to_string());
                }
            }
        }
    }

    if let Some(arr) = primary
        .get("scope")
        .or_else(|| fallback.and_then(|fb| fb.get("scope")))
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(raw) = item.as_str() {
                let trimmed = raw.trim();
                let is_vault_or_bare_ref = !trimmed.contains(':')
                    || trimmed.starts_with("keeper-vault:")
                    || trimmed.starts_with("keeper-vault-sharing:")
                    || trimmed.starts_with("vault:");
                if !is_vault_or_bare_ref {
                    continue;
                }
                let cleaned = strip_nhi_cross_ref(trimmed);
                if KeeperUid::parse(cleaned).is_some() && seen.insert(cleaned.to_string()) {
                    out.push(cleaned.to_string());
                }
            }
        }
    }

    out
}

fn parse_nhi_ttl_minutes_val(val: &Value) -> Option<u32> {
    if let Some(n) = val.as_u64() {
        return (n > 0).then(|| n.min(u32::MAX as u64) as u32);
    }
    let raw = val.as_str()?.trim().to_ascii_lowercase();
    if raw.is_empty() || raw == "never" || raw == "0" {
        return None;
    }
    if let Some(mins) = raw.strip_suffix('m') {
        return mins.trim().parse::<u32>().ok().filter(|&v| v > 0);
    }
    if let Some(hours) = raw.strip_suffix('h') {
        return hours
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&v| v > 0)
            .map(|h| h.saturating_mul(60));
    }
    if let Some(days) = raw.strip_suffix('d') {
        return days
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&v| v > 0)
            .map(|d| d.saturating_mul(1440));
    }
    raw.parse::<u32>().ok().filter(|&v| v > 0)
}

fn parse_nhi_client_options(
    primary: &Map<String, Value>,
    fallback: Option<&Map<String, Value>>,
) -> (bool, Option<bool>, u32, Option<u32>, bool) {
    let get_val = |k: &str| -> Option<&Value> {
        primary
            .get(k)
            .filter(|v| !v.is_null())
            .or_else(|| fallback.and_then(|fb| fb.get(k)).filter(|v| !v.is_null()))
    };

    let explicit_lock_ip = get_val("lock_ip")
        .and_then(Value::as_bool)
        .or_else(|| get_val("unlock_ip").and_then(Value::as_bool).map(|u| !u));
    let lock_ip = explicit_lock_ip.unwrap_or(true);

    let first_access_min = get_val("first_access_expires_in_min")
        .and_then(Value::as_u64)
        .map(|n| (n as u32).clamp(1, 1440))
        .unwrap_or(60);

    let access_exp_min = ["access_expires_in_min", "ttl_minutes", "ttl"]
        .iter()
        .find_map(|k| get_val(k).and_then(parse_nhi_ttl_minutes_val));

    let editable = get_val("editable").and_then(Value::as_bool).unwrap_or(false);
    (
        lock_ip,
        explicit_lock_ip,
        first_access_min,
        access_exp_min,
        editable,
    )
}

fn find_desired_nhi_doc_row<'a>(
    doc: &'a Value,
    uid_ref: &str,
    agent_name: &str,
) -> Option<&'a Map<String, Value>> {
    for block in ["resources", "agents"] {
        if let Some(arr) = doc.get(block).and_then(Value::as_array) {
            for item in arr {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let r_uref = non_empty_str(obj, "uid_ref").unwrap_or("");
                let r_name = non_empty_str(obj, "name").unwrap_or("");
                if (!uid_ref.is_empty() && (r_uref == uid_ref || r_name == uid_ref))
                    || (!agent_name.is_empty() && (r_name == agent_name || r_uref == agent_name))
                {
                    return Some(obj);
                }
            }
        }
    }
    None
}

fn project_nhi_doc_row_for_live_ksm(
    doc_row: &Map<String, Value>,
    live_share_uids: &HashSet<&str>,
) -> Map<String, Value> {
    let mut out = Map::new();
    for req_str in ["uid_ref", "name", "type"] {
        if let Some(s) = non_empty_str(doc_row, req_str) {
            out.insert(req_str.to_string(), Value::String(s.to_string()));
        }
    }
    let purpose = doc_row
        .get("purpose")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    out.insert("purpose".to_string(), Value::String(purpose.to_string()));

    let projected_scope = match doc_row.get("scope").and_then(Value::as_array) {
        Some(arr) => {
            let mut filtered = Vec::with_capacity(arr.len());
            for v in arr {
                if let Some(raw) = v.as_str() {
                    let trimmed = raw.trim();
                    let is_vault_or_bare_ref = !trimmed.contains(':')
                        || trimmed.starts_with("keeper-vault:")
                        || trimmed.starts_with("keeper-vault-sharing:")
                        || trimmed.starts_with("vault:");
                    let cleaned = strip_nhi_cross_ref(trimmed);
                    if is_vault_or_bare_ref
                        && KeeperUid::parse(cleaned).is_some()
                        && !live_share_uids.contains(cleaned)
                    {
                        // Omit ungranted live share UID so planner surfaces real KSM share drift.
                        continue;
                    }
                }
                filtered.push(v.clone());
            }
            Value::Array(filtered)
        }
        None => Value::Array(Vec::new()),
    };
    out.insert("scope".to_string(), projected_scope);

    out.insert(
        "allowed_tools".to_string(),
        doc_row
            .get("allowed_tools")
            .filter(|v| v.is_array())
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new())),
    );
    for opt_early in ["expiration", "credential_ref"] {
        if let Some(v) = doc_row.get(opt_early).filter(|v| !v.is_null()) {
            out.insert(opt_early.to_string(), v.clone());
        }
    }
    out.insert(
        "tags".to_string(),
        doc_row
            .get("tags")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new())),
    );
    if let Some(v) = doc_row.get("max_rotation_age_days").filter(|v| !v.is_null()) {
        out.insert("max_rotation_age_days".to_string(), v.clone());
    }
    out.insert(
        "require_expiration".to_string(),
        Value::Bool(
            doc_row
                .get("require_expiration")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ),
    );
    if let Some(v) = doc_row.get("max_scope_count").filter(|v| !v.is_null()) {
        out.insert("max_scope_count".to_string(), v.clone());
    }
    out.insert(
        "privilege_review_required".to_string(),
        Value::Bool(
            doc_row
                .get("privilege_review_required")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ),
    );
    out.insert(
        "caep_enabled".to_string(),
        Value::Bool(
            doc_row
                .get("caep_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ),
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
        if let Some(v) = doc_row.get(mrd_field).filter(|v| !v.is_null()) {
            out.insert(mrd_field.to_string(), v.clone());
        }
    }
    out
}

fn merge_nhi_sidecar_and_ksm_apps(
    sidecar_rows: Vec<Map<String, Value>>,
    ksm_details: &[ApplicationDetail],
    doc: &Value,
) -> Vec<Value> {
    let mut claimed_clients: HashSet<(String, String, String)> = HashSet::new();
    let mut out_rows: Vec<Value> = Vec::new();

    for mut sc in sidecar_rows {
        let uref = non_empty_str(&sc, "uid_ref").unwrap_or("").to_string();
        let name = non_empty_str(&sc, "name").unwrap_or(&uref).to_string();
        let sc_short = non_empty_str(&sc, "ksm_client_id_short")
            .unwrap_or("")
            .to_string();
        let sc_app_cand = extract_nhi_ksm_target_candidate(&sc, None).map(|c| c.target);

        let mut matched: Option<(&ApplicationDetail, &keeper_sdk::ClientInfo)> = None;
        for detail in ksm_details {
            if let Some(ref want_app) = sc_app_cand {
                let app_matches = detail.uid == *want_app
                    || (!detail.title.trim().is_empty()
                        && detail.title.trim().eq_ignore_ascii_case(want_app));
                if !app_matches {
                    continue;
                }
            }
            for cli in &detail.clients {
                let id_trimmed = cli.id.trim();
                let short_trimmed = cli.client_id_short.trim();
                let by_short = !sc_short.is_empty() && short_trimmed == sc_short;
                let by_name_prefix =
                    !name.is_empty() && id_trimmed == format!("{NHI_CLIENT_PREFIX}{name}");
                let by_uref = !uref.is_empty()
                    && (id_trimmed == uref
                        || id_trimmed == format!("{NHI_CLIENT_PREFIX}{uref}")
                        || short_trimmed == uref);
                if by_short || by_name_prefix || by_uref {
                    matched = Some((detail, cli));
                    break;
                }
            }
            if matched.is_some() {
                break;
            }
        }

        if let Some((detail, cli)) = matched {
            claimed_clients.insert((
                detail.uid.clone(),
                cli.client_id_short.clone(),
                cli.id.clone(),
            ));
            sc.insert(
                "ksm_app_uid".to_string(),
                Value::String(detail.uid.clone()),
            );
            sc.insert(
                "ksm_client_id_short".to_string(),
                Value::String(cli.client_id_short.clone()),
            );
            sc.insert("lock_ip".to_string(), Value::Bool(cli.lock_ip));
            sc.insert(
                "first_access_expire_on".to_string(),
                json!(cli.first_access_expire_on),
            );
            sc.insert(
                "access_expire_on".to_string(),
                json!(cli.access_expire_on),
            );
            if !sc.contains_key("scope_refs") {
                let shares: Vec<Value> = detail
                    .shares
                    .iter()
                    .map(|s| Value::String(s.secret_uid.clone()))
                    .collect();
                sc.insert("scope_refs".to_string(), Value::Array(shares));
            }
        }
        out_rows.push(Value::Object(sc));
    }

    for detail in ksm_details {
        let live_share_set: HashSet<&str> = detail
            .shares
            .iter()
            .map(|s| s.secret_uid.as_str())
            .collect();
        let share_vec: Vec<Value> = detail
            .shares
            .iter()
            .map(|s| Value::String(s.secret_uid.clone()))
            .collect();

        for cli in &detail.clients {
            let key = (
                detail.uid.clone(),
                cli.client_id_short.clone(),
                cli.id.clone(),
            );
            if claimed_clients.contains(&key) {
                continue;
            }
            let Some(agent_raw) = cli.id.trim().strip_prefix(NHI_CLIENT_PREFIX) else {
                continue;
            };
            let agent_name = agent_raw.trim();
            if agent_name.is_empty() {
                continue;
            }

            let doc_row_opt = find_desired_nhi_doc_row(doc, agent_name, agent_name).filter(|dr| {
                match extract_nhi_ksm_target_candidate(dr, None) {
                    Some(cand) => {
                        detail.uid == cand.target
                            || (!detail.title.trim().is_empty()
                                && detail.title.trim().eq_ignore_ascii_case(&cand.target))
                    }
                    None => true,
                }
            });

            let mut row = if let Some(dr) = doc_row_opt {
                project_nhi_doc_row_for_live_ksm(dr, &live_share_set)
            } else {
                let mut base = Map::new();
                base.insert("uid_ref".to_string(), Value::String(agent_name.to_string()));
                base.insert("name".to_string(), Value::String(agent_name.to_string()));
                base.insert(
                    "type".to_string(),
                    Value::String("ksm_device".to_string()),
                );
                base.insert(
                    "credential_ref".to_string(),
                    Value::String(detail.uid.clone()),
                );
                base.insert(
                    "inventory_source".to_string(),
                    Value::String("ksm".to_string()),
                );
                base
            };

            let kuid = if !cli.client_id_short.trim().is_empty() {
                format!("{}:{}", detail.uid, cli.client_id_short.trim())
            } else {
                format!("{}:{}", detail.uid, cli.id.trim())
            };
            row.insert("keeper_uid".to_string(), Value::String(kuid));
            row.insert(
                "ksm_app_uid".to_string(),
                Value::String(detail.uid.clone()),
            );
            row.insert(
                "ksm_client_id_short".to_string(),
                Value::String(cli.client_id_short.clone()),
            );
            row.insert("lock_ip".to_string(), Value::Bool(cli.lock_ip));
            row.insert(
                "first_access_expire_on".to_string(),
                json!(cli.first_access_expire_on),
            );
            row.insert(
                "access_expire_on".to_string(),
                json!(cli.access_expire_on),
            );
            if !row.contains_key("scope_refs") {
                row.insert("scope_refs".to_string(), Value::Array(share_vec.clone()));
            }
            out_rows.push(Value::Object(row));
        }
    }

    out_rows
}

async fn resolve_live_nhi_ksm_app(
    keeper: &Keeper,
    target: &str,
    explicit_ksm: bool,
) -> Result<Option<ApplicationDetail>, KmError> {
    if let Err(err) = keeper.vault().sync().await {
        // Tolerate sync error to allow offline discovery from local cache.
        eprintln!("warning: failed to sync vault before reading marked rows: {}", redact_str(&err.to_string()));
    }
    match keeper.vault().applications().get(target).await {
        Ok(detail) => Ok(Some(detail)),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::InvalidCredentials | ErrorKind::SessionExpired
            ) =>
        {
            Err(sdk_to_km_error(err))
        }
        Err(err) if explicit_ksm => Err(sdk_to_km_error(err)),
        Err(_) => Ok(None),
    }
}

async fn discover_nhi_agent(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let mut window = (now_ms.saturating_sub(NHI_DEFAULT_WINDOW_MS), now_ms);

    let mut telemetry = BTreeMap::new();
    match keeper.enterprise().nhi().metrics_recent().await {
        Ok(m) => {
            telemetry.insert("nhi_count".to_string(), json!(m.nhi_count));
            telemetry.insert("ksm_nhi_count".to_string(), json!(m.ksm_nhi_count));
            telemetry.insert("unique_ksm_devices".to_string(), json!(m.unique_ksm_devices));
            telemetry.insert("pam_gateway_online".to_string(), json!(m.pam_gateway_online));
            if m.end_time > 0 && m.end_time >= m.start_time {
                window = (m.start_time, m.end_time);
                telemetry.insert("start_time".to_string(), json!(m.start_time));
                telemetry.insert("end_time".to_string(), json!(m.end_time));
            }
        }
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::InvalidCredentials | ErrorKind::SessionExpired
            ) =>
        {
            return Err(sdk_to_km_error(err));
        }
        Err(_) => {}
    }

    match keeper.enterprise().nhi().uids(window.0, window.1).await {
        Ok(observed_uids) => {
            let mut category_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut uids_by_category: BTreeMap<String, Vec<Value>> = BTreeMap::new();
            for cat in NhiCategory::all() {
                let cname = cat.wire_name().to_string();
                let matching: Vec<Value> = observed_uids
                    .iter()
                    .filter(|u| u.category == *cat)
                    .map(|u| {
                        let mut item = Map::new();
                        item.insert("uid".to_string(), Value::String(u.uid.clone()));
                        item.insert("ksm_nhi".to_string(), Value::Bool(u.ksm_nhi));
                        if let Some(ref app_uid) = u.app_uid {
                            item.insert("app_uid".to_string(), Value::String(app_uid.clone()));
                        }
                        Value::Object(item)
                    })
                    .collect();
                category_counts.insert(cname.clone(), matching.len());
                uids_by_category.insert(cname, matching);
            }
            telemetry.insert("observed_uid_count".to_string(), json!(observed_uids.len()));
            telemetry.insert("category_counts".to_string(), json!(category_counts));
            telemetry.insert("uids_by_category".to_string(), json!(uids_by_category));
        }
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::InvalidCredentials | ErrorKind::SessionExpired
            ) =>
        {
            return Err(sdk_to_km_error(err));
        }
        Err(_) => {}
    }

    let has_folder = folder_uid.is_some_and(|s| !s.trim().is_empty());
    let sidecar_rows = if has_folder {
        read_marked_vault_rows(keeper, folder_uid, manifest_name, "nhi_agent").await?
    } else {
        if let Err(err) = keeper.vault().sync().await {
        // Tolerate sync error to allow offline discovery from local cache.
        eprintln!("warning: failed to sync vault before reading marked rows: {}", redact_str(&err.to_string()));
    }
        Vec::new()
    };

    let ksm_details = match keeper.vault().applications().list().await {
        Ok(apps) if !apps.is_empty() => {
            let app_uids: Vec<String> = apps.iter().map(|a| a.uid.clone()).collect();
            match keeper.vault().applications().get_all(&app_uids).await {
                Ok(details) => details,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::InvalidCredentials | ErrorKind::SessionExpired
                    ) =>
                {
                    return Err(sdk_to_km_error(err));
                }
                Err(_) => Vec::new(),
            }
        }
        Ok(_) => Vec::new(),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::InvalidCredentials | ErrorKind::SessionExpired
            ) =>
        {
            return Err(sdk_to_km_error(err));
        }
        Err(_) => Vec::new(),
    };

    let rows = merge_nhi_sidecar_and_ksm_apps(sidecar_rows, &ksm_details, doc);
    Ok(json!({
        "resources": rows,
        "telemetry": telemetry,
    }))
}

async fn apply_nhi_agent(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let has_folder = folder_uid.is_some_and(|s| !s.trim().is_empty());
    let mut outcomes = Vec::new();

    for change in ordered_plan_changes(plan) {
        match change.kind {
            ChangeKind::Skip => continue,
            ChangeKind::Noop => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    dry_run,
                ));
            }
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    dry_run,
                ));
            }
            ChangeKind::Create | ChangeKind::Update => {
                let is_create = change.kind == ChangeKind::Create;
                let action = if is_create { "create" } else { "update" };
                let uid_ref = change.uid_ref.clone().unwrap_or_default();
                let doc_row = find_desired_nhi_doc_row(doc, &uid_ref, &change.title);

                let mut merged = change.before.clone();
                for (k, v) in &change.after {
                    merged.insert(k.clone(), v.clone());
                }

                let ksm_cand = extract_nhi_ksm_target_candidate(&change.after, doc_row);
                if let Some(cand) = ksm_cand {
                    let (_agent_name, client_label) = nhi_agent_name_and_client_label(
                        &change.after,
                        doc_row,
                        &change.title,
                        &uid_ref,
                    );
                    let scope_uids = extract_nhi_scope_share_uids(&change.after, doc_row);

                    if dry_run {
                        let kuid = change.keeper_uid.clone().unwrap_or_else(|| {
                            if has_folder {
                                stable_uid(&format!("dry-nhi:{uid_ref}"))
                            } else {
                                format!("{}:{client_label}", cand.target)
                            }
                        });
                        let mut out = make_outcome(&change, kuid, action, true);
                        out.details.insert(
                            "ksm_app_uid".to_string(),
                            Value::String(cand.target),
                        );
                        out.details
                            .insert("client_name".to_string(), Value::String(client_label));
                        out.details
                            .insert("scope_count".to_string(), json!(scope_uids.len()));
                        outcomes.push(out);
                        continue;
                    }

                    if let Some(detail) =
                        resolve_live_nhi_ksm_app(keeper, &cand.target, cand.explicit_ksm).await?
                    {
                        let app_uid = detail.uid.clone();
                        let app_rec = keeper
                            .vault()
                            .records()
                            .get(&app_uid)
                            .await
                            .map_err(|_| KmError::Ownership {
                                reason: format!(
                                    "refusing to mutate NHI KSM app '{app_uid}': unable to verify record ownership"
                                ),
                                uid_ref: change.uid_ref.clone(),
                                next_action: Some(
                                    "ensure the backing KSM application record is accessible and owned"
                                        .to_string(),
                                ),
                            })?;
                        if !app_rec.owner {
                            return Err(KmError::Ownership {
                                reason: format!(
                                    "refusing to mutate unowned KSM application '{app_uid}' for NHI agent '{uid_ref}'"
                                ),
                                uid_ref: change.uid_ref.clone(),
                                next_action: None,
                            });
                        }
                        if let Some(marker) = crate::kpr::extract_marker_from_sdk_record(&app_rec) {
                            if let Some(mgr) = marker.get("manager").and_then(Value::as_str) {
                                if !mgr.trim().is_empty()
                                    && !km_core::is_supported_marker_manager_name(mgr.trim())
                                {
                                    return Err(KmError::Ownership {
                                        reason: format!(
                                            "refusing to mutate KSM application '{app_uid}': managed by '{mgr}'"
                                        ),
                                        uid_ref: change.uid_ref.clone(),
                                        next_action: None,
                                    });
                                }
                            }
                            if let Some(mname) = marker.get("manifest").and_then(Value::as_str) {
                                if !mname.trim().is_empty()
                                    && !plan.manifest_name.trim().is_empty()
                                    && mname.trim() != plan.manifest_name.trim()
                                {
                                    return Err(KmError::Ownership {
                                        reason: format!(
                                            "refusing to mutate KSM application '{app_uid}': owned by manifest '{mname}'"
                                        ),
                                        uid_ref: change.uid_ref.clone(),
                                        next_action: None,
                                    });
                                }
                            }
                        }
                        let (
                            desired_lock_ip,
                            explicit_lock_ip,
                            first_access_min,
                            access_exp_min,
                            is_editable,
                        ) = parse_nhi_client_options(&change.after, doc_row);

                        let prev_short = non_empty_str(&change.before, "ksm_client_id_short")
                            .map(ToOwned::to_owned);
                        let existing_cli = km_core::identity::select_unique_matching(
                            &detail.clients,
                            |c| {
                                c.id.trim() == client_label
                                    || prev_short
                                        .as_deref()
                                        .is_some_and(|ps| !ps.is_empty() && c.client_id_short == ps)
                            },
                            "KSM application client",
                            &client_label,
                            "pin an explicit ksm_client_id_short or deduplicate client labels",
                        )?;

                        let mut resolved_short_id = String::new();
                        let need_add_client = if let Some(existing) = existing_cli {
                            let label_changed = existing.id.trim() != client_label;
                            let lock_changed =
                                explicit_lock_ip.is_some_and(|want| existing.lock_ip != want);
                            let ttl_changed = !is_create
                                && (change.before.get("access_expires_in_min")
                                    != change.after.get("access_expires_in_min")
                                    || change.before.get("ttl") != change.after.get("ttl"));
                            if !is_create && (label_changed || lock_changed || ttl_changed) {
                                let rm_id = if !existing.client_id_short.trim().is_empty() {
                                    existing.client_id_short.trim()
                                } else {
                                    existing.id.trim()
                                };
                                keeper
                                    .vault()
                                    .applications()
                                    .clients()
                                    .remove(&app_uid, rm_id)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                                true
                            } else {
                                resolved_short_id = existing.client_id_short.clone();
                                false
                            }
                        } else {
                            true
                        };

                        if need_add_client {
                            let added = keeper
                                .vault()
                                .applications()
                                .clients()
                                .add(AddClientParams {
                                    app: app_uid.clone(),
                                    name: Some(client_label.clone()),
                                    lock_ip: desired_lock_ip,
                                    first_access_expires_in_min: first_access_min,
                                    access_expires_in_min: access_exp_min,
                                    client_type: Some(AppClientType::General),
                                })
                                .await
                                .map_err(sdk_to_km_error)?;
                            // RULE 0: NEVER log, persist, or emit plaintext one-time KSM tokens.
                            drop(added);

                            if let Ok(refreshed) =
                                keeper.vault().applications().get(&app_uid).await
                            {
                                if let Some(newest) = refreshed
                                    .clients
                                    .iter()
                                    .filter(|c| c.id.trim() == client_label)
                                    .max_by_key(|c| c.created_on)
                                {
                                    resolved_short_id = newest.client_id_short.clone();
                                }
                            }
                        }

                        for sec_uid in &scope_uids {
                            if let Some(existing_share) = km_core::identity::select_unique_by_key(
                                &detail.shares,
                                |s| s.secret_uid.as_str(),
                                sec_uid,
                                "KSM application share",
                                "duplicate share entry returned for secret_uid",
                                false,
                            )? {
                                if existing_share.editable != is_editable {
                                    keeper
                                        .vault()
                                        .applications()
                                        .shares()
                                        .update_share(&app_uid, sec_uid, is_editable)
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                }
                            } else if let Err(err) = keeper
                                .vault()
                                .applications()
                                .shares()
                                .add(AddShareParams {
                                    app: app_uid.clone(),
                                    secret_uid: sec_uid.clone(),
                                    editable: is_editable,
                                })
                                .await
                            {
                                let lower = err.to_string().to_ascii_lowercase();
                                if !lower.contains("already") && err.kind() != ErrorKind::Conflict {
                                    return Err(sdk_to_km_error(err));
                                }
                            }
                        }

                        merged.insert(
                            "ksm_app_uid".to_string(),
                            Value::String(app_uid.clone()),
                        );
                        if !resolved_short_id.is_empty() {
                            merged.insert(
                                "ksm_client_id_short".to_string(),
                                Value::String(resolved_short_id.clone()),
                            );
                        }

                        let kuid = if has_folder {
                            let existing_sidecar = if is_create {
                                None
                            } else {
                                change.keeper_uid.as_deref().filter(|u| {
                                    !u.contains(':')
                                        && *u != app_uid
                                        && KeeperUid::parse(u).is_some()
                                })
                            };
                            write_marked_vault_row(
                                keeper,
                                folder_uid,
                                existing_sidecar,
                                &change.title,
                                &uid_ref,
                                &plan.manifest_name,
                                "nhi_agent",
                                &merged,
                            )
                            .await?
                        } else if !resolved_short_id.is_empty() {
                            format!("{app_uid}:{resolved_short_id}")
                        } else {
                            format!("{app_uid}:{client_label}")
                        };

                        let mut out = make_outcome(&change, kuid, action, false);
                        out.details
                            .insert("ksm_app_uid".to_string(), Value::String(app_uid));
                        if !resolved_short_id.is_empty() {
                            out.details.insert(
                                "ksm_client_id_short".to_string(),
                                Value::String(resolved_short_id),
                            );
                        }
                        out.details
                            .insert("client_name".to_string(), Value::String(client_label));
                        out.details
                            .insert("scope_count".to_string(), json!(scope_uids.len()));
                        outcomes.push(out);
                        continue;
                    }
                }

                // Pure Vault-catalog `nhi-agent.v1` fallback when no KSM app target applies.
                let kuid = if dry_run {
                    change
                        .keeper_uid
                        .clone()
                        .unwrap_or_else(|| stable_uid(&format!("dry-nhi:{uid_ref}")))
                } else {
                    write_marked_vault_row(
                        keeper,
                        folder_uid,
                        if is_create {
                            None
                        } else {
                            change.keeper_uid.as_deref()
                        },
                        &change.title,
                        &uid_ref,
                        &plan.manifest_name,
                        "nhi_agent",
                        &merged,
                    )
                    .await?
                };
                outcomes.push(make_outcome(&change, kuid, action, dry_run));
            }
            ChangeKind::Delete => {
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                let uid_ref = change.uid_ref.clone().unwrap_or_default();
                let doc_row = find_desired_nhi_doc_row(doc, &uid_ref, &change.title);

                let ksm_cand = extract_nhi_ksm_target_candidate(&change.before, Some(&change.after))
                    .or_else(|| extract_nhi_ksm_target_candidate(&change.after, doc_row))
                    .or_else(|| {
                        let (app_part, cli_part) = kuid.split_once(':')?;
                        let app_trimmed = app_part.trim();
                        (!app_trimmed.is_empty() && !cli_part.trim().is_empty()).then(|| {
                            NhiKsmTargetCandidate {
                                target: app_trimmed.to_string(),
                                explicit_ksm: true,
                            }
                        })
                    });

                if let Some(cand) = ksm_cand {
                    if !dry_run {
                        let (_agent_name, _client_label) = nhi_agent_name_and_client_label(
                            &change.before,
                            Some(&change.after),
                            &change.title,
                            &uid_ref,
                        );
                        let short_from_before = non_empty_str(&change.before, "ksm_client_id_short")
                            .or_else(|| {
                                kuid.split_once(':')
                                    .map(|(_, c)| c.trim())
                                    .filter(|c| !c.is_empty() && !c.starts_with(NHI_CLIENT_PREFIX))
                            });

                        if let Err(err) = keeper.vault().sync().await {
                            // Tolerate sync error to allow offline discovery from local cache.
                            eprintln!("warning: failed to sync vault before reading marked rows: {}", redact_str(&err.to_string()));
                        }
                        let client_id = short_from_before.ok_or_else(|| {
                            KmError::capability(
                                format!(
                                    "nhi_agent delete '{}' missing exact ksm_client_id_short / app_uid:client_id; refusing name-based client removal",
                                    change.title
                                ),
                                None,
                            )
                        })?;
                        if client_id.eq_ignore_ascii_case("all") || client_id == "*" {
                            return Err(KmError::capability(
                                format!(
                                    "refusing nhi_agent client delete with wildcard/reserved selector '{client_id}'"
                                ),
                                None,
                            ));
                        }
                        match keeper
                            .vault()
                            .applications()
                            .clients()
                            .remove(&cand.target, client_id)
                            .await
                        {
                            Ok(()) => {}
                            Err(err) if is_nhi_ksm_not_found(&err) => {}
                            Err(err) => return Err(sdk_to_km_error(err)),
                        }

                        if has_folder
                            && !kuid.is_empty()
                            && !kuid.contains(':')
                            && kuid != cand.target
                            && KeeperUid::parse(&kuid).is_some()
                        {
                            if let Err(err) = delete_marked_vault_row(keeper, &kuid).await {
                                let msg = err.to_string().to_ascii_lowercase();
                                if !msg.contains("not found") && !msg.contains("does not exist") {
                                    return Err(err);
                                }
                            }
                        }
                    }
                    outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
                } else {
                    if !dry_run && !kuid.is_empty() {
                        delete_marked_vault_row(keeper, &kuid).await?;
                    }
                    outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
                }
            }
        }
    }
    Ok(outcomes)
}

fn is_nhi_ksm_not_found(err: &keeper_sdk::Error) -> bool {
    if err.kind() == ErrorKind::NotFound {
        return true;
    }
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("not found") || lower.contains("does not exist")
}

#[cfg(test)]
mod tests {
    use super::*;
    use keeper_sdk::enterprise::AuditAlertRecipient;
    use km_core::Change;

    #[test]
    fn slice2_family_membership_covers_all_ten_families() {
        assert_eq!(SLICE2_FAMILIES.len(), 10);
        for f in [
            "keeper-enterprise.v1",
            "keeper-enterprise-api-key.v1",
            "keeper-policy.v1",
            "device-approval.v1",
            "keeper-scim.v1",
            "msp-environment.v1",
            "msp-target-admin-bootstrap.v1",
            "keeper-siem.v1",
            "keeper-integrations-events.v1",
            "nhi-agent.v1",
        ] {
            assert!(SLICE2_FAMILIES.contains(&f), "missing {f}");
        }
        assert!(!SLICE2_FAMILIES.contains(&"keeper-manifest-apply-envelope.v1"));
        assert!(!SLICE2_FAMILIES.contains(&"keeper-vault-sharing.v1"));
    }

    #[test]
    fn alert_frequency_roundtrip_matches_manifest_wire() {
        let f_each = parse_alert_frequency(Some(&json!("1:event")));
        assert_eq!(f_each, AlertFrequency::EveryOccurrence);
        assert_eq!(format_alert_frequency(&f_each), "1:event");

        let f_five = parse_alert_frequency(Some(&json!("5:events")));
        assert_eq!(f_five, AlertFrequency::EveryNOccurrences(5));
        assert_eq!(format_alert_frequency(&f_five), "5:event");

        let f_mins = parse_alert_frequency(Some(&json!("15:minutes")));
        assert_eq!(
            f_mins,
            AlertFrequency::Every {
                count: 15,
                unit: FrequencyUnit::Minutes
            }
        );
        assert_eq!(format_alert_frequency(&f_mins), "15:minutes");
    }

    #[test]
    fn policy_and_msp_helpers_normalize_cleanly() {
        assert_eq!(
            strip_enterprise_ref("keeper-enterprise:roles:role.sec"),
            "role.sec"
        );
        assert_eq!(policy_value_to_enforcement_opt(Some(&json!(true))), None);
        assert_eq!(
            policy_value_to_enforcement_opt(Some(&json!(16))),
            Some("16".to_string())
        );
        assert_eq!(
            policy_value_to_enforcement_opt(Some(&json!(["10.0.0.0/8", "192.168.1.1"]))),
            Some("10.0.0.0/8,192.168.1.1".to_string())
        );
        assert_eq!(
            enforcement_wire_to_json("16", Some(&json!(12))),
            json!(16)
        );

        let addons = parse_msp_addons(
            json!({
                "addons": [
                    { "name": "enterprise_breach_watch", "seats": 0 },
                    { "name": "connection_manager", "seats": 25 },
                    { "name": "privileged_access_manager", "seats": 2147483647 }
                ]
            })
            .as_object()
            .unwrap(),
        );
        assert_eq!(addons.len(), 3);
        assert_eq!(addons[0].seats, None);
        assert_eq!(addons[1].seats, Some(25));
        assert_eq!(addons[2].seats, Some(-1));

        assert_eq!(
            desired_mc_paused_state(json!({ "status": "paused" }).as_object().unwrap()),
            Some(true)
        );
        assert_eq!(
            desired_mc_paused_state(json!({ "state": "active" }).as_object().unwrap()),
            Some(false)
        );
        assert_eq!(
            desired_mc_paused_state(json!({ "name": "Acme" }).as_object().unwrap()),
            None
        );
        assert_eq!(encode_base32_nopad(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn integrations_events_discovery_converges_event_routes_and_alerts_to_zero_changes() {
        let doc = json!({
            "schema": "keeper-integrations-events.v1",
            "audit_alerts": [
                {
                    "uid_ref": "alert.secops",
                    "name": "SecOps Email Alert",
                    "event_types": ["pam_gateway_offline"],
                    "notify_emails": ["secops@example.com"],
                    "frequency": "1:event",
                    "active": true
                }
            ],
            "event_routes": [
                {
                    "uid_ref": "route.splunk",
                    "name": "Splunk Webhook Route",
                    "webhook_url": "https://splunk.example.com/hec",
                    "auth_header": "Splunk secret-token",
                    "event_types": ["login_failed"],
                    "frequency": "5:event",
                    "active": true
                },
                {
                    "uid_ref": "route.nameless",
                    "destination_url": "https://siem.example.com/ingest",
                    "event_types": ["role_user_add"]
                }
            ]
        });

        let live_alerts = vec![
            AuditAlert {
                id: 101,
                name: "SecOps Email Alert".to_string(),
                event_names: vec!["pam_gateway_offline".to_string()],
                recipients: vec![AuditAlertRecipient {
                    id: 1,
                    name: "secops@example.com".to_string(),
                    email: Some("secops@example.com".to_string()),
                    webhook_url: None,
                    disabled: false,
                }],
                send_to_originator: false,
                frequency: AlertFrequency::EveryOccurrence,
                enabled: true,
            },
            AuditAlert {
                id: 102,
                name: "Splunk Webhook Route".to_string(),
                event_names: vec!["login_failed".to_string()],
                recipients: vec![AuditAlertRecipient {
                    id: 2,
                    name: "Splunk Webhook Route".to_string(),
                    email: None,
                    webhook_url: Some("https://splunk.example.com/hec".to_string()),
                    disabled: false,
                }],
                send_to_originator: false,
                frequency: AlertFrequency::EveryNOccurrences(5),
                enabled: true,
            },
            AuditAlert {
                id: 103,
                name: "route.nameless".to_string(),
                event_names: vec!["role_user_add".to_string()],
                recipients: vec![AuditAlertRecipient {
                    id: 3,
                    name: "route.nameless".to_string(),
                    email: None,
                    webhook_url: Some("https://siem.example.com/ingest".to_string()),
                    disabled: false,
                }],
                send_to_originator: false,
                frequency: AlertFrequency::EveryOccurrence,
                enabled: true,
            },
        ];

        let (audit_alerts_out, event_routes_out) =
            reconstruct_integrations_events_alerts(&live_alerts, &doc, &[]);
        assert_eq!(audit_alerts_out.len(), 1);
        assert_eq!(event_routes_out.len(), 2);

        let live_state = json!({
            "automation_rules": [],
            "audit_alerts": audit_alerts_out,
            "api_keys": [],
            "event_routes": event_routes_out,
        });
        let plan = km_core::domains_enterprise_msp::compute_slice2_family_plan(
            INTEGRATIONS_EVENTS_FAMILY,
            &doc,
            &live_state,
            "events-test",
            false,
            true,
        )
        .expect("plan should succeed")
        .expect("events family matched");

        let actionable: Vec<&Change> = plan
            .changes
            .iter()
            .filter(|c| !matches!(c.kind, ChangeKind::Noop | ChangeKind::Skip))
            .collect();
        assert!(
            actionable.is_empty(),
            "expected 0 actionable changes after discover, got: {actionable:?}"
        );
    }

    #[test]
    fn api_key_multi_role_device_deny_and_alert_input_helpers_work() {
        let payload = json!({
            "roles": [
                { "name": "SIEM", "action": "read" },
                { "name": "BILLING", "action": "read_write" },
                { "name": "CSPM", "action": "read" },
                { "name": "SIEM", "action": "write" }
            ],
            "expires": "30d"
        });
        let (roles, exp) = parse_api_key_roles_and_expiration(payload.as_object().unwrap());
        assert_eq!(
            roles,
            vec![
                ParsedApiKeyRole {
                    integration_type_id: 1,
                    action_type: ActionType::ReadWrite as i32,
                },
                ParsedApiKeyRole {
                    integration_type_id: 2,
                    action_type: ActionType::ReadWrite as i32,
                },
                ParsedApiKeyRole {
                    integration_type_id: 3,
                    action_type: ActionType::Read as i32,
                },
            ]
        );
        assert!(matches!(exp, ApiKeyExpiration::Days30));

        assert!(is_device_deny_entry(
            json!({ "device_id": "d1", "action": "deny" }).as_object().unwrap()
        ));
        assert!(is_device_deny_entry(
            json!({ "device_id": "d2", "approved": false }).as_object().unwrap()
        ));
        assert!(!is_device_deny_entry(
            json!({ "device_id": "d3", "approved": true }).as_object().unwrap()
        ));

        let bootstrap_doc = json!({
            "schema": "msp-target-admin-bootstrap.v1",
            "target_mc": "Acme Corp",
            "admin_bootstraps": [
                {
                    "uid_ref": "admin.acme",
                    "email": "admin@acme.example.com",
                    "role_name": "Keeper Administrator"
                }
            ]
        });
        let row = find_desired_bootstrap_row(&bootstrap_doc, "admin.acme", "").unwrap();
        assert_eq!(
            extract_bootstrap_target_mc_spec(&bootstrap_doc, Some(row)).as_deref(),
            Some("Acme Corp")
        );
        assert_eq!(
            bootstrap_desired_role_spec(row).as_deref(),
            Some("Keeper Administrator")
        );
        assert_eq!(
            percent_encode_totp_component("Keeper Manifest"),
            "Keeper%20Manifest"
        );

        let alert_in = build_audit_alert_input(
            json!({
                "uid_ref": "alert.ops",
                "notify_emails": ["ops@example.com"],
                "event_types": ["login_failed"]
            })
            .as_object()
            .unwrap(),
            "fallback",
        )
        .expect("valid alert input");
        assert_eq!(alert_in.name, "alert.ops");
        assert_eq!(alert_in.recipients.len(), 1);
        assert_eq!(alert_in.recipients[0].email.as_deref(), Some("ops@example.com"));
    }

    #[test]
    fn nhi_agent_ksm_helpers_and_convergence() {
        use keeper_sdk::{ClientInfo, ShareInfo};
        use km_core::domains_enterprise_msp::{compute_slice2_family_plan, NHI_AGENT_FAMILY};

        assert_eq!(
            strip_nhi_cross_ref("keeper-ksm:apps:KsmAppUidExample000001"),
            "KsmAppUidExample000001"
        );
        assert_eq!(
            strip_nhi_cross_ref("keeper-vault:records:AbCdEfGhIjKlMnOpQrStUv"),
            "AbCdEfGhIjKlMnOpQrStUv"
        );
        assert_eq!(
            strip_nhi_cross_ref("KsmAppUidExample000001"),
            "KsmAppUidExample000001"
        );

        let row_ksm = json!({
            "uid_ref": "agent.deploy",
            "name": "deploy-bot",
            "ksm_app_uid": "keeper-ksm:apps:KsmAppUidExample000001",
            "scope_refs": ["keeper-vault:records:AbCdEfGhIjKlMnOpQrStUv"],
            "scope": ["AbCdEfGhIjKlMnOpQrStUv", "tool:github:read"],
            "unlock_ip": true,
            "ttl": "2h",
            "editable": true
        });
        let obj_ksm = row_ksm.as_object().unwrap();
        let cand = extract_nhi_ksm_target_candidate(obj_ksm, None).expect("ksm target");
        assert_eq!(cand.target, "KsmAppUidExample000001");
        assert!(cand.explicit_ksm);

        let row_cred = json!({
            "uid_ref": "agent.ci",
            "credential_ref": "KsmAppUidExample000001"
        });
        let cand_cred =
            extract_nhi_ksm_target_candidate(row_cred.as_object().unwrap(), None).unwrap();
        assert_eq!(cand_cred.target, "KsmAppUidExample000001");
        assert!(!cand_cred.explicit_ksm);

        let (agent_name, client_label) =
            nhi_agent_name_and_client_label(obj_ksm, None, "fallback", "agent.deploy");
        assert_eq!(agent_name, "deploy-bot");
        assert_eq!(client_label, "nhi-agent:deploy-bot");

        let scope_uids = extract_nhi_scope_share_uids(obj_ksm, None);
        assert_eq!(scope_uids, vec!["AbCdEfGhIjKlMnOpQrStUv".to_string()]);

        let (lock_ip, explicit_lock, first_min, access_min, editable) =
            parse_nhi_client_options(obj_ksm, None);
        assert!(!lock_ip);
        assert_eq!(explicit_lock, Some(false));
        assert_eq!(first_min, 60);
        assert_eq!(access_min, Some(120));
        assert!(editable);
        assert_eq!(parse_nhi_ttl_minutes_val(&json!("3d")), Some(4320));
        assert_eq!(parse_nhi_ttl_minutes_val(&json!("never")), None);

        // Verify 0-drift convergence in folderless KSM mode and sidecar+KSM merged mode.
        let doc = json!({
            "schema": "nhi-agent.v1",
            "name": "nhi-demo",
            "resources": [
                {
                    "uid_ref": "deploy-bot",
                    "name": "deploy-bot",
                    "type": "ksm_device",
                    "purpose": "CI deployment runner",
                    "credential_ref": "KsmAppUidExample000001",
                    "scope": ["AbCdEfGhIjKlMnOpQrStUv"],
                    "allowed_tools": ["gh"],
                    "inventory_source": "ksm"
                }
            ]
        });
        let live_ksm = vec![ApplicationDetail {
            uid: "KsmAppUidExample000001".to_string(),
            title: "NHI App".to_string(),
            shares: vec![ShareInfo {
                secret_uid: "AbCdEfGhIjKlMnOpQrStUv".to_string(),
                share_type: "Record".to_string(),
                editable: false,
                created_on: 1_700_000_000_000,
                secret_title: Some("Deploy Token".to_string()),
            }],
            clients: vec![
                ClientInfo {
                    id: "nhi-agent:deploy-bot".to_string(),
                    client_id: "c1234567".to_string(),
                    client_id_short: "c1234567".to_string(),
                    created_on: 1_700_000_000_000,
                    first_access: 0,
                    last_access: 0,
                    lock_ip: true,
                    ip_address: String::new(),
                    first_access_expire_on: 1_700_003_600_000,
                    access_expire_on: 0,
                    client_type: "General".to_string(),
                    can_edit: false,
                },
                ClientInfo {
                    id: "nhi-agent:unmanaged-bot".to_string(),
                    client_id: "u7654321".to_string(),
                    client_id_short: "u7654321".to_string(),
                    created_on: 1_700_000_000_100,
                    first_access: 0,
                    last_access: 0,
                    lock_ip: false,
                    ip_address: String::new(),
                    first_access_expire_on: 0,
                    access_expire_on: 0,
                    client_type: "General".to_string(),
                    can_edit: false,
                },
            ],
        }];

        let merged_folderless = merge_nhi_sidecar_and_ksm_apps(Vec::new(), &live_ksm, &doc);
        assert_eq!(merged_folderless.len(), 2);
        let live_val = json!({ "resources": merged_folderless });
        let plan = compute_slice2_family_plan(
            NHI_AGENT_FAMILY,
            &doc,
            &live_val,
            "nhi-demo",
            false,
            true,
        )
        .expect("plan ok")
        .expect("nhi family");
        assert!(
            plan.changes
                .iter()
                .all(|c| matches!(c.kind, ChangeKind::Noop | ChangeKind::Skip)),
            "expected 0 actionable drift after KSM discovery, got: {:?}",
            plan.changes
        );
    }

    #[test]
    fn rt58_resolve_live_mc_state_fails_closed_when_missing() {
        let mut map = HashMap::new();
        map.insert(42, (true, 25));
        assert_eq!(resolve_live_mc_state(&map, 42).unwrap(), (true, 25));
        assert!(resolve_live_mc_state(&map, 99).is_err());
    }

    #[test]
    fn bootstrap_mc_and_role_resolution_rejects_collisions_and_duplicates() {
        // MC: unambiguous numeric ID regardless of list order.
        let mcs_a = [(10, "Acme"), (123, "Beta")];
        let mcs_b = [(123, "Beta"), (10, "Acme")];
        assert_eq!(resolve_bootstrap_mc(&mcs_a, "123").unwrap(), 123);
        assert_eq!(resolve_bootstrap_mc(&mcs_b, " 123 ").unwrap(), 123);

        // MC: distinct entry named "123" colliding with ID 123 fails closed in both orderings.
        let mc_collide_1 = [(999, "123"), (123, "Real MC")];
        let mc_collide_2 = [(123, "Real MC"), (999, "123")];
        assert!(resolve_bootstrap_mc(&mc_collide_1, "123").is_err());
        assert!(resolve_bootstrap_mc(&mc_collide_2, "123").is_err());

        // MC: same entry having both ID 123 and name "123" is unambiguous.
        let mc_self = [(123, "123"), (10, "Acme")];
        assert_eq!(resolve_bootstrap_mc(&mc_self, "123").unwrap(), 123);

        // MC: duplicate names fail closed; unique case-insensitive trimmed name succeeds.
        let mc_dup = [(1, "Shared"), (2, " shared ")];
        assert!(resolve_bootstrap_mc(&mc_dup, "SHARED").is_err());
        assert_eq!(resolve_bootstrap_mc(&mcs_a, " acme ").unwrap(), 10);
        assert!(resolve_bootstrap_mc(&mcs_a, "missing").is_err());
        assert!(resolve_bootstrap_mc(&mcs_a, "+123").is_err());

        // Role (i64): unambiguous numeric ID, collision in both orderings, duplicate names, missing.
        let roles_a = [(100_i64, "Keeper Administrator"), (123_i64, "Ops Admin")];
        let roles_b = [(123_i64, "Ops Admin"), (100_i64, "Keeper Administrator")];
        assert_eq!(resolve_bootstrap_role(&roles_a, "123").unwrap(), 123);
        assert_eq!(resolve_bootstrap_role(&roles_b, "123").unwrap(), 123);

        let role_collide_1 = [(999_i64, "123"), (123_i64, "Real Role")];
        let role_collide_2 = [(123_i64, "Real Role"), (999_i64, "123")];
        assert!(resolve_bootstrap_role(&role_collide_1, "123").is_err());
        assert!(resolve_bootstrap_role(&role_collide_2, "123").is_err());

        let role_self = [(123_i64, "123"), (100_i64, "Other")];
        assert_eq!(resolve_bootstrap_role(&role_self, "123").unwrap(), 123);

        let role_dup = [(1_i64, "Auditor"), (2_i64, " auditor ")];
        assert!(resolve_bootstrap_role(&role_dup, "auditor").is_err());
        assert_eq!(
            resolve_bootstrap_role(&roles_a, "  keeper administrator ").unwrap(),
            100
        );
        assert!(resolve_bootstrap_role(&roles_a, "no-such-role").is_err());
        assert!(resolve_bootstrap_role(&roles_a, "+123").is_err());
    }

    #[test]
    fn enterprise_policy_scim_and_stash_reject_twin_key_collisions() {
        // #8/#9: team/role name+id index rejects duplicate names and cross-entity name==id,
        // while allowing a single entity whose name equals its own id.
        let mut refs = HashMap::new();
        insert_unique_name_and_id(&mut refs, "ops", "101", "role.a".into(), "test").unwrap();
        assert!(insert_unique_name_and_id(&mut refs, "ops", "102", "role.b".into(), "test").is_err());
        assert!(insert_unique_name_and_id(&mut refs, "101", "103", "role.c".into(), "test").is_err());
        let mut self_refs = HashMap::new();
        assert!(insert_unique_name_and_id(&mut self_refs, "101", "101", "role.self".into(), "test").is_ok());

        // #10: role_enfs rejects two roles with the same case-insensitive display_name.
        let mut enfs = HashMap::new();
        insert_role_enfs_unique(&mut enfs, "1".into(), "Admin", HashMap::new()).unwrap();
        assert!(insert_role_enfs_unique(&mut enfs, "2".into(), "admin", HashMap::new()).is_err());
        // Single role whose display_name equals its role_id succeeds.
        let mut self_enfs = HashMap::new();
        assert!(insert_role_enfs_unique(&mut self_enfs, "99".into(), "99", HashMap::new()).is_ok());

        // #15/#17/#19: SCIM update collision check rejects renaming onto another live ID,
        // while allowing idempotent self-update.
        let mut live_nodes = HashMap::new();
        live_nodes.insert("hq".to_string(), 10_i64);
        assert!(ensure_scim_unique_id(&live_nodes, "hq", &10, "scim_node").is_ok());
        assert!(ensure_scim_unique_id(&live_nodes, "hq", &20, "scim_node").is_err());

        // #22: bootstrap stash by_email rejects case-colliding twin records.
        let mut stash = HashMap::new();
        insert_bootstrap_stash_email(&mut stash, "Admin@Acme.com", "REC1".into()).unwrap();
        assert!(insert_bootstrap_stash_email(&mut stash, "admin@acme.com", "REC2".into()).is_err());
    }
}
