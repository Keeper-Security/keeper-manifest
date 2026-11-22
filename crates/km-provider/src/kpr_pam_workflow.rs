//! Live `keeper-sdk` provider handlers for Slice 3: PAM, Rotation, Tunnels, CSPM & Workflow.
//!
//! Covers all 13 Slice-3 manifest families:
//! - `pam-environment.v1`
//! - `keeper-pam-extended.v1`
//! - `pam-connection-profile.v1`
//! - `keeper-tunnel.v1`
//! - `db-access-policy.v1`
//! - `gateway-ha.v1`
//! - `rotation-policy.v1`
//! - `keeper-secrets-sync.v1`
//! - `cspm-remediation.v1`
//! - `keeper-workflow.v1`
//! - `workflow-gate.v1`
//! - `itsm-approval-gate.v1`
//! - `slack-approval-gate.v1`

use std::collections::{HashMap, HashSet};

use keeper_core::entities::{
    ApproverPrincipal, CnappProvider, CnappQueueStatus, CnappRemediationAction, ElevationMethod,
    EphemeralAccountType, JitSettings, KeeperAiRiskLevels, KeeperAiSettings, PamAllowedSettings,
    PamConfigType, PamResourceType, PortForwardSettings, ProtocolSettings, RiskTaggedConfig,
    RiskTags, WorkflowApproverSpec, WorkflowParams,
};
use keeper_core::secure::SecureString;
use keeper_sdk::pam::{
    ActionRuleItem, CnappConfigInput, ConfigDefaultSchedule, ConfigVariant, CreateConfigParams,
    CreateDatabaseParams, CreateDirectoryParams, CreateMachineParams, CreateRemoteBrowserParams,
    CreateUserParams, EditRotationOptions, MachineOs, MonthlyOccurrence, PasswordComplexity,
    RemoteBrowserConnectionParams, RotationSchedule, RotationScriptSpec, RuleAction,
    ScheduledRotation, Statement, TimeOfDay, UniversalSyncInput, Weekday, schedules_from_json,
    with_operating_system_str,
};
use keeper_sdk::{ErrorKind, Keeper, Record};
use serde_json::{Map, Value, json};

use km_core::{
    ApplyOutcome, Change, ChangeKind, LiveRecord, MARKER_FIELD_LABEL, Plan, decode_marker,
    encode_marker, redact_str, serialize_marker, utc_timestamp,
};
use km_schema::{KmError, check_live_family_supported};

/// Canonical Slice-3 manifest family IDs handled by this module.
pub const SLICE3_FAMILIES: &[&str] = &[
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

const POLICY_PAYLOAD_FIELD: &str = "km_policy_payload";

/// Discover live state for a Slice-3 family, returning `Ok(None)` if `family` belongs to another slice.
pub async fn discover_slice3_live(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    manifest_name: &str,
) -> Result<Option<Value>, KmError> {
    if !SLICE3_FAMILIES.contains(&family) {
        return Ok(None);
    }
    check_live_family_supported(family)?;

    let state = match family {
        "pam-environment.v1" => {
            discover_pam_environment(keeper, folder_uid, doc, manifest_name).await?
        }
        "keeper-pam-extended.v1" => {
            discover_pam_extended(keeper, folder_uid, doc, manifest_name).await?
        }
        "pam-connection-profile.v1" => {
            discover_pam_connection_profile(keeper, folder_uid, doc).await?
        }
        "keeper-tunnel.v1" => discover_keeper_tunnel(keeper, folder_uid, doc).await?,
        "db-access-policy.v1" => {
            discover_wrapped_artifacts(keeper, folder_uid, "rules", "db_access_rule").await?
        }
        "gateway-ha.v1" => discover_gateway_ha(keeper).await?,
        "rotation-policy.v1" => discover_rotation_policy(keeper, folder_uid, doc).await?,
        "keeper-secrets-sync.v1" => discover_secrets_sync(keeper, doc).await?,
        "cspm-remediation.v1" => discover_cspm_remediation(keeper, folder_uid, doc).await?,
        "keeper-workflow.v1" => discover_keeper_workflow(keeper, folder_uid, doc).await?,
        "workflow-gate.v1" => discover_workflow_gate(keeper, folder_uid, doc).await?,
        "itsm-approval-gate.v1" => {
            discover_wrapped_artifacts(keeper, folder_uid, "gates", "itsm_gate").await?
        }
        "slack-approval-gate.v1" => {
            discover_wrapped_artifacts(keeper, folder_uid, "gates", "slack_gate").await?
        }
        _ => return Ok(None),
    };

    Ok(Some(state))
}

/// Apply a computed plan for a Slice-3 family, returning `Ok(None)` if `family` belongs to another slice.
pub async fn apply_slice3_live(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Option<Vec<ApplyOutcome>>, KmError> {
    if !SLICE3_FAMILIES.contains(&family) {
        return Ok(None);
    }
    check_live_family_supported(family)?;

    let outcomes = match family {
        "pam-environment.v1" => {
            apply_pam_environment(keeper, folder_uid, doc, plan, dry_run).await?
        }
        "keeper-pam-extended.v1" => {
            apply_pam_extended(keeper, folder_uid, doc, plan, dry_run).await?
        }
        "pam-connection-profile.v1" => {
            apply_pam_connection_profile(keeper, folder_uid, plan, dry_run).await?
        }
        "keeper-tunnel.v1" => apply_keeper_tunnel(keeper, folder_uid, doc, plan, dry_run).await?,
        "db-access-policy.v1" => {
            apply_db_access_policy(keeper, folder_uid, doc, plan, dry_run).await?
        }
        "gateway-ha.v1" => apply_gateway_ha(keeper, plan, dry_run).await?,
        "rotation-policy.v1" => {
            apply_rotation_policy(keeper, folder_uid, doc, plan, dry_run).await?
        }
        "keeper-secrets-sync.v1" => apply_secrets_sync(keeper, plan, dry_run).await?,
        "cspm-remediation.v1" => {
            apply_cspm_remediation(keeper, folder_uid, doc, plan, dry_run).await?
        }
        "keeper-workflow.v1" => apply_keeper_workflow(keeper, folder_uid, plan, dry_run).await?,
        "workflow-gate.v1" => apply_workflow_gate(keeper, folder_uid, plan, dry_run).await?,
        "itsm-approval-gate.v1" => {
            apply_policy_artifacts_plan(keeper, folder_uid, doc, plan, dry_run).await?
        }
        "slack-approval-gate.v1" => {
            apply_policy_artifacts_plan(keeper, folder_uid, doc, plan, dry_run).await?
        }
        _ => return Ok(None),
    };

    Ok(Some(outcomes))
}

// ============================================================================
// Shared Sync, Marker, Reference & Policy-Artifact Helpers
// ============================================================================

fn sdk_err(err: keeper_sdk::Error) -> KmError {
    let msg = redact_str(&err.to_string());
    let next_action = match err.kind() {
        ErrorKind::Config
        | ErrorKind::ConfigNotFound
        | ErrorKind::InvalidCredentials
        | ErrorKind::SessionExpired => {
            Some("verify Keeper credentials / session and write permissions".to_string())
        }
        _ => None,
    };
    KmError::Capability {
        reason: msg,
        uid_ref: None,
        resource_type: None,
        next_action,
    }
}

struct VaultSnapshot {
    records: Vec<Record>,
    uid_by_ref: HashMap<String, String>,
    ref_by_uid: HashMap<String, String>,
    shared_folder_uids: HashSet<String>,
}

impl VaultSnapshot {
    fn resolve_uid(&self, raw_ref: &str) -> String {
        let leaf = strip_ref_prefix(raw_ref);
        self.uid_by_ref
            .get(leaf)
            .or_else(|| self.uid_by_ref.get(raw_ref.trim()))
            .cloned()
            .unwrap_or_else(|| leaf.to_string())
    }
}

async fn sync_vault_snapshot(
    keeper: &Keeper,
    folder_uid: Option<&str>,
) -> Result<VaultSnapshot, KmError> {
    let (records, folders, shared_folders) = keeper.vault().sync().await.map_err(sdk_err)?;
    if let Some(fuid) = folder_uid.filter(|s| !s.trim().is_empty()) {
        let exists =
            folders.iter().any(|f| f.uid == fuid) || shared_folders.iter().any(|sf| sf.uid == fuid);
        if !exists {
            return Err(KmError::capability(
                format!("target folder '{fuid}' was not found in Keeper vault"),
                Some("verify --folder-uid / KEEPER_DECLARATIVE_FOLDER and permissions".to_string()),
            ));
        }
    }
    let shared_folder_uids: HashSet<String> =
        shared_folders.into_iter().map(|sf| sf.uid).collect();
    let mut uid_by_ref = HashMap::new();
    let mut ref_by_uid = HashMap::new();
    for rec in &records {
        uid_by_ref.insert(rec.uid.clone(), rec.uid.clone());
        if let Some(m) = extract_marker(rec) {
            if let Some(uref) = non_empty_str(m.get("uid_ref")) {
                uid_by_ref.insert(uref.to_string(), rec.uid.clone());
                ref_by_uid.insert(rec.uid.clone(), uref.to_string());
            }
        }
    }
    Ok(VaultSnapshot {
        records,
        uid_by_ref,
        ref_by_uid,
        shared_folder_uids,
    })
}

fn record_in_folder(rec: &Record, folder_uid: Option<&str>) -> bool {
    let Some(target) = folder_uid.filter(|s| !s.trim().is_empty()) else {
        return true;
    };
    rec.folder_uid.as_deref() == Some(target) || rec.folder_uids.iter().any(|u| u == target)
}

fn require_target_folder<'a>(
    folder_uid: Option<&'a str>,
    doc: &'a Value,
    family: &str,
) -> Result<&'a str, KmError> {
    folder_uid
        .filter(|s| !s.trim().is_empty())
        .or_else(|| non_empty_str(doc.get("folder_uid")))
        .or_else(|| non_empty_str(doc.get("shared_folder_uid")))
        .ok_or_else(|| {
            KmError::capability(
                format!("live {family} apply requires --folder-uid or KEEPER_DECLARATIVE_FOLDER"),
                Some("pass --folder-uid <FOLDER_UID> to scope vault mutations".to_string()),
            )
        })
}

fn extract_marker(rec: &Record) -> Option<Map<String, Value>> {
    for cf in &rec.custom_fields {
        if cf.label.eq_ignore_ascii_case(MARKER_FIELD_LABEL)
            || cf.field_type.eq_ignore_ascii_case(MARKER_FIELD_LABEL)
        {
            if let Some(raw) = cf.first_value_str() {
                if let Some(m) = decode_marker(raw) {
                    return Some(m);
                }
            }
        }
    }
    None
}

async fn stamp_record_marker(
    keeper: &Keeper,
    record_uid: &str,
    uid_ref: &str,
    manifest_name: &str,
    resource_type: &str,
) -> Result<(), KmError> {
    let mut marker = encode_marker(uid_ref, manifest_name, resource_type, None);
    marker.insert("last_applied_at".to_string(), Value::String(utc_timestamp()));
    keeper
        .vault()
        .records()
        .update(record_uid)
        .set_custom_field_value(
            "text",
            MARKER_FIELD_LABEL,
            Value::String(serialize_marker(&marker)),
        )
        .save()
        .await
        .map_err(sdk_err)?;
    Ok(())
}

fn non_empty_str(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

pub(crate) fn strip_ref_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    for prefix in [
        "keeper-vault:records:",
        "keeper-vault:shared_folders:",
        "keeper-vault:shared-folders:",
        "keeper-vault-sharing:shared_folders:",
        "keeper-ksm:apps:",
        "pam-environment:gateways:",
        "pam-environment:pam_configurations:",
        "pam-environment:resources:",
        "pam-environment:users:",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest.trim();
        }
    }
    trimmed.rsplit(':').next().unwrap_or(trimmed).trim()
}

fn ordered_plan_changes(plan: &Plan) -> Vec<Change> {
    let mut out = plan.ordered();
    let mut seen: HashSet<(String, Option<String>, String, String)> = out
        .iter()
        .map(|c| {
            (
                c.kind.as_str().to_string(),
                c.uid_ref.clone(),
                c.resource_type.clone(),
                c.title.clone(),
            )
        })
        .collect();
    for c in &plan.changes {
        let sig = (
            c.kind.as_str().to_string(),
            c.uid_ref.clone(),
            c.resource_type.clone(),
            c.title.clone(),
        );
        if seen.insert(sig) {
            out.push(c.clone());
        }
    }
    out
}

fn make_outcome(
    change: &Change,
    keeper_uid: impl Into<String>,
    action: &str,
    dry_run: bool,
) -> ApplyOutcome {
    let mut details = Map::new();
    details.insert("dry_run".to_string(), Value::Bool(dry_run));
    ApplyOutcome {
        uid_ref: change.uid_ref.clone().unwrap_or_default(),
        keeper_uid: keeper_uid.into(),
        action: action.to_string(),
        details,
    }
}

fn non_mutating_outcome(change: &Change, dry_run: bool) -> Option<ApplyOutcome> {
    match change.kind {
        ChangeKind::Conflict => {
            let mut details = Map::new();
            details.insert(
                "reason".to_string(),
                Value::String(
                    change
                        .reason
                        .clone()
                        .unwrap_or_else(|| "blocked".to_string()),
                ),
            );
            Some(ApplyOutcome {
                uid_ref: change.uid_ref.clone().unwrap_or_default(),
                keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                action: "conflict".to_string(),
                details,
            })
        }
        ChangeKind::Noop | ChangeKind::Skip => Some(ApplyOutcome {
            uid_ref: change.uid_ref.clone().unwrap_or_default(),
            keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
            action: "noop".to_string(),
            details: Map::new(),
        }),
        ChangeKind::Create if dry_run => Some(make_outcome(change, "", "create", true)),
        ChangeKind::Update if dry_run => Some(make_outcome(
            change,
            change.keeper_uid.clone().unwrap_or_default(),
            "update",
            true,
        )),
        ChangeKind::Delete if dry_run => Some(make_outcome(
            change,
            change.keeper_uid.clone().unwrap_or_default(),
            "delete",
            true,
        )),
        _ => None,
    }
}

fn discover_artifacts_from_records(
    records: &[Record],
    folder_uid: Option<&str>,
    manifest_name: &str,
    resource_type: &str,
) -> Vec<Value> {
    let mut items = Vec::new();
    for rec in records {
        if !record_in_folder(rec, folder_uid) {
            continue;
        }
        let Some(marker) = extract_marker(rec) else {
            continue;
        };
        if !manifest_name.is_empty() {
            if !km_core::marker_owned_by_manifest(&marker, manifest_name) {
                continue;
            }
        } else if !km_core::is_supported_marker_manager_name(marker.get("manager").and_then(Value::as_str).unwrap_or("")) {
            continue;
        }
        if marker.get("resource_type").and_then(Value::as_str) != Some(resource_type) {
            continue;
        }
        let raw_json = rec
            .get_custom_field(POLICY_PAYLOAD_FIELD)
            .and_then(|cf| cf.first_value_str())
            .or_else(|| rec.notes())
            .unwrap_or("{}");
        let mut obj = serde_json::from_str::<Map<String, Value>>(raw_json).unwrap_or_default();
        if let Some(uref) = non_empty_str(marker.get("uid_ref")) {
            obj.entry("uid_ref".to_string())
                .or_insert_with(|| Value::String(uref.to_string()));
        }
        obj.insert("keeper_uid".to_string(), Value::String(rec.uid.clone()));
        obj.insert("marker".to_string(), serde_json::Value::Object(marker.clone()));
        items.push(Value::Object(obj));
    }
    items
}

async fn discover_wrapped_artifacts(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    wrapper_key: &str,
    resource_type: &str,
) -> Result<Value, KmError> {
    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let rows = discover_artifacts_from_records(&snap.records, folder_uid, "", resource_type);
    let mut out = Map::new();
    out.insert(wrapper_key.to_string(), Value::Array(rows));
    Ok(Value::Object(out))
}

async fn apply_policy_artifact_change(
    keeper: &Keeper,
    target_folder: &str,
    manifest_name: &str,
    change: &Change,
    dry_run: bool,
) -> Result<ApplyOutcome, KmError> {
    if let Some(out) = non_mutating_outcome(change, dry_run) {
        return Ok(out);
    }
    let uid_ref = change.uid_ref.as_deref().unwrap_or(&change.title);
    let payload_str = serde_json::to_string(&change.after).unwrap_or_else(|_| "{}".to_string());
    let mut marker = encode_marker(uid_ref, manifest_name, &change.resource_type, None);
    marker.insert("last_applied_at".to_string(), Value::String(utc_timestamp()));

    match change.kind {
        ChangeKind::Create => {
            let rec = keeper
                .vault()
                .records()
                .create()
                .title(&change.title)
                .record_type("generalNote")
                .folder(target_folder)
                .notes(&payload_str)
                .set_custom_field_value(
                    "text",
                    POLICY_PAYLOAD_FIELD,
                    Value::String(payload_str),
                )
                .set_custom_field_value(
                    "text",
                    MARKER_FIELD_LABEL,
                    Value::String(serialize_marker(&marker)),
                )
                .save()
                .await
                .map_err(sdk_err)?;
            Ok(make_outcome(change, rec.uid, "create", false))
        }
        ChangeKind::Update => {
            let kuid = change.keeper_uid.as_deref().ok_or_else(|| {
                KmError::capability(
                    format!("policy artifact update '{uid_ref}' missing keeper_uid"),
                    None,
                )
            })?;
            keeper
                .vault()
                .records()
                .update(kuid)
                .title(&change.title)
                .notes(&payload_str)
                .set_custom_field_value(
                    "text",
                    POLICY_PAYLOAD_FIELD,
                    Value::String(payload_str),
                )
                .set_custom_field_value(
                    "text",
                    MARKER_FIELD_LABEL,
                    Value::String(serialize_marker(&marker)),
                )
                .save()
                .await
                .map_err(sdk_err)?;
            Ok(make_outcome(change, kuid, "update", false))
        }
        ChangeKind::Delete => {
            let kuid = change.keeper_uid.as_deref().ok_or_else(|| {
                KmError::capability(
                    format!("policy artifact delete '{uid_ref}' missing keeper_uid"),
                    None,
                )
            })?;
            keeper
                .vault()
                .records()
                .delete(kuid)
                .await
                .map_err(sdk_err)?;
            Ok(make_outcome(change, kuid, "delete", false))
        }
        _ => Ok(make_outcome(change, "", "noop", false)),
    }
}

async fn sync_pam_artifact_sidecar(
    keeper: &Keeper,
    fuid: &str,
    records: &[Record],
    manifest_name: &str,
    ch: &Change,
    resource_type_override: Option<&str>,
    title_override: Option<String>,
    after_override: Option<Map<String, Value>>,
) -> Result<(), KmError> {
    let rtype = resource_type_override.unwrap_or(&ch.resource_type);
    let uref = ch.uid_ref.as_deref().unwrap_or(&ch.title);
    let existing_sc_uid = records.iter().find_map(|rec| {
        if !record_in_folder(rec, Some(fuid)) {
            return None;
        }
        let m = extract_marker(rec)?;
        if m.get("resource_type").and_then(Value::as_str) != Some(rtype) {
            return None;
        }
        (non_empty_str(m.get("uid_ref")) == Some(uref)).then(|| rec.uid.clone())
    });
    match ch.kind {
        ChangeKind::Create | ChangeKind::Update => {
            let kind = if existing_sc_uid.is_some() {
                ChangeKind::Update
            } else {
                ChangeKind::Create
            };
            let mut sc_ch = Change::new(
                kind,
                ch.uid_ref.clone(),
                rtype,
                title_override.unwrap_or_else(|| ch.title.clone()),
            );
            sc_ch.keeper_uid = existing_sc_uid;
            sc_ch.after = after_override.unwrap_or_else(|| ch.after.clone());
            apply_policy_artifact_change(keeper, fuid, manifest_name, &sc_ch, false).await?;
        }
        ChangeKind::Delete => {
            if let Some(sc_uid) = existing_sc_uid {
                let mut sc_ch = Change::new(
                    ChangeKind::Delete,
                    ch.uid_ref.clone(),
                    rtype,
                    ch.title.clone(),
                );
                sc_ch.keeper_uid = Some(sc_uid);
                if let Err(err) =
                    apply_policy_artifact_change(keeper, fuid, manifest_name, &sc_ch, false).await
                {
                    // Tolerate optional sidecar cleanup failure after primary PAM tunnel settings were cleared.
                    eprintln!(
                        "warning: failed to remove PAM policy sidecar '{}': {}",
                        uref,
                        redact_str(&err.to_string())
                    );
                }
            }
        }
        _ => {}
    }
    Ok(())
}
async fn apply_policy_artifacts_plan(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let needs_folder = plan
        .changes
        .iter()
        .any(|c| matches!(c.kind, ChangeKind::Create) && !dry_run);
    let target_folder = if needs_folder {
        require_target_folder(folder_uid, doc, &plan.manifest_name)?
    } else {
        folder_uid.unwrap_or("")
    };
    let mut outcomes = Vec::new();
    for ch in ordered_plan_changes(plan) {
        outcomes.push(
            apply_policy_artifact_change(keeper, target_folder, &plan.manifest_name, &ch, dry_run)
                .await?,
        );
    }
    Ok(outcomes)
}

// ============================================================================
// 1. `pam-environment.v1`
// ============================================================================

fn pam_resource_enum(rt: &str) -> Option<PamResourceType> {
    match rt {
        "pamMachine" => Some(PamResourceType::Machine),
        "pamDatabase" => Some(PamResourceType::Database),
        "pamDirectory" => Some(PamResourceType::Directory),
        "pamRemoteBrowser" => Some(PamResourceType::RemoteBrowser),
        "pamUser" => Some(PamResourceType::User),
        _ => None,
    }
}

fn config_env_from_wire(record_type: &str) -> &'static str {
    match record_type {
        "pamAwsConfiguration" => "aws",
        "pamAzureConfiguration" => "azure",
        "pamGcpConfiguration" => "gcp",
        "pamDomainConfiguration" => "domain",
        "pamOciConfiguration" => "oci",
        "pamOktaConfiguration" => "okta",
        "pamLocalConfiguration" => "local",
        _ => "network",
    }
}

fn extract_pam_live_payload(rec: &Record, rt: &str) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("title".to_string(), Value::String(rec.title.clone()));
    if let Some((host, port_opt)) = rec.pam_hostname() {
        if !host.is_empty() {
            p.insert("host".to_string(), Value::String(host));
        }
        if let Some(ps) = port_opt.filter(|s| !s.is_empty()) {
            if let Ok(n) = ps.parse::<i64>() {
                p.insert("port".to_string(), json!(n));
            } else {
                p.insert("port".to_string(), Value::String(ps));
            }
        }
    }
    match rt {
        "pamMachine" => {
            if let Some(os) = rec
                .labeled_field("text", "operatingSystem")
                .and_then(|f| f.first_value_str())
                .filter(|s| !s.is_empty())
            {
                p.insert("operating_system".to_string(), Value::String(os.to_string()));
            }
        }
        "pamDatabase" => {
            if let Some(dt) = rec.database_type().filter(|s| !s.is_empty()) {
                p.insert("database_type".to_string(), Value::String(dt.to_string()));
            }
        }
        "pamDirectory" => {
            if let Some(dt) = rec.directory_type().filter(|s| !s.is_empty()) {
                p.insert("directory_type".to_string(), Value::String(dt.to_string()));
            }
            if let Some(dn) = rec
                .labeled_field("text", "domainName")
                .and_then(|f| f.first_value_str())
                .filter(|s| !s.is_empty())
            {
                p.insert("domain_name".to_string(), Value::String(dn.to_string()));
            }
            if let Some(ssl) = rec
                .labeled_field("checkbox", "useSSL")
                .and_then(|f| f.value.first())
                .and_then(Value::as_bool)
            {
                p.insert("use_ssl".to_string(), Value::Bool(ssl));
            }
        }
        "pamRemoteBrowser" => {
            if let Some(u) = rec
                .get_field("rbiUrl")
                .and_then(|f| f.first_value_str())
                .filter(|s| !s.is_empty())
            {
                p.insert("url".to_string(), Value::String(u.to_string()));
            }
        }
        "pamUser" => {
            if let Some(login) = rec.login().filter(|s| !s.is_empty()) {
                p.insert("login".to_string(), Value::String(login.to_string()));
            }
            if let Some(dn) = rec
                .labeled_field("text", "distinguishedName")
                .and_then(|f| f.first_value_str())
                .filter(|s| !s.is_empty())
            {
                p.insert(
                    "distinguished_name".to_string(),
                    Value::String(dn.to_string()),
                );
            }
        }
        _ => {}
    }
    p
}

async fn discover_pam_environment(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    _manifest_name: &str,
) -> Result<Value, KmError> {
    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let gateways = keeper.pam().gateways().list().await.map_err(sdk_err)?;
    let configs = keeper
        .pam()
        .resources()
        .configs()
        .list()
        .await
        .map_err(sdk_err)?;
    let cfg_by_uid: HashMap<String, _> = configs.into_iter().map(|c| (c.uid.clone(), c)).collect();
    let config_wire_names = PamConfigType::all_wire_names();

    // Index gateway marker records saved by prior live applies.
    let mut gw_markers: HashMap<String, (Map<String, Value>, Map<String, Value>)> = HashMap::new();
    for rec in &snap.records {
        if !record_in_folder(rec, folder_uid) {
            continue;
        }
        if let Some(m) = extract_marker(rec) {
            if m.get("resource_type").and_then(Value::as_str) == Some("gateway_marker") {
                let raw = rec
                    .get_custom_field(POLICY_PAYLOAD_FIELD)
                    .and_then(|cf| cf.first_value_str())
                    .or_else(|| rec.notes())
                    .unwrap_or("{}");
                let payload = serde_json::from_str::<Map<String, Value>>(raw).unwrap_or_default();
                if let Some(g_uid) = non_empty_str(payload.get("gateway_uid")) {
                    gw_markers.insert(g_uid.to_string(), (m, payload));
                }
            }
        }
    }

    let declared_create_gw_names: HashSet<String> = doc
        .get("gateways")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|g| g.get("mode").and_then(Value::as_str) == Some("create"))
        .filter_map(|g| non_empty_str(g.get("name")).map(|s| s.to_lowercase()))
        .collect();

    let mut live_records = Vec::new();
    for gw in gateways {
        let marker_pair = gw_markers.remove(&gw.uid);
        let is_relevant =
            marker_pair.is_some() || declared_create_gw_names.contains(&gw.name.to_lowercase());
        if !is_relevant {
            continue;
        }
        let (marker_opt, mut payload) = match marker_pair {
            Some((mut m, p)) => {
                m.insert("resource_type".to_string(), Value::String("gateway".into()));
                (Some(m), p)
            }
            None => (None, Map::new()),
        };
        payload.insert("name".to_string(), Value::String(gw.name.clone()));
        payload.insert("mode".to_string(), Value::String("create".to_string()));
        payload.insert("max_instances".to_string(), json!(gw.max_instances));
        live_records.push(LiveRecord {
            keeper_uid: gw.uid,
            title: gw.name,
            resource_type: "gateway".to_string(),
            folder_uid: folder_uid.map(str::to_string),
            payload,
            marker: marker_opt,
        });
    }

    for rec in &snap.records {
        if !record_in_folder(rec, folder_uid) {
            continue;
        }
        let marker = extract_marker(rec);
        let rt_raw = rec.record_type.as_str();
        if config_wire_names.contains(&rt_raw) {
            let mut payload = Map::new();
            payload.insert("title".to_string(), Value::String(rec.title.clone()));
            payload.insert(
                "environment".to_string(),
                Value::String(config_env_from_wire(rt_raw).to_string()),
            );
            if let Some(ci) = cfg_by_uid.get(&rec.uid) {
                if let Some(ref f_uid) = ci.folder_uid {
                    let f_ref = snap.ref_by_uid.get(f_uid).cloned().unwrap_or_else(|| f_uid.clone());
                    payload.insert("shared_folder_uid_ref".to_string(), Value::String(f_ref));
                }
                if let Some(ref g_uid) = ci.gateway_uid {
                    let g_ref = snap.ref_by_uid.get(g_uid).cloned().unwrap_or_else(|| g_uid.clone());
                    payload.insert("gateway_uid_ref".to_string(), Value::String(g_ref));
                }
                if let Some(ref cidr) = ci.network_cidr {
                    payload.insert("network_cidr".to_string(), Value::String(cidr.clone()));
                }
            }
            if let Ok(Some(allowed)) = keeper
                .pam()
                .graph()
                .read_config_allowed_settings(&rec.uid)
                .await
            {
                let mut opts = Map::new();
                for (k, v) in [
                    ("rotation", allowed.rotation),
                    ("connections", allowed.connections),
                    ("port_forwarding", allowed.port_forwards),
                    ("session_recording", allowed.session_recording),
                    ("typescript_recording", allowed.typescript_recording),
                    ("remote_browser_isolation", allowed.remote_browser_isolation),
                ] {
                    if let Some(b) = v {
                        opts.insert(k.to_string(), Value::Bool(b));
                    }
                }
                if !opts.is_empty() {
                    payload.insert("options".to_string(), Value::Object(opts));
                }
            }
            live_records.push(LiveRecord {
                keeper_uid: rec.uid.clone(),
                title: rec.title.clone(),
                resource_type: "pam_configuration".to_string(),
                folder_uid: rec.folder_uid.clone(),
                payload,
                marker,
            });
        } else if matches!(
            rt_raw,
            "pamMachine" | "pamDatabase" | "pamDirectory" | "pamRemoteBrowser" | "pamUser"
        ) {
            let mut payload = extract_pam_live_payload(rec, rt_raw);
            let want_jit = doc_declares_resource_setting(doc, marker.as_ref(), &rec.title, "jit");
            let want_ai =
                doc_declares_resource_setting(doc, marker.as_ref(), &rec.title, "keeper_ai");
            if want_jit || want_ai {
                let settings_handle = keeper.pam().settings(&rec.uid);
                let mut ps_map = payload
                    .remove("pam_settings")
                    .and_then(|v| match v {
                        Value::Object(m) => Some(m),
                        _ => None,
                    })
                    .unwrap_or_default();
                if want_jit {
                    if let Ok(Some(jit_val)) = settings_handle.read_settings_raw("jit_settings").await
                    {
                        ps_map.insert("jit".to_string(), jit_val);
                    }
                }
                if want_ai {
                    if let Ok(Some(ai_val)) = settings_handle.read_ai_settings_raw().await {
                        ps_map.insert("keeper_ai".to_string(), ai_val);
                    }
                }
                if !ps_map.is_empty() {
                    payload.insert("pam_settings".to_string(), Value::Object(ps_map));
                }
            }
            live_records.push(LiveRecord {
                keeper_uid: rec.uid.clone(),
                title: rec.title.clone(),
                resource_type: rt_raw.to_string(),
                folder_uid: rec.folder_uid.clone(),
                payload,
                marker,
            });
        }
    }

    serde_json::to_value(live_records).map_err(|e| KmError::manifest(e.to_string()))
}

fn doc_declares_resource_setting(
    doc: &Value,
    marker: Option<&Map<String, Value>>,
    title: &str,
    setting_key: &str,
) -> bool {
    let marker_ref = marker.and_then(|m| non_empty_str(m.get("uid_ref")));
    for arr_key in ["resources", "machines", "databases", "directories", "remote_browsers", "users"]
    {
        for item in doc
            .get(arr_key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let item_ref = non_empty_str(obj.get("uid_ref"));
            let item_title = non_empty_str(obj.get("title").or_else(|| obj.get("name")));
            let matches_item = (marker_ref.is_some() && marker_ref == item_ref)
                || item_title.is_some_and(|t| t.eq_ignore_ascii_case(title));
            if !matches_item {
                continue;
            }
            let alt_key = if setting_key == "jit" {
                "jit_settings"
            } else {
                "ai_settings"
            };
            if obj.contains_key(setting_key) || obj.contains_key(alt_key) {
                return true;
            }
            if let Some(ps) = obj.get("pam_settings").and_then(Value::as_object) {
                if ps.contains_key(setting_key) || ps.contains_key(alt_key) {
                    return true;
                }
            }
        }
    }
    false
}

fn build_config_variant(after: &Map<String, Value>) -> ConfigVariant {
    let env = non_empty_str(after.get("environment"))
        .unwrap_or("network")
        .to_lowercase();
    let str_field = |k: &str| non_empty_str(after.get(k)).map(str::to_string);
    let sec_field = |k: &str| {
        SecureString::from(non_empty_str(after.get(k)).unwrap_or("").to_string())
    };
    let str_vec = |k: &str| -> Vec<String> {
        after
            .get(k)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    };
    match env.as_str() {
        "aws" => ConfigVariant::Aws {
            aws_id: str_field("aws_id"),
            access_key_id: sec_field("access_key_id"),
            access_secret_key: sec_field("access_secret_key"),
            region_names: str_vec("region_names"),
        },
        "azure" => ConfigVariant::Azure {
            azure_id: str_field("azure_id"),
            client_id: str_field("client_id").map(SecureString::from),
            client_secret: str_field("client_secret").map(SecureString::from),
            subscription_id: sec_field("subscription_id"),
            tenant_id: sec_field("tenant_id"),
            provision_ids: str_vec("provision_ids"),
            resource_groups: str_vec("resource_groups"),
        },
        "gcp" => ConfigVariant::Gcp {
            pam_gcp_id: str_field("gcp_id").or_else(|| str_field("pam_gcp_id")),
            gcp_domain: str_field("gcp_domain"),
            service_account_key: sec_field("service_account_key"),
            google_admin_email: str_field("google_admin_email"),
            region_names: str_vec("region_names"),
        },
        "domain" => ConfigVariant::Domain {
            pam_domain_id: str_field("domain_id").or_else(|| str_field("pam_domain_id")),
            hostname: str_field("host").or_else(|| str_field("hostname")).unwrap_or_default(),
            port: after.get("port").and_then(Value::as_u64).unwrap_or(636) as u16,
            use_ssl: after.get("use_ssl").and_then(Value::as_bool).unwrap_or(true),
            scan_dc_cidr: after
                .get("scan_dc_cidr")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            network_cidr: str_field("network_cidr"),
            user_match: str_field("user_match"),
        },
        "oci" => ConfigVariant::Oci {
            pam_oci_id: str_field("oci_id").or_else(|| str_field("pam_oci_id")),
            admin_ocid: sec_field("admin_ocid"),
            admin_public_key: sec_field("admin_public_key"),
            admin_private_key: sec_field("admin_private_key"),
            tenancy: str_field("tenancy"),
            region: str_field("region"),
        },
        "okta" => ConfigVariant::Okta {
            okta_id: str_field("okta_id").unwrap_or_default(),
            url: str_field("url").unwrap_or_default(),
            api_user: str_field("api_user").unwrap_or_default(),
            api_key: sec_field("api_key"),
        },
        "local" => ConfigVariant::Local {
            local_id: str_field("local_id")
                .or_else(|| str_field("title"))
                .unwrap_or_else(|| "local".to_string()),
        },
        _ => ConfigVariant::Network {
            network_id: str_field("network_id"),
            network_cidr: str_field("network_cidr"),
        },
    }
}

pub(crate) fn canonical_pam_database_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" => "postgresql".to_string(),
        "postgresql-flexible" => "postgresql-flexible".to_string(),
        "mysql" => "mysql".to_string(),
        "mysql-flexible" => "mysql-flexible".to_string(),
        "mariadb" => "mariadb".to_string(),
        "mariadb-flexible" => "mariadb-flexible".to_string(),
        "mssql" | "sqlserver" | "sql-server" | "ms-sql" => "mssql".to_string(),
        "oracle" | "oracledb" => "oracle".to_string(),
        "mongodb" | "mongo" => "mongodb".to_string(),
        other => other.to_string(),
    }
}

pub(crate) fn canonical_pam_directory_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ad" | "activedirectory" | "active_directory" | "active-directory" => {
            "active_directory".to_string()
        }
        "ldap" | "openldap" | "open_ldap" | "open-ldap" => "openldap".to_string(),
        "ipa" | "freeipa" | "free_ipa" | "free-ipa" => "freeipa".to_string(),
        other => other.to_string(),
    }
}

pub(crate) fn build_jit_settings_from_map(m: &Map<String, Value>) -> Option<Option<JitSettings>> {
    if m.is_empty() {
        return None;
    }
    if m.get("enabled") == Some(&Value::Bool(false)) {
        return Some(None);
    }
    let create_ephemeral = m
        .get("create_ephemeral")
        .or_else(|| m.get("createEphemeral"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ephemeral_account_type = non_empty_str(
        m.get("ephemeral_account_type")
            .or_else(|| m.get("ephemeralAccountType")),
    )
    .and_then(EphemeralAccountType::from_wire);
    let elevate = m.get("elevate").and_then(Value::as_bool).unwrap_or(false);
    let elevation_method = non_empty_str(
        m.get("elevation_method")
            .or_else(|| m.get("elevationMethod")),
    )
    .and_then(ElevationMethod::from_wire)
    .unwrap_or(ElevationMethod::Group);
    let elevation_string = non_empty_str(
        m.get("elevation_string")
            .or_else(|| m.get("elevationString"))
            .or_else(|| m.get("group"))
            .or_else(|| m.get("role")),
    )
    .unwrap_or_default()
    .to_string();
    let base_distinguished_name = non_empty_str(
        m.get("base_distinguished_name")
            .or_else(|| m.get("baseDistinguishedName"))
            .or_else(|| m.get("base_dn")),
    )
    .unwrap_or_default()
    .to_string();
    let use_idp_elevation = m
        .get("use_idp_elevation")
        .or_else(|| m.get("useIDPElevation"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Some(Some(JitSettings {
        create_ephemeral,
        ephemeral_account_type,
        elevate,
        elevation_method,
        elevation_string,
        base_distinguished_name,
        use_idp_elevation,
    }))
}

fn parse_risk_tier_config(val: Option<&Value>) -> Option<RiskTaggedConfig> {
    let m = val?.as_object()?;
    let ai_session_terminate = m
        .get("ai_session_terminate")
        .or_else(|| m.get("aiSessionTerminate"))
        .or_else(|| m.get("terminate_session"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tags_obj = m.get("tags").and_then(Value::as_object);
    let parse_list = |arr_opt: Option<&Value>| -> Vec<String> {
        arr_opt
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| {
                v.as_str().map(str::to_string).or_else(|| {
                    v.as_object()
                        .and_then(|o| non_empty_str(o.get("tag")).map(str::to_string))
                })
            })
            .collect()
    };
    let allow = parse_list(
        tags_obj
            .and_then(|t| t.get("allow"))
            .or_else(|| m.get("allow_tags")),
    );
    let deny = parse_list(
        tags_obj
            .and_then(|t| t.get("deny"))
            .or_else(|| m.get("deny_tags")),
    );
    Some(RiskTaggedConfig {
        ai_session_terminate,
        tags: RiskTags { allow, deny },
    })
}

pub(crate) fn build_keeper_ai_settings_from_map(
    m: &Map<String, Value>,
) -> Option<Option<KeeperAiSettings>> {
    if m.is_empty() {
        return None;
    }
    if m.get("enabled") == Some(&Value::Bool(false)) {
        return Some(None);
    }
    let version = non_empty_str(m.get("version"))
        .unwrap_or("v1.0.0")
        .to_string();
    let rl_src = m
        .get("risk_levels")
        .or_else(|| m.get("riskLevels"))
        .and_then(Value::as_object);
    let mut risk_levels = KeeperAiRiskLevels {
        critical: rl_src
            .and_then(|r| parse_risk_tier_config(r.get("critical")))
            .or_else(|| Some(RiskTaggedConfig::default())),
        high: rl_src
            .and_then(|r| parse_risk_tier_config(r.get("high")))
            .or_else(|| Some(RiskTaggedConfig::default())),
        medium: rl_src
            .and_then(|r| parse_risk_tier_config(r.get("medium")))
            .or_else(|| Some(RiskTaggedConfig::default())),
        low: rl_src
            .and_then(|r| parse_risk_tier_config(r.get("low")))
            .or_else(|| Some(RiskTaggedConfig::default())),
    };

    if let Some(rules) = m.get("anomaly_rules").and_then(Value::as_array) {
        for rule in rules {
            let Some(rm) = rule.as_object() else {
                continue;
            };
            let sens = non_empty_str(rm.get("sensitivity"))
                .unwrap_or("medium")
                .to_ascii_lowercase();
            let terminate = rm
                .get("actions")
                .and_then(Value::as_array)
                .is_some_and(|acts| {
                    acts.iter().filter_map(Value::as_str).any(|a| {
                        matches!(
                            a.to_ascii_lowercase().as_str(),
                            "terminate" | "terminate_session" | "kill" | "disconnect"
                        )
                    })
                });
            let slot = match sens.as_str() {
                "critical" => &mut risk_levels.critical,
                "high" => &mut risk_levels.high,
                "low" => &mut risk_levels.low,
                _ => &mut risk_levels.medium,
            };
            let cfg = slot.get_or_insert_with(RiskTaggedConfig::default);
            if terminate {
                cfg.ai_session_terminate = true;
            }
        }
    }

    Some(Some(KeeperAiSettings {
        version,
        risk_levels,
        extra: Map::new(),
    }))
}

fn resolve_uid_from_map(
    src: &Map<String, Value>,
    key: &str,
    uid_map: &HashMap<String, String>,
) -> Option<String> {
    let raw = non_empty_str(src.get(key))?;
    let leaf = strip_ref_prefix(raw);
    Some(
        uid_map
            .get(leaf)
            .or_else(|| uid_map.get(raw))
            .cloned()
            .unwrap_or_else(|| leaf.to_string()),
    )
}

async fn unlink_pam_before_delete(
    keeper: &Keeper,
    uid: &str,
    rt: &str,
    before: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
) {
    let Some(res_enum) = pam_resource_enum(rt) else {
        return;
    };
    let Some(cfg_uid) = resolve_uid_from_map(before, "pam_configuration_uid_ref", uid_map)
        .or_else(|| resolve_uid_from_map(before, "configuration_uid_ref", uid_map))
    else {
        return;
    };

    if rt == "pamUser" {
        if let Some(res_uid) = resolve_uid_from_map(before, "resource_uid_ref", uid_map)
            .or_else(|| resolve_uid_from_map(before, "parent_resource_uid_ref", uid_map))
        {
            let parent_rt = before
                .get("parent_resource_type")
                .and_then(Value::as_str)
                .and_then(pam_resource_enum)
                .unwrap_or(PamResourceType::Machine);
            if let Err(err) = keeper.pam().graph().unlink_user_from_resource(uid, &res_uid, parent_rt, &cfg_uid).await {
        // Tolerate pre-delete unlink failure.
        eprintln!("warning: pre-delete unlink failed: {}", km_core::redact_str(&err.to_string()));
    }
        }
        if let Err(err) = keeper.pam().graph().unlink_user_from_config(uid, &cfg_uid).await {
        // Tolerate pre-delete unlink failure.
        eprintln!("warning: pre-delete unlink failed: {}", km_core::redact_str(&err.to_string()));
    }
    } else {
        if let Some(dir_uid) = resolve_uid_from_map(before, "domain_directory_uid_ref", uid_map)
            .or_else(|| resolve_uid_from_map(before, "pam_directory_uid_ref", uid_map))
        {
            if let Err(err) = keeper.pam().graph().unlink_resource_from_directory(uid, res_enum, &dir_uid, &cfg_uid).await {
        // Tolerate pre-delete unlink failure.
        eprintln!("warning: pre-delete unlink failed: {}", km_core::redact_str(&err.to_string()));
    }
        }
        if let Some(admin_uid) =
            resolve_uid_from_map(before, "administrative_credentials_uid_ref", uid_map)
                .or_else(|| resolve_uid_from_map(before, "admin_credential_uid_ref", uid_map))
        {
            if let Err(err) = keeper.pam().graph().unlink_user_from_resource(&admin_uid, uid, res_enum, &cfg_uid).await {
        // Tolerate pre-delete unlink failure.
        eprintln!("warning: pre-delete unlink failed: {}", km_core::redact_str(&err.to_string()));
    }
        }
        if let Some(launch_uid) = resolve_uid_from_map(before, "launch_credentials_uid_ref", uid_map)
        {
            if let Err(err) = keeper.pam().graph().unlink_user_from_resource(&launch_uid, uid, res_enum, &cfg_uid).await {
        // Tolerate pre-delete unlink failure.
        eprintln!("warning: pre-delete unlink failed: {}", km_core::redact_str(&err.to_string()));
    }
        }
        if let Err(err) = keeper.pam().graph().unlink_resource_from_config(uid, res_enum, &cfg_uid).await {
        // Tolerate pre-delete unlink failure.
        eprintln!("warning: pre-delete unlink failed: {}", km_core::redact_str(&err.to_string()));
    }
    }
}

async fn reconcile_pam_links_and_settings(
    keeper: &Keeper,
    uid: &str,
    rt: &str,
    before: Option<&Map<String, Value>>,
    after: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
) -> Result<(), KmError> {
    let resolve = |k: &str| resolve_uid_from_map(after, k, uid_map);
    let cfg_uid = resolve("pam_configuration_uid_ref").or_else(|| resolve("configuration_uid_ref"));

    if let (Some(before_map), Some(res_enum)) = (before, pam_resource_enum(rt)) {
        let old_cfg = resolve_uid_from_map(before_map, "pam_configuration_uid_ref", uid_map)
            .or_else(|| resolve_uid_from_map(before_map, "configuration_uid_ref", uid_map));
        if let Some(oc) = old_cfg.as_deref() {
            if rt == "pamUser" {
                let old_res = resolve_uid_from_map(before_map, "resource_uid_ref", uid_map)
                    .or_else(|| resolve_uid_from_map(before_map, "parent_resource_uid_ref", uid_map));
                let new_res =
                    resolve("resource_uid_ref").or_else(|| resolve("parent_resource_uid_ref"));
                if let Some(or_uid) = old_res.as_deref() {
                    if cfg_uid.as_deref() != Some(oc) || new_res.as_deref() != Some(or_uid) {
                        let old_parent_rt = before_map
                            .get("parent_resource_type")
                            .and_then(Value::as_str)
                            .and_then(pam_resource_enum)
                            .unwrap_or(PamResourceType::Machine);
                        keeper
                            .pam()
                            .graph()
                            .unlink_user_from_resource(uid, or_uid, old_parent_rt, oc)
                            .await
                            .map_err(sdk_err)?;
                    }
                }
                if cfg_uid.as_deref() != Some(oc) {
                    keeper
                        .pam()
                        .graph()
                        .unlink_user_from_config(uid, oc)
                        .await
                        .map_err(sdk_err)?;
                }
            } else {
                let old_dir = resolve_uid_from_map(before_map, "domain_directory_uid_ref", uid_map)
                    .or_else(|| resolve_uid_from_map(before_map, "pam_directory_uid_ref", uid_map));
                let new_dir = resolve("domain_directory_uid_ref")
                    .or_else(|| resolve("pam_directory_uid_ref"));
                if let Some(od) = old_dir.as_deref() {
                    if cfg_uid.as_deref() != Some(oc) || new_dir.as_deref() != Some(od) {
                        keeper
                            .pam()
                            .graph()
                            .unlink_resource_from_directory(uid, res_enum, od, oc)
                            .await
                            .map_err(sdk_err)?;
                    }
                }

                let old_admin =
                    resolve_uid_from_map(before_map, "administrative_credentials_uid_ref", uid_map)
                        .or_else(|| {
                            resolve_uid_from_map(before_map, "admin_credential_uid_ref", uid_map)
                        });
                let new_admin = resolve("administrative_credentials_uid_ref")
                    .or_else(|| resolve("admin_credential_uid_ref"));
                if let Some(oa) = old_admin.as_deref() {
                    if cfg_uid.as_deref() != Some(oc) || new_admin.as_deref() != Some(oa) {
                        keeper
                            .pam()
                            .graph()
                            .unlink_user_from_resource(oa, uid, res_enum, oc)
                            .await
                            .map_err(sdk_err)?;
                    }
                }

                let old_launch =
                    resolve_uid_from_map(before_map, "launch_credentials_uid_ref", uid_map);
                let new_launch = resolve("launch_credentials_uid_ref");
                if let Some(ol) = old_launch.as_deref() {
                    if cfg_uid.as_deref() != Some(oc) || new_launch.as_deref() != Some(ol) {
                        keeper
                            .pam()
                            .graph()
                            .unlink_user_from_resource(ol, uid, res_enum, oc)
                            .await
                            .map_err(sdk_err)?;
                    }
                }

                if cfg_uid.as_deref() != Some(oc) {
                    keeper
                        .pam()
                        .graph()
                        .unlink_resource_from_config(uid, res_enum, oc)
                        .await
                        .map_err(sdk_err)?;
                }
            }
        }
    }

    if let (Some(c_uid), Some(res_enum)) = (cfg_uid.as_deref(), pam_resource_enum(rt)) {
        if rt == "pamUser" {
            keeper
                .pam()
                .graph()
                .link_user_to_config(uid, c_uid)
                .await
                .map_err(sdk_err)?;
            if let Some(res_uid) =
                resolve("resource_uid_ref").or_else(|| resolve("parent_resource_uid_ref"))
            {
                let parent_rt = after
                    .get("parent_resource_type")
                    .and_then(Value::as_str)
                    .and_then(pam_resource_enum)
                    .unwrap_or(PamResourceType::Machine);
                let is_admin = after.get("is_admin").and_then(Value::as_bool).unwrap_or(false);
                let is_launch = after
                    .get("is_launch_credential")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                keeper
                    .pam()
                    .graph()
                    .link_user_to_resource(uid, &res_uid, parent_rt, c_uid, is_launch, is_admin)
                    .await
                    .map_err(sdk_err)?;
            }
        } else {
            keeper
                .pam()
                .graph()
                .link_resource_to_config(uid, res_enum, c_uid)
                .await
                .map_err(sdk_err)?;
            if let Some(dir_uid) =
                resolve("domain_directory_uid_ref").or_else(|| resolve("pam_directory_uid_ref"))
            {
                keeper
                    .pam()
                    .graph()
                    .link_resource_to_directory(uid, res_enum, &dir_uid, c_uid)
                    .await
                    .map_err(sdk_err)?;
            }
            if let Some(admin_uid) = resolve("administrative_credentials_uid_ref")
                .or_else(|| resolve("admin_credential_uid_ref"))
            {
                keeper
                    .pam()
                    .graph()
                    .link_user_to_config(&admin_uid, c_uid)
                    .await
                    .ok();
                keeper
                    .pam()
                    .graph()
                    .link_user_to_resource(&admin_uid, uid, res_enum, c_uid, false, true)
                    .await
                    .map_err(sdk_err)?;
            }
            if let Some(launch_uid) = resolve("launch_credentials_uid_ref") {
                keeper
                    .pam()
                    .graph()
                    .link_user_to_config(&launch_uid, c_uid)
                    .await
                    .ok();
                keeper
                    .pam()
                    .graph()
                    .link_user_to_resource(&launch_uid, uid, res_enum, c_uid, true, false)
                    .await
                    .map_err(sdk_err)?;
            }
        }
    }

    let ps_obj = after.get("pam_settings").and_then(Value::as_object);
    let jit_src = ps_obj
        .and_then(|ps| ps.get("jit").or_else(|| ps.get("jit_settings")))
        .or_else(|| after.get("jit"))
        .or_else(|| after.get("jit_settings"))
        .and_then(Value::as_object);
    let ai_src = ps_obj
        .and_then(|ps| ps.get("keeper_ai").or_else(|| ps.get("ai_settings")))
        .or_else(|| after.get("keeper_ai"))
        .or_else(|| after.get("ai_settings"))
        .and_then(Value::as_object);

    if ps_obj.is_some() || jit_src.is_some() || ai_src.is_some() {
        let mut sb = keeper.pam().settings(uid);
        let mut staged = false;
        if let Some(ps) = ps_obj {
            if let Some(conn) = ps.get("connection").and_then(Value::as_object) {
                if let Some(proto_settings) = build_protocol_settings_from_map(conn)? {
                    sb = sb.connection(proto_settings);
                    staged = true;
                }
            }
            if let Some(pf) = ps
                .get("port_forward")
                .or_else(|| ps.get("tunnel"))
                .and_then(Value::as_object)
            {
                let pfs = build_port_forward_from_map(pf);
                if !pfs.is_empty() {
                    sb = sb.port_forward(pfs);
                    staged = true;
                }
            }
            if let Some(allow_host) = ps.get("allow_supply_host").and_then(Value::as_bool) {
                sb = sb.allow_supply_host(allow_host);
                staged = true;
            }
        }
        if let Some(jm) = jit_src {
            match build_jit_settings_from_map(jm) {
                Some(Some(jit_cfg)) => {
                    sb = sb.jit(jit_cfg);
                    staged = true;
                }
                Some(None) => {
                    sb = sb.disable_jit();
                    staged = true;
                }
                None => {}
            }
        }
        if let Some(am) = ai_src {
            match build_keeper_ai_settings_from_map(am) {
                Some(Some(ai_cfg)) => {
                    if let Some(c_uid) = cfg_uid.as_deref() {
                        keeper.pam().graph().set_config_allowed_settings_value(c_uid, &PamAllowedSettings { ai_enabled: Some(true), ..Default::default() }).await.map_err(sdk_err)?;
                    }
                    sb = sb.keeper_ai(ai_cfg);
                    staged = true;
                }
                Some(None) => {
                    sb = sb.disable_keeper_ai();
                    staged = true;
                }
                None => {}
            }
        }
        if staged {
            sb.apply().await.map_err(sdk_err)?;
        }
    }

    if rt == "pamUser" {
        if let Some(scripts_arr) = after.get("rotation_scripts").and_then(Value::as_array) {
            let mut specs = Vec::new();
            for s in scripts_arr {
                if let Some(so) = s.as_object() {
                    if let Some(fref_raw) =
                        non_empty_str(so.get("file_ref").or_else(|| so.get("script_uid_ref")))
                    {
                        let fref = uid_map
                            .get(strip_ref_prefix(fref_raw))
                            .cloned()
                            .unwrap_or_else(|| strip_ref_prefix(fref_raw).to_string());
                        let cmd = non_empty_str(so.get("command")).map(str::to_string);
                        let record_refs = so
                            .get("record_refs")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .map(|r| {
                                uid_map
                                    .get(strip_ref_prefix(r))
                                    .cloned()
                                    .unwrap_or_else(|| strip_ref_prefix(r).to_string())
                            })
                            .collect();
                        specs.push(RotationScriptSpec {
                            file_ref: fref,
                            command: cmd,
                            record_refs,
                        });
                    }
                }
            }
            if !specs.is_empty() {
                keeper
                    .pam()
                    .rotations()
                    .set_scripts(uid, specs)
                    .await
                    .map_err(sdk_err)?;
            }
        }
    }

    Ok(())
}

async fn update_pam_configuration_record(
    keeper: &Keeper,
    kuid: &str,
    title: &str,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
    folder_uid: Option<&str>,
) -> Result<(), KmError> {
    let mut ub = keeper.vault().records().update(kuid).title(title);

    let gw_uid = resolve_uid_from_map(after, "gateway_uid_ref", uid_map)
        .or_else(|| resolve_uid_from_map(before, "gateway_uid_ref", uid_map));
    let sf_uid = resolve_uid_from_map(after, "shared_folder_uid_ref", uid_map)
        .or_else(|| resolve_uid_from_map(before, "shared_folder_uid_ref", uid_map))
        .or_else(|| folder_uid.filter(|s| !s.is_empty()).map(str::to_string));
    let admin_uid = resolve_uid_from_map(after, "admin_credential_uid_ref", uid_map)
        .or_else(|| resolve_uid_from_map(after, "administrative_credentials_uid_ref", uid_map));

    if gw_uid.is_some() || sf_uid.is_some() || admin_uid.is_some() {
        let existing_rec = keeper.vault().records().get(kuid).await.ok();
        let mut pam_res = existing_rec
            .as_ref()
            .and_then(|r| r.get_field("pamResources"))
            .and_then(|f| f.value.first())
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if let Some(g) = gw_uid {
            pam_res.insert("controllerUid".to_string(), Value::String(g));
        }
        if let Some(f) = sf_uid {
            pam_res.insert("folderUid".to_string(), Value::String(f));
        }
        pam_res
            .entry("resourceRef".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(adm) = admin_uid {
            pam_res.insert("adminCredentialRef".to_string(), Value::String(adm));
        }
        ub = ub.set_field("pamResources", Value::Object(pam_res));
    }

    if let Some(sched_str) = non_empty_str(after.get("default_rotation_schedule")) {
        let sched = RotationSchedule::normalize_cron(sched_str)
            .ok()
            .map(ConfigDefaultSchedule::cron_utc)
            .unwrap_or(ConfigDefaultSchedule::OnDemand);
        if let ConfigDefaultSchedule::Cron {
            expression,
            timezone,
        } = sched
        {
            ub = ub.set_field_labeled(
                "schedule",
                "defaultRotationSchedule",
                json!({
                    "type": "CRON",
                    "cron": expression,
                    "tz": timezone,
                }),
            );
        }
    }
    if let Some(cidr) = non_empty_str(after.get("network_cidr")) {
        ub = ub.set_field_labeled("text", "networkCIDR", Value::String(cidr.to_string()));
    }
    if let Some(nid) = non_empty_str(after.get("network_id")) {
        ub = ub.set_field_labeled("text", "networkId", Value::String(nid.to_string()));
    }
    if let Some(host) = non_empty_str(after.get("host").or_else(|| after.get("hostname"))) {
        let port_str = after
            .get("port")
            .and_then(Value::as_u64)
            .map(|n| n.to_string())
            .or_else(|| non_empty_str(after.get("port")).map(str::to_string))
            .unwrap_or_else(|| "636".to_string());
        ub = ub.set_field(
            "pamHostname",
            json!({ "hostName": host, "port": port_str }),
        );
    }
    if let Some(ssl) = after.get("use_ssl").and_then(Value::as_bool) {
        ub = ub.set_field_labeled("checkbox", "useSSL", Value::Bool(ssl));
    }

    ub.save().await.map_err(sdk_err)?;
    Ok(())
}

async fn apply_pam_environment(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let mut outcomes = Vec::new();
    let ordered = ordered_plan_changes(plan);
    if dry_run {
        for ch in ordered {
            if let Some(out) = non_mutating_outcome(&ch, true) {
                outcomes.push(out);
            }
        }
        return Ok(outcomes);
    }

    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let mut uid_map = snap.uid_by_ref.clone();
    for ch in &plan.changes {
        if let (Some(uref), Some(kuid)) = (ch.uid_ref.as_deref(), ch.keeper_uid.as_deref()) {
            if !uref.is_empty() && !kuid.is_empty() {
                uid_map.insert(uref.to_string(), kuid.to_string());
            }
        }
    }

    let gateways = keeper.pam().gateways().list().await.unwrap_or_default();
    for gw_decl in doc
        .get("gateways")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if gw_decl.get("mode").and_then(Value::as_str) == Some("reference_existing") {
            if let Some(uref) = non_empty_str(gw_decl.get("uid_ref")) {
                if let Some(explicit) = non_empty_str(gw_decl.get("existing_gateway_uid")) {
                    uid_map.insert(uref.to_string(), explicit.to_string());
                } else if let Some(gname) = non_empty_str(gw_decl.get("name")) {
                    if let Some(found) = gateways.iter().find(|g| g.name.eq_ignore_ascii_case(gname))
                    {
                        uid_map.insert(uref.to_string(), found.uid.clone());
                    }
                }
            }
        }
    }

    let configs = keeper
        .pam()
        .resources()
        .configs()
        .list()
        .await
        .unwrap_or_default();
    for cfg_decl in doc
        .get("pam_configurations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if cfg_decl.get("mode").and_then(Value::as_str) == Some("reference_existing") {
            if let Some(uref) = non_empty_str(cfg_decl.get("uid_ref")) {
                if let Some(explicit) = non_empty_str(cfg_decl.get("existing_configuration_uid")) {
                    uid_map.insert(uref.to_string(), explicit.to_string());
                } else if let Some(ctitle) = non_empty_str(cfg_decl.get("title")) {
                    if let Some(found) = configs.iter().find(|c| c.title.eq_ignore_ascii_case(ctitle))
                    {
                        uid_map.insert(uref.to_string(), found.uid.clone());
                    }
                }
            }
        }
    }

    for ch in ordered {
        if let Some(out) = non_mutating_outcome(&ch, false) {
            outcomes.push(out);
            continue;
        }
        let uref = ch.uid_ref.as_deref().unwrap_or(&ch.title);
        match (ch.resource_type.as_str(), ch.kind) {
            ("gateway", ChangeKind::Create) => {
                let ksm_raw = non_empty_str(
                    ch.after
                        .get("ksm_app_uid_ref")
                        .or_else(|| ch.after.get("ksm_app")),
                )
                .ok_or_else(|| {
                    KmError::capability(
                        format!("gateway '{uref}' create requires ksm_app_uid_ref"),
                        None,
                    )
                })?;
                let ksm_app = uid_map
                    .get(strip_ref_prefix(ksm_raw))
                    .cloned()
                    .unwrap_or_else(|| strip_ref_prefix(ksm_raw).to_string());
                let res = keeper
                    .pam()
                    .gateways()
                    .create(&ch.title, &ksm_app)
                    .await
                    .map_err(sdk_err)?;
                if let Some(max_inst) = ch.after.get("max_instances").and_then(Value::as_i64) {
                    if max_inst > 1 {
                        keeper
                            .pam()
                            .gateways()
                            .set_max_instances(&res.gateway_uid, max_inst as i32)
                            .await
                            .map_err(sdk_err)?;
                    }
                }
                if let Some(fuid) = folder_uid.filter(|s| !s.is_empty()) {
                    let mut m_payload = ch.after.clone();
                    m_payload.insert(
                        "gateway_uid".to_string(),
                        Value::String(res.gateway_uid.clone()),
                    );
                    let mut m_ch = Change::new(
                        ChangeKind::Create,
                        Some(uref.to_string()),
                        "gateway_marker",
                        format!("km-gateway-marker:{uref}"),
                    );
                    m_ch.after = m_payload;
                    apply_policy_artifact_change(keeper, fuid, &plan.manifest_name, &m_ch, false).await?;
                }
                uid_map.insert(uref.to_string(), res.gateway_uid.clone());
                outcomes.push(make_outcome(&ch, res.gateway_uid, "create", false));
            }
            ("gateway", ChangeKind::Update) => {
                let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(format!("gateway '{uref}' update missing keeper_uid"), None)
                })?;
                let desired_name = non_empty_str(ch.after.get("name")).unwrap_or(&ch.title);
                let prev_name = non_empty_str(ch.before.get("name")).or_else(|| {
                    gateways
                        .iter()
                        .find(|g| g.uid == kuid)
                        .map(|g| g.name.as_str())
                });
                let edit_name = (!desired_name.is_empty() && prev_name != Some(desired_name))
                    .then_some(desired_name);
                let desired_node = ch.after.get("node_id").and_then(Value::as_i64);
                let prev_node = ch.before.get("node_id").and_then(Value::as_i64);
                let edit_node = (desired_node.is_some() && desired_node != prev_node)
                    .then_some(desired_node)
                    .flatten();
                if edit_name.is_some() || edit_node.is_some() {
                    keeper
                        .pam()
                        .gateways()
                        .edit(kuid, edit_name, edit_node)
                        .await
                        .map_err(sdk_err)?;
                }
                if let Some(max_inst) = ch.after.get("max_instances").and_then(Value::as_i64) {
                    keeper
                        .pam()
                        .gateways()
                        .set_max_instances(kuid, max_inst.max(1) as i32)
                        .await
                        .map_err(sdk_err)?;
                }
                if let Some(fuid) = folder_uid.filter(|s| !s.is_empty()) {
                    let existing_marker_uid = snap.records.iter().find_map(|rec| {
                        if !record_in_folder(rec, Some(fuid)) {
                            return None;
                        }
                        let m = extract_marker(rec)?;
                        if m.get("resource_type").and_then(Value::as_str) != Some("gateway_marker")
                        {
                            return None;
                        }
                        (non_empty_str(m.get("uid_ref")) == Some(uref)).then(|| rec.uid.clone())
                    });
                    let mut m_payload = ch.after.clone();
                    m_payload.insert("gateway_uid".to_string(), Value::String(kuid.to_string()));
                    let mut m_ch = Change::new(
                        if existing_marker_uid.is_some() {
                            ChangeKind::Update
                        } else {
                            ChangeKind::Create
                        },
                        Some(uref.to_string()),
                        "gateway_marker",
                        format!("km-gateway-marker:{uref}"),
                    );
                    m_ch.keeper_uid = existing_marker_uid;
                    m_ch.after = m_payload;
                    apply_policy_artifact_change(keeper, fuid, &plan.manifest_name, &m_ch, false).await?;
                }
                outcomes.push(make_outcome(&ch, kuid, "update", false));
            }
            ("gateway", ChangeKind::Delete) => {
                let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(format!("gateway '{uref}' delete missing keeper_uid"), None)
                })?;
                keeper.pam().gateways().remove(kuid).await.map_err(sdk_err)?;
                outcomes.push(make_outcome(&ch, kuid, "delete", false));
            }
            ("pam_configuration", ChangeKind::Create) => {
                let sf_raw = non_empty_str(ch.after.get("shared_folder_uid_ref"))
                    .or(folder_uid)
                    .ok_or_else(|| {
                        KmError::capability(
                            format!("pam_configuration '{uref}' requires shared_folder_uid_ref"),
                            None,
                        )
                    })?;
                let sf_uid = uid_map
                    .get(strip_ref_prefix(sf_raw))
                    .cloned()
                    .unwrap_or_else(|| strip_ref_prefix(sf_raw).to_string());
                if !snap.shared_folder_uids.contains(&sf_uid) {
                    return Err(KmError::capability(
                        format!("PAM configuration '{uref}' requires a shared folder ('{sf_uid}' is not a shared folder)"),
                        Some("place PAM configurations inside a Keeper shared folder".to_string()),
                    ));
                }
                let gw_raw = non_empty_str(ch.after.get("gateway_uid_ref")).unwrap_or("");
                let gw_uid = uid_map
                    .get(strip_ref_prefix(gw_raw))
                    .cloned()
                    .unwrap_or_else(|| strip_ref_prefix(gw_raw).to_string());
                let sched = non_empty_str(ch.after.get("default_rotation_schedule"))
                    .and_then(|s| RotationSchedule::normalize_cron(s).ok())
                    .map(ConfigDefaultSchedule::cron_utc)
                    .unwrap_or(ConfigDefaultSchedule::OnDemand);
                let created = keeper
                    .pam()
                    .resources()
                    .configs()
                    .create(CreateConfigParams {
                        title: ch.title.clone(),
                        folder_uid: sf_uid.clone(),
                        gateway_uid: gw_uid,
                        resources_folder_uid: sf_uid,
                        admin_credential_uid: None,
                        default_rotation_schedule: sched,
                        port_mapping: Vec::new(),
                        identity_provider_uid: None,
                        variant: build_config_variant(&ch.after),
                    })
                    .await
                    .map_err(sdk_err)?;
                stamp_record_marker(
                    keeper,
                    &created.uid,
                    uref,
                    &plan.manifest_name,
                    "pam_configuration",
                )
                .await?;
                apply_config_options(keeper, &created.uid, ch.after.get("options")).await?;
                uid_map.insert(uref.to_string(), created.uid.clone());
                outcomes.push(make_outcome(&ch, created.uid, "create", false));
            }
            ("pam_configuration", ChangeKind::Update) => {
                let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(
                        format!("pam_configuration '{uref}' update missing keeper_uid"),
                        None,
                    )
                })?;
                update_pam_configuration_record(
                    keeper,
                    kuid,
                    &ch.title,
                    &ch.before,
                    &ch.after,
                    &uid_map,
                    folder_uid,
                )
                .await?;
                stamp_record_marker(keeper, kuid, uref, &plan.manifest_name, "pam_configuration")
                    .await?;
                apply_config_options(keeper, kuid, ch.after.get("options")).await?;
                outcomes.push(make_outcome(&ch, kuid, "update", false));
            }
            ("pam_configuration", ChangeKind::Delete) => {
                let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(
                        format!("pam_configuration '{uref}' delete missing keeper_uid"),
                        None,
                    )
                })?;
                keeper
                    .pam()
                    .resources()
                    .configs()
                    .delete(kuid)
                    .await
                    .map_err(sdk_err)?;
                outcomes.push(make_outcome(&ch, kuid, "delete", false));
            }
            (rt, ChangeKind::Create)
                if matches!(
                    rt,
                    "pamMachine"
                        | "pamDatabase"
                        | "pamDirectory"
                        | "pamRemoteBrowser"
                        | "pamUser"
                ) =>
            {
                let target_f = non_empty_str(ch.after.get("folder_uid_ref"))
                    .map(|r| {
                        uid_map
                            .get(strip_ref_prefix(r))
                            .cloned()
                            .unwrap_or_else(|| strip_ref_prefix(r).to_string())
                    })
                    .or_else(|| folder_uid.map(str::to_string))
                    .ok_or_else(|| {
                        KmError::capability(
                            format!("{rt} '{uref}' create requires --folder-uid or folder_uid_ref"),
                            None,
                        )
                    })?;
                let created_uid =
                    create_pam_entity_record(keeper, rt, &ch.title, &target_f, &ch.after).await?;
                stamp_record_marker(keeper, &created_uid, uref, &plan.manifest_name, rt).await?;
                uid_map.insert(uref.to_string(), created_uid.clone());
                reconcile_pam_links_and_settings(
                    keeper,
                    &created_uid,
                    rt,
                    None,
                    &ch.after,
                    &uid_map,
                )
                .await?;
                outcomes.push(make_outcome(&ch, created_uid, "create", false));
            }
            (rt, ChangeKind::Update)
                if matches!(
                    rt,
                    "pamMachine"
                        | "pamDatabase"
                        | "pamDirectory"
                        | "pamRemoteBrowser"
                        | "pamUser"
                ) =>
            {
                let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(format!("{rt} '{uref}' update missing keeper_uid"), None)
                })?;
                let mut ub = keeper.vault().records().update(kuid).title(&ch.title);
                let after_host =
                    non_empty_str(ch.after.get("host").or_else(|| ch.after.get("hostname")));
                let after_port = ch
                    .after
                    .get("port")
                    .and_then(Value::as_u64)
                    .map(|n| n.to_string())
                    .or_else(|| non_empty_str(ch.after.get("port")).map(str::to_string));
                if after_host.is_some() || after_port.is_some() {
                    let host = after_host
                        .or_else(|| {
                            non_empty_str(
                                ch.before.get("host").or_else(|| ch.before.get("hostname")),
                            )
                        })
                        .unwrap_or("localhost");
                    let port_str = after_port
                        .or_else(|| {
                            ch.before
                                .get("port")
                                .and_then(Value::as_u64)
                                .map(|n| n.to_string())
                                .or_else(|| non_empty_str(ch.before.get("port")).map(str::to_string))
                        })
                        .unwrap_or_default();
                    ub = ub.set_field(
                        "pamHostname",
                        json!({ "hostName": host, "port": port_str }),
                    );
                }

                match rt {
                    "pamMachine" => {
                        if let Some(os) = non_empty_str(
                            ch.after
                                .get("operating_system")
                                .or_else(|| ch.after.get("os")),
                        ) {
                            ub = with_operating_system_str(ub, os);
                        }
                        if let Some(login) = non_empty_str(ch.after.get("login")) {
                            ub = ub.username(login);
                        }
                        if let Some(pw) = non_empty_str(ch.after.get("password")) {
                            ub = ub.password(pw);
                        }
                        if let Some(pk) = non_empty_str(
                            ch.after
                                .get("private_key")
                                .or_else(|| ch.after.get("private_pem_key")),
                        ) {
                            ub = ub.set_field_labeled(
                                "secret",
                                "privatePEMKey",
                                Value::String(pk.to_string()),
                            );
                        }
                    }
                    "pamDatabase" => {
                        if let Some(dt) = non_empty_str(ch.after.get("database_type")) {
                            ub = ub.set_field(
                                "databaseType",
                                Value::String(canonical_pam_database_type(dt)),
                            );
                        }
                    }
                    "pamDirectory" => {
                        if let Some(dt) = non_empty_str(ch.after.get("directory_type")) {
                            ub = ub.set_field(
                                "directoryType",
                                Value::String(canonical_pam_directory_type(dt)),
                            );
                        }
                        if let Some(dn) = non_empty_str(ch.after.get("domain_name")) {
                            ub = ub.set_field_labeled(
                                "text",
                                "domainName",
                                Value::String(dn.to_string()),
                            );
                        }
                        if let Some(ssl) = ch.after.get("use_ssl").and_then(Value::as_bool) {
                            ub = ub.set_field_labeled("checkbox", "useSSL", Value::Bool(ssl));
                        }
                    }
                    "pamRemoteBrowser" => {
                        if let Some(url) = non_empty_str(ch.after.get("url")) {
                            ub = ub.set_field("rbiUrl", Value::String(url.to_string()));
                        }
                    }
                    "pamUser" => {
                        if let Some(login) = non_empty_str(ch.after.get("login")) {
                            ub = ub.username(login);
                        }
                        if let Some(pw) = non_empty_str(ch.after.get("password")) {
                            ub = ub.password(pw);
                        }
                        if let Some(pk) = non_empty_str(
                            ch.after
                                .get("private_key")
                                .or_else(|| ch.after.get("private_pem_key")),
                        ) {
                            ub = ub.set_field_labeled(
                                "secret",
                                "privatePEMKey",
                                Value::String(pk.to_string()),
                            );
                        }
                        if let Some(dn) = non_empty_str(ch.after.get("distinguished_name")) {
                            ub = ub.set_field_labeled(
                                "text",
                                "distinguishedName",
                                Value::String(dn.to_string()),
                            );
                        }
                    }
                    _ => {}
                }
                ub.save().await.map_err(sdk_err)?;
                stamp_record_marker(keeper, kuid, uref, &plan.manifest_name, rt).await?;
                reconcile_pam_links_and_settings(
                    keeper,
                    kuid,
                    rt,
                    Some(&ch.before),
                    &ch.after,
                    &uid_map,
                )
                .await?;
                outcomes.push(make_outcome(&ch, kuid, "update", false));
            }
            (rt, ChangeKind::Delete) => {
                let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(format!("PAM delete '{uref}' missing keeper_uid"), None)
                })?;
                unlink_pam_before_delete(keeper, kuid, rt, &ch.before, &uid_map).await;
                match rt {
                    "pamMachine" => keeper
                        .pam()
                        .resources()
                        .machines()
                        .delete(kuid)
                        .await
                        .map_err(sdk_err)?,
                    "pamDatabase" => keeper
                        .pam()
                        .resources()
                        .databases()
                        .delete(kuid)
                        .await
                        .map_err(sdk_err)?,
                    "pamDirectory" => keeper
                        .pam()
                        .resources()
                        .directories()
                        .delete(kuid)
                        .await
                        .map_err(sdk_err)?,
                    "pamRemoteBrowser" => keeper
                        .pam()
                        .resources()
                        .remote_browsers()
                        .delete(kuid)
                        .await
                        .map_err(sdk_err)?,
                    "pamUser" => keeper
                        .pam()
                        .resources()
                        .users()
                        .delete(kuid)
                        .await
                        .map_err(sdk_err)?,
                    _ => keeper
                        .vault()
                        .records()
                        .delete(kuid)
                        .await
                        .map_err(sdk_err)?,
                }
                outcomes.push(make_outcome(&ch, kuid, "delete", false));
            }
            _ => outcomes.push(make_outcome(&ch, "", "noop", false)),
        }
    }
    Ok(outcomes)
}

async fn apply_config_options(
    keeper: &Keeper,
    config_uid: &str,
    opts_val: Option<&Value>,
) -> Result<(), KmError> {
    let Some(opts) = opts_val.and_then(Value::as_object) else {
        keeper
            .pam()
            .graph()
            .set_config_allowed_settings(config_uid)
            .await
            .map_err(sdk_err)?;
        return Ok(());
    };
    let overrides = PamAllowedSettings {
        rotation: opts.get("rotation").and_then(Value::as_bool),
        connections: opts.get("connections").and_then(Value::as_bool),
        port_forwards: opts
            .get("port_forwarding")
            .or_else(|| opts.get("port_forwards"))
            .and_then(Value::as_bool),
        session_recording: opts.get("session_recording").and_then(Value::as_bool),
        typescript_recording: opts.get("typescript_recording").and_then(Value::as_bool),
        remote_browser_isolation: opts
            .get("remote_browser_isolation")
            .and_then(Value::as_bool),
        ai_enabled: opts.get("ai_enabled").and_then(Value::as_bool),
        ai_session_terminate: opts.get("ai_session_terminate").and_then(Value::as_bool),
    };
    keeper
        .pam()
        .graph()
        .set_config_allowed_settings_value(config_uid, &overrides)
        .await
        .map_err(sdk_err)?;
    Ok(())
}

async fn create_pam_entity_record(
    keeper: &Keeper,
    rt: &str,
    title: &str,
    folder_uid: &str,
    after: &Map<String, Value>,
) -> Result<String, KmError> {
    let host = non_empty_str(after.get("host").or_else(|| after.get("hostname")))
        .unwrap_or("localhost")
        .to_string();
    let port_u16 = after
        .get("port")
        .and_then(Value::as_u64)
        .map(|n| n as u16)
        .or_else(|| non_empty_str(after.get("port")).and_then(|s| s.parse::<u16>().ok()));

    match rt {
        "pamMachine" => {
            let proto = after
                .get("pam_settings")
                .and_then(|ps| ps.get("connection"))
                .and_then(|c| non_empty_str(c.get("protocol")))
                .or_else(|| non_empty_str(after.get("protocol")))
                .map(str::to_string);
            let os = non_empty_str(after.get("operating_system")).and_then(MachineOs::from_wire);
            let info = keeper
                .pam()
                .resources()
                .machines()
                .create(CreateMachineParams {
                    title: title.to_string(),
                    folder_uid: folder_uid.to_string(),
                    hostname: host,
                    port: port_u16,
                    protocol: proto,
                    operating_system: os,
                })
                .await
                .map_err(sdk_err)?;
            Ok(info.uid)
        }
        "pamDatabase" => {
            let db_type = non_empty_str(after.get("database_type")).map(str::to_string);
            let info = keeper
                .pam()
                .resources()
                .databases()
                .create(CreateDatabaseParams {
                    title: title.to_string(),
                    folder_uid: folder_uid.to_string(),
                    hostname: host,
                    port: port_u16,
                    database_type: db_type,
                })
                .await
                .map_err(sdk_err)?;
            Ok(info.uid)
        }
        "pamDirectory" => {
            let info = keeper
                .pam()
                .resources()
                .directories()
                .create(CreateDirectoryParams {
                    title: title.to_string(),
                    folder_uid: folder_uid.to_string(),
                    hostname: host,
                    port: port_u16,
                    directory_type: non_empty_str(after.get("directory_type")).map(str::to_string),
                    domain_name: non_empty_str(after.get("domain_name")).map(str::to_string),
                    use_ssl: after.get("use_ssl").and_then(Value::as_bool),
                })
                .await
                .map_err(sdk_err)?;
            Ok(info.uid)
        }
        "pamRemoteBrowser" => {
            let url = non_empty_str(after.get("url"))
                .unwrap_or("https://localhost")
                .to_string();
            let info = keeper
                .pam()
                .resources()
                .remote_browsers()
                .create(CreateRemoteBrowserParams {
                    title: title.to_string(),
                    folder_uid: folder_uid.to_string(),
                    url,
                    connection: RemoteBrowserConnectionParams::default(),
                })
                .await
                .map_err(sdk_err)?;
            Ok(info.uid)
        }
        "pamUser" => {
            let login = non_empty_str(after.get("login")).unwrap_or(title).to_string();
            let password = non_empty_str(after.get("password"))
                .map(|s| SecureString::from(s.to_string()));
            let private_key = non_empty_str(after.get("private_key"))
                .map(|s| SecureString::from(s.to_string()));
            let info = keeper
                .pam()
                .resources()
                .users()
                .create(CreateUserParams {
                    title: title.to_string(),
                    folder_uid: folder_uid.to_string(),
                    login,
                    password,
                    private_key,
                })
                .await
                .map_err(sdk_err)?;
            if let Some(dn) = non_empty_str(after.get("distinguished_name")) {
                keeper
                    .vault()
                    .records()
                    .update(&info.uid)
                    .set_field_labeled("text", "distinguishedName", Value::String(dn.to_string()))
                    .save()
                    .await
                    .map_err(sdk_err)?;
            }
            Ok(info.uid)
        }
        other => Err(KmError::capability(
            format!("unsupported PAM entity type '{other}'"),
            None,
        )),
    }
}


fn snake_to_camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut upper_next = false;
    for ch in s.chars() {
        if ch == '_' || ch == '-' {
            upper_next = true;
        } else if upper_next {
            for uc in ch.to_uppercase() {
                out.push(uc);
            }
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn build_protocol_settings_from_map(
    conn: &Map<String, Value>,
) -> Result<Option<ProtocolSettings>, KmError> {
    let Some(proto) = non_empty_str(conn.get("protocol")) else {
        return Ok(None);
    };
    let mut builder = ProtocolSettings::builder(proto)
        .map_err(|e| KmError::manifest(format!("invalid PAM protocol '{proto}': {e}")))?;
    if let Some(p) = conn
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .or_else(|| non_empty_str(conn.get("port")).and_then(|s| s.parse::<u16>().ok()))
    {
        builder = builder.port(p);
    }
    if let Some(b) = conn.get("allow_supply_user").and_then(Value::as_bool) {
        builder = builder.allow_supply_user(b);
    }
    if let Some(b) = conn.get("recording_include_keys").and_then(Value::as_bool) {
        builder = builder.recording_include_keys(b);
    }
    const RESERVED: &[&str] = &[
        "protocol",
        "port",
        "allow_supply_user",
        "allow_supply_host",
        "recording_include_keys",
        "uid_ref",
        "name",
        "description",
        "record_uid_ref",
        "record_uid",
        "keeper_uid",
        "pam_config_uid_ref",
        "pam_configuration_uid_ref",
        "launch_credentials",
        "launch_credentials_uid_ref",
    ];
    for (k, v) in conn {
        if RESERVED.contains(&k.as_str()) || v.is_null() {
            continue;
        }
        let val_str = match v {
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        if keeper_core::entities::field_for(proto, k).is_some() {
            builder = builder
                .set(k.as_str(), &val_str)
                .map_err(|e| KmError::manifest(format!("invalid '{proto}' field '{k}': {e}")))?;
        } else {
            let camel = snake_to_camel(k);
            if keeper_core::entities::field_for(proto, &camel).is_some() {
                builder = builder
                    .set(&camel, &val_str)
                    .map_err(|e| KmError::manifest(format!("invalid '{proto}' field '{k}': {e}")))?;
            }
        }
    }
    let ps = builder
        .build()
        .map_err(|e| KmError::manifest(format!("invalid '{proto}' connection settings: {e}")))?;
    Ok(Some(ps))
}

pub(crate) fn build_port_forward_from_map(pf: &Map<String, Value>) -> PortForwardSettings {
    let port_val = |keys: &[&str]| -> Option<String> {
        for &k in keys {
            if let Some(n) = pf.get(k).and_then(Value::as_u64) {
                return Some(n.to_string());
            }
            if let Some(s) = non_empty_str(pf.get(k)) {
                return Some(s.to_string());
            }
        }
        None
    };
    PortForwardSettings {
        port: port_val(&["port", "remote_port", "target_port"]),
        reuse_port: pf.get("reuse_port").and_then(Value::as_bool),
        use_specified_local_port: pf
            .get("use_specified_local_port")
            .and_then(Value::as_bool),
        local_port: port_val(&["local_port"]),
        allow_keeper_db_proxy: pf
            .get("allow_keeper_db_proxy")
            .or_else(|| pf.get("db_proxy_enabled"))
            .and_then(Value::as_bool),
    }
}

// ============================================================================
// 2. `keeper-pam-extended.v1`
// ============================================================================

async fn discover_pam_extended(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    _doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let mut out = Map::new();
    for (block, rtype) in [
        ("resources", "pam_extended_resource"),
        ("gateway_configs", "pam_extended_gateway_config"),
        ("rotation_schedules", "pam_extended_rotation_schedule"),
        ("service_mappings", "pam_extended_service_mapping"),
    ] {
        let rows = discover_artifacts_from_records(&snap.records, folder_uid, manifest_name, rtype);
        out.insert(block.to_string(), Value::Array(rows));
    }

    let mut rule_artifacts =
        discover_artifacts_from_records(&snap.records, folder_uid, "", "pam_extended_discovery_rule");
    let mut by_rule_key: HashMap<String, Map<String, Value>> = HashMap::new();
    for item in &rule_artifacts {
        if let Some(m) = item.as_object() {
            if let Some(rk) = non_empty_str(m.get("dag_rule_key")) {
                by_rule_key.insert(rk.to_string(), m.clone());
            }
        }
    }

    let configs = keeper
        .pam()
        .resources()
        .configs()
        .list()
        .await
        .unwrap_or_default();
    let mut merged_rules: Vec<Value> = Vec::new();
    let mut matched_artifact_uids: HashSet<String> = HashSet::new();
    for cfg in &configs {
        if folder_uid.is_some_and(|f| !f.is_empty() && cfg.folder_uid.as_deref() != Some(f)) {
            continue;
        }
        let Ok(views) = keeper
            .pam()
            .discoveries()
            .rule_list(None, Some(&cfg.uid), None)
            .await
        else {
            continue;
        };
        for rv in views {
            let rid = rv.rule.rule_id.clone().unwrap_or_default();
            let dag_key = format!("{}:{rid}", rv.config_uid);
            let mut row = by_rule_key.get(&dag_key).cloned().unwrap_or_default();
            if let Some(kuid) = non_empty_str(row.get("keeper_uid")) {
                matched_artifact_uids.insert(kuid.to_string());
            }
            let fallback_ref = rv
                .rule
                .name
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| dag_key.clone());
            row.entry("uid_ref".to_string())
                .or_insert(Value::String(fallback_ref));
            row.insert("keeper_uid".to_string(), Value::String(dag_key));
            if let Some(name) = rv.rule.name {
                row.insert("name".to_string(), Value::String(name));
            }
            row.insert(
                "rule_action".to_string(),
                Value::String(rv.rule.action.as_str().to_string()),
            );
            row.insert("priority".to_string(), json!(rv.rule.priority));
            row.insert("enabled".to_string(), Value::Bool(rv.rule.enabled));
            merged_rules.push(Value::Object(row));
        }
    }
    for art in rule_artifacts.drain(..) {
        let keep = art
            .get("keeper_uid")
            .and_then(Value::as_str)
            .is_none_or(|u| !matched_artifact_uids.contains(u));
        if keep {
            merged_rules.push(art);
        }
    }
    out.insert("discovery_rules".to_string(), Value::Array(merged_rules));
    Ok(Value::Object(out))
}

fn build_action_rule_item(payload: &Map<String, Value>) -> ActionRuleItem {
    let action = payload
        .get("rule_action")
        .or_else(|| payload.get("action"))
        .and_then(Value::as_str)
        .and_then(RuleAction::from_name)
        .unwrap_or(RuleAction::Add);
    let priority = payload.get("priority").and_then(Value::as_i64).unwrap_or(1);
    let enabled = payload
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let case_sensitive = payload
        .get("case_sensitive")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut statement: Vec<Statement> = payload
        .get("statement")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| serde_json::from_value::<Statement>(v.clone()).ok())
        .collect();
    if statement.is_empty() {
        if let Some(cidr) = non_empty_str(payload.get("cidr").or_else(|| payload.get("host_pattern")))
        {
            statement.push(Statement {
                field: "host".to_string(),
                operator: "contains".to_string(),
                value: Value::String(cidr.to_string()),
            });
        }
    }
    ActionRuleItem {
        name: non_empty_str(payload.get("name").or_else(|| payload.get("uid_ref")))
            .map(str::to_string),
        added_ts: None,
        rule_id: None,
        enabled,
        priority,
        case_sensitive,
        statement,
        action,
        shared_folder_uid: non_empty_str(payload.get("shared_folder_uid")).map(str::to_string),
        admin_uid: non_empty_str(payload.get("admin_uid")).map(str::to_string),
    }
}

async fn apply_pam_extended(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let ordered = ordered_plan_changes(plan);
    let mut outcomes = Vec::with_capacity(ordered.len());
    if dry_run {
        for ch in ordered {
            if let Some(out) = non_mutating_outcome(&ch, true) {
                outcomes.push(out);
            }
        }
        return Ok(outcomes);
    }

    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    for ch in ordered {
        if let Some(out) = non_mutating_outcome(&ch, false) {
            outcomes.push(out);
            continue;
        }
        if ch.resource_type == "pam_extended_discovery_rule" {
            let cfg_ref = non_empty_str(
                ch.after
                    .get("config_uid")
                    .or_else(|| ch.after.get("pam_configuration_uid_ref"))
                    .or_else(|| ch.before.get("config_uid"))
                    .or_else(|| ch.before.get("pam_configuration_uid_ref")),
            )
            .map(|r| snap.resolve_uid(r));

            if ch.kind == ChangeKind::Delete {
                if let Some((c_uid, r_id)) =
                    ch.keeper_uid.as_deref().and_then(|s| s.split_once(':'))
                {
                    keeper
                        .pam()
                        .discoveries()
                        .rule_remove(c_uid, Some(r_id), false)
                        .await
                        .map_err(sdk_err)?;
                    outcomes.push(make_outcome(
                        &ch,
                        ch.keeper_uid.clone().unwrap_or_default(),
                        "delete",
                        false,
                    ));
                    continue;
                }
            } else if let Some(c_uid) = cfg_ref {
                if ch.kind == ChangeKind::Update {
                    if let Some((old_c, old_r)) =
                        ch.keeper_uid.as_deref().and_then(|s| s.split_once(':'))
                    {
                        keeper.pam().discoveries().rule_remove(old_c, Some(old_r), false).await.map_err(sdk_err)?;
                    }
                }
                let mut merged = ch.before.clone();
                for (k, v) in &ch.after {
                    merged.insert(k.clone(), v.clone());
                }
                let rule_id = keeper
                    .pam()
                    .discoveries()
                    .rule_add(&c_uid, build_action_rule_item(&merged))
                    .await
                    .map_err(sdk_err)?;
                let dag_key = format!("{c_uid}:{rule_id}");
                if let Some(fuid) = folder_uid.filter(|s| !s.is_empty()) {
                    let mut art_ch = ch.clone();
                    merged.insert("dag_rule_key".to_string(), Value::String(dag_key.clone()));
                    art_ch.after = merged;
                    let snap = sync_vault_snapshot(keeper, Some(fuid)).await?;
                    sync_pam_artifact_sidecar(
                        keeper,
                        fuid,
                        &snap.records,
                        &plan.manifest_name,
                        &art_ch,
                        None,
                        None,
                        Some(art_ch.after.clone()),
                    )
                    .await?;
                }
                let act = if ch.kind == ChangeKind::Create {
                    "create"
                } else {
                    "update"
                };
                outcomes.push(make_outcome(&ch, dag_key, act, false));
                continue;
            }
        }
        let target_folder = require_target_folder(folder_uid, doc, "keeper-pam-extended.v1")?;
        outcomes.push(
            apply_policy_artifact_change(keeper, target_folder, &plan.manifest_name, &ch, false)
                .await?,
        );
    }
    Ok(outcomes)
}

// ============================================================================
// 3. `pam-connection-profile.v1`
// ============================================================================

async fn discover_pam_connection_profile(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
) -> Result<Value, KmError> {
    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let artifacts =
        discover_artifacts_from_records(&snap.records, folder_uid, "", "pam_connection_profile");
    let mut by_ref: HashMap<String, Map<String, Value>> = HashMap::new();
    for item in artifacts {
        if let Some(m) = item.as_object() {
            if let Some(u) = non_empty_str(m.get("uid_ref")) {
                by_ref.insert(u.to_string(), m.clone());
            }
        }
    }

    let mut profiles_out: Vec<Value> = Vec::new();
    let mut seen_refs: HashSet<String> = HashSet::new();
    for item in doc
        .get("profiles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(pm) = item.as_object() else {
            continue;
        };
        let uref = non_empty_str(pm.get("uid_ref")).unwrap_or_default();
        let rec_ref_raw = non_empty_str(pm.get("record_uid_ref").or_else(|| pm.get("record_uid")));
        let rec_uid_opt = rec_ref_raw.map(|r| snap.resolve_uid(r));
        let mut merged = by_ref.get(uref).cloned().unwrap_or_default();
        if !uref.is_empty() {
            seen_refs.insert(uref.to_string());
        }
        if let Some(ref rec_uid) = rec_uid_opt {
            if snap.records.iter().any(|r| &r.uid == rec_uid) {
                if let Ok(Some(norm)) = keeper
                    .pam()
                    .settings(rec_uid)
                    .read_connection_normalized()
                    .await
                {
                    merged.insert("record_uid".to_string(), Value::String(rec_uid.clone()));
                    merged.insert("keeper_uid".to_string(), Value::String(rec_uid.clone()));
                    if !uref.is_empty() {
                        merged.insert("uid_ref".to_string(), Value::String(uref.to_string()));
                    }
                    merged.insert("protocol".to_string(), Value::String(norm.protocol));
                    if let Some(p) = norm.port {
                        if let Ok(pn) = p.parse::<u64>() {
                            merged.insert("port".to_string(), json!(pn));
                        } else if !p.is_empty() {
                            merged.insert("port".to_string(), Value::String(p));
                        }
                    }
                    if let Some(b) = norm.allow_supply_user {
                        merged.insert("allow_supply_user".to_string(), Value::Bool(b));
                    }
                    if let Some(b) = norm.recording_include_keys {
                        merged.insert("recording_include_keys".to_string(), Value::Bool(b));
                    }
                    for (fk, fv) in norm.fields {
                        merged.entry(fk).or_insert(fv);
                    }
                }
            }
        }
        if !merged.is_empty() {
            profiles_out.push(Value::Object(merged));
        }
    }
    for (uref, row) in by_ref {
        if !seen_refs.contains(&uref) {
            profiles_out.push(Value::Object(row));
        }
    }
    let mut out = Map::new();
    out.insert("profiles".to_string(), Value::Array(profiles_out));
    Ok(Value::Object(out))
}

async fn apply_pam_connection_profile(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let ordered = ordered_plan_changes(plan);
    let mut outcomes = Vec::with_capacity(ordered.len());
    if dry_run {
        for ch in ordered {
            if let Some(out) = non_mutating_outcome(&ch, true) {
                outcomes.push(out);
            }
        }
        return Ok(outcomes);
    }

    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    for ch in ordered {
        if let Some(out) = non_mutating_outcome(&ch, false) {
            outcomes.push(out);
            continue;
        }
        let target_rec = non_empty_str(
            ch.after
                .get("record_uid_ref")
                .or_else(|| ch.after.get("record_uid"))
                .or_else(|| ch.before.get("record_uid")),
        )
        .map(|r| snap.resolve_uid(r))
        .or_else(|| ch.keeper_uid.clone())
        .filter(|u| snap.records.iter().any(|r| &r.uid == u));

        match ch.kind {
            ChangeKind::Create | ChangeKind::Update => {
                let act = if ch.kind == ChangeKind::Create {
                    "create"
                } else {
                    "update"
                };
                if let Some(rec_uid) = target_rec {
                    if let Some(ps) = build_protocol_settings_from_map(&ch.after)? {
                        keeper
                            .pam()
                            .settings(&rec_uid)
                            .connection(ps)
                            .apply()
                            .await
                            .map_err(sdk_err)?;
                    }
                    if let Some(fuid) = folder_uid.filter(|s| !s.is_empty()) {
                        sync_pam_artifact_sidecar(
                            keeper,
                            fuid,
                            &snap.records,
                            &plan.manifest_name,
                            &ch,
                            None,
                            None,
                            None,
                        )
                        .await?;
                    }
                    outcomes.push(make_outcome(&ch, rec_uid, act, false));
                } else {
                    let fuid = folder_uid.filter(|s| !s.is_empty()).ok_or_else(|| {
                        KmError::capability(
                            "pam-connection-profile.v1 apply without an existing target record requires --folder-uid",
                            None,
                        )
                    })?;
                    outcomes.push(
                        apply_policy_artifact_change(keeper, fuid, &plan.manifest_name, &ch, false)
                            .await?,
                    );
                }
            }
            ChangeKind::Delete => {
                if let Some(rec_uid) = target_rec {
                    keeper
                        .pam()
                        .settings(&rec_uid)
                        .disable_connection()
                        .apply()
                        .await
                        .map_err(sdk_err)?;
                    outcomes.push(make_outcome(&ch, rec_uid, "delete", false));
                } else if let Some(fuid) = folder_uid.filter(|s| !s.is_empty()) {
                    outcomes.push(
                        apply_policy_artifact_change(keeper, fuid, &plan.manifest_name, &ch, false)
                            .await?,
                    );
                } else {
                    outcomes.push(make_outcome(&ch, "", "delete", false));
                }
            }
            _ => outcomes.push(make_outcome(&ch, "", "noop", false)),
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 4. `keeper-tunnel.v1`, 5. `db-access-policy.v1` & 6. `gateway-ha.v1`
// ============================================================================

async fn discover_keeper_tunnel(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
) -> Result<Value, KmError> {
    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let mut tunnels = discover_artifacts_from_records(&snap.records, folder_uid, "", "tunnel_config");
    let mut seen_refs: HashSet<String> = tunnels
        .iter()
        .filter_map(|v| non_empty_str(v.get("uid_ref")).map(str::to_string))
        .collect();

    for item in doc
        .get("tunnels")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(tm) = item.as_object() else {
            continue;
        };
        let uref = non_empty_str(tm.get("uid_ref")).unwrap_or_default();
        if seen_refs.contains(uref) {
            continue;
        }
        let Some(raw_rec) =
            non_empty_str(tm.get("record_uid_ref").or_else(|| tm.get("resource_uid_ref")))
        else {
            continue;
        };
        let rec_uid = snap.resolve_uid(raw_rec);
        if !snap.records.iter().any(|r| r.uid == rec_uid) {
            continue;
        }
        if let Ok(view) = keeper.pam().settings(&rec_uid).read_all().await {
            if view.tunnel.allowed.is_some() || view.tunnel.settings.is_some() {
                let mut row = Map::new();
                if !uref.is_empty() {
                    row.insert("uid_ref".to_string(), Value::String(uref.to_string()));
                    seen_refs.insert(uref.to_string());
                }
                if let Some(n) = non_empty_str(tm.get("name")) {
                    row.insert("name".to_string(), Value::String(n.to_string()));
                }
                row.insert("keeper_uid".to_string(), Value::String(rec_uid));
                row.insert(
                    "protocol".to_string(),
                    Value::String(
                        non_empty_str(tm.get("protocol"))
                            .unwrap_or("tcp")
                            .to_string(),
                    ),
                );
                row.insert(
                    "enabled".to_string(),
                    Value::Bool(view.tunnel.allowed.unwrap_or(true)),
                );
                tunnels.push(Value::Object(row));
            }
        }
    }

    let bindings =
        discover_artifacts_from_records(&snap.records, folder_uid, "", "tunnel_gateway_binding");
    let mappings =
        discover_artifacts_from_records(&snap.records, folder_uid, "", "tunnel_host_mapping");
    let mut out = Map::new();
    out.insert("tunnels".to_string(), Value::Array(tunnels));
    out.insert("gateway_bindings".to_string(), Value::Array(bindings));
    out.insert("host_mappings".to_string(), Value::Array(mappings));
    Ok(Value::Object(out))
}

async fn apply_keeper_tunnel(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let ordered = ordered_plan_changes(plan);
    let mut outcomes = Vec::with_capacity(ordered.len());
    if dry_run {
        for ch in ordered {
            if let Some(out) = non_mutating_outcome(&ch, true) {
                outcomes.push(out);
            }
        }
        return Ok(outcomes);
    }

    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    for ch in ordered {
        if let Some(out) = non_mutating_outcome(&ch, false) {
            outcomes.push(out);
            continue;
        }
        if ch.resource_type == "tunnel_config" {
            let target_rec = non_empty_str(
                ch.after
                    .get("record_uid_ref")
                    .or_else(|| ch.after.get("resource_uid_ref"))
                    .or_else(|| ch.before.get("record_uid_ref")),
            )
            .map(|r| snap.resolve_uid(r))
            .filter(|u| snap.records.iter().any(|r| &r.uid == u));

            if let Some(rec_uid) = target_rec {
                let mut sb = keeper.pam().settings(&rec_uid);
                if ch.kind == ChangeKind::Delete
                    || ch.after.get("enabled") == Some(&Value::Bool(false))
                {
                    sb = sb.disable_port_forward().allowed_settings(PamAllowedSettings {
                        port_forwards: Some(false),
                        ..Default::default()
                    });
                } else {
                    let pfs = build_port_forward_from_map(&ch.after);
                    if !pfs.is_empty() {
                        sb = sb.port_forward(pfs);
                    }
                    sb = sb.allowed_settings(PamAllowedSettings {
                        port_forwards: Some(true),
                        ..Default::default()
                    });
                }
                sb.apply().await.map_err(sdk_err)?;
                if let Some(fuid) = folder_uid.filter(|s| !s.is_empty()) {
                    sync_pam_artifact_sidecar(
                        keeper,
                        fuid,
                        &snap.records,
                        &plan.manifest_name,
                        &ch,
                        None,
                        None,
                        None,
                    )
                    .await?;
                }
                let act = match ch.kind {
                    ChangeKind::Create => "create",
                    ChangeKind::Update => "update",
                    _ => "delete",
                };
                outcomes.push(make_outcome(&ch, rec_uid, act, false));
                continue;
            }
        }
        let target_folder = require_target_folder(folder_uid, doc, "keeper-tunnel.v1")?;
        outcomes.push(
            apply_policy_artifact_change(keeper, target_folder, &plan.manifest_name, &ch, false)
                .await?,
        );
    }
    Ok(outcomes)
}

async fn apply_db_access_policy(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    if dry_run {
        return apply_policy_artifacts_plan(keeper, folder_uid, doc, plan, true).await;
    }
    let target_folder = require_target_folder(folder_uid, doc, "db-access-policy.v1")?;
    let snap = sync_vault_snapshot(keeper, Some(target_folder)).await?;
    let mut outcomes = Vec::new();
    for ch in ordered_plan_changes(plan) {
        if let Some(out) = non_mutating_outcome(&ch, false) {
            outcomes.push(out);
            continue;
        }
        if matches!(ch.kind, ChangeKind::Create | ChangeKind::Update) {
            if let Some(raw_db) = non_empty_str(
                ch.after
                    .get("database_uid_ref")
                    .or_else(|| ch.after.get("record_uid_ref")),
            ) {
                let db_uid = snap.resolve_uid(raw_db);
                if snap.records.iter().any(|r| r.uid == db_uid) {
                    let proxy_en = ch
                        .after
                        .get("db_proxy_enabled")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let pfs = PortForwardSettings {
                        allow_keeper_db_proxy: Some(proxy_en),
                        ..Default::default()
                    };
                    keeper
                        .pam()
                        .settings(&db_uid)
                        .port_forward(pfs)
                        .apply()
                        .await
                        .map_err(sdk_err)?;
                }
            }
        }
        outcomes.push(
            apply_policy_artifact_change(keeper, target_folder, &plan.manifest_name, &ch, false)
                .await?,
        );
    }
    Ok(outcomes)
}

async fn discover_gateway_ha(keeper: &Keeper) -> Result<Value, KmError> {
    let gateways = keeper.pam().gateways().list().await.map_err(sdk_err)?;
    let mut out = Map::new();
    for gw in gateways {
        out.insert(
            gw.uid.clone(),
            json!({
                "uid": gw.uid,
                "gateway_uid": gw.uid,
                "name": gw.name,
                "max_instances": gw.max_instances.max(1),
            }),
        );
    }
    Ok(Value::Object(out))
}

async fn apply_gateway_ha(
    keeper: &Keeper,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let ordered = ordered_plan_changes(plan);
    let mut outcomes = Vec::with_capacity(ordered.len());
    if dry_run {
        for ch in ordered {
            if let Some(out) = non_mutating_outcome(&ch, true) {
                outcomes.push(out);
            }
        }
        return Ok(outcomes);
    }

    let gateways = keeper.pam().gateways().list().await.map_err(sdk_err)?;
    for ch in ordered {
        if let Some(out) = non_mutating_outcome(&ch, false) {
            outcomes.push(out);
            continue;
        }
        let cand = ch
            .keeper_uid
            .as_deref()
            .or_else(|| non_empty_str(ch.after.get("gateway_uid_ref")))
            .or_else(|| non_empty_str(ch.after.get("gateway_uid")))
            .or_else(|| non_empty_str(ch.after.get("gateway")))
            .or_else(|| non_empty_str(ch.after.get("name")))
            .unwrap_or(&ch.title);
        let leaf = strip_ref_prefix(cand);
        let gw_uid = gateways
            .iter()
            .find(|g| g.uid == leaf || g.name.eq_ignore_ascii_case(leaf))
            .map(|g| g.uid.clone())
            .unwrap_or_else(|| leaf.to_string());

        let (target_max, act) = match ch.kind {
            ChangeKind::Create => (
                ch.after
                    .get("max_instances")
                    .and_then(Value::as_i64)
                    .unwrap_or(1)
                    .max(1) as i32,
                "create",
            ),
            ChangeKind::Update => (
                ch.after
                    .get("max_instances")
                    .and_then(Value::as_i64)
                    .unwrap_or(1)
                    .max(1) as i32,
                "update",
            ),
            ChangeKind::Delete => (1, "delete"),
            _ => continue,
        };
        keeper
            .pam()
            .gateways()
            .set_max_instances(&gw_uid, target_max)
            .await
            .map_err(sdk_err)?;
        outcomes.push(make_outcome(&ch, gw_uid, act, false));
    }
    Ok(outcomes)
}

// ============================================================================
// 7. `rotation-policy.v1`
// ============================================================================

pub(crate) fn build_rotation_wire_schedule(after: &Map<String, Value>) -> Result<String, KmError> {
    let sj = after.get("schedule_json").and_then(Value::as_object);
    let st = non_empty_str(after.get("schedule_type"))
        .or_else(|| sj.and_then(|m| non_empty_str(m.get("type"))))
        .unwrap_or("DAILY")
        .to_ascii_uppercase();
    let tz = sj
        .and_then(|m| non_empty_str(m.get("tz").or_else(|| m.get("timezone"))))
        .or_else(|| non_empty_str(after.get("timezone")))
        .map(str::to_string);
    let time = sj
        .and_then(|m| non_empty_str(m.get("utcTime").or_else(|| m.get("time"))))
        .or_else(|| non_empty_str(after.get("window_start")))
        .map(|t| {
            TimeOfDay::parse(t)
                .map_err(|e| KmError::manifest(format!("invalid rotation time '{t}': {e}")))
        })
        .transpose()?
        .unwrap_or(TimeOfDay::MIDNIGHT);

    match st.as_str() {
        "ON_DEMAND" | "MANUAL" | "ON_USE" => Ok("[]".to_string()),
        "CRON" => {
            let raw = non_empty_str(after.get("schedule_cron"))
                .or_else(|| sj.and_then(|m| non_empty_str(m.get("cron"))))
                .unwrap_or("0 0 * * *");
            let cron = RotationSchedule::normalize_cron(raw)
                .map_err(|e| KmError::manifest(format!("invalid rotation cron '{raw}': {e}")))?;
            Ok(ScheduledRotation::new(RotationSchedule::Cron { cron, tz }).to_json())
        }
        "WEEKLY" => {
            let interval = sj
                .and_then(|m| m.get("intervalCount").or_else(|| m.get("interval_weeks")))
                .or_else(|| after.get("interval_weeks"))
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .max(1) as u32;
            let wd_raw = sj
                .and_then(|m| {
                    non_empty_str(
                        m.get("weekday")
                            .or_else(|| m.get("day_of_week"))
                            .or_else(|| m.get("day")),
                    )
                    .or_else(|| {
                        m.get("weekdays")
                            .and_then(Value::as_array)
                            .and_then(|a| a.first())
                            .and_then(Value::as_str)
                    })
                })
                .or_else(|| {
                    non_empty_str(after.get("weekday").or_else(|| after.get("day_of_week")))
                })
                .unwrap_or("SUNDAY");
            let weekday = Weekday::from_str(wd_raw)
                .map_err(|e| KmError::manifest(format!("invalid rotation weekday '{wd_raw}': {e}")))?;
            Ok(ScheduledRotation::new(RotationSchedule::Weekly {
                weekday,
                time,
                interval_count: interval,
                tz,
            })
            .to_json())
        }
        "MONTHLY" | "MONTHLY_BY_DAY" | "MONTHLY_BY_WEEKDAY" => {
            let interval = sj
                .and_then(|m| m.get("intervalCount").or_else(|| m.get("interval_months")))
                .or_else(|| after.get("interval_months"))
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .max(1) as u32;
            let occ_opt = sj
                .and_then(|m| non_empty_str(m.get("occurrence")))
                .or_else(|| non_empty_str(after.get("occurrence")));
            if st == "MONTHLY_BY_WEEKDAY" || occ_opt.is_some() {
                let occ_raw = occ_opt.unwrap_or("FIRST");
                let occurrence = MonthlyOccurrence::from_str(occ_raw).map_err(|e| {
                    KmError::manifest(format!("invalid monthly occurrence '{occ_raw}': {e}"))
                })?;
                let wd_raw = sj
                    .and_then(|m| non_empty_str(m.get("weekday").or_else(|| m.get("day_of_week"))))
                    .or_else(|| {
                        non_empty_str(after.get("weekday").or_else(|| after.get("day_of_week")))
                    })
                    .unwrap_or("MONDAY");
                let weekday = Weekday::from_str(wd_raw).map_err(|e| {
                    KmError::manifest(format!("invalid rotation weekday '{wd_raw}': {e}"))
                })?;
                Ok(ScheduledRotation::new(RotationSchedule::MonthlyByWeekday {
                    weekday,
                    occurrence,
                    time,
                    interval_count: interval,
                    tz,
                })
                .to_json())
            } else {
                let md_raw = sj
                    .and_then(|m| {
                        m.get("monthDay")
                            .or_else(|| m.get("day_of_month"))
                            .or_else(|| m.get("day"))
                    })
                    .or_else(|| {
                        after
                            .get("day_of_month")
                            .or_else(|| after.get("month_day"))
                    })
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                if !(1..=31).contains(&md_raw) {
                    return Err(KmError::manifest(format!(
                        "invalid monthly rotation day '{md_raw}': expected 1..=31"
                    )));
                }
                Ok(ScheduledRotation::new(RotationSchedule::MonthlyByDay {
                    month_day: md_raw as u8,
                    time,
                    interval_count: interval,
                    tz,
                })
                .to_json())
            }
        }
        _ => {
            let interval = sj
                .and_then(|m| m.get("intervalCount"))
                .or_else(|| after.get("interval_days"))
                .and_then(Value::as_u64)
                .unwrap_or(90)
                .max(1) as u32;
            Ok(ScheduledRotation::new(RotationSchedule::Daily {
                time,
                interval_count: interval,
                tz,
            })
            .to_json())
        }
    }
}

pub(crate) fn populate_live_rotation_schedule(row: &mut Map<String, Value>, wire_schedule: &str) {
    let parsed = schedules_from_json(wire_schedule).unwrap_or_default();
    match parsed.first().map(|sr| &sr.schedule) {
        Some(RotationSchedule::Cron { cron, .. }) => {
            row.remove("schedule_json");
            row.insert(
                "schedule_type".to_string(),
                Value::String("CRON".to_string()),
            );
            row.entry("schedule_cron".to_string())
                .or_insert_with(|| Value::String(cron.clone()));
        }
        Some(RotationSchedule::Daily {
            time,
            interval_count,
            tz,
        }) => {
            row.remove("schedule_cron");
            row.insert(
                "schedule_type".to_string(),
                Value::String("DAILY".to_string()),
            );
            let mut sj = Map::new();
            sj.insert("type".to_string(), Value::String("DAILY".to_string()));
            sj.insert("intervalCount".to_string(), json!(*interval_count));
            if *time != TimeOfDay::MIDNIGHT {
                sj.insert("utcTime".to_string(), Value::String(time.to_string()));
            }
            if let Some(z) = tz {
                sj.insert("tz".to_string(), Value::String(z.clone()));
            }
            row.insert("schedule_json".to_string(), Value::Object(sj));
        }
        Some(RotationSchedule::Weekly {
            weekday,
            time,
            interval_count,
            tz,
        }) => {
            row.remove("schedule_cron");
            row.insert(
                "schedule_type".to_string(),
                Value::String("WEEKLY".to_string()),
            );
            let mut sj = Map::new();
            sj.insert("type".to_string(), Value::String("WEEKLY".to_string()));
            sj.insert(
                "weekday".to_string(),
                Value::String(weekday.to_uppercase().to_string()),
            );
            sj.insert("intervalCount".to_string(), json!(*interval_count));
            if *time != TimeOfDay::MIDNIGHT {
                sj.insert("utcTime".to_string(), Value::String(time.to_string()));
            }
            if let Some(z) = tz {
                sj.insert("tz".to_string(), Value::String(z.clone()));
            }
            row.insert("schedule_json".to_string(), Value::Object(sj));
        }
        Some(RotationSchedule::MonthlyByDay {
            month_day,
            time,
            interval_count,
            tz,
        }) => {
            row.remove("schedule_cron");
            row.insert(
                "schedule_type".to_string(),
                Value::String("MONTHLY".to_string()),
            );
            let mut sj = Map::new();
            sj.insert(
                "type".to_string(),
                Value::String("MONTHLY_BY_DAY".to_string()),
            );
            sj.insert("monthDay".to_string(), json!(*month_day));
            sj.insert("intervalCount".to_string(), json!(*interval_count));
            if *time != TimeOfDay::MIDNIGHT {
                sj.insert("utcTime".to_string(), Value::String(time.to_string()));
            }
            if let Some(z) = tz {
                sj.insert("tz".to_string(), Value::String(z.clone()));
            }
            row.insert("schedule_json".to_string(), Value::Object(sj));
        }
        Some(RotationSchedule::MonthlyByWeekday {
            weekday,
            occurrence,
            time,
            interval_count,
            tz,
        }) => {
            row.remove("schedule_cron");
            row.insert(
                "schedule_type".to_string(),
                Value::String("MONTHLY".to_string()),
            );
            let mut sj = Map::new();
            sj.insert(
                "type".to_string(),
                Value::String("MONTHLY_BY_WEEKDAY".to_string()),
            );
            sj.insert(
                "weekday".to_string(),
                Value::String(weekday.to_uppercase().to_string()),
            );
            sj.insert(
                "occurrence".to_string(),
                Value::String(occurrence.wire_name().to_string()),
            );
            sj.insert("intervalCount".to_string(), json!(*interval_count));
            if *time != TimeOfDay::MIDNIGHT {
                sj.insert("utcTime".to_string(), Value::String(time.to_string()));
            }
            if let Some(z) = tz {
                sj.insert("tz".to_string(), Value::String(z.clone()));
            }
            row.insert("schedule_json".to_string(), Value::Object(sj));
        }
        _ => {
            row.remove("schedule_json");
            row.remove("schedule_cron");
            row.insert(
                "schedule_type".to_string(),
                Value::String("ON_DEMAND".to_string()),
            );
        }
    }
}

pub(crate) fn build_password_complexity_from_policy(
    pp: Option<&Map<String, Value>>,
) -> PasswordComplexity {
    let min_len = pp
        .and_then(|m| m.get("min_length"))
        .and_then(Value::as_u64)
        .unwrap_or(20)
        .max(8) as u32;
    let max_len = pp
        .and_then(|m| m.get("max_length"))
        .and_then(Value::as_u64)
        .unwrap_or(64) as u32;
    let length = min_len.min(max_len.max(min_len));
    let req_bool = |k: &str| {
        pp.and_then(|m| m.get(k))
            .and_then(Value::as_bool)
            .unwrap_or(true)
    };
    let uppercase = if req_bool("require_uppercase") { 2 } else { 0 };
    let lowercase = if req_bool("require_lowercase") { 2 } else { 0 };
    let digits = if req_bool("require_digits") { 2 } else { 0 };
    let excluded = pp
        .and_then(|m| m.get("excluded_special"))
        .and_then(Value::as_str)
        .unwrap_or("'\"\\`");
    let allowed_special: String = "!@#$%^&*()-_=+[]{};:,.<>?/|~"
        .chars()
        .filter(|c| !excluded.contains(*c))
        .collect();
    let special = if req_bool("require_special") && !allowed_special.is_empty() {
        2
    } else {
        0
    };
    let special_chars = (!allowed_special.is_empty()).then_some(allowed_special);
    PasswordComplexity {
        length: length.max(uppercase + lowercase + digits + special),
        uppercase,
        lowercase,
        digits,
        special,
        special_chars,
    }
}

async fn discover_rotation_policy(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
) -> Result<Value, KmError> {
    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let rotations = keeper.pam().rotations().list();
    let rot_by_uid: HashMap<String, _> = rotations
        .into_iter()
        .map(|r| (r.record_uid.clone(), r))
        .collect();
    let meta_rows =
        discover_artifacts_from_records(&snap.records, folder_uid, "", "rotation_policy_meta");
    let mut meta_by_ref: HashMap<String, Map<String, Value>> = HashMap::new();
    for m in meta_rows {
        if let Some(obj) = m.as_object() {
            if let Some(r) = non_empty_str(obj.get("record_uid_ref").or_else(|| obj.get("uid_ref")))
            {
                meta_by_ref.insert(r.to_string(), obj.clone());
            }
        }
    }

    let mut out = Map::new();
    for pol in doc
        .get("policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(pm) = pol.as_object() else {
            continue;
        };
        for target in pm
            .get("applies_to")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(rec_ref) = target.as_str() else {
                continue;
            };
            let rec_uid = snap.resolve_uid(rec_ref);
            let Some(rot) = rot_by_uid.get(&rec_uid) else {
                continue;
            };
            let mut row = meta_by_ref.get(rec_ref).cloned().unwrap_or_default();
            row.insert(
                "record_uid_ref".to_string(),
                Value::String(rec_ref.to_string()),
            );
            row.insert("keeper_uid".to_string(), Value::String(rec_uid));
            row.insert("enabled".to_string(), Value::Bool(!rot.disabled));
            populate_live_rotation_schedule(&mut row, &rot.schedule);
            out.insert(rec_ref.to_string(), Value::Object(row));
        }
    }
    Ok(Value::Object(out))
}

async fn apply_rotation_policy(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    _doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let ordered = ordered_plan_changes(plan);
    let mut outcomes = Vec::with_capacity(ordered.len());
    if dry_run {
        for ch in ordered {
            if let Some(out) = non_mutating_outcome(&ch, true) {
                outcomes.push(out);
            }
        }
        return Ok(outcomes);
    }

    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let cached_rots: HashMap<String, _> = keeper
        .pam()
        .rotations()
        .list()
        .into_iter()
        .map(|r| (r.record_uid.clone(), r))
        .collect();
    let fallback_configs = keeper
        .pam()
        .resources()
        .configs()
        .list()
        .await
        .unwrap_or_default();

    for ch in ordered {
        if let Some(out) = non_mutating_outcome(&ch, false) {
            outcomes.push(out);
            continue;
        }
        let uref = ch.uid_ref.as_deref().unwrap_or(&ch.title);
        let rec_uid = ch
            .keeper_uid
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| snap.resolve_uid(uref));

        let live_info = keeper.pam().rotations().info(&rec_uid).await.ok();
        let cfg_uid = cached_rots
            .get(&rec_uid)
            .and_then(|r| r.configuration_uid.clone())
            .or_else(|| live_info.as_ref().and_then(|i| i.configuration_uid.clone()))
            .or_else(|| {
                fallback_configs
                    .iter()
                    .find(|c| {
                        folder_uid.is_none_or(|f| f.is_empty() || c.folder_uid.as_deref() == Some(f))
                    })
                    .or_else(|| fallback_configs.first())
                    .map(|c| c.uid.clone())
            })
            .ok_or_else(|| {
                KmError::capability(
                    format!(
                        "rotation target '{uref}' ('{rec_uid}') has no linked PAM configuration"
                    ),
                    Some("link the credential record to a PAM configuration first".to_string()),
                )
            })?;
        let res_uid = cached_rots
            .get(&rec_uid)
            .and_then(|r| r.resource_uid.clone())
            .or_else(|| live_info.and_then(|i| i.resource_uid));

        match ch.kind {
            ChangeKind::Create | ChangeKind::Update => {
                let sched_wire = build_rotation_wire_schedule(&ch.after)?;
                let rules = build_password_complexity_from_policy(
                    ch.after.get("password_policy").and_then(Value::as_object),
                );
                let enc_pwd = keeper
                    .pam()
                    .rotations()
                    .encrypt_complexity(&rec_uid, &rules)
                    .await
                    .map_err(sdk_err)?;
                let enabled = ch
                    .after
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                keeper
                    .pam()
                    .rotations()
                    .edit(EditRotationOptions {
                        record_uid: rec_uid.clone(),
                        configuration_uid: cfg_uid,
                        resource_uid: res_uid,
                        schedule: Some(sched_wire),
                        pwd_complexity: Some(enc_pwd),
                        disabled: Some(!enabled),
                        noop: None,
                    })
                    .await
                    .map_err(sdk_err)?;

                if let Some(fuid) = folder_uid.filter(|s| !s.is_empty()) {
                    sync_pam_artifact_sidecar(
                        keeper,
                        fuid,
                        &snap.records,
                        &plan.manifest_name,
                        &ch,
                        Some("rotation_policy_meta"),
                        Some(format!("km-rotation-policy:{uref}")),
                        None,
                    )
                    .await?;
                }
                let act = if ch.kind == ChangeKind::Create {
                    "create"
                } else {
                    "update"
                };
                outcomes.push(make_outcome(&ch, rec_uid, act, false));
            }
            ChangeKind::Delete => {
                keeper
                    .pam()
                    .rotations()
                    .disable(&rec_uid, &cfg_uid)
                    .await
                    .map_err(sdk_err)?;
                outcomes.push(make_outcome(&ch, rec_uid, "delete", false));
            }
            _ => outcomes.push(make_outcome(&ch, rec_uid, "noop", false)),
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 8. `keeper-secrets-sync.v1` & 9. `cspm-remediation.v1`
// ============================================================================

async fn discover_secrets_sync(keeper: &Keeper, _doc: &Value) -> Result<Value, KmError> {
    let list = keeper
        .pam()
        .universal_sync()
        .list()
        .await
        .map_err(sdk_err)?;
    let mut rows = Vec::with_capacity(list.len());
    for cfg in list {
        let folders: Vec<Value> = cfg
            .folders
            .into_iter()
            .map(|f| Value::String(f.folder_uid))
            .collect();
        let mut m = Map::new();
        m.insert(
            "network_uid".to_string(),
            Value::String(cfg.config_uid.clone()),
        );
        m.insert("keeper_uid".to_string(), Value::String(cfg.config_uid));
        m.insert("enabled".to_string(), Value::Bool(cfg.enabled));
        m.insert("dry_run".to_string(), Value::Bool(cfg.dry_run_enabled));
        m.insert("folders".to_string(), Value::Array(folders));
        if let Some(vn) = cfg.vault_name {
            m.insert("vault_name".to_string(), Value::String(vn));
        }
        if let Some(id) = cfg.sync_identity_uid {
            m.insert("sync_identity_uid".to_string(), Value::String(id));
        }
        rows.push(Value::Object(m));
    }
    let mut out = Map::new();
    out.insert("sync_configs".to_string(), Value::Array(rows));
    Ok(Value::Object(out))
}

async fn apply_secrets_sync(
    keeper: &Keeper,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let ordered = ordered_plan_changes(plan);
    let mut outcomes = Vec::with_capacity(ordered.len());
    for ch in ordered {
        if let Some(out) = non_mutating_outcome(&ch, dry_run) {
            outcomes.push(out);
            continue;
        }
        let net_raw = non_empty_str(
            ch.after
                .get("network_uid")
                .or_else(|| ch.after.get("network_uid_ref"))
                .or_else(|| ch.after.get("network")),
        )
        .or(ch.keeper_uid.as_deref())
        .unwrap_or(&ch.title);
        let net_uid = strip_ref_prefix(net_raw).to_string();

        if ch.kind == ChangeKind::Delete {
            keeper
                .pam()
                .universal_sync()
                .delete(&net_uid)
                .await
                .map_err(sdk_err)?;
            outcomes.push(make_outcome(&ch, net_uid, "delete", false));
            continue;
        }

        let folder_uids: Vec<String> = ch
            .after
            .get("folders")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| {
                v.as_str().map(|s| strip_ref_prefix(s).to_string()).or_else(|| {
                    v.as_object()
                        .and_then(|m| non_empty_str(m.get("folder_uid").or_else(|| m.get("uid_ref"))))
                        .map(|s| strip_ref_prefix(s).to_string())
                })
            })
            .collect();
        let cfg_dry_run = ch
            .after
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let input = UniversalSyncInput {
            enabled: Some(
                ch.after
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
            ),
            dry_run_enabled: Some(cfg_dry_run),
            folder_uids: Some(folder_uids),
            vault_name: non_empty_str(ch.after.get("vault_name")).map(str::to_string),
            sync_identity_uid: non_empty_str(ch.after.get("sync_identity_uid"))
                .map(|s| strip_ref_prefix(s).to_string()),
        };

        let exists = keeper
            .pam()
            .universal_sync()
            .get(&net_uid)
            .await
            .map_err(sdk_err)?
            .is_some();
        if exists {
            keeper
                .pam()
                .universal_sync()
                .update(&net_uid, input)
                .await
                .map_err(sdk_err)?;
        } else {
            keeper
                .pam()
                .universal_sync()
                .create(&net_uid, input)
                .await
                .map_err(sdk_err)?;
        }

        if ch.after.get("run_after_apply") == Some(&Value::Bool(true)) {
            keeper
                .pam()
                .universal_sync()
                .run(&net_uid, cfg_dry_run)
                .await
                .map_err(sdk_err)?;
        }
        let act = if ch.kind == ChangeKind::Create {
            "create"
        } else {
            "update"
        };
        outcomes.push(make_outcome(&ch, net_uid, act, false));
    }
    Ok(outcomes)
}

async fn discover_cspm_remediation(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
) -> Result<Value, KmError> {
    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let mut out = Map::new();

    if let Some(cnapp_decl) = doc.get("cnapp").and_then(Value::as_object) {
        if let Some(net_raw) = non_empty_str(cnapp_decl.get("network_uid")) {
            let net_uid = snap.resolve_uid(net_raw);
            let prov_name = non_empty_str(cnapp_decl.get("provider")).unwrap_or("wiz");
            let provider = CnappProvider::from_wire_name(prov_name).unwrap_or(CnappProvider::Wiz);
            if let Ok(Some(cfg)) = keeper
                .pam()
                .cnapp()
                .configurations()
                .get(&net_uid, provider)
                .await
            {
                let mut cm = Map::new();
                if let Some(u) = non_empty_str(cnapp_decl.get("uid_ref")) {
                    cm.insert("uid_ref".to_string(), Value::String(u.to_string()));
                }
                cm.insert("keeper_uid".to_string(), Value::String(cfg.network_uid.clone()));
                cm.insert("network_uid".to_string(), Value::String(cfg.network_uid));
                cm.insert(
                    "provider".to_string(),
                    Value::String(cfg.provider.wire_name().to_string()),
                );
                cm.insert("client_id".to_string(), Value::String(cfg.client_id));
                cm.insert(
                    "api_endpoint_url".to_string(),
                    Value::String(cfg.api_endpoint_url),
                );
                cm.insert(
                    "auth_endpoint_url".to_string(),
                    Value::String(cfg.auth_endpoint_url),
                );
                cm.insert(
                    "cnapp_config_record_uid".to_string(),
                    Value::String(cfg.config_record_uid),
                );
                if let Some(env_k) = non_empty_str(cnapp_decl.get("client_secret_env")) {
                    cm.insert(
                        "client_secret_env".to_string(),
                        Value::String(env_k.to_string()),
                    );
                } else {
                    cm.insert(
                        "client_secret_env".to_string(),
                        Value::String("KEEPER_CNAPP_CLIENT_SECRET".to_string()),
                    );
                }
                out.insert("cnapp".to_string(), Value::Array(vec![Value::Object(cm)]));
            }
            if let Ok(queue) = keeper.pam().cnapp().queue().list(&net_uid, None).await {
                let q_rows: Vec<Value> = queue
                    .into_iter()
                    .map(|q| {
                        let mut qm = Map::new();
                        qm.insert("queue_id".to_string(), Value::String(q.queue_id.to_string()));
                        qm.insert(
                            "keeper_uid".to_string(),
                            Value::String(q.queue_id.to_string()),
                        );
                        qm.insert("network_uid".to_string(), Value::String(q.network_uid));
                        qm.insert(
                            "provider".to_string(),
                            Value::String(q.provider.wire_name().to_string()),
                        );
                        qm.insert(
                            "status".to_string(),
                            Value::String(q.status.wire_name().to_string()),
                        );
                        if let Some(ru) = q.record_uid {
                            qm.insert("record_uid".to_string(), Value::String(ru));
                        }
                        Value::Object(qm)
                    })
                    .collect();
                out.insert("cnapp_queue".to_string(), Value::Array(q_rows));
            }
        }
    }

    let webhooks = discover_artifacts_from_records(&snap.records, folder_uid, "", "cspm_webhook");
    if !webhooks.is_empty() {
        out.insert("webhook".to_string(), Value::Array(webhooks));
    }
    Ok(Value::Object(out))
}

async fn apply_cspm_remediation(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let ordered = ordered_plan_changes(plan);
    let mut outcomes = Vec::with_capacity(ordered.len());
    for ch in ordered {
        if let Some(out) = non_mutating_outcome(&ch, dry_run) {
            outcomes.push(out);
            continue;
        }
        match ch.resource_type.as_str() {
            "cspm_cnapp_config" => {
                let net_uid = non_empty_str(ch.after.get("network_uid"))
                    .or(ch.keeper_uid.as_deref())
                    .unwrap_or_default()
                    .to_string();
                if ch.kind == ChangeKind::Delete {
                    keeper
                        .pam()
                        .cnapp()
                        .configurations()
                        .delete(&net_uid)
                        .await
                        .map_err(sdk_err)?;
                    outcomes.push(make_outcome(&ch, net_uid, "delete", false));
                    continue;
                }
                let prov_str = non_empty_str(ch.after.get("provider")).unwrap_or("wiz");
                let provider =
                    CnappProvider::from_wire_name(prov_str).unwrap_or(CnappProvider::Wiz);
                let secret_env = non_empty_str(ch.after.get("client_secret_env"))
                    .unwrap_or("KEEPER_CNAPP_CLIENT_SECRET");
                let client_secret = std::env::var(secret_env).unwrap_or_default();
                if ch.kind == ChangeKind::Create && client_secret.trim().is_empty() {
                    return Err(KmError::capability(
                        format!(
                            "CNAPP configuration create requires non-empty environment variable '{secret_env}'"
                        ),
                        Some(format!("export {secret_env}=<secret> before running live apply")),
                    ));
                }
                let cfg = keeper
                    .pam()
                    .cnapp()
                    .configurations()
                    .set(CnappConfigInput {
                        network_uid: net_uid,
                        provider,
                        client_id: non_empty_str(ch.after.get("client_id"))
                            .unwrap_or_default()
                            .to_string(),
                        client_secret,
                        api_endpoint_url: non_empty_str(ch.after.get("api_endpoint_url"))
                            .unwrap_or_default()
                            .to_string(),
                        auth_endpoint_url: non_empty_str(ch.after.get("auth_endpoint_url"))
                            .unwrap_or_default()
                            .to_string(),
                        config_record_uid: non_empty_str(ch.after.get("cnapp_config_record_uid"))
                            .unwrap_or_default()
                            .to_string(),
                    })
                    .await
                    .map_err(sdk_err)?;
                let act = if ch.kind == ChangeKind::Create {
                    "create"
                } else {
                    "update"
                };
                outcomes.push(make_outcome(&ch, cfg.network_uid, act, false));
            }
            "cspm_cnapp_queue_item" => {
                let qid_str = non_empty_str(ch.after.get("queue_id"))
                    .or(ch.keeper_uid.as_deref())
                    .unwrap_or("0");
                let qid: i32 = qid_str.parse().map_err(|_| {
                    KmError::manifest(format!("invalid CNAPP numeric queue_id '{qid_str}'"))
                })?;
                if ch.kind == ChangeKind::Delete {
                    keeper
                        .pam()
                        .cnapp()
                        .queue()
                        .delete(qid)
                        .await
                        .map_err(sdk_err)?;
                    outcomes.push(make_outcome(&ch, qid_str, "delete", false));
                    continue;
                }
                if let Some(rec_uid) = non_empty_str(
                    ch.after
                        .get("record_uid")
                        .or_else(|| ch.after.get("record_uid_ref")),
                ) {
                    keeper
                        .pam()
                        .cnapp()
                        .queue()
                        .associate(qid, strip_ref_prefix(rec_uid))
                        .await
                        .map_err(sdk_err)?;
                }
                if let Some(st_raw) = non_empty_str(ch.after.get("status")) {
                    if let Some(status) = CnappQueueStatus::from_wire_name(st_raw) {
                        keeper
                            .pam()
                            .cnapp()
                            .queue()
                            .set_status(qid, status, non_empty_str(ch.after.get("reason")))
                            .await
                            .map_err(sdk_err)?;
                    }
                } else {
                    let act_name =
                        non_empty_str(ch.after.get("action")).unwrap_or("rotate_credentials");
                    let rem_act = CnappRemediationAction::from_wire_name(act_name)
                        .unwrap_or(CnappRemediationAction::RotateCredentials);
                    let prov = non_empty_str(ch.after.get("provider"))
                        .and_then(CnappProvider::from_wire_name)
                        .unwrap_or(CnappProvider::Wiz);
                    let cfg_rec = non_empty_str(ch.after.get("cnapp_config_record_uid"))
                        .unwrap_or_default();
                    keeper
                        .pam()
                        .cnapp()
                        .queue()
                        .remediate(qid, rem_act, cfg_rec, prov, None, None)
                        .await
                        .map_err(sdk_err)?;
                }
                let act = if ch.kind == ChangeKind::Create {
                    "create"
                } else {
                    "update"
                };
                outcomes.push(make_outcome(&ch, qid_str, act, false));
            }
            _ => {
                let target_folder = require_target_folder(folder_uid, doc, "cspm-remediation.v1")?;
                outcomes.push(
                    apply_policy_artifact_change(
                        keeper,
                        target_folder,
                        &plan.manifest_name,
                        &ch,
                        false,
                    )
                    .await?,
                );
            }
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 10. `keeper-workflow.v1` & 11. `workflow-gate.v1`
// ============================================================================

fn extract_workflow_target_record_uid(payload: &Map<String, Value>) -> Option<String> {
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
            if let Some(s) = non_empty_str(trig.get(k)) {
                return Some(strip_ref_prefix(s).to_string());
            }
        }
    }
    for &k in KEYS {
        if let Some(s) = non_empty_str(payload.get(k)) {
            return Some(strip_ref_prefix(s).to_string());
        }
    }
    if let Some(rr) = payload.get("resource_ref").and_then(Value::as_object) {
        if let Some(s) = non_empty_str(rr.get("uid").or_else(|| rr.get("uid_ref"))) {
            return Some(strip_ref_prefix(s).to_string());
        }
    }
    None
}

pub(crate) fn parse_workflow_minutes(val: Option<&Value>) -> i64 {
    let Some(v) = val else {
        return 60;
    };
    if let Some(n) = v.as_i64() {
        return n.max(1);
    }
    let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return 60;
    };
    let digits_end = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    let Ok(amount) = s[..digits_end].parse::<i64>() else {
        return 60;
    };
    if amount <= 0 {
        return 60;
    }
    let unit = s[digits_end..].trim().to_ascii_lowercase();
    if unit.starts_with('d') {
        amount * 1440
    } else if unit.starts_with('h') {
        amount * 60
    } else {
        amount
    }
}

fn principal_from_str(raw: &str) -> ApproverPrincipal {
    let trimmed = raw.trim();
    if trimmed.contains('@') {
        ApproverPrincipal::User(trimmed.to_lowercase())
    } else {
        ApproverPrincipal::Team(strip_ref_prefix(trimmed).to_string())
    }
}

fn principal_to_str(p: &ApproverPrincipal) -> String {
    match p {
        ApproverPrincipal::User(e) => e.trim().to_lowercase(),
        ApproverPrincipal::Team(t) => t.clone(),
        ApproverPrincipal::UserId(id) => id.to_string(),
    }
}

pub(crate) fn build_workflow_params_from_config(after: &Map<String, Value>) -> WorkflowParams {
    let requires_approval = after
        .get("requires_approval")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut approvers = Vec::new();
    let mut seen = HashSet::new();
    for item in after
        .get("approvers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let s_opt = item.as_str().or_else(|| {
            item.as_object()
                .and_then(|m| non_empty_str(m.get("email").or_else(|| m.get("team_uid"))))
        });
        if let Some(s) = s_opt.map(str::trim).filter(|s| !s.is_empty()) {
            let key = s.to_lowercase();
            if seen.insert(key) {
                approvers.push(WorkflowApproverSpec {
                    principal: principal_from_str(s),
                    escalation: false,
                    escalation_after_ms: None,
                });
            }
        }
    }
    let approvals_needed = if !requires_approval {
        0
    } else {
        after
            .get("approvals_needed")
            .and_then(Value::as_i64)
            .map(|n| n.max(0) as i32)
            .unwrap_or_else(|| approvers.len() as i32)
    };
    if approvals_needed == 0 {
        approvers.clear();
    }
    let mins = parse_workflow_minutes(
        after
            .get("access_duration")
            .or_else(|| after.get("max_session_minutes")),
    );
    WorkflowParams {
        approvals_needed,
        checkout_needed: after
            .get("checkout_needed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        start_access_on_approval: after
            .get("start_access_on_approval")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        require_reason: after
            .get("require_reason")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        require_ticket: after
            .get("require_ticket")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        require_mfa: after
            .get("require_mfa")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        access_length_ms: mins * 60_000,
        allowed_times: None,
        approvers,
    }
}

pub(crate) fn build_workflow_params_from_gate(after: &Map<String, Value>) -> WorkflowParams {
    let mut approvers = Vec::new();
    let mut seen = HashSet::new();
    let mut approvals_needed: i32 = 0;

    for step in after
        .get("steps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(sm) = step.as_object() else {
            continue;
        };
        let mut step_count: i32 = 0;
        for app in sm
            .get("approvers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let raw_opt = app.as_str().or_else(|| {
                app.as_object().and_then(|am| {
                    non_empty_str(
                        am.get("email")
                            .or_else(|| am.get("name"))
                            .or_else(|| am.get("uid_ref")),
                    )
                })
            });
            if let Some(raw) = raw_opt.map(str::trim).filter(|s| !s.is_empty()) {
                step_count += 1;
                let key = raw.to_lowercase();
                if seen.insert(key) {
                    approvers.push(WorkflowApproverSpec {
                        principal: principal_from_str(raw),
                        escalation: false,
                        escalation_after_ms: None,
                    });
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

    let trig = after.get("trigger").and_then(Value::as_object);
    let flag_bool = |k: &str, default_val: bool| -> bool {
        trig.and_then(|t| t.get(k))
            .or_else(|| after.get(k))
            .and_then(Value::as_bool)
            .unwrap_or(default_val)
    };
    let require_reason = trig
        .and_then(|t| t.get("require_justification").or_else(|| t.get("require_reason")))
        .or_else(|| after.get("require_reason"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mins = parse_workflow_minutes(
        trig.and_then(|t| t.get("max_session_minutes").or_else(|| t.get("access_duration")))
            .or_else(|| after.get("access_duration")),
    );

    WorkflowParams {
        approvals_needed,
        checkout_needed: flag_bool("checkout_needed", false),
        start_access_on_approval: flag_bool("start_access_on_approval", false),
        require_reason,
        require_ticket: flag_bool("require_ticket", false),
        require_mfa: flag_bool("require_mfa", false),
        access_length_ms: mins * 60_000,
        allowed_times: None,
        approvers,
    }
}

pub(crate) fn workflow_view_to_live_row(
    uid_ref: &str,
    rec_uid: &str,
    view: Option<&keeper_core::entities::WorkflowConfigView>,
) -> Map<String, Value> {
    let mut row = Map::new();
    if !uid_ref.is_empty() {
        row.insert("uid_ref".to_string(), Value::String(uid_ref.to_string()));
    }
    row.insert("record_uid".to_string(), Value::String(rec_uid.to_string()));
    row.insert("keeper_uid".to_string(), Value::String(rec_uid.to_string()));
    let Some(v) = view.filter(|v| !v.is_disabled()) else {
        row.insert(
            "status".to_string(),
            Value::String("no_workflow".to_string()),
        );
        return row;
    };
    let mut emails: Vec<String> = v
        .params
        .approvers
        .iter()
        .map(|a| principal_to_str(&a.principal))
        .collect();
    emails.sort();
    emails.dedup();
    row.insert(
        "approvers".to_string(),
        Value::Array(emails.into_iter().map(Value::String).collect()),
    );
    let dur_mins = (v.params.access_length_ms / 60_000).max(1);
    let dur_str = format!("{dur_mins}m");
    row.insert("enabled".to_string(), Value::Bool(true));
    row.insert(
        "requires_approval".to_string(),
        Value::Bool(v.params.approvals_needed > 0),
    );
    row.insert(
        "approvals_needed".to_string(),
        json!(v.params.approvals_needed),
    );
    row.insert(
        "checkout_needed".to_string(),
        Value::Bool(v.params.checkout_needed),
    );
    row.insert(
        "start_access_on_approval".to_string(),
        Value::Bool(v.params.start_access_on_approval),
    );
    row.insert(
        "require_reason".to_string(),
        Value::Bool(v.params.require_reason),
    );
    row.insert(
        "require_ticket".to_string(),
        Value::Bool(v.params.require_ticket),
    );
    row.insert(
        "require_mfa".to_string(),
        Value::Bool(v.params.require_mfa),
    );
    row.insert(
        "access_duration".to_string(),
        Value::String(dur_str.clone()),
    );
    row.insert(
        "parameters".to_string(),
        json!({
            "approvals_needed": v.params.approvals_needed,
            "checkout_needed": v.params.checkout_needed,
            "start_access_on_approval": v.params.start_access_on_approval,
            "require_reason": v.params.require_reason,
            "require_ticket": v.params.require_ticket,
            "require_mfa": v.params.require_mfa,
            "access_duration": dur_str,
        }),
    );
    row
}

fn merge_workflow_sidecar_meta(
    row: &mut Map<String, Value>,
    sidecar_opt: Option<&Map<String, Value>>,
) {
    let Some(sidecar) = sidecar_opt else {
        return;
    };
    if row.get("status").and_then(Value::as_str) == Some("no_workflow") {
        return;
    }
    for (k, v) in sidecar {
        if matches!(
            k.as_str(),
            "keeper_uid"
                | "record_uid"
                | "status"
                | "parameters"
                | "approvers"
                | "approvals_needed"
                | "checkout_needed"
                | "start_access_on_approval"
                | "require_reason"
                | "require_ticket"
                | "require_mfa"
                | "access_duration"
        ) {
            continue;
        }
        row.entry(k.clone()).or_insert_with(|| v.clone());
    }
}

async fn resolve_workflow_flow_uid(
    keeper: &Keeper,
    after: &Map<String, Value>,
    rec_uid: &str,
    fallback_keeper_uid: Option<&str>,
) -> Result<String, KmError> {
    if let Some(explicit) = non_empty_str(
        after
            .get("flow_uid")
            .or_else(|| after.get("request_uid"))
            .or_else(|| after.get("request_id")),
    ) {
        return Ok(explicit.to_string());
    }
    if let Ok(pending_list) = keeper.pam().workflows().pending().await {
        if let Some(hit) = pending_list.iter().find(|r| {
            r.flow_uid == rec_uid
                || r.resource_uid == rec_uid
                || fallback_keeper_uid.is_some_and(|k| r.flow_uid == k || r.resource_uid == k)
        }) {
            return Ok(hit.flow_uid.clone());
        }
    }
    if let Some(k) = fallback_keeper_uid.filter(|k| !k.is_empty() && *k != rec_uid) {
        return Ok(k.to_string());
    }
    if !rec_uid.is_empty() {
        if let Ok(req_id) = keeper.pam().workflows().resolve(rec_uid).await {
            return Ok(req_id.flow_uid().to_string());
        }
        return Ok(rec_uid.to_string());
    }
    Err(KmError::capability(
        "workflow request approve/deny missing target flow_uid or record_uid",
        None,
    ))
}

async fn discover_keeper_workflow(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
) -> Result<Value, KmError> {
    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let sidecars =
        discover_artifacts_from_records(&snap.records, folder_uid, "", "workflow_config_meta");
    let mut sidecar_by_ref: HashMap<String, Map<String, Value>> = HashMap::new();
    for sc in sidecars {
        if let Some(obj) = sc.as_object() {
            if let Some(r) = non_empty_str(obj.get("uid_ref").or_else(|| obj.get("record_uid"))) {
                sidecar_by_ref.insert(r.to_string(), obj.clone());
            }
        }
    }

    let mut wf_rows = Vec::new();
    for item in doc
        .get("workflows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(wm) = item.as_object() else {
            continue;
        };
        let uref = non_empty_str(wm.get("uid_ref")).unwrap_or_default();
        let Some(raw_rec) = extract_workflow_target_record_uid(wm) else {
            continue;
        };
        let rec_uid = snap.resolve_uid(&raw_rec);
        let view = keeper
            .pam()
            .settings(&rec_uid)
            .read_workflow()
            .await
            .ok()
            .flatten();
        let mut row = workflow_view_to_live_row(uref, &rec_uid, view.as_ref());
        let sc_opt = sidecar_by_ref
            .get(uref)
            .or_else(|| sidecar_by_ref.get(&rec_uid));
        merge_workflow_sidecar_meta(&mut row, sc_opt);
        wf_rows.push(Value::Object(row));
    }

    let mut req_rows = Vec::new();
    if let Some(req_decls) = doc.get("requests").and_then(Value::as_array) {
        let mut seen_flows = HashSet::new();
        if let Ok(states) = keeper.pam().workflows().my_access().await {
            for st in states {
                if !st.has_active_request() {
                    continue;
                }
                let flow_key = if st.flow_uid.is_empty() {
                    st.resource_uid.clone()
                } else {
                    st.flow_uid.clone()
                };
                seen_flows.insert(flow_key.clone());
                let mut rm = Map::new();
                rm.insert("keeper_uid".to_string(), Value::String(flow_key));
                let stage_opt = st.stage();
                rm.insert("record_uid".to_string(), Value::String(st.resource_uid));
                if let Some(stage) = stage_opt {
                    rm.insert(
                        "stage".to_string(),
                        Value::String(stage.wire_name().to_string()),
                    );
                }
                req_rows.push(Value::Object(rm));
            }
        }
        let has_approver_action = req_decls.iter().any(|r| {
            r.as_object()
                .and_then(|m| non_empty_str(m.get("action").or_else(|| m.get("decision"))))
                .is_some_and(|a| {
                    matches!(
                        a.to_ascii_lowercase().as_str(),
                        "approve" | "approved" | "deny" | "denied" | "reject" | "rejected"
                    )
                })
        });
        if has_approver_action {
            if let Ok(pending) = keeper.pam().workflows().pending().await {
                for p in pending {
                    if !seen_flows.insert(p.flow_uid.clone()) {
                        continue;
                    }
                    req_rows.push(json!({
                        "keeper_uid": p.flow_uid,
                        "flow_uid": p.flow_uid,
                        "record_uid": p.resource_uid,
                        "requester": p.requester,
                        "stage": "PENDING_APPROVAL",
                    }));
                }
            }
        }
    }

    let mut out = Map::new();
    out.insert("workflows".to_string(), Value::Array(wf_rows));
    if !req_rows.is_empty() {
        out.insert("requests".to_string(), Value::Array(req_rows));
    }
    Ok(Value::Object(out))
}

async fn apply_keeper_workflow(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let ordered = ordered_plan_changes(plan);
    let mut outcomes = Vec::with_capacity(ordered.len());
    if dry_run {
        for ch in ordered {
            if let Some(out) = non_mutating_outcome(&ch, true) {
                outcomes.push(out);
            }
        }
        return Ok(outcomes);
    }

    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let mut has_wf_config_mutation = HashSet::new();
    for ch in &plan.changes {
        if ch.resource_type == "workflow_config"
            && matches!(ch.kind, ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete)
        {
            if let Some(r) = ch
                .keeper_uid
                .as_deref()
                .or_else(|| non_empty_str(ch.after.get("record_uid_ref")))
            {
                has_wf_config_mutation.insert(snap.resolve_uid(r));
            }
        }
    }

    for ch in ordered {
        if let Some(out) = non_mutating_outcome(&ch, false) {
            outcomes.push(out);
            continue;
        }
        let act = match ch.kind {
            ChangeKind::Create => "create",
            ChangeKind::Update => "update",
            _ => "delete",
        };
        match ch.resource_type.as_str() {
            "workflow_approver" => {
                let rec_uid = ch
                    .keeper_uid
                    .as_deref()
                    .map(|r| snap.resolve_uid(r))
                    .unwrap_or_default();
                if !rec_uid.is_empty() && !has_wf_config_mutation.contains(&rec_uid) {
                    if let Some(email) =
                        non_empty_str(ch.after.get("email").or_else(|| ch.after.get("name")))
                    {
                        let mut params = keeper
                            .pam()
                            .settings(&rec_uid)
                            .read_workflow()
                            .await
                            .map_err(sdk_err)?
                            .map(|v| v.params)
                            .unwrap_or_else(|| WorkflowParams {
                                approvals_needed: 1,
                                access_length_ms: 3_600_000,
                                ..Default::default()
                            });
                        let target_p = principal_from_str(email);
                        if ch.kind == ChangeKind::Delete {
                            params.approvers.retain(|a| a.principal != target_p);
                        } else if !params.approvers.iter().any(|a| a.principal == target_p) {
                            params.approvers.push(WorkflowApproverSpec {
                                principal: target_p,
                                escalation: false,
                                escalation_after_ms: None,
                            });
                        }
                        if params.access_length_ms <= 0 {
                            params.access_length_ms = 3_600_000;
                        }
                        keeper
                            .pam()
                            .settings(&rec_uid)
                            .workflow(params)
                            .apply()
                            .await
                            .map_err(sdk_err)?;
                    }
                }
                outcomes.push(make_outcome(&ch, rec_uid, act, false));
            }
            "workflow_config" => {
                let raw_rec = ch
                    .keeper_uid
                    .clone()
                    .or_else(|| extract_workflow_target_record_uid(&ch.after))
                    .or_else(|| extract_workflow_target_record_uid(&ch.before))
                    .ok_or_else(|| {
                        KmError::capability(
                            format!("workflow_config '{}' missing target record_uid", ch.title),
                            None,
                        )
                    })?;
                let rec_uid = snap.resolve_uid(&raw_rec);
                if ch.kind == ChangeKind::Delete
                    || ch.after.get("enabled") == Some(&Value::Bool(false))
                {
                    keeper
                        .pam()
                        .settings(&rec_uid)
                        .disable_workflow()
                        .await
                        .map_err(sdk_err)?;
                } else {
                    let params = build_workflow_params_from_config(&ch.after);
                    keeper
                        .pam()
                        .settings(&rec_uid)
                        .workflow(params)
                        .apply()
                        .await
                        .map_err(sdk_err)?;
                }
                outcomes.push(make_outcome(&ch, rec_uid, act, false));
            }
            "workflow_request" => {
                let raw_rec = extract_workflow_target_record_uid(&ch.after)
                    .or_else(|| ch.keeper_uid.clone())
                    .unwrap_or_default();
                let rec_uid = snap.resolve_uid(&raw_rec);
                let req_action = non_empty_str(
                    ch.after
                        .get("action")
                        .or_else(|| ch.after.get("decision")),
                )
                .map(str::to_ascii_lowercase);
                if ch.kind == ChangeKind::Delete {
                    let req_id = keeper
                        .pam()
                        .workflows()
                        .resolve(&rec_uid)
                        .await
                        .map_err(sdk_err)?;
                    keeper
                        .pam()
                        .workflows()
                        .cancel(&req_id)
                        .await
                        .map_err(sdk_err)?;
                    outcomes.push(make_outcome(&ch, rec_uid, "delete", false));
                } else if matches!(req_action.as_deref(), Some("approve" | "approved")) {
                    let flow_uid = resolve_workflow_flow_uid(
                        keeper,
                        &ch.after,
                        &rec_uid,
                        ch.keeper_uid.as_deref(),
                    )
                    .await?;
                    keeper
                        .pam()
                        .workflows()
                        .approve(&flow_uid)
                        .await
                        .map_err(sdk_err)?;
                    outcomes.push(make_outcome(&ch, flow_uid, "approve", false));
                } else if matches!(
                    req_action.as_deref(),
                    Some("deny" | "denied" | "reject" | "rejected")
                ) {
                    let flow_uid = resolve_workflow_flow_uid(
                        keeper,
                        &ch.after,
                        &rec_uid,
                        ch.keeper_uid.as_deref(),
                    )
                    .await?;
                    let reason = non_empty_str(ch.after.get("reason"));
                    keeper
                        .pam()
                        .workflows()
                        .deny(&flow_uid, reason)
                        .await
                        .map_err(sdk_err)?;
                    outcomes.push(make_outcome(&ch, flow_uid, "deny", false));
                } else {
                    let reason = non_empty_str(ch.after.get("reason"));
                    let ticket = non_empty_str(ch.after.get("ticket"));
                    let out_req = keeper
                        .pam()
                        .workflows()
                        .request_access(&rec_uid, reason, ticket)
                        .await
                        .map_err(sdk_err)?;
                    let handle_uid = if out_req.state.flow_uid.is_empty() {
                        rec_uid
                    } else {
                        out_req.state.flow_uid
                    };
                    outcomes.push(make_outcome(&ch, handle_uid, act, false));
                }
            }
            _ => outcomes.push(make_outcome(&ch, "", "noop", false)),
        }
    }
    Ok(outcomes)
}

async fn discover_workflow_gate(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
) -> Result<Value, KmError> {
    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let sidecars =
        discover_artifacts_from_records(&snap.records, folder_uid, "", "workflow_gate_meta");
    let mut sidecar_by_ref: HashMap<String, Map<String, Value>> = HashMap::new();
    for sc in sidecars {
        if let Some(obj) = sc.as_object() {
            if let Some(r) = non_empty_str(obj.get("uid_ref").or_else(|| obj.get("record_uid"))) {
                sidecar_by_ref.insert(r.to_string(), obj.clone());
            }
        }
    }

    let mut rows = Vec::new();
    for item in doc
        .get("workflows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(wm) = item.as_object() else {
            continue;
        };
        let uref = non_empty_str(wm.get("uid_ref")).unwrap_or_default();
        let Some(raw_rec) = extract_workflow_target_record_uid(wm) else {
            continue;
        };
        let rec_uid = snap.resolve_uid(&raw_rec);
        let view = keeper
            .pam()
            .settings(&rec_uid)
            .read_workflow()
            .await
            .ok()
            .flatten();
        let mut row = workflow_view_to_live_row(uref, &rec_uid, view.as_ref());
        let sc_opt = sidecar_by_ref
            .get(uref)
            .or_else(|| sidecar_by_ref.get(&rec_uid));
        merge_workflow_sidecar_meta(&mut row, sc_opt);
        rows.push(Value::Object(row));
    }
    let mut out = Map::new();
    out.insert("workflows".to_string(), Value::Array(rows));
    Ok(Value::Object(out))
}

async fn apply_workflow_gate(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let ordered = ordered_plan_changes(plan);
    let mut outcomes = Vec::with_capacity(ordered.len());
    if dry_run {
        for ch in ordered {
            if let Some(out) = non_mutating_outcome(&ch, true) {
                outcomes.push(out);
            }
        }
        return Ok(outcomes);
    }

    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    for ch in ordered {
        if let Some(out) = non_mutating_outcome(&ch, false) {
            outcomes.push(out);
            continue;
        }
        let raw_rec = ch
            .keeper_uid
            .clone()
            .or_else(|| extract_workflow_target_record_uid(&ch.after))
            .or_else(|| extract_workflow_target_record_uid(&ch.before))
            .ok_or_else(|| {
                KmError::capability(
                    format!("workflow_gate '{}' missing target record_uid", ch.title),
                    None,
                )
            })?;
        let rec_uid = snap.resolve_uid(&raw_rec);
        if ch.kind == ChangeKind::Delete {
            keeper
                .pam()
                .settings(&rec_uid)
                .disable_workflow()
                .await
                .map_err(sdk_err)?;
            outcomes.push(make_outcome(&ch, rec_uid, "delete", false));
        } else {
            let params = build_workflow_params_from_gate(&ch.after);
            keeper
                .pam()
                .settings(&rec_uid)
                .workflow(params)
                .apply()
                .await
                .map_err(sdk_err)?;
            let act = if ch.kind == ChangeKind::Create {
                "create"
            } else {
                "update"
            };
            outcomes.push(make_outcome(&ch, rec_uid, act, false));
        }
    }
    Ok(outcomes)
}

// ============================================================================
// Pure Helper Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use keeper_core::entities::WorkflowConfigView;

    #[test]
    fn slice3_families_cover_all_thirteen_schemas() {
        assert_eq!(SLICE3_FAMILIES.len(), 13);
        for fam in SLICE3_FAMILIES {
            check_live_family_supported(fam).expect("all Slice-3 families must be live-supported");
        }
    }

    #[test]
    fn strip_ref_prefix_normalises_cross_manifest_notations() {
        assert_eq!(strip_ref_prefix("keeper-vault:records:rec.db1"), "rec.db1");
        assert_eq!(strip_ref_prefix("keeper-ksm:apps:app.gw"), "app.gw");
        assert_eq!(
            strip_ref_prefix("pam-environment:pam_configurations:cfg.aws"),
            "cfg.aws"
        );
        assert_eq!(strip_ref_prefix("plain-uid"), "plain-uid");
    }

    #[test]
    fn protocol_and_port_forward_builders_map_manifest_fields() {
        let conn = json!({
            "protocol": "ssh",
            "port": 2222,
            "allow_supply_user": true,
            "recording_include_keys": true
        });
        let ps = build_protocol_settings_from_map(conn.as_object().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(ps.protocol, "ssh");

        let pf = json!({
            "remote_port": 5432,
            "local_port": "15432",
            "reuse_port": true,
            "db_proxy_enabled": true
        });
        let pfs = build_port_forward_from_map(pf.as_object().unwrap());
        assert_eq!(pfs.port.as_deref(), Some("5432"));
        assert_eq!(pfs.local_port.as_deref(), Some("15432"));
        assert_eq!(pfs.reuse_port, Some(true));
        assert_eq!(pfs.allow_keeper_db_proxy, Some(true));
    }

    #[test]
    fn rotation_schedule_and_complexity_builders_round_trip() {
        let daily = json!({
            "schedule_type": "DAILY",
            "schedule_json": { "type": "DAILY", "intervalCount": 30, "utcTime": "03:30" }
        });
        let wire = build_rotation_wire_schedule(daily.as_object().unwrap()).unwrap();
        let parsed = schedules_from_json(&wire).unwrap();
        assert_eq!(parsed.len(), 1);
        let mut live_daily = Map::new();
        populate_live_rotation_schedule(&mut live_daily, &wire);
        assert_eq!(
            live_daily.get("schedule_type").and_then(Value::as_str),
            Some("DAILY")
        );

        let weekly = json!({
            "schedule_type": "WEEKLY",
            "schedule_json": { "type": "WEEKLY", "weekday": "WEDNESDAY", "intervalCount": 2, "utcTime": "01:15" }
        });
        let weekly_wire = build_rotation_wire_schedule(weekly.as_object().unwrap()).unwrap();
        let weekly_parsed = schedules_from_json(&weekly_wire).unwrap();
        assert_eq!(
            weekly_parsed.first().map(|s| &s.schedule),
            Some(&RotationSchedule::Weekly {
                weekday: Weekday::Wednesday,
                time: TimeOfDay::new(1, 15).unwrap(),
                interval_count: 2,
                tz: None,
            })
        );
        let mut live_weekly = Map::new();
        populate_live_rotation_schedule(&mut live_weekly, &weekly_wire);
        assert_eq!(
            live_weekly.get("schedule_type").and_then(Value::as_str),
            Some("WEEKLY")
        );
        assert_eq!(
            live_weekly
                .get("schedule_json")
                .and_then(|v| v.get("weekday"))
                .and_then(Value::as_str),
            Some("WEDNESDAY")
        );

        let monthly_day = json!({
            "schedule_type": "MONTHLY",
            "schedule_json": { "monthDay": 15, "intervalCount": 1, "utcTime": "04:00" }
        });
        let monthly_wire = build_rotation_wire_schedule(monthly_day.as_object().unwrap()).unwrap();
        let monthly_parsed = schedules_from_json(&monthly_wire).unwrap();
        assert_eq!(
            monthly_parsed.first().map(|s| &s.schedule),
            Some(&RotationSchedule::MonthlyByDay {
                month_day: 15,
                time: TimeOfDay::new(4, 0).unwrap(),
                interval_count: 1,
                tz: None,
            })
        );
        let mut live_monthly = Map::new();
        populate_live_rotation_schedule(&mut live_monthly, &monthly_wire);
        assert_eq!(
            live_monthly.get("schedule_type").and_then(Value::as_str),
            Some("MONTHLY")
        );
        assert_eq!(
            live_monthly
                .get("schedule_json")
                .and_then(|v| v.get("monthDay"))
                .and_then(Value::as_u64),
            Some(15)
        );

        let monthly_wd = json!({
            "schedule_type": "MONTHLY_BY_WEEKDAY",
            "schedule_json": { "weekday": "TUESDAY", "occurrence": "SECOND", "intervalCount": 3 }
        });
        let mwd_wire = build_rotation_wire_schedule(monthly_wd.as_object().unwrap()).unwrap();
        let mwd_parsed = schedules_from_json(&mwd_wire).unwrap();
        assert_eq!(
            mwd_parsed.first().map(|s| &s.schedule),
            Some(&RotationSchedule::MonthlyByWeekday {
                weekday: Weekday::Tuesday,
                occurrence: MonthlyOccurrence::Second,
                time: TimeOfDay::MIDNIGHT,
                interval_count: 3,
                tz: None,
            })
        );

        let on_demand = json!({ "schedule_type": "ON_DEMAND" });
        assert_eq!(
            build_rotation_wire_schedule(on_demand.as_object().unwrap()).unwrap(),
            "[]"
        );

        let pp = json!({
            "min_length": 24,
            "max_length": 48,
            "require_uppercase": true,
            "require_lowercase": true,
            "require_digits": true,
            "require_special": false
        });
        let rules = build_password_complexity_from_policy(pp.as_object());
        assert_eq!(rules.length, 24);
        assert_eq!(rules.special, 0);
    }

    #[test]
    fn workflow_gate_builder_and_live_row_align_with_planner() {
        let gate = json!({
            "uid_ref": "gate.prod",
            "trigger": {
                "record_uid_ref": "REC_123",
                "require_justification": true,
                "checkout_needed": true,
                "start_access_on_approval": true,
                "require_ticket": true,
                "require_mfa": true,
                "max_session_minutes": "2h"
            },
            "steps": [
                {
                    "approval_type": "majority",
                    "approvers": ["sec1@example.com", "sec2@example.com", "sec3@example.com"]
                }
            ]
        });
        let params = build_workflow_params_from_gate(gate.as_object().unwrap());
        assert_eq!(params.approvals_needed, 2);
        assert!(params.require_reason);
        assert!(params.checkout_needed);
        assert!(params.start_access_on_approval);
        assert!(params.require_ticket);
        assert!(params.require_mfa);
        assert_eq!(params.access_length_ms, 120 * 60_000);
        assert_eq!(params.approvers.len(), 3);

        let view = WorkflowConfigView {
            params,
            created_on_ms: 1_700_000_000_000,
        };
        let row = workflow_view_to_live_row("gate.prod", "REC_123", Some(&view));
        assert_eq!(row.get("status"), None);
        assert_eq!(row.get("checkout_needed"), Some(&Value::Bool(true)));
        assert_eq!(
            row.get("start_access_on_approval"),
            Some(&Value::Bool(true))
        );
        assert_eq!(row.get("require_ticket"), Some(&Value::Bool(true)));
        assert_eq!(row.get("require_mfa"), Some(&Value::Bool(true)));
        let live_params = row.get("parameters").and_then(Value::as_object).unwrap();
        assert_eq!(
            live_params.get("access_duration").and_then(Value::as_str),
            Some("120m")
        );
        assert_eq!(live_params.get("checkout_needed"), Some(&Value::Bool(true)));
        assert_eq!(
            live_params.get("start_access_on_approval"),
            Some(&Value::Bool(true))
        );
        assert_eq!(live_params.get("require_ticket"), Some(&Value::Bool(true)));
        assert_eq!(live_params.get("require_mfa"), Some(&Value::Bool(true)));

        let absent = workflow_view_to_live_row("gate.prod", "REC_123", None);
        assert_eq!(
            absent.get("status").and_then(Value::as_str),
            Some("no_workflow")
        );
    }

    #[test]
    fn jit_and_keeper_ai_builders_parse_settings_and_disables() {
        let jit_json = json!({
            "create_ephemeral": true,
            "ephemeral_account_type": "linux",
            "elevate": true,
            "elevation_method": "group",
            "elevation_string": "wheel",
            "base_distinguished_name": "DC=corp,DC=local"
        });
        let jit = build_jit_settings_from_map(jit_json.as_object().unwrap())
            .unwrap()
            .unwrap();
        assert!(jit.create_ephemeral);
        assert_eq!(jit.ephemeral_account_type, Some(EphemeralAccountType::Linux));
        assert_eq!(jit.elevation_string, "wheel");

        let jit_off = json!({ "enabled": false });
        assert_eq!(
            build_jit_settings_from_map(jit_off.as_object().unwrap()),
            Some(None)
        );

        let ai_json = json!({
            "anomaly_rules": [
                { "sensitivity": "high", "actions": ["alert", "terminate_session"] }
            ]
        });
        let ai = build_keeper_ai_settings_from_map(ai_json.as_object().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(ai.version, "v1.0.0");
        assert!(ai.risk_levels.high.unwrap().ai_session_terminate);

        assert_eq!(canonical_pam_database_type("Postgres"), "postgresql");
        assert_eq!(canonical_pam_directory_type("AD"), "active_directory");
    }
}
