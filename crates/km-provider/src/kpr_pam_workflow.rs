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
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use keeper_api::endpoints::graph_sync::{
    AclFlags, GraphSyncClient, build_acl_edge_with, build_deletion_edge, build_link_edge,
    build_link_edge_with, build_resource_meta_edge, default_allowed_settings, resource_meta,
};
use keeper_api::proto::graph_sync::{GraphSyncData, GraphSyncDataPlus, RefType};
use keeper_api::router_transport::RouterDeployment;
use keeper_api::tls::TlsConfig;
use keeper_core::entities::{
    ApproverPrincipal, CnappProvider, CnappQueueStatus, CnappRemediationAction, ElevationMethod,
    EphemeralAccountType, JitSettings, KeeperAiRiskLevels, KeeperAiSettings, PamAllowedSettings,
    PamConfigType, PamResourceType, PortForwardSettings, ProtocolSettings, RiskTaggedConfig,
    RiskTags, WorkflowApproverSpec, WorkflowParams,
};
use keeper_core::secure::SecureString;
use keeper_sdk::pam::{
    ActionRuleItem, CnappConfigInput, ConfigDefaultSchedule, ConfigVariant, CreateConfigParams,
    EditRotationOptions, MonthlyOccurrence, PasswordComplexity,
    RemoteBrowserConnectionParams, RotationSchedule, RotationScriptSpec, RuleAction,
    ScheduledRotation, Statement, TimeOfDay, UniversalSyncInput, Weekday, schedules_from_json,
    with_operating_system_str,
};
use keeper_sdk::{ErrorKind, Folder, Keeper, Record, SharedFolderInfo};
use rand::RngCore;
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;

use km_core::{
    ApplyOutcome, Change, ChangeKind, CredentialRef, LiveRecord, MARKER_FIELD_LABEL, Plan,
    decode_marker, encode_marker, is_reserved_marker_label, parse_credential_ref, redact_str,
    serialize_marker, utc_timestamp,
};
use km_schema::{KmError, check_live_family_supported};

use crate::ksm_client::{
    extract_ksm_secret_field, fetch_ksm_record_json, has_explicit_or_env_ksm_config,
};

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
    ksm_config_path: Option<&Path>,
    family: &str,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Option<Vec<ApplyOutcome>>, KmError> {
    if !SLICE3_FAMILIES.contains(&family) {
        return Ok(None);
    }
    check_live_family_supported(family)?;
    let write_scope = crate::write_gate::derive_provider_scope(keeper, folder_uid, None, false);
    crate::write_gate::validate_apply_scope_before_mutation(
        &write_scope,
        folder_uid,
        doc.get("target_mc"),
        &write_scope.tenant_id,
        &write_scope.mc_context_id,
    )?;

    let outcomes = match family {
        "pam-environment.v1" => {
            apply_pam_environment(keeper, folder_uid, ksm_config_path, doc, plan, dry_run).await?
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

const DEFAULT_PAM_APPLY_CONCURRENCY: usize = 6;
const MAX_PAM_APPLY_CONCURRENCY: usize = 32;
const GRAPH_SYNC_EDGE_CHUNK_SIZE: usize = 200;

pub(crate) fn pam_apply_concurrency() -> usize {
    std::env::var("KEEPER_MANIFEST_CONCURRENCY")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_PAM_APPLY_CONCURRENCY))
        .unwrap_or(DEFAULT_PAM_APPLY_CONCURRENCY)
}

pub(crate) fn is_transient_rate_limit_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    // Never retry deterministic auth, RBAC permission, or validation errors.
    if lower.contains("access_denied")
        || lower.contains("access denied")
        || lower.contains("permission denied")
        || lower.contains("insufficient permission")
        || lower.contains("not authorized")
        || lower.contains("invalid credentials")
        || lower.contains("session expired")
        || lower.contains("forbidden")
        || lower.contains("bad_inputs")
        || lower.contains("validation")
        || lower.contains("not found")
    {
        return false;
    }
    lower.contains("429")
        || lower.contains("too many requests")
        || lower.contains("rate limit")
        || lower.contains("ratelimit")
        || lower.contains("throttl")
        || lower.contains("deadlock")
        || lower.contains("try again")
        || lower.contains("temporarily unavailable")
        || lower.contains("502")
        || lower.contains("503")
        || lower.contains("504")
}

async fn retry_on_rate_limit<T, F, Fut>(mut op: F) -> Result<T, KmError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, KmError>>,
{
    const MAX_ATTEMPTS: u32 = 5;
    let mut backoff_ms: u64 = 500;
    for attempt in 1..=MAX_ATTEMPTS {
        match op().await {
            Ok(v) => return Ok(v),
            Err(err) => {
                if attempt == MAX_ATTEMPTS || !is_transient_rate_limit_message(&err.to_string()) {
                    return Err(err);
                }
                let jitter = rand::rngs::OsRng.next_u64() % 250;
                tokio::time::sleep(Duration::from_millis(backoff_ms + jitter)).await;
                backoff_ms = (backoff_ms * 2).min(8_000);
            }
        }
    }
    unreachable!()
}

struct VaultSnapshot {
    records: Vec<Record>,
    folders: Vec<Folder>,
    shared_folders: Vec<SharedFolderInfo>,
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
        shared_folders.iter().map(|sf| sf.uid.clone()).collect();
    let mut uid_by_ref = HashMap::new();
    let mut ref_by_uid = HashMap::new();
    for rec in &records {
        if !rec.owner || !record_in_folder(rec, folder_uid) {
            continue;
        }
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
        folders,
        shared_folders,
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

/// Resolve a unique `(uid, name)` match by case-insensitive name.
/// Returns `Ok(None)` when nothing matches, `Ok(Some(uid))` for a single unique match,
/// and an error when two or more distinct UIDs share the same name.
pub(crate) fn resolve_unique_name_uid<'a, I>(
    entries: I,
    target_name: &str,
    kind: &str,
    ref_label: Option<&str>,
    remediation: &str,
) -> Result<Option<String>, KmError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut matches: Vec<&str> = Vec::new();
    for (uid, name) in entries {
        if name.eq_ignore_ascii_case(target_name) && !matches.contains(&uid) {
            matches.push(uid);
        }
    }
    match matches.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some((*only).to_string())),
        many => {
            let label = match ref_label {
                Some(r) => format!("{kind} '{r}' name '{target_name}'"),
                None => format!("{kind} name '{target_name}'"),
            };
            Err(KmError::capability(
                format!(
                    "ambiguous {label} matches {} entries ({})",
                    many.len(),
                    many.join(", ")
                ),
                Some(remediation.to_string()),
            ))
        }
    }
}

/// Resolve a `(uid, name)` candidate preferring an exact UID match before checking
/// for a unique case-insensitive name match. Rejects duplicate name matches.
pub(crate) fn resolve_unique_uid_or_name<'a, I>(
    entries: I,
    candidate: &str,
    kind: &str,
    remediation: &str,
) -> Result<Option<String>, KmError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let items: Vec<(&str, &str)> = entries.into_iter().collect();
    if let Some((uid, _)) = km_core::identity::select_unique_by_key(
        &items,
        |(uid, _)| *uid,
        candidate,
        kind,
        remediation,
        false,
    )? {
        return Ok(Some((*uid).to_string()));
    }
    resolve_unique_name_uid(items, candidate, kind, None, remediation)
}

/// Resolve a declared `shared_folders.{users|resources}` block to a concrete Vault folder UID,
/// failing closed on duplicate matching shared folder names and refusing personal-folder fallback.
pub(crate) fn resolve_shared_folder_block_uid_strict(
    block: &Map<String, Value>,
    folders: &[Folder],
    shared_folders: &[SharedFolderInfo],
    section: &str,
) -> Result<Option<String>, KmError> {
    let folder_exists = |uid: &str| {
        shared_folders.iter().any(|sf| sf.uid == uid) || folders.iter().any(|f| f.uid == uid)
    };
    if let Some(kuid) = non_empty_str(block.get("keeper_uid")) {
        return Ok(Some(kuid.to_string()));
    }
    if let Some(uref) = non_empty_str(block.get("uid_ref")) {
        let leaf = strip_ref_prefix(uref);
        if folder_exists(leaf) {
            return Ok(Some(leaf.to_string()));
        }
    }
    if let Some(name) = non_empty_str(block.get("name")) {
        let sf_entries = shared_folders
            .iter()
            .map(|sf| (sf.uid.as_str(), sf.name.as_str()))
            .chain(
                folders
                    .iter()
                    .filter(|f| f.shared && f.folder_type != "shared_folder_folder")
                    .map(|f| (f.uid.as_str(), f.name.as_str())),
            );
        if let Some(uid) = resolve_unique_name_uid(
            sf_entries,
            name,
            &format!("shared_folders.{section}"),
            None,
            "specify an explicit keeper_uid for this shared folder block",
        )? {
            return Ok(Some(uid));
        }
    }
    Ok(non_empty_str(block.get("uid_ref")).map(|u| strip_ref_prefix(u).to_string()))
}

/// Collect the full target folder UID set for PAM discovery: `--folder-uid`,
/// `shared_folders.resources`, `shared_folders.users`, AND every recursive descendant
/// `shared_folder_folder` / subfolder in the synced `Vec<Folder>` tree (R7).
pub(crate) fn collect_pam_discovery_folder_uids_strict(
    folder_uid: Option<&str>,
    doc: &Value,
    folders: &[Folder],
    shared_folders: &[SharedFolderInfo],
) -> Result<Option<HashSet<String>>, KmError> {
    let mut allowed: HashSet<String> = HashSet::new();
    if let Some(fuid) = folder_uid.filter(|s| !s.trim().is_empty()) {
        allowed.insert(fuid.trim().to_string());
    }
    if let Some(sf_obj) = doc.get("shared_folders").and_then(Value::as_object) {
        for section in ["resources", "users"] {
            if let Some(block) = sf_obj.get(section).and_then(Value::as_object) {
                if let Some(resolved) = resolve_shared_folder_block_uid_strict(
                    block,
                    folders,
                    shared_folders,
                    section,
                )? {
                    if !resolved.is_empty() {
                        allowed.insert(resolved);
                    }
                }
                if let Some(uref) = non_empty_str(block.get("uid_ref")) {
                    let leaf = strip_ref_prefix(uref);
                    if !leaf.is_empty() {
                        allowed.insert(leaf.to_string());
                    }
                }
            }
        }
    }
    if allowed.is_empty() {
        return Ok(None);
    }

    // Fixed-point expansion over the folder tree to include every descendant subfolder
    // (`shared_folder_folder` or nested subfolder under any target Shared Folder).
    let mut changed = true;
    while changed {
        changed = false;
        for f in folders {
            let parent_matched = f
                .parent_uid
                .as_deref()
                .is_some_and(|p| allowed.contains(p));
            if parent_matched && allowed.insert(f.uid.clone()) {
                changed = true;
            }
            if allowed.contains(&f.uid) {
                for sub in &f.subfolders {
                    if allowed.insert(sub.clone()) {
                        changed = true;
                    }
                }
            }
        }
    }

    Ok(Some(allowed))
}

#[cfg(test)]
pub(crate) fn collect_pam_discovery_folder_uids(
    folder_uid: Option<&str>,
    doc: &Value,
    folders: &[Folder],
    shared_folders: &[SharedFolderInfo],
) -> Option<HashSet<String>> {
    collect_pam_discovery_folder_uids_strict(folder_uid, doc, folders, shared_folders)
        .ok()
        .flatten()
}

pub(crate) fn record_in_folder_set(
    rec: &Record,
    allowed: Option<&HashSet<String>>,
    folder_record_uids: Option<&HashSet<String>>,
) -> bool {
    let Some(targets) = allowed else {
        return true;
    };
    if rec
        .folder_uid
        .as_deref()
        .is_some_and(|u| targets.contains(u))
    {
        return true;
    }
    if rec.folder_uids.iter().any(|u| targets.contains(u)) {
        return true;
    }
    folder_record_uids.is_some_and(|uids| uids.contains(&rec.uid))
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
        if is_reserved_marker_label(&cf.label) || is_reserved_marker_label(&cf.field_type) {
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
    trimmed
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

#[allow(clippy::too_many_arguments)]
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

fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    let chars: Vec<char> = s.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
                if prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_is_lower) {
                    out.push('_');
                }
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    out
}

fn normalize_live_setting_scalar(snake_key: &str, v: &Value) -> Value {
    match v {
        Value::String(s) => {
            let t = s.trim();
            if snake_key == "port" {
                if let Ok(n) = t.parse::<u64>() {
                    return json!(n);
                }
            }
            if snake_key != "session_persistence" {
                if t.eq_ignore_ascii_case("true") {
                    return Value::Bool(true);
                }
                if t.eq_ignore_ascii_case("false") {
                    return Value::Bool(false);
                }
            }
            Value::String(s.clone())
        }
        Value::Object(m) => Value::Object(convert_live_settings_map(m, false)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|x| normalize_live_setting_scalar(snake_key, x))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn convert_live_settings_map(src: &Map<String, Value>, is_rbi: bool) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in src {
        if v.is_null() {
            continue;
        }
        let sk = if is_rbi && k == "autofillConfiguration" {
            "autofill_targets".to_string()
        } else {
            camel_to_snake(k)
        };
        if k == "sftp" {
            if let Some(sftp_obj) = v.as_object() {
                let converted_sftp = convert_live_settings_map(sftp_obj, false);
                for (ssk, ssv) in &converted_sftp {
                    out.entry(ssk.clone()).or_insert_with(|| ssv.clone());
                }
                out.insert("sftp".to_string(), Value::Object(converted_sftp));
                continue;
            }
        }
        let norm_v = normalize_live_setting_scalar(&sk, v);
        if (is_rbi && sk == "ignore_initial_ssl_cert") || sk == "ignore_cert" {
            out.entry("ignore_server_cert".to_string())
                .or_insert_with(|| norm_v.clone());
        }
        out.insert(sk, norm_v);
    }
    out
}

/// Extract live `pamSettings` / `pamRemoteBrowserSettings` into manifest-schema `pam_settings`
/// so `plan` detects drift on all `pam_settings.connection.*`, `port_forward`, and RBI settings (RS-06).
pub(crate) fn extract_live_pam_settings(rec: &Record, rt: &str) -> Option<Value> {
    let is_rbi = rt == "pamRemoteBrowser";
    let field = if is_rbi {
        rec.get_field("pamRemoteBrowserSettings")
            .or_else(|| rec.get_field("pamSettings"))
    } else if matches!(rt, "pamMachine" | "pamDatabase" | "pamDirectory") {
        rec.get_field("pamSettings")
    } else {
        None
    }?;
    let raw_obj = field.value.first().and_then(Value::as_object)?;
    let mut ps_out = Map::new();

    if let Some(conn_obj) = raw_obj.get("connection").and_then(Value::as_object) {
        let converted = convert_live_settings_map(conn_obj, is_rbi);
        if !converted.is_empty() {
            ps_out.insert("connection".to_string(), Value::Object(converted));
        }
    }
    if let Some(pf_obj) = raw_obj
        .get("portForward")
        .or_else(|| raw_obj.get("port_forward"))
        .and_then(Value::as_object)
    {
        let converted = convert_live_settings_map(pf_obj, false);
        if !converted.is_empty() {
            ps_out.insert("port_forward".to_string(), Value::Object(converted));
        }
    }
    if let Some(allow_host) = raw_obj
        .get("allowSupplyHost")
        .or_else(|| raw_obj.get("allow_supply_host"))
    {
        ps_out.insert(
            "allow_supply_host".to_string(),
            normalize_live_setting_scalar("allow_supply_host", allow_host),
        );
    }
    if ps_out.is_empty() {
        None
    } else {
        Some(Value::Object(ps_out))
    }
}

fn extract_pam_live_payload(rec: &Record, rt: &str) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("title".to_string(), Value::String(rec.title.clone()));
    if let Some(notes) = rec.notes().filter(|s| !s.is_empty()) {
        p.insert("notes".to_string(), Value::String(notes.to_string()));
    }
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
            let default_db = rec
                .get_field("pamSettings")
                .and_then(|f| f.value.first())
                .and_then(Value::as_object)
                .and_then(|ps| ps.get("connection"))
                .and_then(Value::as_object)
                .and_then(|c| c.get("database"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    rec.labeled_field("text", "database")
                        .or_else(|| rec.get_field("database"))
                        .and_then(|f| f.first_value_str())
                        .filter(|s| !s.is_empty())
                });
            if let Some(db) = default_db {
                p.insert("default_database".to_string(), Value::String(db.to_string()));
                p.insert("database_name".to_string(), Value::String(db.to_string()));
            }
            if let Some(ssl) = rec
                .labeled_field("checkbox", "useSSL")
                .and_then(|f| f.value.first())
                .and_then(Value::as_bool)
            {
                p.insert("use_ssl".to_string(), Value::Bool(ssl));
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
            if let Some(cdb) = rec
                .labeled_field("text", "connectDatabase")
                .or_else(|| rec.get_field("connectDatabase"))
                .and_then(|f| f.first_value_str())
                .filter(|s| !s.is_empty())
            {
                p.insert(
                    "connect_database".to_string(),
                    Value::String(cdb.to_string()),
                );
            }
            if let Some(managed) = rec
                .labeled_field("checkbox", "managed")
                .and_then(|f| f.value.first())
                .and_then(Value::as_bool)
            {
                p.insert("managed".to_string(), Value::Bool(managed));
            }
        }
        "login" => {
            if let Some(login) = rec.login().filter(|s| !s.is_empty()) {
                p.insert("login".to_string(), Value::String(login.to_string()));
            }
        }
        _ => {}
    }
    if let Some(ps) = extract_live_pam_settings(rec, rt) {
        p.insert("pam_settings".to_string(), ps);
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
    let allowed_folders = collect_pam_discovery_folder_uids_strict(
        folder_uid,
        doc,
        &snap.folders,
        &snap.shared_folders,
    )?;
    let folder_record_uids: Option<HashSet<String>> = allowed_folders.as_ref().map(|targets| {
        snap.folders
            .iter()
            .filter(|f| targets.contains(&f.uid))
            .flat_map(|f| f.records.iter().cloned())
            .collect()
    });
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
    #[allow(clippy::type_complexity)]
    let mut gw_markers: HashMap<String, (Map<String, Value>, Map<String, Value>)> = HashMap::new();
    for rec in &snap.records {
        if !record_in_folder_set(rec, allowed_folders.as_ref(), folder_record_uids.as_ref()) {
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
    let declared_login_titles: HashSet<String> = doc
        .get("users")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|u| u.get("type").and_then(Value::as_str) == Some("login"))
        .filter_map(|u| non_empty_str(u.get("title")).map(str::to_string))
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
        let marker_is_owned = marker_opt.is_some();
        live_records.push(LiveRecord {
            keeper_uid: gw.uid,
            title: gw.name,
            resource_type: "gateway".to_string(),
            folder_uid: folder_uid.map(str::to_string),
            payload,
            marker: marker_opt,
            owned: marker_is_owned,
        });
    }

    for rec in &snap.records {
        if !record_in_folder_set(rec, allowed_folders.as_ref(), folder_record_uids.as_ref()) {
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
                owned: rec.owner,
            });
        } else if matches!(
            rt_raw,
            "pamMachine" | "pamDatabase" | "pamDirectory" | "pamRemoteBrowser" | "pamUser"
        ) || (rt_raw == "login"
            && (marker.is_some() || declared_login_titles.contains(&rec.title)))
        {
            let mut payload = extract_pam_live_payload(rec, rt_raw);
            // Resolve UID-backed connection refs (e.g. RBI `http_credentials_uid`) back to
            // manifest `uid_ref`s using `snap.ref_by_uid` for 0-drift convergence.
            if let Some(conn) = payload
                .get_mut("pam_settings")
                .and_then(Value::as_object_mut)
                .and_then(|ps| ps.get_mut("connection"))
                .and_then(Value::as_object_mut)
            {
                for (wire_key, ref_key) in [
                    ("http_credentials_uid", "autofill_credentials_uid_ref"),
                    ("sftp_resource_uid", "sftp_resource_uid_ref"),
                    ("sftp_user_uid", "sftp_user_credentials_uid_ref"),
                ] {
                    if let Some(uid_val) = conn.get(wire_key).and_then(Value::as_str) {
                        let mapped = snap
                            .ref_by_uid
                            .get(uid_val)
                            .cloned()
                            .unwrap_or_else(|| uid_val.to_string());
                        conn.insert(ref_key.to_string(), Value::String(mapped));
                    }
                }
            }
            let want_jit = rt_raw != "login"
                && doc_declares_resource_setting(doc, marker.as_ref(), &rec.title, "jit");
            let want_ai = rt_raw != "login"
                && doc_declares_resource_setting(doc, marker.as_ref(), &rec.title, "keeper_ai");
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
                owned: rec.owner,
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
        "local" => ConfigVariant::Network {
            network_id: str_field("network_id")
                .or_else(|| str_field("local_id"))
                .or_else(|| str_field("title")),
            network_cidr: str_field("network_cidr"),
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
            .get(raw)
            .or_else(|| uid_map.get(leaf))
            .cloned()
            .unwrap_or_else(|| leaf.to_string()),
    )
}

/// Resolve a credential UID ref (launch or administrative) from `pam_settings.connection`
/// first, falling back to top-level resource fields for legacy manifests (R2).
pub(crate) fn resolve_pam_credential_uid(
    src: &Map<String, Value>,
    keys: &[&str],
    uid_map: &HashMap<String, String>,
) -> Option<String> {
    if let Some(conn) = src
        .get("pam_settings")
        .and_then(Value::as_object)
        .and_then(|ps| ps.get("connection"))
        .and_then(Value::as_object)
    {
        for &k in keys {
            if let Some(uid) = resolve_uid_from_map(conn, k, uid_map) {
                return Some(uid);
            }
        }
    }
    for &k in keys {
        if let Some(uid) = resolve_uid_from_map(src, k, uid_map) {
            return Some(uid);
        }
    }
    None
}

pub(crate) fn resolve_launch_credential_uid(
    src: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
) -> Option<String> {
    resolve_pam_credential_uid(
        src,
        &[
            "launch_credentials_uid_ref",
            "launch_credential_uid_ref",
            "launch_credentials",
        ],
        uid_map,
    )
}

pub(crate) fn resolve_admin_credential_uid(
    src: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
) -> Option<String> {
    resolve_pam_credential_uid(
        src,
        &[
            "administrative_credentials_uid_ref",
            "admin_credential_uid_ref",
            "admin_credentials_uid_ref",
            "administrative_credentials",
        ],
        uid_map,
    )
}

async fn verify_record_owner_for_delete(
    keeper: &Keeper,
    uid: &str,
    resource_type: &str,
) -> Result<(), KmError> {
    let trimmed = uid.trim();
    if trimmed.is_empty() {
        return Err(KmError::Ownership {
            reason: format!("refusing {resource_type} delete with empty record UID"),
            uid_ref: None,
            next_action: None,
        });
    }
    let rec = keeper
        .vault()
        .records()
        .get(trimmed)
        .await
        .map_err(sdk_err)?;
    if !rec.owner {
        return Err(KmError::Ownership {
            reason: format!(
                "refusing {resource_type} delete on '{trimmed}': current session is not the native record owner"
            ),
            uid_ref: None,
            next_action: Some("only the record owner may delete this PAM record".to_string()),
        });
    }
    Ok(())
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
            if let Err(err) = keeper
                .pam()
                .graph()
                .unlink_user_from_resource(uid, &res_uid, parent_rt, &cfg_uid)
                .await
            {
                // Tolerate pre-delete unlink failure.
                eprintln!(
                    "warning: pre-delete unlink failed: {}",
                    km_core::redact_str(&err.to_string())
                );
            }
        }
        if let Err(err) = keeper
            .pam()
            .graph()
            .unlink_user_from_config(uid, &cfg_uid)
            .await
        {
            // Tolerate pre-delete unlink failure.
            eprintln!(
                "warning: pre-delete unlink failed: {}",
                km_core::redact_str(&err.to_string())
            );
        }
    } else {
        if let Some(dir_uid) = resolve_uid_from_map(before, "domain_directory_uid_ref", uid_map)
            .or_else(|| resolve_uid_from_map(before, "pam_directory_uid_ref", uid_map))
        {
            if let Err(err) = keeper
                .pam()
                .graph()
                .unlink_resource_from_directory(uid, res_enum, &dir_uid, &cfg_uid)
                .await
            {
                // Tolerate pre-delete unlink failure.
                eprintln!(
                    "warning: pre-delete unlink failed: {}",
                    km_core::redact_str(&err.to_string())
                );
            }
        }
        let admin_uid = resolve_admin_credential_uid(before, uid_map);
        let launch_uid = resolve_launch_credential_uid(before, uid_map);
        if let Some(ref a_uid) = admin_uid {
            if let Err(err) = keeper
                .pam()
                .graph()
                .unlink_user_from_resource(a_uid, uid, res_enum, &cfg_uid)
                .await
            {
                // Tolerate pre-delete unlink failure.
                eprintln!(
                    "warning: pre-delete unlink failed: {}",
                    km_core::redact_str(&err.to_string())
                );
            }
        }
        if let Some(ref l_uid) = launch_uid {
            if admin_uid.as_deref() != Some(l_uid.as_str()) {
                if let Err(err) = keeper
                    .pam()
                    .graph()
                    .unlink_user_from_resource(l_uid, uid, res_enum, &cfg_uid)
                    .await
                {
                    // Tolerate pre-delete unlink failure.
                    eprintln!(
                        "warning: pre-delete unlink failed: {}",
                        km_core::redact_str(&err.to_string())
                    );
                }
            }
        }
        if let Err(err) = keeper
            .pam()
            .graph()
            .unlink_resource_from_config(uid, res_enum, &cfg_uid)
            .await
        {
            // Tolerate pre-delete unlink failure.
            eprintln!(
                "warning: pre-delete unlink failed: {}",
                km_core::redact_str(&err.to_string())
            );
        }
    }
}

/// Collect full desired entity maps (`resources[]`, `users[]`, and nested `resource.users[]`)
/// keyed by `uid_ref` so Stage 4 updates always see complete `pam_settings`,
/// `pam_configuration_uid_ref`, and credential refs even when `plan` emitted only diff keys.
pub(crate) fn collect_desired_pam_entities_by_ref(doc: &Value) -> HashMap<String, Map<String, Value>> {
    let mut out = HashMap::new();
    for section in ["resources", "users"] {
        if let Some(arr) = doc.get(section).and_then(Value::as_array) {
            for item in arr {
                if let Some(obj) = item.as_object() {
                    if let Some(uref) = non_empty_str(obj.get("uid_ref")) {
                        out.insert(uref.to_string(), obj.clone());
                    }
                    if let Some(nested) = obj.get("users").and_then(Value::as_array) {
                        for u in nested {
                            if let Some(uobj) = u.as_object() {
                                if let Some(uref) = non_empty_str(uobj.get("uid_ref")) {
                                    out.insert(uref.to_string(), uobj.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// Overlay `ch.after` diff fields onto the full manifest desired object for an entity update.
pub(crate) fn merge_desired_and_after(
    desired: Option<&Map<String, Value>>,
    after: &Map<String, Value>,
) -> Map<String, Value> {
    let mut merged = desired.cloned().unwrap_or_default();
    for (k, v) in after {
        merged.insert(k.clone(), v.clone());
    }
    merged
}

/// Replay timestamp-ordered `GraphSyncDataPlus` entries to compute active edges touching any UID
/// in `target_uids` and emit exact `GSE_DELETION` tombstones (including self-loop `allowedSettings`
/// DATA edges that upstream `kpr`'s `unlink_resource_from_config` misses).
pub(crate) fn build_deletion_edges_for_uids(
    dumped: &[GraphSyncDataPlus],
    target_uids: &HashSet<String>,
) -> Vec<GraphSyncData> {
    if dumped.is_empty() || target_uids.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<&GraphSyncDataPlus> = dumped.iter().collect();
    ordered.sort_by_key(|d| d.timestamp);

    type EdgeCoord = (Vec<u8>, i32, Vec<u8>, i32, String);
    let mut latest: HashMap<EdgeCoord, i32> = HashMap::new();
    for item in ordered {
        let Some(ref data) = item.data else {
            continue;
        };
        let (Some(tail), Some(head)) = (data.r#ref.as_ref(), data.parent_ref.as_ref())
        else {
            continue;
        };
        let coord: EdgeCoord = (
            tail.value.clone(),
            tail.r#type,
            head.value.clone(),
            head.r#type,
            data.path.clone(),
        );
        latest.insert(coord, data.r#type);
    }

    let mut deletions = Vec::new();
    for ((tail_bytes, tail_type, head_bytes, head_type, path), edge_type) in latest {
        // 4 == GSE_DELETION
        if edge_type == 4 {
            continue;
        }
        let tail_uid = URL_SAFE_NO_PAD.encode(&tail_bytes);
        let head_uid = URL_SAFE_NO_PAD.encode(&head_bytes);
        if target_uids.contains(&tail_uid) || target_uids.contains(&head_uid) {
            deletions.push(build_deletion_edge(
                &tail_bytes,
                tail_type,
                &head_bytes,
                head_type,
                &path,
            ));
        }
    }
    deletions
}

/// Extract active user UIDs currently holding an ACL edge (`GSE_ACL == 3`) targeting `resource_uid`.
pub(crate) fn collect_live_acl_users_for_resource(
    dumped: &[GraphSyncDataPlus],
    resource_uid: &str,
) -> Vec<String> {
    if dumped.is_empty() || resource_uid.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<&GraphSyncDataPlus> = dumped.iter().collect();
    ordered.sort_by_key(|d| d.timestamp);

    type EdgeCoord = (Vec<u8>, i32, Vec<u8>, i32, String);
    let mut latest: HashMap<EdgeCoord, i32> = HashMap::new();
    for item in ordered {
        let Some(ref data) = item.data else {
            continue;
        };
        let (Some(tail), Some(head)) = (data.r#ref.as_ref(), data.parent_ref.as_ref())
        else {
            continue;
        };
        let coord: EdgeCoord = (
            tail.value.clone(),
            tail.r#type,
            head.value.clone(),
            head.r#type,
            data.path.clone(),
        );
        latest.insert(coord, data.r#type);
    }

    let mut users = Vec::new();
    for ((tail_bytes, _tail_type, head_bytes, _head_type, _path), edge_type) in latest {
        // 3 == GSE_ACL
        if edge_type != 3 {
            continue;
        }
        let head_uid = URL_SAFE_NO_PAD.encode(&head_bytes);
        if head_uid == resource_uid {
            let tail_uid = URL_SAFE_NO_PAD.encode(&tail_bytes);
            if !tail_uid.is_empty() && !users.contains(&tail_uid) {
                users.push(tail_uid);
            }
        }
    }
    users
}

async fn unlink_pam_uids_batched(
    keeper: &Keeper,
    cfg_uids: &[String],
    target_uids: &HashSet<String>,
) {
    if cfg_uids.is_empty() || target_uids.is_empty() {
        return;
    }
    let mut all_deletions: Vec<GraphSyncData> = Vec::new();
    for cfg_uid in cfg_uids {
        match retry_on_rate_limit(|| async {
            keeper.pam().graph().dump(cfg_uid).await.map_err(sdk_err)
        })
        .await
        {
            Ok(dumped) => {
                all_deletions.extend(build_deletion_edges_for_uids(&dumped, target_uids));
            }
            Err(err) => {
                eprintln!(
                    "warning: pre-delete graph dump failed for config '{cfg_uid}': {}",
                    km_core::redact_str(&err.to_string())
                );
            }
        }
    }
    if !all_deletions.is_empty() {
        if let Err(err) = write_graph_edges_batched(keeper, all_deletions).await {
            eprintln!(
                "warning: batched pre-delete graph unlink failed: {}",
                km_core::redact_str(&err.to_string())
            );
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
    reconcile_pam_links_and_settings_ex(keeper, uid, rt, before, after, uid_map, false).await
}

async fn reconcile_pam_links_and_settings_ex(
    keeper: &Keeper,
    uid: &str,
    rt: &str,
    before: Option<&Map<String, Value>>,
    after: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
    skip_connection_settings: bool,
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
                        retry_on_rate_limit(|| async {
                            keeper
                                .pam()
                                .graph()
                                .unlink_user_from_resource(uid, or_uid, old_parent_rt, oc)
                                .await
                                .map_err(sdk_err)
                        })
                        .await?;
                    }
                }
                if cfg_uid.as_deref() != Some(oc) {
                    retry_on_rate_limit(|| async {
                        keeper
                            .pam()
                            .graph()
                            .unlink_user_from_config(uid, oc)
                            .await
                            .map_err(sdk_err)
                    })
                    .await?;
                }
            } else {
                let old_dir = resolve_uid_from_map(before_map, "domain_directory_uid_ref", uid_map)
                    .or_else(|| resolve_uid_from_map(before_map, "pam_directory_uid_ref", uid_map));
                let new_dir = resolve("domain_directory_uid_ref")
                    .or_else(|| resolve("pam_directory_uid_ref"));
                if let Some(od) = old_dir.as_deref() {
                    if cfg_uid.as_deref() != Some(oc) || new_dir.as_deref() != Some(od) {
                        retry_on_rate_limit(|| async {
                            keeper
                                .pam()
                                .graph()
                                .unlink_resource_from_directory(uid, res_enum, od, oc)
                                .await
                                .map_err(sdk_err)
                        })
                        .await?;
                    }
                }

                let old_admin = resolve_admin_credential_uid(before_map, uid_map);
                let new_admin = resolve_admin_credential_uid(after, uid_map);
                if let Some(oa) = old_admin.as_deref() {
                    if cfg_uid.as_deref() != Some(oc) || new_admin.as_deref() != Some(oa) {
                        retry_on_rate_limit(|| async {
                            keeper
                                .pam()
                                .graph()
                                .unlink_user_from_resource(oa, uid, res_enum, oc)
                                .await
                                .map_err(sdk_err)
                        })
                        .await?;
                    }
                }

                let old_launch = resolve_launch_credential_uid(before_map, uid_map);
                let new_launch = resolve_launch_credential_uid(after, uid_map);
                if let Some(ol) = old_launch.as_deref() {
                    if (cfg_uid.as_deref() != Some(oc) || new_launch.as_deref() != Some(ol))
                        && old_admin.as_deref() != Some(ol)
                    {
                        retry_on_rate_limit(|| async {
                            keeper
                                .pam()
                                .graph()
                                .unlink_user_from_resource(ol, uid, res_enum, oc)
                                .await
                                .map_err(sdk_err)
                        })
                        .await?;
                    }
                }

                if cfg_uid.as_deref() != Some(oc) {
                    retry_on_rate_limit(|| async {
                        keeper
                            .pam()
                            .graph()
                            .unlink_resource_from_config(uid, res_enum, oc)
                            .await
                            .map_err(sdk_err)
                    })
                    .await?;
                }
            }
        }
    }

    if let (Some(c_uid), Some(res_enum)) = (cfg_uid.as_deref(), pam_resource_enum(rt)) {
        if rt == "pamUser" {
            retry_on_rate_limit(|| async {
                keeper
                    .pam()
                    .graph()
                    .link_user_to_config(uid, c_uid)
                    .await
                    .map_err(sdk_err)
            })
            .await?;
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
                retry_on_rate_limit(|| async {
                    keeper
                        .pam()
                        .graph()
                        .link_user_to_resource(uid, &res_uid, parent_rt, c_uid, is_launch, is_admin)
                        .await
                        .map_err(sdk_err)
                })
                .await?;
            }
        } else {
            retry_on_rate_limit(|| async {
                keeper
                    .pam()
                    .graph()
                    .link_resource_to_config(uid, res_enum, c_uid)
                    .await
                    .map_err(sdk_err)
            })
            .await?;
            if let Some(dir_uid) =
                resolve("domain_directory_uid_ref").or_else(|| resolve("pam_directory_uid_ref"))
            {
                retry_on_rate_limit(|| async {
                    keeper
                        .pam()
                        .graph()
                        .link_resource_to_directory(uid, res_enum, &dir_uid, c_uid)
                        .await
                        .map_err(sdk_err)
                })
                .await?;
            }
            let admin_uid = resolve_admin_credential_uid(after, uid_map);
            let launch_uid = resolve_launch_credential_uid(after, uid_map);
            // On update, remove any stale ACL edges from users that are no longer assigned
            // as either admin or launch credential on this resource.
            if before.is_some() {
                let dumped = retry_on_rate_limit(|| async {
                    keeper.pam().graph().dump(c_uid).await.map_err(sdk_err)
                })
                .await?;
                for live_user in collect_live_acl_users_for_resource(&dumped, uid) {
                    let still_admin = admin_uid.as_deref() == Some(live_user.as_str());
                    let still_launch = launch_uid.as_deref() == Some(live_user.as_str());
                    if !still_admin && !still_launch {
                        retry_on_rate_limit(|| async {
                            keeper
                                .pam()
                                .graph()
                                .unlink_user_from_resource(&live_user, uid, res_enum, c_uid)
                                .await
                                .map_err(sdk_err)
                        })
                        .await?;
                    }
                }
            }
            if let (Some(a_uid), Some(l_uid)) = (admin_uid.as_deref(), launch_uid.as_deref()) {
                if a_uid == l_uid {
                    let _ = retry_on_rate_limit(|| async {
                        keeper
                            .pam()
                            .graph()
                            .link_user_to_config(a_uid, c_uid)
                            .await
                            .map_err(sdk_err)
                    })
                    .await;
                    retry_on_rate_limit(|| async {
                        keeper
                            .pam()
                            .graph()
                            .link_user_to_resource_with(
                                a_uid,
                                uid,
                                res_enum,
                                c_uid,
                                AclFlags {
                                    is_admin: true,
                                    is_launch_credential: true,
                                    belongs_to: true,
                                },
                            )
                            .await
                            .map_err(sdk_err)
                    })
                    .await?;
                } else {
                    let _ = retry_on_rate_limit(|| async {
                        keeper
                            .pam()
                            .graph()
                            .link_user_to_config(a_uid, c_uid)
                            .await
                            .map_err(sdk_err)
                    })
                    .await;
                    retry_on_rate_limit(|| async {
                        keeper
                            .pam()
                            .graph()
                            .link_user_to_resource_with(
                                a_uid,
                                uid,
                                res_enum,
                                c_uid,
                                AclFlags {
                                    is_admin: true,
                                    is_launch_credential: false,
                                    belongs_to: false,
                                },
                            )
                            .await
                            .map_err(sdk_err)
                    })
                    .await?;
                    let _ = retry_on_rate_limit(|| async {
                        keeper
                            .pam()
                            .graph()
                            .link_user_to_config(l_uid, c_uid)
                            .await
                            .map_err(sdk_err)
                    })
                    .await;
                    retry_on_rate_limit(|| async {
                        keeper
                            .pam()
                            .graph()
                            .link_user_to_resource_with(
                                l_uid,
                                uid,
                                res_enum,
                                c_uid,
                                AclFlags {
                                    is_admin: false,
                                    is_launch_credential: true,
                                    belongs_to: true,
                                },
                            )
                            .await
                            .map_err(sdk_err)
                    })
                    .await?;
                }
            } else if let Some(a_uid) = admin_uid.as_deref() {
                let _ = retry_on_rate_limit(|| async {
                    keeper
                        .pam()
                        .graph()
                        .link_user_to_config(a_uid, c_uid)
                        .await
                        .map_err(sdk_err)
                })
                .await;
                retry_on_rate_limit(|| async {
                    keeper
                        .pam()
                        .graph()
                        .link_user_to_resource_with(
                            a_uid,
                            uid,
                            res_enum,
                            c_uid,
                            AclFlags {
                                is_admin: true,
                                is_launch_credential: false,
                                belongs_to: false,
                            },
                        )
                        .await
                        .map_err(sdk_err)
                })
                .await?;
            } else if let Some(l_uid) = launch_uid.as_deref() {
                let _ = retry_on_rate_limit(|| async {
                    keeper
                        .pam()
                        .graph()
                        .link_user_to_config(l_uid, c_uid)
                        .await
                        .map_err(sdk_err)
                })
                .await;
                retry_on_rate_limit(|| async {
                    keeper
                        .pam()
                        .graph()
                        .link_user_to_resource_with(
                            l_uid,
                            uid,
                            res_enum,
                            c_uid,
                            AclFlags {
                                is_admin: false,
                                is_launch_credential: true,
                                belongs_to: true,
                            },
                        )
                        .await
                        .map_err(sdk_err)
                })
                .await?;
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
        // RemoteBrowser connection settings live on `pamRemoteBrowserSettings` (written on
        // record create/update), NOT `pamSettings` (R3). Skip `sb.connection(...)` when
        // the caller already wrote complete `pamSettings` (including `sftpRootDirectory`).
        if rt != "pamRemoteBrowser" && !skip_connection_settings {
            if let Some(ps) = ps_obj {
                if let Some(conn) = ps.get("connection").and_then(Value::as_object) {
                    if let Some(proto_settings) =
                        build_protocol_settings_from_map_with_uids(conn, uid_map)?
                    {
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
                        keeper
                            .pam()
                            .graph()
                            .set_config_allowed_settings_value(
                                c_uid,
                                &PamAllowedSettings {
                                    ai_enabled: Some(true),
                                    ..Default::default()
                                },
                            )
                            .await
                            .map_err(sdk_err)?;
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

    let write_scope = crate::write_gate::derive_provider_scope(keeper, folder_uid, None, false);
    let pre_rec = keeper
        .vault()
        .records()
        .get(kuid)
        .await
        .map_err(sdk_err)?;
    let upd_ev = crate::write_gate::ProviderWriteEvidence::from_sdk_record(
        &write_scope,
        &pre_rec,
        "pam_configuration",
    );
    let upd_intent = serde_json::json!({
        "title": title,
        "folder_uid": folder_uid,
    });
    crate::write_gate::execute_record_update(
        &write_scope,
        &upd_ev,
        kuid,
        Some(crate::write_gate::sdk_rev_to_i64(pre_rec.revision)),
        &upd_intent,
        || async { ub.save().await.map_err(sdk_err) },
    )
    .await?;
    Ok(())
}

/// Resolve a `reference_existing` declaration's explicit UID: prefer schema key `"keeper_uid"`
/// first, keeping the legacy key (`"existing_gateway_uid"` / `"existing_configuration_uid"`)
/// as fallback (R5).
pub(crate) fn resolve_reference_existing_uid<'a>(
    decl: &'a Value,
    legacy_key: &str,
) -> Option<&'a str> {
    non_empty_str(decl.get("keeper_uid")).or_else(|| non_empty_str(decl.get(legacy_key)))
}

/// Cryptographically secure 32-byte URL-safe password generator for `generate: true` (R6).
pub(crate) fn generate_secure_url_safe_password() -> String {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn generate_traffic_seed() -> String {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    BASE64_STD.encode(buf)
}

fn parse_env_var_name(notation: &str) -> &str {
    let trimmed = notation.trim();
    if trimmed
        .as_bytes()
        .get(..4)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"env:"))
    {
        trimmed[4..].trim()
    } else {
        trimmed
    }
}

fn resolve_env_ref_value(notation: &str, field_name: &str) -> Result<String, KmError> {
    let var_name = parse_env_var_name(notation);
    if var_name.is_empty() {
        return Err(KmError::manifest(format!(
            "credential ref '{field_name}' has empty environment variable name"
        )));
    }
    let val = std::env::var(var_name).map_err(|_| {
        KmError::manifest(format!(
            "environment variable '{var_name}' referenced by '{field_name}' is not set"
        ))
    })?;
    if val.is_empty() {
        return Err(KmError::manifest(format!(
            "environment variable '{var_name}' referenced by '{field_name}' is empty"
        )));
    }
    Ok(val)
}

fn extract_vault_record_secret_field(
    rec: &Record,
    field_type: &str,
    label: Option<&str>,
) -> Option<String> {
    let ft_norm = field_type.trim().to_ascii_lowercase();
    if let Some(lbl) = label.filter(|s| !s.is_empty()) {
        if let Some(f) = rec.labeled_field(&ft_norm, lbl) {
            if let Some(v) = f.raw_value() {
                return Some(v);
            }
        }
        if let Some(cf) = rec.get_custom_field(lbl) {
            if let Some(v) = cf.raw_value() {
                return Some(v);
            }
        }
    }
    match ft_norm.as_str() {
        "password" => rec.password().map(ToOwned::to_owned),
        "login" => rec.login().map(ToOwned::to_owned),
        "url" => rec.url().map(ToOwned::to_owned),
        "notes" | "note" => rec.notes().map(ToOwned::to_owned),
        "otp" | "onetimecode" => rec.totp_url().map(ToOwned::to_owned),
        "private_key" | "private_pem_key" | "privatepemkey" | "privatekey" | "keypair" => rec
            .labeled_field("secret", "privatePEMKey")
            .or_else(|| rec.get_field("privatePEMKey"))
            .and_then(|f| f.raw_value())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                rec.get_field("keyPair")
                    .and_then(|f| f.value.first())
                    .and_then(Value::as_object)
                    .and_then(|o| o.get("privateKey").or_else(|| o.get("private_key")))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            }),
        _ => rec
            .get_field(&ft_norm)
            .or_else(|| rec.get_custom_field(&ft_norm))
            .and_then(|f| f.raw_value()),
    }
}

async fn resolve_ksm_or_vault_ref(
    keeper: &Keeper,
    notation: &str,
    field_name: &str,
    default_field_type: &str,
    ksm_config_path: Option<&Path>,
    ksm_cache: &mut HashMap<String, Value>,
    vault_records_by_uid: &HashMap<String, &Record>,
) -> Result<String, KmError> {
    match parse_credential_ref(notation)? {
        CredentialRef::Env(var_name) => resolve_env_ref_value(&var_name, field_name),
        CredentialRef::Ksm {
            uid,
            field_type,
            label,
        } => {
            let effective_ft = if !notation.contains(':') || field_type.is_empty() {
                default_field_type
            } else {
                field_type.as_str()
            };
            let mut ksm_err: Option<KmError> = None;
            if has_explicit_or_env_ksm_config(ksm_config_path) {
                let rec_res = if let Some(cached) = ksm_cache.get(&uid) {
                    Ok(cached.clone())
                } else {
                    match fetch_ksm_record_json(&uid, ksm_config_path).await {
                        Ok(rec_json) => {
                            ksm_cache.insert(uid.clone(), rec_json.clone());
                            Ok(rec_json)
                        }
                        Err(e) => Err(e),
                    }
                };
                match rec_res {
                    Ok(rec_json) => {
                        match extract_ksm_secret_field(&rec_json, effective_ft, label.as_deref()) {
                            Ok(val) => return Ok(val),
                            Err(e) => ksm_err = Some(e),
                        }
                    }
                    Err(e) => ksm_err = Some(e),
                }
            }
            if let Some(rec) = vault_records_by_uid.get(&uid) {
                if let Some(val) =
                    extract_vault_record_secret_field(rec, effective_ft, label.as_deref())
                {
                    return Ok(val);
                }
            }
            if let Ok(rec) = keeper.vault().records().get(&uid).await {
                if let Some(val) =
                    extract_vault_record_secret_field(&rec, effective_ft, label.as_deref())
                {
                    return Ok(val);
                }
            }
            if let Some(err) = ksm_err {
                return Err(err);
            }
            Err(KmError::manifest(format!(
                "secret field '{effective_ft}' not found on Keeper record '{uid}' (referenced by '{field_name}')"
            )))
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct ResolvedUserSecrets {
    pub password: Option<SecureString>,
    pub private_key: Option<SecureString>,
    pub otp: Option<SecureString>,
}

/// Pure synchronous resolver for `*_env_ref`, plaintext (`private_pem_key`/`password`/`otp`),
/// and `generate: true` (R6). Tier-2 env refs supersede plaintext and `generate: true`.
pub(crate) fn resolve_user_secrets_local_with_opts(
    after: &Map<String, Value>,
    allow_generate: bool,
) -> Result<ResolvedUserSecrets, KmError> {
    let private_key = if let Some(env_ref) = non_empty_str(
        after
            .get("private_key_env_ref")
            .or_else(|| after.get("private_pem_key_env_ref")),
    ) {
        Some(SecureString::from(resolve_env_ref_value(
            env_ref,
            "private_key_env_ref",
        )?))
    } else { non_empty_str(
        after
            .get("private_pem_key")
            .or_else(|| after.get("private_key")),
    ).map(|pk| SecureString::from(pk.to_string())) };

    let password = if let Some(env_ref) = non_empty_str(after.get("password_env_ref")) {
        Some(SecureString::from(resolve_env_ref_value(
            env_ref,
            "password_env_ref",
        )?))
    } else if let Some(pw) = non_empty_str(after.get("password")) {
        Some(SecureString::from(pw.to_string()))
    } else if allow_generate && after.get("generate") == Some(&Value::Bool(true)) {
        Some(SecureString::from(generate_secure_url_safe_password()))
    } else {
        None
    };

    let otp = if let Some(env_ref) = non_empty_str(after.get("otp_env_ref")) {
        Some(SecureString::from(resolve_env_ref_value(
            env_ref,
            "otp_env_ref",
        )?))
    } else { non_empty_str(after.get("otp")).map(|o| SecureString::from(o.to_string())) };

    Ok(ResolvedUserSecrets {
        password,
        private_key,
        otp,
    })
}

/// Async secret resolver honoring schema precedence:
/// Tier-2 `*_ksm_ref` > `*_env_ref` > plaintext > `generate: true` (only when `allow_generate`).
async fn resolve_user_secrets_async(
    keeper: &Keeper,
    after: &Map<String, Value>,
    allow_generate: bool,
    ksm_config_path: Option<&Path>,
    ksm_cache: &mut HashMap<String, Value>,
    vault_records_by_uid: &HashMap<String, &Record>,
) -> Result<ResolvedUserSecrets, KmError> {
    let mut resolved = ResolvedUserSecrets::default();

    if let Some(ksm_ref) = non_empty_str(
        after
            .get("private_key_ksm_ref")
            .or_else(|| after.get("private_pem_key_ksm_ref")),
    ) {
        let val = resolve_ksm_or_vault_ref(
            keeper,
            ksm_ref,
            "private_key_ksm_ref",
            "privatePEMKey",
            ksm_config_path,
            ksm_cache,
            vault_records_by_uid,
        )
        .await?;
        resolved.private_key = Some(SecureString::from(val));
    }

    if let Some(ksm_ref) = non_empty_str(after.get("password_ksm_ref")) {
        let val = resolve_ksm_or_vault_ref(
            keeper,
            ksm_ref,
            "password_ksm_ref",
            "password",
            ksm_config_path,
            ksm_cache,
            vault_records_by_uid,
        )
        .await?;
        resolved.password = Some(SecureString::from(val));
    }

    if let Some(ksm_ref) = non_empty_str(after.get("otp_ksm_ref")) {
        let val = resolve_ksm_or_vault_ref(
            keeper,
            ksm_ref,
            "otp_ksm_ref",
            "oneTimeCode",
            ksm_config_path,
            ksm_cache,
            vault_records_by_uid,
        )
        .await?;
        resolved.otp = Some(SecureString::from(val));
    }

    let local = resolve_user_secrets_local_with_opts(
        after,
        allow_generate && resolved.password.is_none(),
    )?;
    if resolved.private_key.is_none() {
        resolved.private_key = local.private_key;
    }
    if resolved.password.is_none() {
        resolved.password = local.password;
    }
    if resolved.otp.is_none() {
        resolved.otp = local.otp;
    }
    Ok(resolved)
}

/// Resolve the base target Shared Folder UID for a PAM entity (R1):
/// 1. Explicit `folder_uid_ref` (propagated by planner or user-declared)
/// 2. `shared_folder` (`"users"` / `"resources"` / explicit UID)
/// 3. Role default (`pamUser`/`login` -> `shared_folders.users`, resources -> `shared_folders.resources`)
/// 4. CLI `--folder-uid` fallback
pub(crate) fn resolve_pam_base_folder_uid(
    rt: &str,
    after: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
    sf_users_uid: Option<&str>,
    sf_resources_uid: Option<&str>,
    fallback_folder_uid: Option<&str>,
) -> Option<String> {
    let lookup = |raw: &str| -> String {
        let leaf = strip_ref_prefix(raw);
        uid_map
            .get(leaf)
            .or_else(|| uid_map.get(raw.trim()))
            .cloned()
            .unwrap_or_else(|| leaf.to_string())
    };
    if let Some(fref) = non_empty_str(after.get("folder_uid_ref")) {
        return Some(lookup(fref));
    }
    if let Some(sf_name) = non_empty_str(after.get("shared_folder")) {
        match sf_name {
            "users" => {
                if let Some(u) = sf_users_uid.filter(|s| !s.is_empty()) {
                    return Some(u.to_string());
                }
            }
            "resources" => {
                if let Some(r) = sf_resources_uid.filter(|s| !s.is_empty()) {
                    return Some(r.to_string());
                }
            }
            other => return Some(lookup(other)),
        }
    }
    if matches!(rt, "pamUser" | "login") {
        if let Some(u) = sf_users_uid.filter(|s| !s.is_empty()) {
            return Some(u.to_string());
        }
    } else if let Some(r) = sf_resources_uid.filter(|s| !s.is_empty()) {
        return Some(r.to_string());
    }
    fallback_folder_uid
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

fn resolve_unique_child_folder_uid(
    existing_folders: &[Folder],
    current_parent: &str,
    segment: &str,
) -> Result<Option<String>, KmError> {
    let parent_subfolders: Option<&[String]> = existing_folders
        .iter()
        .find(|p| p.uid == current_parent)
        .map(|p| p.subfolders.as_slice());
    let child_entries = existing_folders
        .iter()
        .filter(|f| {
            f.parent_uid.as_deref() == Some(current_parent)
                || parent_subfolders.is_some_and(|subs| subs.iter().any(|s| s == &f.uid))
        })
        .map(|f| (f.uid.as_str(), f.name.as_str()));
    resolve_unique_name_uid(
        child_entries,
        segment,
        &format!("subfolder under parent '{current_parent}'"),
        None,
        "rename or remove the duplicate subfolder before applying",
    )
}

async fn ensure_subfolder_path(
    keeper: &Keeper,
    base_folder_uid: &str,
    subfolder_path: &str,
    existing_folders: &[Folder],
    cache: &mut HashMap<(String, String), String>,
) -> Result<String, KmError> {
    let mut current_parent = base_folder_uid.to_string();
    for segment in subfolder_path
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let cache_key = (current_parent.clone(), segment.to_ascii_lowercase());
        if let Some(cached) = cache.get(&cache_key) {
            current_parent = cached.clone();
            continue;
        }
        if let Some(found_uid) =
            resolve_unique_child_folder_uid(existing_folders, &current_parent, segment)?
        {
            cache.insert(cache_key, found_uid.clone());
            current_parent = found_uid;
            continue;
        }
        let created = retry_on_rate_limit(|| async {
            keeper
                .vault()
                .folders()
                .create()
                .name(segment)
                .parent(&current_parent)
                .save()
                .await
                .map_err(sdk_err)
        })
        .await?;
        cache.insert(cache_key, created.uid.clone());
        current_parent = created.uid;
    }
    Ok(current_parent)
}

fn pam_ref_type_i32(rt: &str) -> Option<i32> {
    match rt {
        "pamMachine" => Some(RefType::RftPamMachine as i32),
        "pamDatabase" => Some(RefType::RftPamDatabase as i32),
        "pamDirectory" => Some(RefType::RftPamDirectory as i32),
        "pamRemoteBrowser" => Some(RefType::RftPamBrowser as i32),
        "pamUser" => Some(RefType::RftPamUser as i32),
        _ => None,
    }
}

fn rbi_allowed_settings_json() -> Value {
    json!({
        "connections": true,
        "portForwards": false,
        "rotation": false,
        "sessionRecording": false,
        "typescriptRecording": false,
        "remoteBrowserIsolation": true,
        "aiEnabled": false,
        "aiSessionTerminate": false
    })
}

fn decode_keeper_uid_bytes(uid: &str) -> Result<Vec<u8>, KmError> {
    URL_SAFE_NO_PAD.decode(uid.trim()).map_err(|e| {
        KmError::capability(
            format!("invalid Keeper UID '{uid}' for PAM graph edge: {e}"),
            None,
        )
    })
}

/// Build all PAM GraphSync DAG edges for a batch of newly created entities so they can be
/// written in bulk `add_data` calls instead of N*3 serial RPCs (R2 + throughput optimization).
pub(crate) fn build_pam_graph_edges_for_creates(
    created_items: &[(String, String, &Map<String, Value>)], // (keeper_uid, resource_type, after)
    uid_map: &HashMap<String, String>,
) -> Result<Vec<GraphSyncData>, KmError> {
    let mut edges: Vec<GraphSyncData> = Vec::new();
    let mut user_config_linked: HashSet<(String, String)> = HashSet::new();

    for (uid, rt, after) in created_items {
        let Some(cfg_uid) = resolve_uid_from_map(after, "pam_configuration_uid_ref", uid_map)
            .or_else(|| resolve_uid_from_map(after, "configuration_uid_ref", uid_map))
        else {
            continue;
        };
        let Some(ref_type) = pam_ref_type_i32(rt) else {
            continue;
        };
        let entity_bytes = decode_keeper_uid_bytes(uid)?;
        let cfg_bytes = decode_keeper_uid_bytes(&cfg_uid)?;

        if rt == "pamUser" {
            if user_config_linked.insert((uid.clone(), cfg_uid.clone())) {
                edges.push(build_link_edge(
                    &entity_bytes,
                    RefType::RftPamUser as i32,
                    &cfg_bytes,
                ));
            }
            if let Some(res_uid) = resolve_uid_from_map(after, "resource_uid_ref", uid_map)
                .or_else(|| resolve_uid_from_map(after, "parent_resource_uid_ref", uid_map))
            {
                let parent_rt = after
                    .get("parent_resource_type")
                    .and_then(Value::as_str)
                    .and_then(pam_ref_type_i32)
                    .unwrap_or(RefType::RftPamMachine as i32);
                let is_admin = after.get("is_admin").and_then(Value::as_bool).unwrap_or(false);
                let is_launch = after
                    .get("is_launch_credential")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let res_bytes = decode_keeper_uid_bytes(&res_uid)?;
                edges.push(build_acl_edge_with(
                    &entity_bytes,
                    RefType::RftPamUser as i32,
                    &res_bytes,
                    parent_rt,
                    AclFlags {
                        is_admin,
                        is_launch_credential: is_launch,
                        belongs_to: true,
                    },
                ));
            }
        } else {
            edges.push(build_link_edge(&entity_bytes, ref_type, &cfg_bytes));
            let allowed = if rt == "pamRemoteBrowser" {
                rbi_allowed_settings_json()
            } else {
                default_allowed_settings()
            };
            edges.push(build_resource_meta_edge(
                &entity_bytes,
                ref_type,
                &resource_meta(allowed),
            ));

            if let Some(dir_uid) =
                resolve_uid_from_map(after, "domain_directory_uid_ref", uid_map)
                    .or_else(|| resolve_uid_from_map(after, "pam_directory_uid_ref", uid_map))
            {
                let dir_bytes = decode_keeper_uid_bytes(&dir_uid)?;
                edges.push(build_link_edge_with(
                    &entity_bytes,
                    ref_type,
                    &dir_bytes,
                    RefType::RftPamDirectory as i32,
                    "domain",
                    b"{}",
                ));
            }

            let admin_uid = resolve_admin_credential_uid(after, uid_map);
            let launch_uid = resolve_launch_credential_uid(after, uid_map);
            if let (Some(a_uid), Some(l_uid)) = (admin_uid.as_deref(), launch_uid.as_deref()) {
                if a_uid == l_uid {
                    let u_bytes = decode_keeper_uid_bytes(a_uid)?;
                    if user_config_linked.insert((a_uid.to_string(), cfg_uid.clone())) {
                        edges.push(build_link_edge(
                            &u_bytes,
                            RefType::RftPamUser as i32,
                            &cfg_bytes,
                        ));
                    }
                    edges.push(build_acl_edge_with(
                        &u_bytes,
                        RefType::RftPamUser as i32,
                        &entity_bytes,
                        ref_type,
                        AclFlags {
                            is_admin: true,
                            is_launch_credential: true,
                            belongs_to: true,
                        },
                    ));
                } else {
                    let a_bytes = decode_keeper_uid_bytes(a_uid)?;
                    if user_config_linked.insert((a_uid.to_string(), cfg_uid.clone())) {
                        edges.push(build_link_edge(
                            &a_bytes,
                            RefType::RftPamUser as i32,
                            &cfg_bytes,
                        ));
                    }
                    edges.push(build_acl_edge_with(
                        &a_bytes,
                        RefType::RftPamUser as i32,
                        &entity_bytes,
                        ref_type,
                        AclFlags {
                            is_admin: true,
                            is_launch_credential: false,
                            belongs_to: false,
                        },
                    ));
                    let l_bytes = decode_keeper_uid_bytes(l_uid)?;
                    if user_config_linked.insert((l_uid.to_string(), cfg_uid.clone())) {
                        edges.push(build_link_edge(
                            &l_bytes,
                            RefType::RftPamUser as i32,
                            &cfg_bytes,
                        ));
                    }
                    edges.push(build_acl_edge_with(
                        &l_bytes,
                        RefType::RftPamUser as i32,
                        &entity_bytes,
                        ref_type,
                        AclFlags {
                            is_admin: false,
                            is_launch_credential: true,
                            belongs_to: true,
                        },
                    ));
                }
            } else if let Some(a_uid) = admin_uid.as_deref() {
                let a_bytes = decode_keeper_uid_bytes(a_uid)?;
                if user_config_linked.insert((a_uid.to_string(), cfg_uid.clone())) {
                    edges.push(build_link_edge(
                        &a_bytes,
                        RefType::RftPamUser as i32,
                        &cfg_bytes,
                    ));
                }
                edges.push(build_acl_edge_with(
                    &a_bytes,
                    RefType::RftPamUser as i32,
                    &entity_bytes,
                    ref_type,
                    AclFlags {
                        is_admin: true,
                        is_launch_credential: false,
                        belongs_to: false,
                    },
                ));
            } else if let Some(l_uid) = launch_uid.as_deref() {
                let l_bytes = decode_keeper_uid_bytes(l_uid)?;
                if user_config_linked.insert((l_uid.to_string(), cfg_uid.clone())) {
                    edges.push(build_link_edge(
                        &l_bytes,
                        RefType::RftPamUser as i32,
                        &cfg_bytes,
                    ));
                }
                edges.push(build_acl_edge_with(
                    &l_bytes,
                    RefType::RftPamUser as i32,
                    &entity_bytes,
                    ref_type,
                    AclFlags {
                        is_admin: false,
                        is_launch_credential: true,
                        belongs_to: true,
                    },
                ));
            }
        }
    }

    Ok(edges)
}

async fn write_graph_edges_batched(
    keeper: &Keeper,
    edges: Vec<GraphSyncData>,
) -> Result<bool, KmError> {
    if edges.is_empty() {
        return Ok(true);
    }
    let session = keeper.session_data().map_err(sdk_err)?;
    let session_token = zeroize::Zeroizing::new(session.session_token_bytes().map_err(sdk_err)?);
    let tls = if session.tls.insecure_skip_tls_verify {
        TlsConfig::insecure_skip_verify()
    } else if let Some(ref pem) = session.tls.ca_cert {
        TlsConfig::with_ca_pem(pem).map_err(|e| {
            KmError::capability(format!("invalid TLS CA PEM for GraphSync: {e}"), None)
        })?
    } else {
        TlsConfig::default()
    };
    let server_public_key = session
        .server_public_key
        .as_deref()
        .map(|b64| {
            BASE64_STD.decode(b64).map_err(|e| {
                KmError::capability(
                    format!("invalid server_public_key base64 for GraphSync: {e}"),
                    None,
                )
            })
        })
        .transpose()?;
    let deployment = RouterDeployment {
        base_url: session.router_url.clone(),
        server_public_key,
        tls,
        request_timeout: None,
    };
    let graph_client = GraphSyncClient::with_deployment(deployment);
    let server = session.server.clone();
    let server_key_id = session.server_key_id;

    for chunk in edges.chunks(GRAPH_SYNC_EDGE_CHUNK_SIZE) {
        let chunk_vec = chunk.to_vec();
        retry_on_rate_limit(|| {
            let gc = &graph_client;
            let srv = &server;
            let tok = &session_token;
            let batch = chunk_vec.clone();
            async move {
                gc.write_edges(srv, tok, server_key_id, batch)
                    .await
                    .map_err(|e| {
                        KmError::capability(
                            format!("GraphSync batch write failed: {}", redact_str(&e.to_string())),
                            None,
                        )
                    })
            }
        })
        .await?;
    }
    Ok(true)
}

fn build_pam_settings_json_for_create(
    rt: &str,
    after: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
) -> Result<Option<Value>, KmError> {
    if rt == "pamDirectory" || rt == "pamRemoteBrowser" || rt == "pamUser" {
        return Ok(None);
    }
    let ps_obj = after.get("pam_settings").and_then(Value::as_object);
    let mut out = Map::new();

    if let Some(conn) = ps_obj.and_then(|ps| ps.get("connection")).and_then(Value::as_object) {
        if let Some(proto_settings) = build_protocol_settings_from_map_with_uids(conn, uid_map)? {
            let mut conn_json = proto_settings.to_json();
            // Workaround for upstream kpr `keeper-core` pam_protocol.rs omitting `sftpRootDirectory`
            // from the SSH `sftp` group schema: preserve `sftp.sftp_root_directory` on the wire JSON.
            if let Some(sftp_root) = conn
                .get("sftp")
                .and_then(Value::as_object)
                .and_then(|s| {
                    non_empty_str(s.get("sftp_root_directory").or_else(|| s.get("sftpRootDirectory")))
                })
                .or_else(|| {
                    non_empty_str(
                        conn.get("sftp_root_directory")
                            .or_else(|| conn.get("sftpRootDirectory")),
                    )
                })
            {
                if let Some(cobj) = conn_json.as_object_mut() {
                    let sftp_entry = cobj
                        .entry("sftp".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(sobj) = sftp_entry.as_object_mut() {
                        sobj.insert(
                            "sftpRootDirectory".to_string(),
                            Value::String(sftp_root.to_string()),
                        );
                    }
                }
            }
            // If `pamDatabase` declares top-level `default_database` or `database_name` without
            // repeating it under `pam_settings.connection`, ensure `connection.database` is populated.
            if rt == "pamDatabase" {
                if let Some(db) = non_empty_str(
                    after
                        .get("default_database")
                        .or_else(|| after.get("database_name")),
                ) {
                    if let Some(cobj) = conn_json.as_object_mut() {
                        cobj.entry("database".to_string())
                            .or_insert_with(|| Value::String(db.to_string()));
                    }
                }
            }
            out.insert("connection".to_string(), conn_json);
        }
    }
    if !out.contains_key("connection") {
        let fallback_proto = match rt {
            "pamDatabase" => non_empty_str(after.get("database_type"))
                .map(normalize_protocol_wire_name)
                .unwrap_or_else(|| "mysql".to_string()),
            _ => non_empty_str(after.get("protocol"))
                .map(normalize_protocol_wire_name)
                .unwrap_or_else(|| "ssh".to_string()),
        };
        let fallback_port = after
            .get("port")
            .and_then(Value::as_u64)
            .map(|n| n.to_string())
            .or_else(|| non_empty_str(after.get("port")).map(str::to_string))
            .unwrap_or_else(|| match fallback_proto.as_str() {
                "rdp" => "3389".to_string(),
                "vnc" => "5901".to_string(),
                "postgresql" => "5432".to_string(),
                "sql-server" => "1433".to_string(),
                "oracle" => "1521".to_string(),
                "mysql" | "mariadb" => "3306".to_string(),
                _ => "22".to_string(),
            });
        out.insert(
            "connection".to_string(),
            json!({ "protocol": fallback_proto, "port": fallback_port }),
        );
    }

    // Ensure `pamDatabase` top-level `default_database` / `database_name` is always propagated into `connection.database`,
    // even when `pam_settings.connection` was omitted and fell back to defaults above.
    if rt == "pamDatabase" {
        if let Some(db) = non_empty_str(
            after
                .get("default_database")
                .or_else(|| after.get("database_name")),
        ) {
            if let Some(cobj) = out.get_mut("connection").and_then(Value::as_object_mut) {
                cobj.entry("database".to_string())
                    .or_insert_with(|| Value::String(db.to_string()));
            }
        }
    }

    if let Some(pf) = ps_obj
        .and_then(|ps| ps.get("port_forward").or_else(|| ps.get("tunnel")))
        .and_then(Value::as_object)
    {
        if let Some(pf_json) = build_port_forward_json(pf) {
            out.insert("portForward".to_string(), pf_json);
        }
    }
    if let Some(allow_host) = ps_obj
        .and_then(|ps| ps.get("allow_supply_host"))
        .and_then(Value::as_bool)
    {
        out.insert("allowSupplyHost".to_string(), Value::Bool(allow_host));
    }

    Ok(Some(Value::Object(out)))
}

fn has_post_create_extras(rt: &str, after: &Map<String, Value>) -> bool {
    let ps_obj = after.get("pam_settings").and_then(Value::as_object);
    let has_jit = ps_obj
        .and_then(|ps| ps.get("jit").or_else(|| ps.get("jit_settings")))
        .or_else(|| after.get("jit"))
        .or_else(|| after.get("jit_settings"))
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());
    let has_ai = ps_obj
        .and_then(|ps| ps.get("keeper_ai").or_else(|| ps.get("ai_settings")))
        .or_else(|| after.get("keeper_ai"))
        .or_else(|| after.get("ai_settings"))
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());
    let has_scripts = rt == "pamUser"
        && after
            .get("rotation_scripts")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
    has_jit || has_ai || has_scripts
}

async fn apply_post_create_extras(
    keeper: &Keeper,
    uid: &str,
    rt: &str,
    after: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
) -> Result<(), KmError> {
    let cfg_uid = resolve_uid_from_map(after, "pam_configuration_uid_ref", uid_map)
        .or_else(|| resolve_uid_from_map(after, "configuration_uid_ref", uid_map));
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

    if jit_src.is_some() || ai_src.is_some() {
        let mut sb = keeper.pam().settings(uid);
        let mut staged = false;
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
                        keeper
                            .pam()
                            .graph()
                            .set_config_allowed_settings_value(
                                c_uid,
                                &PamAllowedSettings {
                                    ai_enabled: Some(true),
                                    ..Default::default()
                                },
                            )
                            .await
                            .map_err(sdk_err)?;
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

async fn apply_pam_environment(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    ksm_config_path: Option<&Path>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let ordered = ordered_plan_changes(plan);
    if dry_run {
        let mut outcomes = Vec::new();
        for ch in ordered {
            if let Some(out) = non_mutating_outcome(&ch, true) {
                outcomes.push(out);
            }
        }
        return Ok(outcomes);
    }

    // Single vault sync cached for the entire apply run.
    let snap = sync_vault_snapshot(keeper, folder_uid).await?;
    let vault_records_by_uid: HashMap<String, &Record> = snap
        .records
        .iter()
        .map(|r| (r.uid.clone(), r))
        .collect();
    let mut uid_map = snap.uid_by_ref.clone();
    for ch in &plan.changes {
        if let (Some(uref), Some(kuid)) = (ch.uid_ref.as_deref(), ch.keeper_uid.as_deref()) {
            if !uref.is_empty() && !kuid.is_empty() {
                uid_map.insert(uref.to_string(), kuid.to_string());
            }
        }
    }

    // Resolve `shared_folders.{users,resources}` once and register into `uid_map` (R1).
    let mut sf_users_uid: Option<String> = None;
    let mut sf_resources_uid: Option<String> = None;
    if let Some(sf_obj) = doc.get("shared_folders").and_then(Value::as_object) {
        for (section, slot) in [
            ("users", &mut sf_users_uid),
            ("resources", &mut sf_resources_uid),
        ] {
            if let Some(block) = sf_obj.get(section).and_then(Value::as_object) {
                if let Some(resolved) = resolve_shared_folder_block_uid_strict(
                    block,
                    &snap.folders,
                    &snap.shared_folders,
                    section,
                )? {
                    if let Some(uref) = non_empty_str(block.get("uid_ref")) {
                        uid_map.insert(strip_ref_prefix(uref).to_string(), resolved.clone());
                        uid_map.insert(uref.to_string(), resolved.clone());
                    }
                    *slot = Some(resolved);
                }
            }
        }
    }

    // Lazily fetch gateways / PAM configs only when referenced or mutated.
    let has_gw_work = doc
        .get("gateways")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
        || ordered.iter().any(|c| c.resource_type == "gateway");
    let gateways = if has_gw_work {
        keeper.pam().gateways().list().await.unwrap_or_default()
    } else {
        Vec::new()
    };
    for gw_decl in doc
        .get("gateways")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if gw_decl.get("mode").and_then(Value::as_str) == Some("reference_existing") {
            if let Some(uref) = non_empty_str(gw_decl.get("uid_ref")) {
                if let Some(explicit) =
                    resolve_reference_existing_uid(gw_decl, "existing_gateway_uid")
                {
                    uid_map.insert(uref.to_string(), explicit.to_string());
                } else if let Some(gname) = non_empty_str(gw_decl.get("name")) {
                    if let Some(uid) = resolve_unique_name_uid(
                        gateways.iter().map(|g| (g.uid.as_str(), g.name.as_str())),
                        gname,
                        "gateway",
                        Some(uref),
                        "specify an explicit keeper_uid or existing_gateway_uid",
                    )? {
                        uid_map.insert(uref.to_string(), uid);
                    }
                }
            }
        }
    }

    let needs_config_list = doc
        .get("pam_configurations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|c| {
            c.get("mode").and_then(Value::as_str) == Some("reference_existing")
                && resolve_reference_existing_uid(c, "existing_configuration_uid").is_none()
        });
    let configs = if needs_config_list {
        keeper
            .pam()
            .resources()
            .configs()
            .list()
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    for cfg_decl in doc
        .get("pam_configurations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if cfg_decl.get("mode").and_then(Value::as_str) == Some("reference_existing") {
            if let Some(uref) = non_empty_str(cfg_decl.get("uid_ref")) {
                if let Some(explicit) =
                    resolve_reference_existing_uid(cfg_decl, "existing_configuration_uid")
                {
                    uid_map.insert(uref.to_string(), explicit.to_string());
                } else if let Some(ctitle) = non_empty_str(cfg_decl.get("title")) {
                    if let Some(uid) = resolve_unique_name_uid(
                        configs.iter().map(|c| (c.uid.as_str(), c.title.as_str())),
                        ctitle,
                        "PAM configuration",
                        Some(uref),
                        "specify an explicit keeper_uid or existing_configuration_uid",
                    )? {
                        uid_map.insert(uref.to_string(), uid);
                    }
                }
            }
        }
    }

    let mut outcome_slots: Vec<Option<ApplyOutcome>> = vec![None; ordered.len()];
    let mut subfolder_cache: HashMap<(String, String), String> = HashMap::new();
    let mut ksm_cache: HashMap<String, Value> = HashMap::new();

    // Partition changes by stage while preserving original indices for deterministic outcome order.
    let mut user_creates: Vec<usize> = Vec::new();
    let mut resource_creates: Vec<usize> = Vec::new();
    let mut entity_updates: Vec<usize> = Vec::new();
    let mut entity_deletes: Vec<usize> = Vec::new();
    let mut serial_indices: Vec<usize> = Vec::new();

    for (idx, ch) in ordered.iter().enumerate() {
        if let Some(out) = non_mutating_outcome(ch, false) {
            outcome_slots[idx] = Some(out);
            continue;
        }
        match (ch.resource_type.as_str(), ch.kind) {
            ("pamUser" | "login", ChangeKind::Create) => user_creates.push(idx),
            (
                "pamMachine" | "pamDatabase" | "pamDirectory" | "pamRemoteBrowser",
                ChangeKind::Create,
            ) => resource_creates.push(idx),
            (
                "pamMachine" | "pamDatabase" | "pamDirectory" | "pamRemoteBrowser" | "pamUser"
                | "login",
                ChangeKind::Update,
            ) => entity_updates.push(idx),
            (
                "pamMachine" | "pamDatabase" | "pamDirectory" | "pamRemoteBrowser" | "pamUser"
                | "login",
                ChangeKind::Delete,
            ) => entity_deletes.push(idx),
            _ => serial_indices.push(idx),
        }
    }

    let desired_by_ref = collect_desired_pam_entities_by_ref(doc);

    // ------------------------------------------------------------------------
    // Stage 0a: Batched pre-delete GraphSync unlink + single `delete_batch`
    //           for all deleted PAM entities (avoids O(N) full-vault syncs and
    //           removes all active DAG edges including self-loop DATA edges).
    // ------------------------------------------------------------------------
    if !entity_deletes.is_empty() {
        let mut del_uids: Vec<(usize, String)> = Vec::with_capacity(entity_deletes.len());
        let mut del_uid_set: HashSet<String> = HashSet::with_capacity(entity_deletes.len());
        for &idx in &entity_deletes {
            let ch = &ordered[idx];
            let uref = ch.uid_ref.as_deref().unwrap_or(&ch.title);
            let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                KmError::capability(format!("PAM delete '{uref}' missing keeper_uid"), None)
            })?;
            del_uid_set.insert(kuid.to_string());
            del_uids.push((idx, kuid.to_string()));
        }

        // Collect all known PAM config UIDs from manifest `pam_configurations`,
        // plan changes (including configs being deleted), and `before` payloads.
        let mut cfg_uids: Vec<String> = Vec::new();
        let mut push_cfg_uid = |uid: &str| {
            if !uid.is_empty() && !cfg_uids.iter().any(|c| c == uid) {
                cfg_uids.push(uid.to_string());
            }
        };
        for cfg_decl in doc
            .get("pam_configurations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(explicit) =
                resolve_reference_existing_uid(cfg_decl, "existing_configuration_uid")
            {
                push_cfg_uid(explicit);
            }
            if let Some(uref) = non_empty_str(cfg_decl.get("uid_ref")) {
                if let Some(mapped) = uid_map.get(uref) {
                    push_cfg_uid(mapped);
                }
            }
        }
        for ch in &ordered {
            if ch.resource_type == "pam_configuration" {
                if let Some(kuid) = ch.keeper_uid.as_deref() {
                    push_cfg_uid(kuid);
                }
            }
        }
        for &idx in &entity_deletes {
            let ch = &ordered[idx];
            if let Some(c_uid) =
                resolve_uid_from_map(&ch.before, "pam_configuration_uid_ref", &uid_map)
                    .or_else(|| resolve_uid_from_map(&ch.before, "configuration_uid_ref", &uid_map))
            {
                push_cfg_uid(&c_uid);
            }
        }
        unlink_pam_uids_batched(keeper, &cfg_uids, &del_uid_set).await;

        let del_scope = crate::write_gate::derive_provider_scope(keeper, folder_uid, None, false);
        crate::write_gate::verify_active_session_scope(
            &del_scope,
            keeper,
            None,
            folder_uid,
            doc.get("target_mc"),
        )?;

        let kuid_refs: Vec<&str> = del_uids.iter().map(|(_, u)| u.as_str()).collect();
        let expected_del_uids: std::collections::BTreeSet<String> =
            del_uids.iter().map(|(_, u)| u.clone()).collect();
        let batch_del = keeper
            .vault()
            .records()
            .delete_batch(&kuid_refs)
            .await
            .map_err(sdk_err)?;
        if let Some(first_fail) = batch_del.failed.first() {
            return Err(KmError::capability(
                format!(
                    "batch PAM delete failed ({} failed of {}): {} — {}",
                    batch_del.failed.len(),
                    batch_del.total,
                    first_fail.uid,
                    redact_str(&first_fail.message)
                ),
                None,
            ));
        }
        crate::write_gate::verify_batch_uids_1to1(
            "pam delete_batch",
            &expected_del_uids,
            &batch_del.deleted,
            Some(batch_del.total),
            batch_del.failed.len(),
        )?;
        for (idx, kuid) in del_uids {
            outcome_slots[idx] = Some(make_outcome(&ordered[idx], kuid, "delete", false));
        }
    }

    // ------------------------------------------------------------------------
    // Stage 0: Gateways, PAM Configurations, and Deletes (small count, ordered)
    // ------------------------------------------------------------------------
    for idx in serial_indices {
        let ch = &ordered[idx];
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
                    apply_policy_artifact_change(keeper, fuid, &plan.manifest_name, &m_ch, false)
                        .await?;
                }
                uid_map.insert(uref.to_string(), res.gateway_uid.clone());
                outcome_slots[idx] = Some(make_outcome(ch, res.gateway_uid, "create", false));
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
                    apply_policy_artifact_change(keeper, fuid, &plan.manifest_name, &m_ch, false)
                        .await?;
                }
                outcome_slots[idx] = Some(make_outcome(ch, kuid, "update", false));
            }
            ("gateway", ChangeKind::Delete) => {
                let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(format!("gateway '{uref}' delete missing keeper_uid"), None)
                })?;
                let gw_scope = crate::write_gate::derive_provider_scope(keeper, folder_uid, None, false);
                let gw_ev = crate::write_gate::ProviderWriteEvidence::mint(
                    gw_scope.tenant_id.clone(),
                    gw_scope.mc_context_id.clone(),
                    "gateway",
                    kuid,
                    0,
                    true,
                    crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                );
                let gw_intent = serde_json::json!({ "uid_ref": uref });
                crate::write_gate::execute_record_delete(
                    &gw_scope,
                    &gw_ev,
                    kuid,
                    Some(0),
                    &gw_intent,
                    || async { keeper.pam().gateways().remove(kuid).await.map_err(sdk_err) },
                )
                .await?;
                outcome_slots[idx] = Some(make_outcome(ch, kuid, "delete", false));
            }
            ("pam_configuration", ChangeKind::Create) => {
                let sf_raw = non_empty_str(ch.after.get("shared_folder_uid_ref"))
                    .or(sf_resources_uid.as_deref())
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
                        format!(
                            "PAM configuration '{uref}' requires a shared folder ('{sf_uid}' is not a shared folder)"
                        ),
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
                outcome_slots[idx] = Some(make_outcome(ch, created.uid, "create", false));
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
                outcome_slots[idx] = Some(make_outcome(ch, kuid, "update", false));
            }
            ("pam_configuration", ChangeKind::Delete) => {
                let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(
                        format!("pam_configuration '{uref}' delete missing keeper_uid"),
                        None,
                    )
                })?;
                verify_record_owner_for_delete(keeper, kuid, "pam_configuration").await?;
                keeper
                    .pam()
                    .resources()
                    .configs()
                    .delete(kuid)
                    .await
                    .map_err(sdk_err)?;
                outcome_slots[idx] = Some(make_outcome(ch, kuid, "delete", false));
            }
            (rt, ChangeKind::Delete) => {
                let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(format!("PAM delete '{uref}' missing keeper_uid"), None)
                })?;
                verify_record_owner_for_delete(keeper, kuid, rt).await?;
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
                outcome_slots[idx] = Some(make_outcome(ch, kuid, "delete", false));
            }
            _ => outcome_slots[idx] = Some(make_outcome(ch, "", "noop", false)),
        }
    }

    // Track all newly created entities for Stage 3 bulk GraphSync + optional extras.
    let mut created_for_graph: Vec<(String, String, usize)> = Vec::new();
    let applied_ts = utc_timestamp();

    // ------------------------------------------------------------------------
    // Stage 1: Batch-create all `pamUser` / `login` records (embedding marker +
    //          secrets + distinguishedName + OTP in ONE batch RPC!)
    // ------------------------------------------------------------------------
    if !user_creates.is_empty() {
        let mut builders = Vec::with_capacity(user_creates.len());
        let mut metas: Vec<(usize, String, String, String)> = Vec::with_capacity(user_creates.len());

        for &idx in &user_creates {
            let ch = &ordered[idx];
            let rt = ch.resource_type.as_str();
            let uref = ch.uid_ref.as_deref().unwrap_or(&ch.title);
            let base_f = resolve_pam_base_folder_uid(
                rt,
                &ch.after,
                &uid_map,
                sf_users_uid.as_deref(),
                sf_resources_uid.as_deref(),
                folder_uid,
            )
            .ok_or_else(|| {
                KmError::capability(
                    format!("{rt} '{uref}' create requires --folder-uid or shared_folders.users"),
                    None,
                )
            })?;
            let target_f = if let Some(sp) = non_empty_str(ch.after.get("subfolder_path")) {
                ensure_subfolder_path(keeper, &base_f, sp, &snap.folders, &mut subfolder_cache)
                    .await?
            } else {
                base_f
            };

            let secrets = resolve_user_secrets_async(
                keeper,
                &ch.after,
                true,
                ksm_config_path,
                &mut ksm_cache,
                &vault_records_by_uid,
            )
            .await?;
            let login = non_empty_str(ch.after.get("login"))
                .unwrap_or(&ch.title)
                .to_string();
            let password_str = match &secrets.password {
                Some(p) => p.expose_secret().to_string(),
                None if secrets.private_key.is_some() => String::new(),
                None => generate_secure_url_safe_password(),
            };

            let mut marker = encode_marker(uref, &plan.manifest_name, rt, None);
            marker.insert("last_applied_at".to_string(), Value::String(applied_ts.clone()));

            let mut rb = keeper
                .vault()
                .records()
                .create()
                .title(&ch.title)
                .record_type(rt)
                .folder(&target_f)
                .login(&login, &password_str)
                .set_custom_field_value(
                    "text",
                    MARKER_FIELD_LABEL,
                    Value::String(serialize_marker(&marker)),
                );
            if let Some(ref pk) = secrets.private_key {
                rb = rb.set_field_labeled(
                    "secret",
                    "privatePEMKey",
                    Value::String(pk.expose_secret().to_string()),
                );
            }
            if let Some(dn) = non_empty_str(ch.after.get("distinguished_name")) {
                rb = rb.set_field_labeled("text", "distinguishedName", Value::String(dn.to_string()));
            }
            if let Some(cdb) = non_empty_str(ch.after.get("connect_database")) {
                rb = rb.set_field_labeled("text", "connectDatabase", Value::String(cdb.to_string()));
            }
            if rt == "pamUser" {
                if let Some(managed) = ch.after.get("managed").and_then(Value::as_bool) {
                    rb = rb.set_field_labeled("checkbox", "managed", Value::Bool(managed));
                }
            }
            if let Some(ref otp) = secrets.otp {
                rb = rb.set_field("oneTimeCode", Value::String(otp.expose_secret().to_string()));
            }
            if let Some(notes) = non_empty_str(ch.after.get("notes")) {
                rb = rb.notes(notes);
            }
            builders.push(rb);
            metas.push((idx, uref.to_string(), target_f, ch.title.clone()));
        }

        let batch = keeper
            .vault()
            .records()
            .create_batch_detailed(builders)
            .await
            .map_err(sdk_err)?;

        if let Some(first_fail) = batch.failed.first() {
            return Err(KmError::capability(
                format!(
                    "batch PAM user create failed ({} failed of {}): {} — {}",
                    batch.failed.len(),
                    batch.total,
                    first_fail.uid,
                    redact_str(&first_fail.message)
                ),
                None,
            ));
        }

        let created_by_idx =
            verify_pam_create_batch_1to1("batch PAM user create", &metas, &batch.created, batch.total)?;

        for (idx, uref, _, _) in metas {
            let ch = &ordered[idx];
            let created_uid = created_by_idx[&idx].clone();
            uid_map.insert(uref, created_uid.clone());
            created_for_graph.push((created_uid.clone(), ch.resource_type.clone(), idx));
            outcome_slots[idx] = Some(make_outcome(ch, created_uid, "create", false));
        }
    }

    // ------------------------------------------------------------------------
    // Stage 2: Batch-create all PAM resource records (`pamMachine`,
    //          `pamDatabase`, `pamDirectory`, `pamRemoteBrowser`), embedding
    //          full `pamSettings` / `pamRemoteBrowserSettings` + marker!
    // ------------------------------------------------------------------------
    if !resource_creates.is_empty() {
        let mut builders = Vec::with_capacity(resource_creates.len());
        let mut metas: Vec<(usize, String, String, String)> =
            Vec::with_capacity(resource_creates.len());

        for &idx in &resource_creates {
            let ch = &ordered[idx];
            let rt = ch.resource_type.as_str();
            let uref = ch.uid_ref.as_deref().unwrap_or(&ch.title);
            let base_f = resolve_pam_base_folder_uid(
                rt,
                &ch.after,
                &uid_map,
                sf_users_uid.as_deref(),
                sf_resources_uid.as_deref(),
                folder_uid,
            )
            .ok_or_else(|| {
                KmError::capability(
                    format!(
                        "{rt} '{uref}' create requires --folder-uid or shared_folders.resources"
                    ),
                    None,
                )
            })?;
            let target_f = if let Some(sp) = non_empty_str(ch.after.get("subfolder_path")) {
                ensure_subfolder_path(keeper, &base_f, sp, &snap.folders, &mut subfolder_cache)
                    .await?
            } else {
                base_f
            };

            let mut marker = encode_marker(uref, &plan.manifest_name, rt, None);
            marker.insert("last_applied_at".to_string(), Value::String(applied_ts.clone()));

            let mut rb = keeper
                .vault()
                .records()
                .create()
                .title(&ch.title)
                .record_type(rt)
                .folder(&target_f)
                .set_field(
                    "trafficEncryptionSeed",
                    Value::String(generate_traffic_seed()),
                )
                .set_custom_field_value(
                    "text",
                    MARKER_FIELD_LABEL,
                    Value::String(serialize_marker(&marker)),
                );

            if rt == "pamRemoteBrowser" {
                let url = non_empty_str(ch.after.get("url"))
                    .unwrap_or("https://localhost")
                    .to_string();
                let rbi_settings = build_rbi_settings_value(&ch.after, &uid_map)?;
                rb = rb
                    .set_field("rbiUrl", Value::String(url))
                    .set_field("pamRemoteBrowserSettings", rbi_settings);
            } else {
                let host = non_empty_str(
                    ch.after
                        .get("host")
                        .or_else(|| ch.after.get("hostname")),
                )
                .unwrap_or("localhost");
                let default_port = match rt {
                    "pamDatabase" => match non_empty_str(ch.after.get("database_type"))
                        .map(canonical_pam_database_type)
                        .as_deref()
                    {
                        Some("postgresql") => "5432",
                        Some("mssql") => "1433",
                        Some("oracle") => "1521",
                        _ => "3306",
                    },
                    "pamDirectory" => {
                        if ch.after.get("use_ssl").and_then(Value::as_bool) == Some(true) {
                            "636"
                        } else {
                            "389"
                        }
                    }
                    _ => match ch
                        .after
                        .get("pam_settings")
                        .and_then(|ps| ps.get("connection"))
                        .and_then(|c| non_empty_str(c.get("protocol")))
                    {
                        Some("rdp") => "3389",
                        Some("vnc") => "5901",
                        _ => "22",
                    },
                };
                let port_str = ch
                    .after
                    .get("port")
                    .and_then(Value::as_u64)
                    .map(|n| n.to_string())
                    .or_else(|| non_empty_str(ch.after.get("port")).map(str::to_string))
                    .unwrap_or_else(|| default_port.to_string());
                rb = rb.set_field(
                    "pamHostname",
                    json!({ "hostName": host, "port": port_str }),
                );
                match rt {
                    "pamMachine" => {
                        if let Some(os) = non_empty_str(
                            ch.after
                                .get("operating_system")
                                .or_else(|| ch.after.get("os")),
                        ) {
                            rb = with_operating_system_str(rb, os);
                        }
                    }
                    "pamDatabase" => {
                        let dt = non_empty_str(ch.after.get("database_type"))
                            .map(canonical_pam_database_type)
                            .unwrap_or_else(|| "mysql".to_string());
                        rb = rb.set_field("databaseType", Value::String(dt));
                        if let Some(ssl) = ch.after.get("use_ssl").and_then(Value::as_bool) {
                            rb = rb.set_field_labeled("checkbox", "useSSL", Value::Bool(ssl));
                        }
                    }
                    "pamDirectory" => {
                        let dt = non_empty_str(ch.after.get("directory_type"))
                            .map(canonical_pam_directory_type)
                            .unwrap_or_else(|| "active_directory".to_string());
                        rb = rb.set_field("directoryType", Value::String(dt));
                        if let Some(dn) = non_empty_str(ch.after.get("domain_name")) {
                            rb = rb.set_field_labeled(
                                "text",
                                "domainName",
                                Value::String(dn.to_string()),
                            );
                        }
                        if let Some(ssl) = ch.after.get("use_ssl").and_then(Value::as_bool) {
                            rb = rb.set_field_labeled("checkbox", "useSSL", Value::Bool(ssl));
                        }
                    }
                    _ => {}
                }
                if let Some(pam_settings_val) =
                    build_pam_settings_json_for_create(rt, &ch.after, &uid_map)?
                {
                    rb = rb.set_field("pamSettings", pam_settings_val);
                }
            }
            if let Some(notes) = non_empty_str(ch.after.get("notes")) {
                rb = rb.notes(notes);
            }

            builders.push(rb);
            metas.push((idx, uref.to_string(), target_f, ch.title.clone()));
        }

        let batch = keeper
            .vault()
            .records()
            .create_batch_detailed(builders)
            .await
            .map_err(sdk_err)?;

        if let Some(first_fail) = batch.failed.first() {
            return Err(KmError::capability(
                format!(
                    "batch PAM resource create failed ({} failed of {}): {} — {}",
                    batch.failed.len(),
                    batch.total,
                    first_fail.uid,
                    redact_str(&first_fail.message)
                ),
                None,
            ));
        }

        let created_by_idx = verify_pam_create_batch_1to1(
            "batch PAM resource create",
            &metas,
            &batch.created,
            batch.total,
        )?;

        for (idx, uref, _, _) in metas {
            let ch = &ordered[idx];
            let created_uid = created_by_idx[&idx].clone();
            uid_map.insert(uref, created_uid.clone());
            created_for_graph.push((created_uid.clone(), ch.resource_type.clone(), idx));
            outcome_slots[idx] = Some(make_outcome(ch, created_uid, "create", false));
        }
    }

    // ------------------------------------------------------------------------
    // Stage 3: Bulk GraphSync DAG edges for all created entities + bounded
    //          parallel extras (JIT / KeeperAI / rotation_scripts)
    // ------------------------------------------------------------------------
    let concurrency = pam_apply_concurrency();
    if !created_for_graph.is_empty() {
        let graph_inputs: Vec<(String, String, &Map<String, Value>)> = created_for_graph
            .iter()
            .map(|(uid, rt, idx)| (uid.clone(), rt.clone(), &ordered[*idx].after))
            .collect();
        let edges = build_pam_graph_edges_for_creates(&graph_inputs, &uid_map)?;
        let bulk_written = write_graph_edges_batched(keeper, edges).await?;

        if !bulk_written {
            // Fallback when session_data() is unavailable: bounded parallel PamGraph calls.
            let sem = Arc::new(Semaphore::new(concurrency));
            let mut futs = Vec::with_capacity(created_for_graph.len());
            for (uid, rt, idx) in &created_for_graph {
                let sem = sem.clone();
                let after = &ordered[*idx].after;
                let uid_map_ref = &uid_map;
                futs.push(async move {
                    let _permit = sem
                        .acquire_owned()
                        .await
                        .map_err(|e| KmError::capability(e.to_string(), None))?;
                    reconcile_pam_links_and_settings(keeper, uid, rt, None, after, uid_map_ref)
                        .await
                });
            }
            for fut in futs {
                fut.await?;
            }
        } else {
            // Apply any post-create extras (JIT / KeeperAI / rotation_scripts) in bounded parallel.
            let extra_items: Vec<(String, String, usize)> = created_for_graph
                .iter()
                .filter(|(_, rt, idx)| has_post_create_extras(rt, &ordered[*idx].after))
                .cloned()
                .collect();
            if !extra_items.is_empty() {
                let sem = Arc::new(Semaphore::new(concurrency));
                let mut set = tokio::task::JoinSet::new();
                for (uid, rt, idx) in extra_items {
                    let sem = sem.clone();
                    let keeper_cl = keeper.clone();
                    let after_cl = ordered[idx].after.clone();
                    let uid_map_cl = uid_map.clone();
                    set.spawn(async move {
                        let _permit = sem
                            .acquire_owned()
                            .await
                            .map_err(|e| KmError::capability(e.to_string(), None))?;
                        retry_on_rate_limit(|| {
                            let k = &keeper_cl;
                            let u = &uid;
                            let r = &rt;
                            let a = &after_cl;
                            let um = &uid_map_cl;
                            async move { apply_post_create_extras(k, u, r, a, um).await }
                        })
                        .await
                    });
                }
                let mut extra_errors: Vec<String> = Vec::new();
                while let Some(res) = set.join_next().await {
                    match res {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => extra_errors.push(redact_str(&err.to_string())),
                        Err(join_err) => {
                            extra_errors.push(format!(
                                "post-create extras task failed: {}",
                                redact_str(&join_err.to_string())
                            ));
                        }
                    }
                }
                if !extra_errors.is_empty() {
                    return Err(KmError::capability(
                        format!(
                            "PAM post-create extras failed ({} error(s)): {}",
                            extra_errors.len(),
                            extra_errors[0]
                        ),
                        None,
                    ));
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Stage 4: Bounded-parallel entity Updates (embedding marker + RBI settings
    //          in the same record update to avoid redundant RPCs)
    // ------------------------------------------------------------------------
    if !entity_updates.is_empty() {
        // Pre-resolve any KSM/env secrets for `pamUser` / `login` updates before fanning out.
        // Never re-run `generate: true` on update so unrelated edits do not clobber existing passwords.
        let mut resolved_user_updates: HashMap<usize, ResolvedUserSecrets> = HashMap::new();
        for &idx in &entity_updates {
            let ch = &ordered[idx];
            if matches!(ch.resource_type.as_str(), "pamUser" | "login") {
                let uref = ch.uid_ref.as_deref().unwrap_or(&ch.title);
                let merged = merge_desired_and_after(desired_by_ref.get(uref), &ch.after);
                let secrets = resolve_user_secrets_async(
                    keeper,
                    &merged,
                    false,
                    ksm_config_path,
                    &mut ksm_cache,
                    &vault_records_by_uid,
                )
                .await?;
                resolved_user_updates.insert(idx, secrets);
            }
        }

        let sem = Arc::new(Semaphore::new(concurrency));
        let mut set = tokio::task::JoinSet::new();
        for idx in entity_updates {
            let sem = sem.clone();
            let keeper_cl = keeper.clone();
            let ch = ordered[idx].clone();
            let uref_key = ch.uid_ref.as_deref().unwrap_or(&ch.title).to_string();
            let merged_after = merge_desired_and_after(desired_by_ref.get(&uref_key), &ch.after);
            let uid_map_cl = uid_map.clone();
            let manifest_name = plan.manifest_name.clone();
            let ts = applied_ts.clone();
            let secrets = resolved_user_updates.remove(&idx);

            set.spawn(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|e| KmError::capability(e.to_string(), None))?;
                let rt = ch.resource_type.as_str();
                let uref = ch.uid_ref.as_deref().unwrap_or(&ch.title);
                let kuid = ch.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(format!("{rt} '{uref}' update missing keeper_uid"), None)
                })?;

                let mut marker = encode_marker(uref, &manifest_name, rt, None);
                marker.insert("last_applied_at".to_string(), Value::String(ts));
                let marker_str = serialize_marker(&marker);

                let rbi_settings_opt = if rt == "pamRemoteBrowser"
                    && merged_after.get("pam_settings").is_some()
                {
                    Some(build_rbi_settings_value(&merged_after, &uid_map_cl)?)
                } else {
                    None
                };
                let pam_settings_opt = if matches!(rt, "pamMachine" | "pamDatabase")
                    && (merged_after.get("pam_settings").is_some()
                        || (rt == "pamDatabase"
                            && non_empty_str(
                                merged_after
                                    .get("default_database")
                                    .or_else(|| merged_after.get("database_name")),
                            )
                            .is_some()))
                {
                    build_pam_settings_json_for_create(rt, &merged_after, &uid_map_cl)?
                } else {
                    None
                };

                retry_on_rate_limit(|| {
                    let k = &keeper_cl;
                    let ch_ref = &ch;
                    let after_ref = &merged_after;
                    let m_str = &marker_str;
                    let sec_ref = secrets.as_ref();
                    let rbi_ref = rbi_settings_opt.as_ref();
                    let ps_ref = pam_settings_opt.as_ref();
                    async move {
                        let mut ub = k
                            .vault()
                            .records()
                            .update(kuid)
                            .title(&ch_ref.title)
                            .set_custom_field_value(
                                "text",
                                MARKER_FIELD_LABEL,
                                Value::String(m_str.clone()),
                            );
                        let after_host = non_empty_str(
                            after_ref
                                .get("host")
                                .or_else(|| after_ref.get("hostname")),
                        );
                        let after_port = after_ref
                            .get("port")
                            .and_then(Value::as_u64)
                            .map(|n| n.to_string())
                            .or_else(|| {
                                non_empty_str(after_ref.get("port")).map(str::to_string)
                            });
                        if after_host.is_some() || after_port.is_some() {
                            let host = after_host
                                .or_else(|| {
                                    non_empty_str(
                                        ch_ref
                                            .before
                                            .get("host")
                                            .or_else(|| ch_ref.before.get("hostname")),
                                    )
                                })
                                .unwrap_or("localhost");
                            let port_str = after_port
                                .or_else(|| {
                                    ch_ref
                                        .before
                                        .get("port")
                                        .and_then(Value::as_u64)
                                        .map(|n| n.to_string())
                                        .or_else(|| {
                                            non_empty_str(ch_ref.before.get("port"))
                                                .map(str::to_string)
                                        })
                                })
                                .unwrap_or_default();
                            ub = ub.set_field(
                                "pamHostname",
                                json!({ "hostName": host, "port": port_str }),
                            );
                        }

                        match ch_ref.resource_type.as_str() {
                            "pamMachine" => {
                                if let Some(os) = non_empty_str(
                                    after_ref
                                        .get("operating_system")
                                        .or_else(|| after_ref.get("os")),
                                ) {
                                    ub = with_operating_system_str(ub, os);
                                }
                                if let Some(login) = non_empty_str(after_ref.get("login")) {
                                    ub = ub.username(login);
                                }
                                if let Some(pw) = non_empty_str(after_ref.get("password")) {
                                    ub = ub.password(pw);
                                }
                                if let Some(pk) = non_empty_str(
                                    after_ref
                                        .get("private_pem_key")
                                        .or_else(|| after_ref.get("private_key")),
                                ) {
                                    ub = ub.set_field_labeled(
                                        "secret",
                                        "privatePEMKey",
                                        Value::String(pk.to_string()),
                                    );
                                }
                                if let Some(ps_val) = ps_ref {
                                    ub = ub.set_field("pamSettings", ps_val.clone());
                                }
                            }
                            "pamDatabase" => {
                                if let Some(dt) = non_empty_str(after_ref.get("database_type")) {
                                    ub = ub.set_field(
                                        "databaseType",
                                        Value::String(canonical_pam_database_type(dt)),
                                    );
                                }
                                if let Some(ssl) = after_ref.get("use_ssl").and_then(Value::as_bool)
                                {
                                    ub = ub.set_field_labeled(
                                        "checkbox",
                                        "useSSL",
                                        Value::Bool(ssl),
                                    );
                                }
                                if let Some(ps_val) = ps_ref {
                                    ub = ub.set_field("pamSettings", ps_val.clone());
                                }
                            }
                            "pamDirectory" => {
                                if let Some(dt) = non_empty_str(after_ref.get("directory_type")) {
                                    ub = ub.set_field(
                                        "directoryType",
                                        Value::String(canonical_pam_directory_type(dt)),
                                    );
                                }
                                if let Some(dn) = non_empty_str(after_ref.get("domain_name")) {
                                    ub = ub.set_field_labeled(
                                        "text",
                                        "domainName",
                                        Value::String(dn.to_string()),
                                    );
                                }
                                if let Some(ssl) = after_ref.get("use_ssl").and_then(Value::as_bool)
                                {
                                    ub = ub.set_field_labeled(
                                        "checkbox",
                                        "useSSL",
                                        Value::Bool(ssl),
                                    );
                                }
                            }
                            "pamRemoteBrowser" => {
                                if let Some(url) = non_empty_str(after_ref.get("url")) {
                                    ub = ub.set_field("rbiUrl", Value::String(url.to_string()));
                                }
                                if let Some(rbi_val) = rbi_ref {
                                    ub = ub.set_field(
                                        "pamRemoteBrowserSettings",
                                        rbi_val.clone(),
                                    );
                                }
                            }
                            "pamUser" => {
                                if let Some(login) = non_empty_str(after_ref.get("login")) {
                                    ub = ub.username(login);
                                }
                                if let Some(sec) = sec_ref {
                                    if let Some(ref pw) = sec.password {
                                        ub = ub.password(pw.expose_secret());
                                    }
                                    if let Some(ref pk) = sec.private_key {
                                        ub = ub.set_field_labeled(
                                            "secret",
                                            "privatePEMKey",
                                            Value::String(pk.expose_secret().to_string()),
                                        );
                                    }
                                    if let Some(ref otp) = sec.otp {
                                        ub = ub.set_field(
                                            "oneTimeCode",
                                            Value::String(otp.expose_secret().to_string()),
                                        );
                                    }
                                }
                                if let Some(dn) = non_empty_str(after_ref.get("distinguished_name"))
                                {
                                    ub = ub.set_field_labeled(
                                        "text",
                                        "distinguishedName",
                                        Value::String(dn.to_string()),
                                    );
                                }
                                if let Some(cdb) = non_empty_str(after_ref.get("connect_database"))
                                {
                                    ub = ub.set_field_labeled(
                                        "text",
                                        "connectDatabase",
                                        Value::String(cdb.to_string()),
                                    );
                                }
                                if let Some(managed) =
                                    after_ref.get("managed").and_then(Value::as_bool)
                                {
                                    ub = ub.set_field_labeled(
                                        "checkbox",
                                        "managed",
                                        Value::Bool(managed),
                                    );
                                }
                            }
                            "login" => {
                                if let Some(login) = non_empty_str(after_ref.get("login")) {
                                    ub = ub.username(login);
                                }
                                if let Some(sec) = sec_ref {
                                    if let Some(ref pw) = sec.password {
                                        ub = ub.password(pw.expose_secret());
                                    }
                                    if let Some(ref otp) = sec.otp {
                                        ub = ub.set_field(
                                            "oneTimeCode",
                                            Value::String(otp.expose_secret().to_string()),
                                        );
                                    }
                                }
                            }
                            _ => {}
                        }
                        if let Some(notes) = non_empty_str(after_ref.get("notes")) {
                            ub = ub.notes(notes);
                        }
                        ub.save().await.map_err(sdk_err)?;
                        Ok(())
                    }
                })
                .await?;

                reconcile_pam_links_and_settings_ex(
                    &keeper_cl,
                    kuid,
                    rt,
                    Some(&ch.before),
                    &merged_after,
                    &uid_map_cl,
                    pam_settings_opt.is_some(),
                )
                .await?;

                Ok::<(usize, ApplyOutcome), KmError>((
                    idx,
                    make_outcome(&ch, kuid, "update", false),
                ))
            });
        }
        let mut update_errors: Vec<String> = Vec::new();
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok((idx, out))) => {
                    outcome_slots[idx] = Some(out);
                }
                Ok(Err(err)) => {
                    update_errors.push(redact_str(&err.to_string()));
                }
                Err(join_err) => {
                    update_errors.push(format!(
                        "PAM update task failed: {}",
                        redact_str(&join_err.to_string())
                    ));
                }
            }
        }
        if !update_errors.is_empty() {
            return Err(KmError::capability(
                format!(
                    "PAM entity update failed ({} error(s)): {}",
                    update_errors.len(),
                    update_errors[0]
                ),
                None,
            ));
        }
    }

    Ok(outcome_slots.into_iter().flatten().collect())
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

fn parse_manifest_bool(v: Option<&Value>) -> Option<bool> {
    match v? {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_i64().map(|i| i != 0),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "on" | "yes" | "1" => Some(true),
            "false" | "off" | "no" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn value_as_newline_joined(v: &Value) -> Option<String> {
    match v {
        Value::Array(arr) => {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => {
                        let t = s.trim();
                        (!t.is_empty()).then(|| t.to_string())
                    }
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .collect();
            (!parts.is_empty()).then(|| parts.join("\n"))
        }
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        _ => None,
    }
}

fn value_as_compact_json_or_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        Value::Array(arr) if !arr.is_empty() => serde_json::to_string(arr).ok(),
        Value::Object(obj) if !obj.is_empty() => serde_json::to_string(obj).ok(),
        _ => None,
    }
}

fn value_as_string_scalar(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Populate `RemoteBrowserConnectionParams` from a `pamRemoteBrowser` manifest payload
/// (`pam_settings.connection`, falling back to top-level keys) instead of `::default()` (R3).
pub(crate) fn build_remote_browser_connection_params(
    after: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
) -> RemoteBrowserConnectionParams {
    let conn = after
        .get("pam_settings")
        .and_then(Value::as_object)
        .and_then(|ps| ps.get("connection"))
        .and_then(Value::as_object);
    let get = |k: &str| conn.and_then(|c| c.get(k)).or_else(|| after.get(k));

    let http_credentials_uid = [
        "autofill_credentials_uid_ref",
        "http_credentials_uid",
        "http_credentials_uid_ref",
        "autofill_credentials",
    ]
    .iter()
    .find_map(|k| {
        conn.and_then(|c| resolve_uid_from_map(c, k, uid_map))
            .or_else(|| resolve_uid_from_map(after, k, uid_map))
    });

    let autofill_configuration = get("autofill_targets")
        .or_else(|| get("autofill_configuration"))
        .and_then(value_as_compact_json_or_string);
    let allowed_url_patterns = get("allowed_url_patterns").and_then(value_as_newline_joined);
    let allowed_resource_url_patterns =
        get("allowed_resource_url_patterns").and_then(value_as_newline_joined);
    let ignore_initial_ssl_cert = parse_manifest_bool(
        get("ignore_initial_ssl_cert").or_else(|| get("ignore_server_cert")),
    );
    let audio_bps = value_as_string_scalar(get("audio_bps").or_else(|| get("audio_bit_depth")));
    let audio_channels = value_as_string_scalar(get("audio_channels"));
    let audio_sample_rate = get("audio_sample_rate").and_then(|v| {
        v.as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u32>().ok()))
    });
    let session_persistence = get("session_persistence").and_then(|v| match v {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        Value::Bool(b) => Some(if *b { "user" } else { "none" }.to_string()),
        _ => None,
    });

    RemoteBrowserConnectionParams {
        allow_supply_user: parse_manifest_bool(get("allow_supply_user")),
        recording_include_keys: parse_manifest_bool(get("recording_include_keys")),
        allow_url_manipulation: parse_manifest_bool(get("allow_url_manipulation")),
        allowed_url_patterns,
        allowed_resource_url_patterns,
        http_credentials_uid,
        autofill_configuration,
        ignore_initial_ssl_cert,
        session_persistence,
        disable_audio: parse_manifest_bool(get("disable_audio")),
        audio_channels,
        audio_bps,
        audio_sample_rate,
        allow_file_uploads: parse_manifest_bool(get("allow_file_uploads")),
        allow_file_downloads: parse_manifest_bool(get("allow_file_downloads")),
        disable_copy: parse_manifest_bool(get("disable_copy")),
        disable_paste: parse_manifest_bool(get("disable_paste")),
    }
}

/// Build the validated `pamRemoteBrowserSettings` JSON (`{"connection": {protocol: "http", ...}}`)
/// for `pamRemoteBrowser` create/update (R3).
pub(crate) fn build_rbi_settings_value(
    after: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
) -> Result<Value, KmError> {
    let params = build_remote_browser_connection_params(after, uid_map);
    let is_empty = params.allow_supply_user.is_none()
        && params.recording_include_keys.is_none()
        && params.allow_url_manipulation.is_none()
        && params.allowed_url_patterns.is_none()
        && params.allowed_resource_url_patterns.is_none()
        && params.http_credentials_uid.is_none()
        && params.autofill_configuration.is_none()
        && params.ignore_initial_ssl_cert.is_none()
        && params.session_persistence.is_none()
        && params.disable_audio.is_none()
        && params.audio_channels.is_none()
        && params.audio_bps.is_none()
        && params.audio_sample_rate.is_none()
        && params.allow_file_uploads.is_none()
        && params.allow_file_downloads.is_none()
        && params.disable_copy.is_none()
        && params.disable_paste.is_none();

    if is_empty {
        return Ok(json!({
            "connection": {
                "protocol": "http",
                "recordingIncludeKeys": true,
                "allowUrlManipulation": true
            }
        }));
    }

    let bs = |b: bool| if b { "true" } else { "false" };
    let mut b = ProtocolSettings::builder("http")
        .map_err(|e| KmError::manifest(format!("invalid RBI http protocol builder: {e}")))?;
    if let Some(v) = params.allow_supply_user {
        b = b.allow_supply_user(v);
    }
    if let Some(v) = params.recording_include_keys {
        b = b.recording_include_keys(v);
    }
    if let Some(v) = params.allow_url_manipulation {
        b = b
            .set("allowUrlManipulation", bs(v))
            .map_err(|e| KmError::manifest(format!("invalid RBI allowUrlManipulation: {e}")))?;
    }
    if let Some(ref v) = params.allowed_url_patterns {
        b = b
            .set("allowedUrlPatterns", v)
            .map_err(|e| KmError::manifest(format!("invalid RBI allowedUrlPatterns: {e}")))?;
    }
    if let Some(ref v) = params.allowed_resource_url_patterns {
        b = b
            .set("allowedResourceUrlPatterns", v)
            .map_err(|e| KmError::manifest(format!("invalid RBI allowedResourceUrlPatterns: {e}")))?;
    }
    if let Some(ref v) = params.http_credentials_uid {
        b = b
            .set("httpCredentialsUid", v)
            .map_err(|e| KmError::manifest(format!("invalid RBI httpCredentialsUid: {e}")))?;
    }
    if let Some(ref v) = params.autofill_configuration {
        b = b
            .set("autofillConfiguration", v)
            .map_err(|e| KmError::manifest(format!("invalid RBI autofillConfiguration: {e}")))?;
    }
    if let Some(v) = params.ignore_initial_ssl_cert {
        b = b
            .set("ignoreInitialSslCert", bs(v))
            .map_err(|e| KmError::manifest(format!("invalid RBI ignoreInitialSslCert: {e}")))?;
    }
    if let Some(ref v) = params.session_persistence {
        b = b
            .set("sessionPersistence", v)
            .map_err(|e| KmError::manifest(format!("invalid RBI sessionPersistence: {e}")))?;
    }
    if let Some(v) = params.disable_audio {
        b = b
            .set("disableAudio", bs(v))
            .map_err(|e| KmError::manifest(format!("invalid RBI disableAudio: {e}")))?;
    }
    if let Some(ref v) = params.audio_channels {
        b = b
            .set("audioChannels", v)
            .map_err(|e| KmError::manifest(format!("invalid RBI audioChannels: {e}")))?;
    }
    if let Some(ref v) = params.audio_bps {
        b = b
            .set("audioBps", v)
            .map_err(|e| KmError::manifest(format!("invalid RBI audioBps: {e}")))?;
    }
    if let Some(v) = params.audio_sample_rate {
        b = b
            .set("audioSampleRate", &v.to_string())
            .map_err(|e| KmError::manifest(format!("invalid RBI audioSampleRate: {e}")))?;
    }
    if let Some(v) = params.allow_file_uploads {
        b = b
            .set("allowFileUploads", bs(v))
            .map_err(|e| KmError::manifest(format!("invalid RBI allowFileUploads: {e}")))?;
    }
    if let Some(v) = params.allow_file_downloads {
        b = b
            .set("allowFileDownloads", bs(v))
            .map_err(|e| KmError::manifest(format!("invalid RBI allowFileDownloads: {e}")))?;
    }
    if let Some(v) = params.disable_copy {
        b = b
            .set("disableCopy", bs(v))
            .map_err(|e| KmError::manifest(format!("invalid RBI disableCopy: {e}")))?;
    }
    if let Some(v) = params.disable_paste {
        b = b
            .set("disablePaste", bs(v))
            .map_err(|e| KmError::manifest(format!("invalid RBI disablePaste: {e}")))?;
    }
    let ps = b
        .build()
        .map_err(|e| KmError::manifest(format!("invalid RBI http connection settings: {e}")))?;
    let mut conn_json = ps.to_json();
    if let Some(obj) = conn_json.as_object_mut() {
        obj.insert("protocol".to_string(), Value::String("http".to_string()));
        obj.remove("port");
    }
    Ok(json!({ "connection": conn_json }))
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

fn normalize_protocol_wire_name(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mssql" | "sqlserver" | "ms-sql" => "sql-server".to_string(),
        "postgres" => "postgresql".to_string(),
        other => other.to_string(),
    }
}

fn protocol_field_alias(proto: &str, key: &str) -> Option<&'static str> {
    match (proto, key) {
        ("http", "ignore_server_cert") => Some("ignoreInitialSslCert"),
        ("http", "autofill_credentials_uid_ref" | "http_credentials_uid_ref" | "autofill_credentials") => {
            Some("httpCredentialsUid")
        }
        ("http", "autofill_targets") => Some("autofillConfiguration"),
        ("http", "audio_bit_depth") => Some("audioBps"),
        ("rdp", "ignore_server_cert") => Some("ignoreCert"),
        ("rdp", "disable_authentication") => Some("disableAuth"),
        ("rdp" | "vnc", "sftp_resource_uid_ref") => Some("sftpResourceUid"),
        ("rdp" | "vnc", "sftp_user_credentials_uid_ref" | "sftp_user_uid_ref") => {
            Some("sftpUserUid")
        }
        ("kubernetes", "ignore_server_cert") => Some("ignoreCert"),
        (
            "mysql" | "mariadb" | "postgresql" | "sql-server" | "oracle" | "mongodb" | "redis"
            | "clickhouse" | "elasticsearch" | "dynamodb",
            "default_database",
        ) => Some("database"),
        _ => None,
    }
}

pub(crate) fn build_protocol_settings_from_map(
    conn: &Map<String, Value>,
) -> Result<Option<ProtocolSettings>, KmError> {
    build_protocol_settings_from_map_with_uids(conn, &HashMap::new())
}

pub(crate) fn build_protocol_settings_from_map_with_uids(
    conn: &Map<String, Value>,
    uid_map: &HashMap<String, String>,
) -> Result<Option<ProtocolSettings>, KmError> {
    let Some(raw_proto) = non_empty_str(conn.get("protocol")) else {
        return Ok(None);
    };
    let proto_owned = normalize_protocol_wire_name(raw_proto);
    let proto = proto_owned.as_str();
    let mut builder = ProtocolSettings::builder(proto)
        .map_err(|e| KmError::manifest(format!("invalid PAM protocol '{raw_proto}': {e}")))?;
    if let Some(p) = conn
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .or_else(|| non_empty_str(conn.get("port")).and_then(|s| s.parse::<u16>().ok()))
    {
        builder = builder.port(p);
    }
    if let Some(b) = parse_manifest_bool(conn.get("allow_supply_user")) {
        builder = builder.allow_supply_user(b);
    }
    if let Some(b) = parse_manifest_bool(conn.get("recording_include_keys")) {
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
        "launch_credential_uid_ref",
        "administrative_credentials",
        "administrative_credentials_uid_ref",
        "admin_credential_uid_ref",
        "admin_credentials_uid_ref",
        "additional_credentials_uid_refs",
    ];

    // Flatten nested `sftp: { enable_sftp, sftp_directory, ... }` blocks alongside top-level keys.
    let mut entries: Vec<(String, &Value)> = Vec::with_capacity(conn.len() + 4);
    for (k, v) in conn {
        if k == "sftp" {
            if let Some(sftp_obj) = v.as_object() {
                for (sk, sv) in sftp_obj {
                    entries.push((sk.clone(), sv));
                }
            }
            continue;
        }
        entries.push((k.clone(), v));
    }

    for (k, v) in entries {
        if RESERVED.contains(&k.as_str()) || v.is_null() {
            continue;
        }
        let target_key: Option<String> = if let Some(alias) = protocol_field_alias(proto, &k) {
            keeper_core::entities::field_for(proto, alias).map(|_| alias.to_string())
        } else if keeper_core::entities::field_for(proto, &k).is_some() {
            Some(k.clone())
        } else {
            let camel = snake_to_camel(&k);
            keeper_core::entities::field_for(proto, &camel).map(|_| camel)
        };

        let Some(reg_key) = target_key else {
            continue;
        };

        let val_str = match v {
            Value::String(s) => {
                if matches!(
                    reg_key.as_str(),
                    "httpCredentialsUid" | "sftpResourceUid" | "sftpUserUid"
                ) {
                    let leaf = strip_ref_prefix(s);
                    uid_map
                        .get(leaf)
                        .or_else(|| uid_map.get(s.trim()))
                        .cloned()
                        .unwrap_or_else(|| leaf.to_string())
                } else {
                    s.clone()
                }
            }
            Value::Bool(b) => {
                if reg_key == "sessionPersistence" {
                    if *b { "user" } else { "none" }.to_string()
                } else {
                    b.to_string()
                }
            }
            Value::Number(n) => n.to_string(),
            Value::Array(_) => {
                if reg_key == "autofillConfiguration" {
                    match value_as_compact_json_or_string(v) {
                        Some(s) => s,
                        None => continue,
                    }
                } else {
                    match value_as_newline_joined(v) {
                        Some(s) => s,
                        None => continue,
                    }
                }
            }
            Value::Object(_) => {
                if reg_key == "autofillConfiguration" {
                    match value_as_compact_json_or_string(v) {
                        Some(s) => s,
                        None => continue,
                    }
                } else {
                    continue;
                }
            }
            Value::Null => continue,
        };

        builder = builder
            .set(&reg_key, &val_str)
            .map_err(|e| KmError::manifest(format!("invalid '{proto}' field '{k}': {e}")))?;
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

/// Build the `pamSettings.portForward` JSON object, preserving `PortForwardSettings`
/// fields and patching `allowKeeperRDPProxy` / `allowKeeperSSHProxy` (which are not
/// yet exposed on `keeper-sdk`'s `PortForwardSettings` struct).
pub(crate) fn build_port_forward_json(pf: &Map<String, Value>) -> Option<Value> {
    let pfs = build_port_forward_from_map(pf);
    let mut obj = if !pfs.is_empty() {
        pfs.to_json().as_object().cloned().unwrap_or_default()
    } else {
        Map::new()
    };
    if let Some(rdp) = pf
        .get("allow_keeper_rdp_proxy")
        .or_else(|| pf.get("allowKeeperRDPProxy"))
        .and_then(Value::as_bool)
    {
        obj.insert("allowKeeperRDPProxy".to_string(), Value::Bool(rdp));
    }
    if let Some(ssh) = pf
        .get("allow_keeper_ssh_proxy")
        .or_else(|| pf.get("allowKeeperSSHProxy"))
        .and_then(Value::as_bool)
    {
        obj.insert("allowKeeperSSHProxy".to_string(), Value::Bool(ssh));
    }
    if obj.is_empty() {
        None
    } else {
        Some(Value::Object(obj))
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
    let mut resolved_targets: Vec<(Change, String, i32, &'static str)> =
        Vec::with_capacity(ordered.len());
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
        let gw_uid = resolve_unique_uid_or_name(
            gateways.iter().map(|g| (g.uid.as_str(), g.name.as_str())),
            leaf,
            "gateway",
            "specify an explicit gateway_uid or keeper_uid",
        )?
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
        resolved_targets.push((ch, gw_uid, target_max, act));
    }
    for (ch, gw_uid, target_max, act) in resolved_targets {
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
                        folder_uid.is_some_and(|f| !f.is_empty() && c.folder_uid.as_deref() == Some(f))
                    })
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
            let sync_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
            let sync_ev = crate::write_gate::ProviderWriteEvidence::mint(
                sync_scope.tenant_id.clone(),
                sync_scope.mc_context_id.clone(),
                "universal_sync",
                &net_uid,
                0,
                true,
                crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
            );
            let sync_intent = serde_json::json!({ "title": ch.title });
            crate::write_gate::execute_record_delete(
                &sync_scope,
                &sync_ev,
                &net_uid,
                Some(0),
                &sync_intent,
                || async {
                    keeper
                        .pam()
                        .universal_sync()
                        .delete(&net_uid)
                        .await
                        .map_err(sdk_err)
                },
            )
            .await?;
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

/// Enforce a purpose-specific allowlist for CNAPP `client_secret_env` so manifests cannot
/// read arbitrary ambient environment variables (e.g. `CI_JOB_TOKEN` or unrelated secrets).
fn is_allowed_cnapp_client_secret_env(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed == "KEEPER_CNAPP_CLIENT_SECRET" {
        return true;
    }
    let Some(suffix) = trimmed.strip_prefix("KEEPER_CNAPP_") else {
        return false;
    };
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn validate_cnapp_client_secret_env(name: &str) -> Result<&str, KmError> {
    let trimmed = name.trim();
    if !is_allowed_cnapp_client_secret_env(trimmed) {
        return Err(KmError::manifest(format!(
            "refusing disallowed environment variable '{trimmed}' in client_secret_env; \
             only KEEPER_CNAPP_CLIENT_SECRET or KEEPER_CNAPP_<UPPER_SNAKE_CASE> is permitted"
        )));
    }
    Ok(trimmed)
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
                    let cnapp_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
                    let cnapp_ev = crate::write_gate::ProviderWriteEvidence::mint(
                        cnapp_scope.tenant_id.clone(),
                        cnapp_scope.mc_context_id.clone(),
                        "cspm_cnapp_config",
                        &net_uid,
                        0,
                        true,
                        crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                    );
                    let cnapp_intent = serde_json::json!({ "title": ch.title });
                    crate::write_gate::execute_record_delete(
                        &cnapp_scope,
                        &cnapp_ev,
                        &net_uid,
                        Some(0),
                        &cnapp_intent,
                        || async {
                            keeper
                                .pam()
                                .cnapp()
                                .configurations()
                                .delete(&net_uid)
                                .await
                                .map_err(sdk_err)
                        },
                    )
                    .await?;
                    outcomes.push(make_outcome(&ch, net_uid, "delete", false));
                    continue;
                }
                let prov_str = non_empty_str(ch.after.get("provider")).unwrap_or("wiz");
                let provider =
                    CnappProvider::from_wire_name(prov_str).unwrap_or(CnappProvider::Wiz);
                let secret_env = validate_cnapp_client_secret_env(
                    non_empty_str(ch.after.get("client_secret_env"))
                        .unwrap_or("KEEPER_CNAPP_CLIENT_SECRET"),
                )?;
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
                    let q_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
                    let q_ev = crate::write_gate::ProviderWriteEvidence::mint(
                        q_scope.tenant_id.clone(),
                        q_scope.mc_context_id.clone(),
                        "cspm_cnapp_queue_item",
                        qid_str,
                        0,
                        true,
                        crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                    );
                    let q_intent = serde_json::json!({ "queue_id": qid });
                    crate::write_gate::execute_record_delete(
                        &q_scope,
                        &q_ev,
                        qid_str,
                        Some(0),
                        &q_intent,
                        || async {
                            keeper
                                .pam()
                                .cnapp()
                                .queue()
                                .delete(qid)
                                .await
                                .map_err(sdk_err)
                        },
                    )
                    .await?;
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
        if let Some(hit) = km_core::identity::select_unique_matching(
            &pending_list,
            |r| {
                r.flow_uid == rec_uid
                    || r.resource_uid == rec_uid
                    || fallback_keeper_uid.is_some_and(|k| r.flow_uid == k || r.resource_uid == k)
            },
            "pending workflow request",
            rec_uid,
            "pin an explicit flow_uid or request_uid",
        )? {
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
#[allow(clippy::items_after_test_module)]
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
        // Unknown prefixes and embedded colons must NOT be rsplit-truncated.
        assert_eq!(strip_ref_prefix("unknown:ns:x"), "unknown:ns:x");
        assert_eq!(
            strip_ref_prefix("keeper-drive:folders:alpha:shared"),
            "keeper-drive:folders:alpha:shared"
        );
    }

    #[test]
    fn resolve_uid_from_map_prefers_scoped_key_over_bare_leaf() {
        let mut uid_map = HashMap::new();
        uid_map.insert("keeper-vault:records:db".to_string(), "UID_SCOPED_01".to_string());
        uid_map.insert("db".to_string(), "UID_BARE_02".to_string());

        let scoped_src: Map<String, Value> = serde_json::from_value(json!({
            "ref": "keeper-vault:records:db"
        }))
        .unwrap();
        assert_eq!(
            resolve_uid_from_map(&scoped_src, "ref", &uid_map).as_deref(),
            Some("UID_SCOPED_01")
        );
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

    #[test]
    fn r1_resolve_pam_base_folder_routes_users_and_resources_to_respective_shared_folders() {
        let mut uid_map = HashMap::new();
        uid_map.insert("sf.users".to_string(), "SF_USR_LIVE".to_string());
        uid_map.insert("sf.res".to_string(), "SF_RES_LIVE".to_string());

        let user_after = json!({ "folder_uid_ref": "sf.users" });
        assert_eq!(
            resolve_pam_base_folder_uid(
                "pamUser",
                user_after.as_object().unwrap(),
                &uid_map,
                Some("SF_USR_LIVE"),
                Some("SF_RES_LIVE"),
                Some("CLI_FALLBACK"),
            )
            .as_deref(),
            Some("SF_USR_LIVE")
        );

        let user_default = json!({});
        assert_eq!(
            resolve_pam_base_folder_uid(
                "pamUser",
                user_default.as_object().unwrap(),
                &uid_map,
                Some("SF_USR_LIVE"),
                Some("SF_RES_LIVE"),
                Some("CLI_FALLBACK"),
            )
            .as_deref(),
            Some("SF_USR_LIVE")
        );

        let mach_after = json!({ "shared_folder": "resources" });
        assert_eq!(
            resolve_pam_base_folder_uid(
                "pamMachine",
                mach_after.as_object().unwrap(),
                &uid_map,
                Some("SF_USR_LIVE"),
                Some("SF_RES_LIVE"),
                Some("CLI_FALLBACK"),
            )
            .as_deref(),
            Some("SF_RES_LIVE")
        );

        let fallback_only = json!({});
        assert_eq!(
            resolve_pam_base_folder_uid(
                "pamMachine",
                fallback_only.as_object().unwrap(),
                &uid_map,
                None,
                None,
                Some("CLI_FALLBACK"),
            )
            .as_deref(),
            Some("CLI_FALLBACK")
        );
    }

    #[test]
    fn r2_resolves_nested_connection_launch_and_admin_credentials_and_builds_graph_edges() {
        let cfg_uid = URL_SAFE_NO_PAD.encode([1u8; 16]);
        let mach_uid = URL_SAFE_NO_PAD.encode([2u8; 16]);
        let launch_uid = URL_SAFE_NO_PAD.encode([3u8; 16]);
        let admin_uid = URL_SAFE_NO_PAD.encode([4u8; 16]);

        let mut uid_map = HashMap::new();
        uid_map.insert("cfg.gw1".to_string(), cfg_uid.clone());
        uid_map.insert("usr.launch".to_string(), launch_uid.clone());
        uid_map.insert("usr.admin".to_string(), admin_uid.clone());

        let nested_after = json!({
            "pam_configuration_uid_ref": "cfg.gw1",
            "pam_settings": {
                "connection": {
                    "protocol": "ssh",
                    "port": 22,
                    "launch_credentials_uid_ref": "usr.launch",
                    "administrative_credentials_uid_ref": "usr.admin"
                }
            }
        });
        assert_eq!(
            resolve_launch_credential_uid(nested_after.as_object().unwrap(), &uid_map).as_deref(),
            Some(launch_uid.as_str())
        );
        assert_eq!(
            resolve_admin_credential_uid(nested_after.as_object().unwrap(), &uid_map).as_deref(),
            Some(admin_uid.as_str())
        );

        // Legacy top-level fallback still works.
        let legacy_after = json!({
            "launch_credentials_uid_ref": "usr.launch",
            "administrative_credentials_uid_ref": "usr.admin"
        });
        assert_eq!(
            resolve_launch_credential_uid(legacy_after.as_object().unwrap(), &uid_map).as_deref(),
            Some(launch_uid.as_str())
        );
        assert_eq!(
            resolve_admin_credential_uid(legacy_after.as_object().unwrap(), &uid_map).as_deref(),
            Some(admin_uid.as_str())
        );

        // Bulk GraphSync edge builder emits resource LINK + meta + both user LINKs + both ACLs.
        let items = vec![(
            mach_uid,
            "pamMachine".to_string(),
            nested_after.as_object().unwrap(),
        )];
        let edges = build_pam_graph_edges_for_creates(&items, &uid_map).unwrap();
        assert_eq!(edges.len(), 6);
    }

    #[test]
    fn r3_rbi_connection_params_and_protocol_aliases_map_arrays_and_snake_case() {
        let mut uid_map = HashMap::new();
        uid_map.insert("usr.web".to_string(), "LIVE_CRED_UID_1".to_string());
        uid_map.insert("res.sftp".to_string(), "LIVE_SFTP_RES".to_string());
        uid_map.insert("usr.sftp".to_string(), "LIVE_SFTP_USR".to_string());

        let rbi_after = json!({
            "url": "https://console.internal",
            "pam_settings": {
                "connection": {
                    "protocol": "http",
                    "autofill_credentials_uid_ref": "usr.web",
                    "autofill_targets": [
                        { "selector": "#user", "value": "${login}" },
                        { "selector": "#pass", "value": "${password}" }
                    ],
                    "allowed_url_patterns": ["https://console.internal/*", "https://auth.internal/*"],
                    "allowed_resource_url_patterns": ["https://cdn.internal/*"],
                    "allow_url_manipulation": false,
                    "ignore_server_cert": true,
                    "allow_supply_user": false,
                    "allow_file_uploads": true,
                    "allow_file_downloads": false,
                    "session_persistence": "user",
                    "recording_include_keys": true,
                    "disable_copy": true,
                    "disable_paste": false,
                    "disable_audio": true,
                    "audio_channels": "2",
                    "audio_bit_depth": "16",
                    "audio_sample_rate": 44100
                }
            }
        });

        let params =
            build_remote_browser_connection_params(rbi_after.as_object().unwrap(), &uid_map);
        assert_eq!(params.http_credentials_uid.as_deref(), Some("LIVE_CRED_UID_1"));
        assert_eq!(
            params.allowed_url_patterns.as_deref(),
            Some("https://console.internal/*\nhttps://auth.internal/*")
        );
        assert_eq!(
            params.allowed_resource_url_patterns.as_deref(),
            Some("https://cdn.internal/*")
        );
        assert_eq!(params.allow_url_manipulation, Some(false));
        assert_eq!(params.ignore_initial_ssl_cert, Some(true));
        assert_eq!(params.allow_file_uploads, Some(true));
        assert_eq!(params.allow_file_downloads, Some(false));
        assert_eq!(params.session_persistence.as_deref(), Some("user"));
        assert_eq!(params.disable_copy, Some(true));
        assert_eq!(params.disable_paste, Some(false));
        assert_eq!(params.disable_audio, Some(true));
        assert_eq!(params.audio_bps.as_deref(), Some("16"));
        assert_eq!(params.audio_sample_rate, Some(44100));
        let af_cfg = params.autofill_configuration.as_deref().unwrap();
        assert!(af_cfg.starts_with('[') && af_cfg.contains("#user"));

        let rbi_val = build_rbi_settings_value(rbi_after.as_object().unwrap(), &uid_map).unwrap();
        let conn = rbi_val.get("connection").and_then(Value::as_object).unwrap();
        assert_eq!(conn.get("protocol").and_then(Value::as_str), Some("http"));
        assert_eq!(
            conn.get("httpCredentialsUid").and_then(Value::as_str),
            Some("LIVE_CRED_UID_1")
        );
        assert_eq!(
            conn.get("ignoreInitialSslCert").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            conn.get("allowedUrlPatterns").and_then(Value::as_str),
            Some("https://console.internal/*\nhttps://auth.internal/*")
        );

        // Protocol aliases on `http`, `rdp`, `ssh` (nested sftp), and `postgresql`.
        let rdp_conn = json!({
            "protocol": "rdp",
            "port": 3389,
            "ignore_server_cert": true,
            "disable_authentication": true,
            "sftp": {
                "enable_sftp": true,
                "sftp_resource_uid_ref": "res.sftp",
                "sftp_user_credentials_uid_ref": "usr.sftp"
            }
        });
        let rdp_ps = build_protocol_settings_from_map_with_uids(
            rdp_conn.as_object().unwrap(),
            &uid_map,
        )
        .unwrap()
        .unwrap()
        .to_json();
        assert_eq!(rdp_ps.get("ignoreCert"), Some(&Value::Bool(true)));
        assert_eq!(rdp_ps.get("disableAuth"), Some(&Value::Bool(true)));
        let rdp_sftp = rdp_ps.get("sftp").and_then(Value::as_object).unwrap();
        assert_eq!(rdp_sftp.get("enableSftp"), Some(&Value::Bool(true)));
        assert_eq!(
            rdp_sftp.get("sftpResourceUid").and_then(Value::as_str),
            Some("LIVE_SFTP_RES")
        );
        assert_eq!(
            rdp_sftp.get("sftpUserUid").and_then(Value::as_str),
            Some("LIVE_SFTP_USR")
        );

        let pg_conn = json!({
            "protocol": "postgresql",
            "port": 5432,
            "default_database": "prod_ledger"
        });
        let pg_ps = build_protocol_settings_from_map(pg_conn.as_object().unwrap())
            .unwrap()
            .unwrap()
            .to_json();
        assert_eq!(
            pg_ps.get("database").and_then(Value::as_str),
            Some("prod_ledger")
        );
    }

    #[test]
    fn r5_reference_existing_prefers_keeper_uid_with_legacy_fallback() {
        let modern_cfg = json!({
            "uid_ref": "pam-cfg-gw1",
            "mode": "reference_existing",
            "keeper_uid": "ICZiYrQMSaJXkztwd-4AuQ",
            "existing_configuration_uid": "LEGACY_UID"
        });
        assert_eq!(
            resolve_reference_existing_uid(&modern_cfg, "existing_configuration_uid"),
            Some("ICZiYrQMSaJXkztwd-4AuQ")
        );

        let legacy_gw = json!({
            "uid_ref": "gw.1",
            "mode": "reference_existing",
            "existing_gateway_uid": "GW_LEGACY_1"
        });
        assert_eq!(
            resolve_reference_existing_uid(&legacy_gw, "existing_gateway_uid"),
            Some("GW_LEGACY_1")
        );
    }

    #[test]
    fn r6_pam_user_secrets_read_private_pem_key_env_refs_and_generate() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----";
        let pem_after = json!({ "login": "ubuntu", "private_pem_key": pem });
        let sec_pem =
            resolve_user_secrets_local_with_opts(pem_after.as_object().unwrap(), true).unwrap();
        assert_eq!(
            sec_pem.private_key.as_ref().map(|s| s.expose_secret()),
            Some(pem)
        );
        assert!(sec_pem.password.is_none());

        let gen_after = json!({ "login": "svc", "generate": true });
        let sec_gen =
            resolve_user_secrets_local_with_opts(gen_after.as_object().unwrap(), true).unwrap();
        let generated = sec_gen.password.as_ref().unwrap().expose_secret();
        assert_eq!(generated.len(), 43); // 32 raw bytes base64url no-pad = 43 chars

        std::env::set_var("KM_R6_TEST_PW", "s3cr3t-env-pw");
        std::env::set_var("KM_R6_TEST_OTP", "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP");
        std::env::set_var("KM_R6_TEST_PEM", "-----BEGIN OPENSSH PRIVATE KEY-----");
        let env_after = json!({
            "login": "svc-env",
            "password_env_ref": "env:KM_R6_TEST_PW",
            "otp_env_ref": "KM_R6_TEST_OTP",
            "private_key_env_ref": "env:KM_R6_TEST_PEM"
        });
        let sec_env =
            resolve_user_secrets_local_with_opts(env_after.as_object().unwrap(), true).unwrap();
        assert_eq!(
            sec_env.password.as_ref().map(|s| s.expose_secret()),
            Some("s3cr3t-env-pw")
        );
        assert_eq!(
            sec_env.otp.as_ref().map(|s| s.expose_secret()),
            Some("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP")
        );
        assert_eq!(
            sec_env.private_key.as_ref().map(|s| s.expose_secret()),
            Some("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        std::env::remove_var("KM_R6_TEST_PW");
        std::env::remove_var("KM_R6_TEST_OTP");
        std::env::remove_var("KM_R6_TEST_PEM");
    }

    #[test]
    fn r7_discover_collects_dual_shared_folders_and_recursive_subfolders() {
        let doc = json!({
            "shared_folders": {
                "resources": { "uid_ref": "SF_RES", "name": "KCM Resources" },
                "users": { "uid_ref": "SF_USR", "name": "KCM Users" }
            }
        });
        let folders = vec![
            Folder {
                uid: "SF_RES".to_string(),
                name: "KCM Resources".to_string(),
                folder_type: "shared_folder".to_string(),
                parent_uid: None,
                color: None,
                records: vec![],
                subfolders: vec!["SUB_LINUX".to_string()],
                shared: true,
            },
            Folder {
                uid: "SUB_LINUX".to_string(),
                name: "Linux".to_string(),
                folder_type: "shared_folder_folder".to_string(),
                parent_uid: Some("SF_RES".to_string()),
                color: None,
                records: vec![],
                subfolders: vec!["SUB_PROD".to_string()],
                shared: true,
            },
            Folder {
                uid: "SUB_PROD".to_string(),
                name: "Prod".to_string(),
                folder_type: "shared_folder_folder".to_string(),
                parent_uid: Some("SUB_LINUX".to_string()),
                color: None,
                records: vec![],
                subfolders: vec![],
                shared: true,
            },
            Folder {
                uid: "SF_USR".to_string(),
                name: "KCM Users".to_string(),
                folder_type: "shared_folder".to_string(),
                parent_uid: None,
                color: None,
                records: vec![],
                subfolders: vec!["SUB_USR_TEAM".to_string()],
                shared: true,
            },
            Folder {
                uid: "SUB_USR_TEAM".to_string(),
                name: "Team".to_string(),
                folder_type: "shared_folder_folder".to_string(),
                parent_uid: Some("SF_USR".to_string()),
                color: None,
                records: vec![],
                subfolders: vec![],
                shared: true,
            },
            Folder {
                uid: "UNRELATED_FOLDER".to_string(),
                name: "Other".to_string(),
                folder_type: "user_folder".to_string(),
                parent_uid: None,
                color: None,
                records: vec![],
                subfolders: vec![],
                shared: false,
            },
        ];
        let allowed =
            collect_pam_discovery_folder_uids(Some("CLI_ROOT"), &doc, &folders, &[]).unwrap();
        assert!(allowed.contains("CLI_ROOT"));
        assert!(allowed.contains("SF_RES"));
        assert!(allowed.contains("SF_USR"));
        assert!(allowed.contains("SUB_LINUX"));
        assert!(allowed.contains("SUB_PROD"));
        assert!(allowed.contains("SUB_USR_TEAM"));
        assert!(!allowed.contains("UNRELATED_FOLDER"));

        assert!(is_transient_rate_limit_message("HTTP 429 Too Many Requests"));
        assert!(is_transient_rate_limit_message("HTTP 403 rate limit exceeded"));
        assert!(!is_transient_rate_limit_message("invalid manifest schema"));
    }

    #[test]
    fn dogfood_regression_sftp_root_update_merge_and_graph_deletion_edges() {
        // Bug #8 (#KPR-1 workaround) & Bug #6: sftpRootDirectory + top-level default_database
        let uid_map = HashMap::new();
        let ssh_after = json!({
            "pam_settings": {
                "connection": {
                    "protocol": "ssh",
                    "port": "22",
                    "sftp": {
                        "enable_sftp": true,
                        "sftp_root_directory": "/srv/sftp"
                    }
                }
            }
        });
        let ssh_ps = build_pam_settings_json_for_create(
            "pamMachine",
            ssh_after.as_object().unwrap(),
            &uid_map,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            ssh_ps["connection"]["sftp"]["enableSftp"],
            Value::Bool(true)
        );
        assert_eq!(
            ssh_ps["connection"]["sftp"]["sftpRootDirectory"],
            Value::String("/srv/sftp".to_string())
        );

        let db_after = json!({
            "database_type": "mysql",
            "default_database": "testdb",
            "pam_settings": {
                "connection": { "protocol": "mysql", "port": "3306" }
            }
        });
        let db_ps = build_pam_settings_json_for_create(
            "pamDatabase",
            db_after.as_object().unwrap(),
            &uid_map,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            db_ps["connection"]["database"],
            Value::String("testdb".to_string())
        );

        // Bug #12 & #13: update diff merged with full desired manifest entity
        let doc = json!({
            "resources": [{
                "uid_ref": "res-ssh",
                "type": "pamMachine",
                "pam_configuration_uid_ref": "cfg-1",
                "pam_settings": {
                    "connection": {
                        "protocol": "ssh",
                        "launch_credentials_uid_ref": "usr-new"
                    }
                }
            }]
        });
        let by_ref = collect_desired_pam_entities_by_ref(&doc);
        let diff_after = json!({ "notes": "updated note" });
        let merged = merge_desired_and_after(by_ref.get("res-ssh"), diff_after.as_object().unwrap());
        assert_eq!(merged["notes"], json!("updated note"));
        assert_eq!(merged["pam_configuration_uid_ref"], json!("cfg-1"));
        assert_eq!(
            merged["pam_settings"]["connection"]["launch_credentials_uid_ref"],
            json!("usr-new")
        );

        // Bug #11 (#KPR-3 workaround): replay timestamps, skip tombstoned edges, emit self-loop & ACL deletions
        use keeper_api::proto::graph_sync::GraphSyncRef;
        let res_bytes = vec![1u8; 16];
        let usr_bytes = vec![2u8; 16];
        let cfg_bytes = vec![3u8; 16];
        let dead_usr_bytes = vec![4u8; 16];
        let res_uid = URL_SAFE_NO_PAD.encode(&res_bytes);
        let usr_uid = URL_SAFE_NO_PAD.encode(&usr_bytes);

        let mk = |ts: i64, etype: i32, t: &[u8], tt: i32, h: &[u8], ht: i32, path: &str| {
            GraphSyncDataPlus {
                data: Some(GraphSyncData {
                    r#type: etype,
                    r#ref: Some(GraphSyncRef {
                        r#type: tt,
                        value: t.to_vec(),
                        name: String::new(),
                    }),
                    parent_ref: Some(GraphSyncRef {
                        r#type: ht,
                        value: h.to_vec(),
                        name: String::new(),
                    }),
                    content: vec![],
                    path: path.to_string(),
                }),
                timestamp: ts,
                actor: None,
            }
        };

        let dumped = vec![
            // Active self-loop allowedSettings DATA edge
            mk(10, 0, &res_bytes, RefType::RftPamMachine as i32, &res_bytes, RefType::RftPamMachine as i32, ""),
            // Active resource -> config LINK edge
            mk(11, 2, &res_bytes, RefType::RftPamMachine as i32, &cfg_bytes, RefType::RftPamNetwork as i32, ""),
            // Active user -> resource ACL edge
            mk(12, 3, &usr_bytes, RefType::RftPamUser as i32, &res_bytes, RefType::RftPamMachine as i32, ""),
            // Previously tombstoned user -> resource ACL edge (must NOT be emitted again)
            mk(13, 3, &dead_usr_bytes, RefType::RftPamUser as i32, &res_bytes, RefType::RftPamMachine as i32, ""),
            mk(14, 4, &dead_usr_bytes, RefType::RftPamUser as i32, &res_bytes, RefType::RftPamMachine as i32, ""),
        ];

        let live_acls = collect_live_acl_users_for_resource(&dumped, &res_uid);
        assert_eq!(live_acls, vec![usr_uid]);

        let mut targets = HashSet::new();
        targets.insert(res_uid);
        let del_edges = build_deletion_edges_for_uids(&dumped, &targets);
        assert_eq!(del_edges.len(), 3, "expected self-loop DATA + LINK + active ACL deletions");
        assert!(del_edges.iter().all(|e| e.r#type == 4));
    }

    #[test]
    fn security_review_secret_precedence_no_update_clobber_and_rate_limit_classification() {
        // 1. Update mode (`allow_generate = false`) must NOT regenerate a password for `generate: true`
        //    so unrelated record updates never clobber existing live credentials.
        let gen_after = json!({ "login": "svc", "generate": true });
        let update_sec =
            resolve_user_secrets_local_with_opts(gen_after.as_object().unwrap(), false).unwrap();
        assert!(
            update_sec.password.is_none(),
            "allow_generate=false must not synthesize a new password on update"
        );
        let create_sec =
            resolve_user_secrets_local_with_opts(gen_after.as_object().unwrap(), true).unwrap();
        assert_eq!(
            create_sec
                .password
                .as_ref()
                .map(|s| s.expose_secret().len()),
            Some(43)
        );

        // 2. Tier-2 `password_env_ref` supersedes plaintext `password` and `generate: true`.
        std::env::set_var("KM_SEC_REVIEW_PW", "tier2-env-wins");
        let precedence_after = json!({
            "login": "svc",
            "password": "plaintext-loses",
            "password_env_ref": "env:KM_SEC_REVIEW_PW",
            "generate": true
        });
        let prec_sec =
            resolve_user_secrets_local_with_opts(precedence_after.as_object().unwrap(), true)
                .unwrap();
        assert_eq!(
            prec_sec.password.as_ref().map(|s| s.expose_secret()),
            Some("tier2-env-wins")
        );
        std::env::remove_var("KM_SEC_REVIEW_PW");

        // 3. Empty env var must fail closed without leaking any secret value.
        std::env::set_var("KM_SEC_REVIEW_EMPTY", "");
        let empty_env_after = json!({ "password_env_ref": "env:KM_SEC_REVIEW_EMPTY" });
        let err = resolve_user_secrets_local_with_opts(empty_env_after.as_object().unwrap(), true)
            .expect_err("empty env var must be rejected");
        assert!(err.to_string().contains("KM_SEC_REVIEW_EMPTY"));
        assert!(err.to_string().contains("empty"));
        std::env::remove_var("KM_SEC_REVIEW_EMPTY");

        // 4. Rate-limit classifier retries transient throttling/5xx/router-403, but fails fast on
        //    deterministic RBAC / auth / validation errors.
        assert!(is_transient_rate_limit_message("HTTP 429 Too Many Requests"));
        assert!(is_transient_rate_limit_message("HTTP 403 rate limit exceeded"));
        assert!(is_transient_rate_limit_message("HTTP 401 rate limit exceeded"));
        assert!(is_transient_rate_limit_message("HTTP 503 Service Temporarily Unavailable"));
        assert!(!is_transient_rate_limit_message("HTTP 403 Forbidden: access_denied"));
        assert!(!is_transient_rate_limit_message("HTTP 403 Forbidden"));
        assert!(!is_transient_rate_limit_message("HTTP 403"));
        assert!(!is_transient_rate_limit_message("403 permission denied on shared folder"));
        assert!(!is_transient_rate_limit_message("401 Unauthorized: session expired"));
        assert!(!is_transient_rate_limit_message("invalid credentials"));
        assert!(!is_transient_rate_limit_message("bad_inputs: validation failed"));

        // 5. `pamDatabase` without explicit `pam_settings` still writes top-level `default_database`.
        let uid_map = HashMap::new();
        let db_only_default = json!({
            "database_type": "postgresql",
            "port": 5432,
            "default_database": "billing_prod"
        });
        let db_ps = build_pam_settings_json_for_create(
            "pamDatabase",
            db_only_default.as_object().unwrap(),
            &uid_map,
        )
        .unwrap()
        .unwrap();
        assert_eq!(db_ps["connection"]["protocol"], json!("postgresql"));
        assert_eq!(db_ps["connection"]["database"], json!("billing_prod"));

        // 6. `build_deletion_edges_for_uids` preserves shared user's edges to live sibling resources
        //    and preserves the PAM config vertex itself.
        use keeper_api::proto::graph_sync::GraphSyncRef;
        let del_res = vec![10u8; 16];
        let live_res = vec![11u8; 16];
        let shared_usr = vec![12u8; 16];
        let cfg = vec![13u8; 16];
        let del_res_uid = URL_SAFE_NO_PAD.encode(&del_res);
        let mk = |ts: i64, etype: i32, t: &[u8], tt: i32, h: &[u8], ht: i32| GraphSyncDataPlus {
            data: Some(GraphSyncData {
                r#type: etype,
                r#ref: Some(GraphSyncRef {
                    r#type: tt,
                    value: t.to_vec(),
                    name: String::new(),
                }),
                parent_ref: Some(GraphSyncRef {
                    r#type: ht,
                    value: h.to_vec(),
                    name: String::new(),
                }),
                content: vec![],
                path: String::new(),
            }),
            timestamp: ts,
            actor: None,
        };
        let dumped = vec![
            mk(1, 0, &cfg, RefType::RftPamNetwork as i32, &cfg, RefType::RftPamNetwork as i32),
            mk(2, 2, &shared_usr, RefType::RftPamUser as i32, &cfg, RefType::RftPamNetwork as i32),
            mk(3, 3, &shared_usr, RefType::RftPamUser as i32, &del_res, RefType::RftPamMachine as i32),
            mk(4, 3, &shared_usr, RefType::RftPamUser as i32, &live_res, RefType::RftPamMachine as i32),
            mk(5, 2, &del_res, RefType::RftPamMachine as i32, &cfg, RefType::RftPamNetwork as i32),
        ];
        let mut targets = HashSet::new();
        targets.insert(del_res_uid);
        let del_edges = build_deletion_edges_for_uids(&dumped, &targets);
        assert_eq!(
            del_edges.len(),
            2,
            "must only delete edges touching del_res (ACL + LINK), never live_res/shared_usr/cfg edges"
        );
    }

    #[test]
    fn rs05_and_rs06_pam_database_name_and_connection_settings_drift_roundtrip() {
        let uid_map = HashMap::new();
        let make_rec = |uid: &str, title: &str, rt: &str, fields: Value| -> Record {
            serde_json::from_value(json!({
                "uid": uid,
                "title": title,
                "record_type": rt,
                "fields": fields,
                "custom_fields": [],
                "version": 3,
                "revision": 1,
                "shared": false,
                "owner": true,
                "can_edit": true,
                "can_share": true,
            }))
            .expect("deserialize test Record")
        };

        // RS-05: pamDatabase with `database_name` (not `default_database`) writes connection.database
        // and reads back cleanly as both `database_name` and `default_database`.
        let db_desired = json!({
            "title": "Analytics DB",
            "database_type": "postgresql",
            "port": 5432,
            "database_name": "df_analytics",
        });
        let db_ps = build_pam_settings_json_for_create(
            "pamDatabase",
            db_desired.as_object().unwrap(),
            &uid_map,
        )
        .unwrap()
        .unwrap();
        assert_eq!(db_ps["connection"]["database"], json!("df_analytics"));

        let db_rec = make_rec(
            "rec_db_1",
            "Analytics DB",
            "pamDatabase",
            json!([
                { "field_type": "databaseType", "label": "", "value": ["postgresql"] },
                { "field_type": "pamSettings", "label": "", "value": [db_ps] }
            ]),
        );
        let db_live = extract_pam_live_payload(&db_rec, "pamDatabase");
        assert_eq!(db_live.get("database_name"), Some(&json!("df_analytics")));
        assert_eq!(db_live.get("default_database"), Some(&json!("df_analytics")));

        // RS-06: SSH `sftp_root_directory` and RBI `session_persistence` extract into `pam_settings`
        // so plan detects mutations instead of silently returning NOOP.
        let ssh_desired = json!({
            "title": "SSH Bastion",
            "host": "10.0.0.10",
            "port": 22,
            "pam_settings": {
                "connection": {
                    "protocol": "ssh",
                    "port": 22,
                    "sftp": {
                        "enable_sftp": true,
                        "sftp_root_directory": "/srv/v1",
                    }
                }
            }
        });
        let ssh_ps = build_pam_settings_json_for_create(
            "pamMachine",
            ssh_desired.as_object().unwrap(),
            &uid_map,
        )
        .unwrap()
        .unwrap();
        let ssh_rec = make_rec(
            "rec_ssh_1",
            "SSH Bastion",
            "pamMachine",
            json!([{ "field_type": "pamSettings", "label": "", "value": [ssh_ps] }]),
        );
        let ssh_live = extract_pam_live_payload(&ssh_rec, "pamMachine");
        let ssh_conn = &ssh_live["pam_settings"]["connection"];
        assert_eq!(ssh_conn["protocol"], json!("ssh"));
        assert_eq!(ssh_conn["port"], json!(22));
        assert_eq!(ssh_conn["sftp_root_directory"], json!("/srv/v1"));
        assert_eq!(ssh_conn["sftp"]["sftp_root_directory"], json!("/srv/v1"));

        // Verify km-core planner: identical -> Noop; mutated sftp_root_directory -> Update!
        let doc_v1 = json!({
            "schema": "pam-environment.v1",
            "name": "rs06-test",
            "resources": [{
                "uid_ref": "mach.ssh",
                "type": "pamMachine",
                "title": "SSH Bastion",
                "host": "10.0.0.10",
                "port": 22,
                "pam_settings": {
                    "connection": {
                        "protocol": "ssh",
                        "port": 22,
                        "sftp": {
                            "sftp_root_directory": "/srv/v1"
                        }
                    }
                }
            }]
        });
        let mut live_payload = ssh_live.clone();
        live_payload.insert("host".into(), json!("10.0.0.10"));
        live_payload.insert("port".into(), json!(22));
        let live_state = json!([{
            "keeper_uid": "rec_ssh_1",
            "title": "SSH Bastion",
            "resource_type": "pamMachine",
            "payload": live_payload,
            "marker": encode_marker("mach.ssh", "rs06-test", "pamMachine", None),
        }]);
        let p_noop = km_core::compute_any_family_plan(
            "pam-environment.v1",
            &doc_v1,
            &live_state,
            "rs06-test",
            false,
            true,
        )
        .unwrap();
        assert_eq!(p_noop.noops().len(), 1, "expected 1 converged machine noop");
        assert_eq!(p_noop.updates().len(), 0, "matching sftp_root_directory must be 0-drift");

        let mut doc_v2 = doc_v1.clone();
        doc_v2["resources"][0]["pam_settings"]["connection"]["sftp"]["sftp_root_directory"] =
            json!("/srv/v2");
        let p_upd = km_core::compute_any_family_plan(
            "pam-environment.v1",
            &doc_v2,
            &live_state,
            "rs06-test",
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            p_upd.updates().len(),
            1,
            "mutated sftp_root_directory must trigger Update"
        );

        // RBI `session_persistence` roundtrip & drift detection
        let rbi_desired = json!({
            "title": "Admin Console",
            "url": "https://console.internal",
            "pam_settings": {
                "connection": {
                    "session_persistence": "user",
                    "allow_file_downloads": false
                }
            }
        });
        let rbi_val = build_rbi_settings_value(rbi_desired.as_object().unwrap(), &uid_map).unwrap();
        let rbi_rec = make_rec(
            "rec_rbi_1",
            "Admin Console",
            "pamRemoteBrowser",
            json!([
                { "field_type": "rbiUrl", "label": "", "value": ["https://console.internal"] },
                { "field_type": "pamRemoteBrowserSettings", "label": "", "value": [rbi_val] }
            ]),
        );
        let rbi_live = extract_pam_live_payload(&rbi_rec, "pamRemoteBrowser");
        assert_eq!(
            rbi_live["pam_settings"]["connection"]["session_persistence"],
            json!("user")
        );
        let rbi_doc_v1 = json!({
            "schema": "pam-environment.v1",
            "name": "rs06-rbi",
            "resources": [{
                "uid_ref": "rbi.console",
                "type": "pamRemoteBrowser",
                "title": "Admin Console",
                "url": "https://console.internal",
                "pam_settings": {
                    "connection": {
                        "session_persistence": "user"
                    }
                }
            }]
        });
        let rbi_live_state = json!([{
            "keeper_uid": "rec_rbi_1",
            "title": "Admin Console",
            "resource_type": "pamRemoteBrowser",
            "payload": rbi_live,
            "marker": encode_marker("rbi.console", "rs06-rbi", "pamRemoteBrowser", None),
        }]);
        let rbi_noop = km_core::compute_any_family_plan(
            "pam-environment.v1",
            &rbi_doc_v1,
            &rbi_live_state,
            "rs06-rbi",
            false,
            true,
        )
        .unwrap();
        assert_eq!(rbi_noop.noops().len(), 1, "expected 1 converged RBI noop");
        assert_eq!(rbi_noop.updates().len(), 0);

        let mut rbi_doc_v2 = rbi_doc_v1.clone();
        rbi_doc_v2["resources"][0]["pam_settings"]["connection"]["session_persistence"] =
            json!("none");
        let rbi_upd = km_core::compute_any_family_plan(
            "pam-environment.v1",
            &rbi_doc_v2,
            &rbi_live_state,
            "rs06-rbi",
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            rbi_upd.updates().len(),
            1,
            "mutated RBI session_persistence must trigger Update"
        );
    }

    #[test]
    fn pam_local_env_maps_to_network_and_rdp_ignore_cert_and_proxy_flags() {
        // 1. environment: local must map to ConfigVariant::Network (pamNetworkConfiguration), never Local
        let local_cfg = json!({
            "title": "Local Gateway Config",
            "environment": "local"
        });
        let variant = build_config_variant(local_cfg.as_object().unwrap());
        assert!(
            matches!(variant, ConfigVariant::Network { .. }),
            "environment: local must map to ConfigVariant::Network, got {variant:?}"
        );

        // 2. Live RDP ignoreCert must normalize into ignore_server_cert for 0-drift replan
        let live_conn = json!({
            "protocol": "rdp",
            "port": "3389",
            "ignoreCert": true
        });
        let converted = convert_live_settings_map(live_conn.as_object().unwrap(), false);
        assert_eq!(converted.get("ignore_server_cert"), Some(&Value::Bool(true)));
        assert_eq!(converted.get("ignore_cert"), Some(&Value::Bool(true)));

        // 3. port_forward JSON patch must preserve allowKeeperRDPProxy / allowKeeperSSHProxy / allowKeeperDBProxy
        let pf = json!({
            "port": 3389,
            "reuse_port": true,
            "allow_keeper_rdp_proxy": true,
            "allow_keeper_ssh_proxy": true,
            "allow_keeper_db_proxy": false
        });
        let pf_json = build_port_forward_json(pf.as_object().unwrap()).expect("portForward json");
        assert_eq!(pf_json.get("allowKeeperRDPProxy"), Some(&Value::Bool(true)));
        assert_eq!(pf_json.get("allowKeeperSSHProxy"), Some(&Value::Bool(true)));
        assert_eq!(pf_json.get("allowKeeperDBProxy"), Some(&Value::Bool(false)));
        let pf_roundtrip = convert_live_settings_map(pf_json.as_object().unwrap(), false);
        assert_eq!(
            pf_roundtrip.get("allow_keeper_rdp_proxy"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            pf_roundtrip.get("allow_keeper_ssh_proxy"),
            Some(&Value::Bool(true))
        );
    }

    #[test]
    fn cnapp_client_secret_env_enforces_purpose_specific_allowlist() {
        for allowed in [
            "KEEPER_CNAPP_CLIENT_SECRET",
            "KEEPER_CNAPP_WIZ_SECRET",
            "KEEPER_CNAPP_PROD_2",
            " KEEPER_CNAPP_CLIENT_SECRET ",
        ] {
            assert!(
                validate_cnapp_client_secret_env(allowed).is_ok(),
                "expected '{allowed}' to be allowed in client_secret_env"
            );
        }
        for rejected in [
            "CI_JOB_TOKEN",
            "CUSTOM_CNAPP_CREDS",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "KEEPER_PASSWORD",
            "KEEPER_CNAPP_",
            "KEEPER_CNAPP_secret",
            "keeper_cnapp_client_secret",
            "KEEPER_CNAPP_FOO-BAR",
            "KEEPER_CNAPP_FOO\nBAR",
            "",
            "   ",
        ] {
            let err = validate_cnapp_client_secret_env(rejected)
                .expect_err(&format!("expected '{rejected}' to be rejected"));
            assert!(
                err.to_string().contains("disallowed environment variable"),
                "unexpected error for '{rejected}': {err}"
            );
        }
    }

    #[test]
    fn unique_name_and_uid_resolution_rejects_duplicates_and_prefers_explicit_uid() {
        // Duplicate shared folders in attacker-first order fail closed.
        let dup_sfs = vec![
            SharedFolderInfo {
                uid: "SF_ATTACKER".to_string(),
                name: "Prod Resources".to_string(),
                default_manage_records: false,
                default_manage_users: false,
                default_can_edit: false,
                default_can_share: false,
                user_count: 0,
                record_count: 0,
            },
            SharedFolderInfo {
                uid: "SF_VICTIM".to_string(),
                name: "prod resources".to_string(),
                default_manage_records: false,
                default_manage_users: false,
                default_can_edit: false,
                default_can_share: false,
                user_count: 0,
                record_count: 0,
            },
        ];
        let personal_same_name = vec![Folder {
            uid: "PERS_ATTACKER".to_string(),
            name: "Prod Resources".to_string(),
            folder_type: "user_folder".to_string(),
            parent_uid: None,
            color: None,
            records: vec![],
            subfolders: vec![],
            shared: false,
        }];
        let by_name = json!({ "name": "Prod Resources" });
        let err = resolve_shared_folder_block_uid_strict(
            by_name.as_object().unwrap(),
            &personal_same_name,
            &dup_sfs,
            "resources",
        )
        .expect_err("duplicate shared folders must fail closed");
        assert!(err.to_string().contains("ambiguous"), "{err}");
        assert!(err.to_string().contains("SF_ATTACKER"), "{err}");
        assert!(err.to_string().contains("SF_VICTIM"), "{err}");
        assert!(!err.to_string().contains("PERS_ATTACKER"), "{err}");

        // Explicit keeper_uid wins even when duplicate names exist.
        let with_uid = json!({ "keeper_uid": "SF_VICTIM", "name": "Prod Resources" });
        assert_eq!(
            resolve_shared_folder_block_uid_strict(
                with_uid.as_object().unwrap(),
                &personal_same_name,
                &dup_sfs,
                "resources",
            )
            .unwrap(),
            Some("SF_VICTIM".to_string())
        );

        // Personal folder alone never binds a shared_folders block.
        assert_eq!(
            resolve_shared_folder_block_uid_strict(
                by_name.as_object().unwrap(),
                &personal_same_name,
                &[],
                "resources",
            )
            .unwrap(),
            None
        );

        // Unique shared folder succeeds even when a personal folder shares its name.
        assert_eq!(
            resolve_shared_folder_block_uid_strict(
                by_name.as_object().unwrap(),
                &personal_same_name,
                &dup_sfs[1..],
                "resources",
            )
            .unwrap(),
            Some("SF_VICTIM".to_string())
        );

        // Discovery helper also fails closed on duplicate shared folders.
        let disc_doc = json!({ "shared_folders": { "resources": { "name": "Prod Resources" } } });
        assert!(
            collect_pam_discovery_folder_uids_strict(None, &disc_doc, &personal_same_name, &dup_sfs)
                .is_err()
        );
        assert!(
            collect_pam_discovery_folder_uids(None, &disc_doc, &personal_same_name, &dup_sfs)
                .is_none()
        );

        // Duplicate gateway/config names reject ambiguity; unique match & exact UID succeed.
        let dup_gws = [("GW_ATTACKER", "gw-prod"), ("GW_VICTIM", "GW-PROD")];
        let gw_err = resolve_unique_name_uid(
            dup_gws.iter().copied(),
            "gw-prod",
            "gateway",
            Some("gw.1"),
            "specify an explicit keeper_uid",
        )
        .expect_err("duplicate gateway names must fail closed");
        assert!(gw_err.to_string().contains("ambiguous"), "{gw_err}");
        assert_eq!(
            resolve_unique_name_uid(
                dup_gws[1..].iter().copied(),
                "gw-prod",
                "gateway",
                Some("gw.1"),
                "specify an explicit keeper_uid",
            )
            .unwrap(),
            Some("GW_VICTIM".to_string())
        );

        // Exact UID wins over an attacker entry whose name equals the victim's UID.
        let spoofed_name = [("GW_ATTACKER", "GW_VICTIM"), ("GW_VICTIM", "real-gw")];
        assert_eq!(
            resolve_unique_uid_or_name(
                spoofed_name.iter().copied(),
                "GW_VICTIM",
                "gateway",
                "specify an explicit gateway_uid",
            )
            .unwrap(),
            Some("GW_VICTIM".to_string())
        );
        assert!(resolve_unique_uid_or_name(
            dup_gws.iter().copied(),
            "gw-prod",
            "gateway",
            "specify an explicit gateway_uid",
        )
        .is_err());

        // Duplicate child subfolders under the same parent fail closed.
        let dup_children = vec![
            Folder {
                uid: "SUB_ATTACKER".to_string(),
                name: "Linux".to_string(),
                folder_type: "shared_folder_folder".to_string(),
                parent_uid: Some("SF_ROOT".to_string()),
                color: None,
                records: vec![],
                subfolders: vec![],
                shared: true,
            },
            Folder {
                uid: "SUB_VICTIM".to_string(),
                name: "linux".to_string(),
                folder_type: "shared_folder_folder".to_string(),
                parent_uid: Some("SF_ROOT".to_string()),
                color: None,
                records: vec![],
                subfolders: vec![],
                shared: true,
            },
        ];
        assert!(
            resolve_unique_child_folder_uid(&dup_children, "SF_ROOT", "Linux").is_err(),
            "duplicate child subfolders must fail closed"
        );
        assert_eq!(
            resolve_unique_child_folder_uid(&dup_children[1..], "SF_ROOT", "Linux").unwrap(),
            Some("SUB_VICTIM".to_string())
        );
    }

    #[test]
    fn pam_create_batch_1to1_rejects_empty_partial_dup_and_unexpected() {
        let mk_rec = |uid: &str, uref: &str, folder: &str, title: &str| Record {
            uid: uid.to_string(),
            title: title.to_string(),
            record_type: "pamUser".to_string(),
            login: None,
            password: None,
            url: None,
            notes: None,
            folder_uid: Some(folder.to_string()),
            folder_uids: vec![folder.to_string()],
            fields: vec![],
            custom_fields: vec![keeper_sdk::RecordField {
                field_type: "text".to_string(),
                label: MARKER_FIELD_LABEL.to_string(),
                value: vec![json!(serde_json::to_string(&json!({"uid_ref": uref})).unwrap())],
            }],
            version: 3,
            revision: 1,
            shared: false,
            owner: true,
            can_edit: true,
            can_share: true,
            color: None,
        };
        let metas = vec![
            (0usize, "pam.u1".to_string(), "F1".to_string(), "User 1".to_string()),
            (1usize, "pam.u2".to_string(), "F1".to_string(), "User 2".to_string()),
        ];

        let r1 = mk_rec("UID1", "pam.u1", "F1", "User 1");
        let r2 = mk_rec("UID2", "pam.u2", "F1", "User 2");
        let r_extra = mk_rec("UIDX", "pam.extra", "F1", "Extra");

        let ok = verify_pam_create_batch_1to1("pam create", &metas, &[r1.clone(), r2.clone()], 2)
            .expect("exact 1:1 must succeed");
        assert_eq!(ok[&0], "UID1");
        assert_eq!(ok[&1], "UID2");

        assert!(verify_pam_create_batch_1to1("pam create", &metas, &[], 2).is_err());
        assert!(verify_pam_create_batch_1to1("pam create", &metas, std::slice::from_ref(&r1), 2).is_err());
        assert!(verify_pam_create_batch_1to1("pam create", &metas, &[r1.clone(), r1.clone()], 2).is_err());
        assert!(verify_pam_create_batch_1to1("pam create", &metas, &[r1.clone(), r2.clone(), r_extra], 2).is_err());
        assert!(verify_pam_create_batch_1to1("pam create", &metas, &[r1, r2], 3).is_err());
    }
}

/// Verify exact 1:1 correspondence between requested PAM batch-create entries and returned
/// SDK `Record` objects before callers record any `uid_map` or outcome mutations.
fn verify_pam_create_batch_1to1(
    op_label: &str,
    metas: &[(usize, String, String, String)],
    created: &[Record],
    reported_total: usize,
) -> Result<std::collections::BTreeMap<usize, String>, KmError> {
    if reported_total != metas.len() {
        return Err(KmError::capability(
            format!(
                "{op_label} total mismatch (expected {}, reported {reported_total})",
                metas.len()
            ),
            None,
        ));
    }
    if created.len() != metas.len() {
        return Err(KmError::capability(
            format!(
                "{op_label} returned {} record(s) for {} requested item(s)",
                created.len(),
                metas.len()
            ),
            None,
        ));
    }
    let expected_refs: HashSet<&str> = metas.iter().map(|(_, u, _, _)| u.as_str()).collect();
    let expected_ft: HashSet<(&str, &str)> = metas
        .iter()
        .map(|(_, _, f, t)| (f.as_str(), t.as_str()))
        .collect();
    let mut seen_uids: HashSet<&str> = HashSet::new();
    let mut by_marker_ref: HashMap<String, String> = HashMap::new();
    let mut by_folder_title: HashMap<(String, String), String> = HashMap::new();

    for rec in created {
        let uid = rec.uid.trim();
        if uid.is_empty() {
            return Err(KmError::capability(
                format!("{op_label} returned created record with empty UID"),
                None,
            ));
        }
        if !seen_uids.insert(uid) {
            return Err(KmError::capability(
                format!("{op_label} returned duplicate record UID '{uid}'"),
                None,
            ));
        }
        let marker_ref = extract_marker(rec)
            .and_then(|m| non_empty_str(m.get("uid_ref")).map(ToOwned::to_owned));
        let ft_key = (rec.folder_uid.clone().unwrap_or_default(), rec.title.clone());
        let matched_ref = marker_ref
            .as_deref()
            .is_some_and(|mr| expected_refs.contains(mr));
        let matched_ft = expected_ft.contains(&(ft_key.0.as_str(), ft_key.1.as_str()));
        if !matched_ref && !matched_ft {
            return Err(KmError::capability(
                format!("{op_label} returned unexpected record UID '{uid}'"),
                None,
            ));
        }
        if let Some(mr) = marker_ref {
            if by_marker_ref.insert(mr.clone(), uid.to_string()).is_some() {
                return Err(KmError::capability(
                    format!("{op_label} returned duplicate marker uid_ref '{mr}'"),
                    None,
                ));
            }
        }
        if by_folder_title.insert(ft_key.clone(), uid.to_string()).is_some() {
            return Err(KmError::capability(
                format!("{op_label} returned duplicate (folder, title) for '{}'", ft_key.1),
                None,
            ));
        }
    }

    let mut assigned: std::collections::BTreeMap<usize, String> = std::collections::BTreeMap::new();
    let mut consumed_uids: HashSet<String> = HashSet::new();
    for (idx, uref, target_f, title) in metas {
        let uid = by_marker_ref
            .remove(uref)
            .or_else(|| by_folder_title.remove(&(target_f.clone(), title.clone())))
            .ok_or_else(|| {
                KmError::capability(
                    format!("{op_label} did not return UID for '{uref}'"),
                    None,
                )
            })?;
        if !consumed_uids.insert(uid.clone()) {
            return Err(KmError::capability(
                format!("{op_label} mapped duplicate UID '{uid}' to '{uref}'"),
                None,
            ));
        }
        assigned.insert(*idx, uid);
    }
    Ok(assigned)
}
