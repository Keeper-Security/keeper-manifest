#![allow(unexpected_cfgs)]
//! Live `keeper-sdk` (`KprProvider`) discovery and apply handlers for Domain Slice 1:
//! - `keeper-vault-sharing.v1` (folders, shared folders, record shares, shared-folder ACLs)
//! - `keeper-drive.v1` (`#[cfg(feature = "nsf")]` Keeper Drive / Nested Share Folders)
//! - `keeper-manifest-spec.v1`
//! - `agentic-skill-policy.v1`
//! - `mcp-server-allowlist.v1`
//! - `secret-scanner-bridge.v1`
//! - `mcp-secrets-binding.v1`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use keeper_sdk::{
    DefaultPermissions, ErrorKind, Folder, Keeper, Record, RecordPermissions, UserPermissions,
};
use serde_json::{Map, Value, json};

use km_core::{
    ApplyOutcome, Change, ChangeKind, MANAGER_NAME, MARKER_FIELD_LABEL, MARKER_VERSION, Plan,
    decode_marker, encode_marker, field_label_eq, is_ownership_marker_label,
    is_supported_marker_manager_name, redact_str, serialize_marker, stable_uid, utc_timestamp,
};
use crate::kpr_common::{make_outcome, ordered_plan_changes, record_in_scope, sidecar_get_marker};
use km_schema::{KmError, commander_vault_record_type};
use km_core::domains_vault_sharing_drive::drive_leaf_uid;
#[cfg(any(feature = "nsf", test))]
use km_core::domains_vault_sharing_drive::DriveRefIndex;

const SLICE1_FAMILIES: &[&str] = &[
    "keeper-vault-sharing.v1",
    "keeper-drive.v1",
    "keeper-manifest-spec.v1",
    "agentic-skill-policy.v1",
    "mcp-server-allowlist.v1",
    "secret-scanner-bridge.v1",
    "mcp-secrets-binding.v1",
];

const SHARING_SIDECAR_PREFIX: &str = "__km_sharing_state:";
const SHARING_MARKER_TITLE_PREFIX: &str = "Keeper Manifest sharing marker";
const SHARING_PAYLOAD_FIELD_LABEL: &str = "keeper_declarative_payload";
const SHARING_DEFAULT_MANIFEST_NAME: &str = "vault-sharing";
const SHARING_PROJECT_FOLDER_ENV: &str = "KEEPER_MANIFEST_PROJECT_FOLDER_NAME";
const SHARING_DEFAULT_PROJECT_FOLDER: &str = "keeper-manifest";
const SHARING_RESOURCE_TYPES: &[&str] = &[
    "sharing_folder",
    "sharing_shared_folder",
    "sharing_record_share",
    "sharing_share_folder",
];

/// Discover live Keeper state for any of the 7 Slice 1 manifest families.
/// Returns `Ok(None)` when `family` does not belong to Slice 1.
pub async fn discover_slice1_live(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    manifest_name: &str,
) -> Result<Option<Value>, KmError> {
    if !SLICE1_FAMILIES.contains(&family) {
        return Ok(None);
    }
    let state = match family {
        "keeper-vault-sharing.v1" => {
            discover_vault_sharing(keeper, folder_uid, doc, manifest_name).await?
        }
        "keeper-drive.v1" => discover_keeper_drive(keeper, folder_uid, doc, manifest_name).await?,
        "keeper-manifest-spec.v1"
        | "agentic-skill-policy.v1"
        | "mcp-server-allowlist.v1"
        | "secret-scanner-bridge.v1" => {
            discover_marked_vault_collection(keeper, folder_uid, family, manifest_name).await?
        }
        "mcp-secrets-binding.v1" => {
            discover_mcp_secrets_binding(keeper, folder_uid, manifest_name).await?
        }
        _ => return Ok(None),
    };
    Ok(Some(state))
}

/// Apply a computed [`Plan`] against live Keeper APIs for any of the 7 Slice 1 families.
/// Returns `Ok(None)` when `family` does not belong to Slice 1.
pub async fn apply_slice1_live(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
    workdir: Option<&Path>,
) -> Result<Option<Vec<ApplyOutcome>>, KmError> {
    if !SLICE1_FAMILIES.contains(&family) {
        return Ok(None);
    }
    let scope = crate::write_gate::derive_provider_scope(keeper, folder_uid, None, false);
    crate::write_gate::verify_active_session_scope(
        &scope,
        keeper,
        None,
        folder_uid,
        doc.get("target_mc"),
    )?;
    let outcomes = match family {
        "keeper-vault-sharing.v1" => {
            apply_vault_sharing(keeper, folder_uid, doc, plan, dry_run).await?
        }
        "keeper-drive.v1" => {
            apply_keeper_drive(keeper, folder_uid, doc, plan, dry_run, workdir).await?
        }
        "keeper-manifest-spec.v1"
        | "agentic-skill-policy.v1"
        | "mcp-server-allowlist.v1"
        | "secret-scanner-bridge.v1" => {
            apply_marked_vault_collection(keeper, folder_uid, family, plan, dry_run).await?
        }
        "mcp-secrets-binding.v1" => {
            apply_mcp_secrets_binding(keeper, folder_uid, plan, dry_run).await?
        }
        _ => return Ok(None),
    };
    Ok(Some(outcomes))
}

// ============================================================================
// Shared Helpers & Sidecar Marker Index
// ============================================================================

fn sdk_to_km_error(err: keeper_sdk::Error) -> KmError {
    let msg = redact_str(&err.to_string());
    let next_action = match err.kind() {
        ErrorKind::Config
        | ErrorKind::ConfigNotFound
        | ErrorKind::InvalidCredentials
        | ErrorKind::SessionExpired => {
            Some("verify Keeper credentials / commander-config.json and write permissions".into())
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

fn non_empty_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_marker_from_sdk_record(rec: &Record) -> Option<Map<String, Value>> {
    for cf in &rec.custom_fields {
        if is_ownership_marker_label(&cf.label) || is_ownership_marker_label(&cf.field_type) {
            if let Some(raw) = cf.first_value_str() {
                if let Some(m) = decode_marker(raw) {
                    return Some(m);
                }
                if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw.trim()) {
                    if obj.contains_key("manager")
                        || obj.contains_key("uid_ref")
                        || obj.contains_key("manifest")
                        || obj.contains_key("family")
                    {
                        return Some(obj);
                    }
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
struct SidecarState {
    record_uid: Option<String>,
    entries: BTreeMap<String, Map<String, Value>>,
}

impl SidecarState {
    fn from_records(records: &[Record], folder_uid: Option<&str>, title: &str) -> Self {
        for rec in records {
            if !rec.owner || !record_in_scope(rec, folder_uid) || rec.title != title {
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
            return Self {
                record_uid: Some(rec.uid.clone()),
                entries,
            };
        }
        Self::default()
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
        folder_uid: Option<&str>,
        title: &str,
        manifest_name: &str,
    ) -> Result<(), KmError> {
        let target_folder = folder_uid.map(str::trim).filter(|s| !s.is_empty());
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
            let mut rb = keeper
                .vault()
                .records()
                .create()
                .title(title)
                .record_type(&rtype)
                .notes(&notes)
                .set_custom_field_value("text", MARKER_FIELD_LABEL, marker_str);
            if let Some(tf) = target_folder {
                rb = rb.folder(tf);
            }
            rb.save().await.map_err(sdk_to_km_error)?;
        }
        Ok(())
    }
}

fn compute_folder_paths(folders: &[Folder]) -> HashMap<String, String> {
    let by_uid: HashMap<&str, &Folder> = folders.iter().map(|f| (f.uid.as_str(), f)).collect();
    let mut out = HashMap::with_capacity(folders.len());
    for f in folders {
        let mut segments = vec![f.name.trim_matches('/').to_string()];
        let mut cursor = f.parent_uid.as_deref();
        let mut guard = 0usize;
        while let Some(puid) = cursor {
            if guard > 32 {
                break;
            }
            guard += 1;
            if let Some(pf) = by_uid.get(puid) {
                segments.push(pf.name.trim_matches('/').to_string());
                cursor = pf.parent_uid.as_deref();
            } else {
                break;
            }
        }
        segments.reverse();
        out.insert(f.uid.clone(), format!("/{}", segments.join("/")));
    }
    out
}

fn leaf_folder_name(path_or_name: &str) -> String {
    let trimmed = path_or_name.trim().trim_matches('/');
    trimmed
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(path_or_name.trim())
        .to_string()
}

fn normalize_sharing_path(path_or_name: &str) -> String {
    let trimmed = path_or_name.trim().trim_matches('/');
    format!("/{}", trimmed.to_ascii_lowercase())
}

fn parent_sharing_path(path_or_name: &str) -> Option<String> {
    let trimmed = path_or_name.trim().trim_matches('/');
    let (parent, _) = trimmed.rsplit_once('/')?;
    let parent = parent.trim().trim_matches('/');
    if parent.is_empty() {
        None
    } else {
        Some(format!("/{}", parent.to_ascii_lowercase()))
    }
}

fn strip_sharing_ref(raw: &str) -> &str {
    raw.strip_prefix("keeper-vault-sharing:folders:")
        .or_else(|| raw.strip_prefix("keeper-vault-sharing:shared_folders:"))
        .or_else(|| raw.strip_prefix("keeper-vault:records:"))
        .unwrap_or(raw)
        .trim()
}

// ============================================================================
// Family 1: `keeper-vault-sharing.v1`
// ============================================================================

fn explicit_sharing_manifest_name(doc: &Value) -> Option<&str> {
    doc.as_object()
        .and_then(|o| non_empty_str(o, "name"))
        .or_else(|| {
            doc.get("metadata")
                .and_then(Value::as_object)
                .and_then(|m| non_empty_str(m, "name"))
        })
}

fn sharing_marker_manifest_name<'a>(doc: &'a Value, fallback_manifest_name: &'a str) -> &'a str {
    explicit_sharing_manifest_name(doc)
        .or_else(|| {
            let trimmed = fallback_manifest_name.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        })
        .unwrap_or(SHARING_DEFAULT_MANIFEST_NAME)
}

fn sharing_accepted_manifest_names(doc: &Value, manifest_name: &str) -> Vec<String> {
    if let Some(explicit) = explicit_sharing_manifest_name(doc) {
        return vec![explicit.to_string()];
    }
    let trimmed = manifest_name.trim();
    if !trimmed.is_empty() {
        return vec![trimmed.to_string()];
    }
    vec![SHARING_DEFAULT_MANIFEST_NAME.to_string()]
}

fn sharing_project_folder_name() -> String {
    std::env::var(SHARING_PROJECT_FOLDER_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| SHARING_DEFAULT_PROJECT_FOLDER.to_string())
}

fn find_sharing_project_folder_uid(folders: &[Folder], sf_uids: &HashSet<&str>) -> Option<String> {
    let target = sharing_project_folder_name();
    folders
        .iter()
        .find(|f| {
            !sf_uids.contains(f.uid.as_str())
                && f.parent_uid.is_none()
                && f.name.trim() == target
        })
        .map(|f| f.uid.clone())
}

fn extract_sharing_payload_from_sdk_record(rec: &Record) -> Option<Map<String, Value>> {
    for cf in &rec.custom_fields {
        if cf.label.trim().eq_ignore_ascii_case(SHARING_PAYLOAD_FIELD_LABEL)
            || cf
                .field_type
                .trim()
                .eq_ignore_ascii_case(SHARING_PAYLOAD_FIELD_LABEL)
        {
            if let Some(raw) = cf.first_value_str() {
                if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw.trim()) {
                    return Some(obj);
                }
            }
        }
    }
    None
}

fn is_sharing_marker_record_marker(marker: &Map<String, Value>) -> bool {
    marker
        .get("resource_type")
        .and_then(Value::as_str)
        .is_some_and(|rt| SHARING_RESOURCE_TYPES.contains(&rt))
}

fn sharing_marker_record_in_scope(
    rec: &Record,
    folder_uid: Option<&str>,
    project_folder_uid: Option<&str>,
) -> bool {
    match folder_uid {
        None => true,
        Some(target) => {
            record_in_scope(rec, Some(target))
                || project_folder_uid.is_some_and(|pf| record_in_scope(rec, Some(pf)))
        }
    }
}

fn serialize_sorted_json_map(map: &Map<String, Value>) -> String {
    let sorted: BTreeMap<&String, &Value> = map.iter().collect();
    serde_json::to_string(&sorted).unwrap_or_else(|_| "{}".to_string())
}

#[derive(Debug, Clone, Default)]
struct SharingOwnershipIndex {
    legacy_sidecars: Vec<(String, SidecarState, bool)>,
    entries: HashMap<String, (String, Map<String, Value>)>,
    marker_records_by_key: HashMap<String, Vec<String>>,
    marker_records_by_uid_ref: HashMap<(String, String), Vec<String>>,
}

impl SharingOwnershipIndex {
    #[allow(clippy::too_many_arguments)]
    fn build(
        records: &[Record],
        folders: &[Folder],
        sf_uids: &HashSet<&str>,
        sf_name_by_uid: &HashMap<String, String>,
        folder_uid: Option<&str>,
        doc: &Value,
        manifest_name: &str,
        rec_uid_by_ref: &HashMap<String, String>,
    ) -> Self {
        let mut idx = Self::default();
        let accepted = sharing_accepted_manifest_names(doc, manifest_name);
        let accepted_set: HashSet<&str> = accepted.iter().map(String::as_str).collect();

        // 1. Load any legacy RS SidecarState records (`__km_sharing_state:<manifest>`)
        for mf in &accepted {
            let title = format!("{SHARING_SIDECAR_PREFIX}{mf}");
            let sc = SidecarState::from_records(records, folder_uid, &title);
            if sc.record_uid.is_some() {
                for (k, m) in &sc.entries {
                    if let Some(uref) = non_empty_str(m, "uid_ref") {
                        idx.entries
                            .entry(k.clone())
                            .or_insert_with(|| (uref.to_string(), m.clone()));
                    }
                }
                idx.legacy_sidecars.push((title, sc, false));
            }
        }

        // Lookup tables for fallback resolution when payload omits keeper_uid
        let folder_paths = compute_folder_paths(folders);
        let mut folder_uid_by_path: HashMap<String, String> = HashMap::new();
        for f in folders {
            if sf_uids.contains(f.uid.as_str()) {
                continue;
            }
            if let Some(p) = folder_paths.get(&f.uid) {
                folder_uid_by_path.insert(normalize_sharing_path(p), f.uid.clone());
            }
        }
        let mut sf_uid_by_norm_name: HashMap<String, String> = HashMap::new();
        for (uid, name) in sf_name_by_uid {
            sf_uid_by_norm_name.insert(normalize_sharing_path(name), uid.clone());
        }

        let project_folder_uid = find_sharing_project_folder_uid(folders, sf_uids);

        // 2. Discover Python / cross-runtime per-resource sharing marker records
        //    ("Keeper Manifest sharing marker: <manifest>: <uid_ref>")
        #[allow(clippy::type_complexity)]
        let mut parsed_markers: Vec<(&Record, String, String, Map<String, Value>, Map<String, Value>)> =
            Vec::new();
        for rec in records {
            if !sharing_marker_record_in_scope(rec, folder_uid, project_folder_uid.as_deref()) {
                continue;
            }
            let Some(marker) = extract_marker_from_sdk_record(rec) else {
                continue;
            };
            let Some(mgr) = non_empty_str(&marker, "manager") else {
                continue;
            };
            if !is_supported_marker_manager_name(mgr) {
                continue;
            }
            if let Some(ver) = marker.get("version").filter(|v| !v.is_null()) {
                if ver.as_str() != Some(MARKER_VERSION) {
                    continue;
                }
            }
            let Some(rt) = non_empty_str(&marker, "resource_type") else {
                continue;
            };
            if !SHARING_RESOURCE_TYPES.contains(&rt) {
                continue;
            }
            let Some(mf) = non_empty_str(&marker, "manifest") else {
                continue;
            };
            if !accepted_set.contains(mf) {
                continue;
            }
            let Some(uid_ref) = non_empty_str(&marker, "uid_ref") else {
                continue;
            };
            let payload = extract_sharing_payload_from_sdk_record(rec).unwrap_or_default();
            parsed_markers.push((
                rec,
                rt.to_string(),
                uid_ref.to_string(),
                marker,
                payload,
            ));
        }

        // Pass A: folders & shared_folders (also populates sf_uid_by_ref for Pass B)
        let mut sf_uid_by_ref: HashMap<String, String> = HashMap::new();
        for (rec, rt, uid_ref, marker, payload) in &parsed_markers {
            match rt.as_str() {
                "sharing_folder" => {
                    let kuid = non_empty_str(payload, "keeper_uid")
                        .or_else(|| non_empty_str(payload, "folder_uid"))
                        .map(ToOwned::to_owned)
                        .or_else(|| {
                            non_empty_str(payload, "path").and_then(|p| {
                                folder_uid_by_path.get(&normalize_sharing_path(p)).cloned()
                            })
                        });
                    idx.record_marker_uid_ref(rt, uid_ref, &rec.uid);
                    if let Some(k) = kuid {
                        let key = format!("folder:{k}");
                        idx.insert_marker_entry(key, uid_ref.clone(), marker.clone(), &rec.uid);
                    }
                }
                "sharing_shared_folder" => {
                    let kuid = non_empty_str(payload, "keeper_uid")
                        .or_else(|| non_empty_str(payload, "shared_folder_uid"))
                        .or_else(|| non_empty_str(payload, "folder_uid"))
                        .map(ToOwned::to_owned)
                        .or_else(|| {
                            non_empty_str(payload, "name")
                                .or_else(|| non_empty_str(payload, "path"))
                                .and_then(|p| {
                                    sf_uid_by_norm_name.get(&normalize_sharing_path(p)).cloned()
                                })
                        });
                    idx.record_marker_uid_ref(rt, uid_ref, &rec.uid);
                    if let Some(k) = kuid {
                        sf_uid_by_ref.insert(uid_ref.clone(), k.clone());
                        sf_uid_by_ref.insert(
                            format!("keeper-vault-sharing:shared_folders:{uid_ref}"),
                            k.clone(),
                        );
                        let key = format!("sf:{k}");
                        idx.insert_marker_entry(key, uid_ref.clone(), marker.clone(), &rec.uid);
                    }
                }
                _ => {}
            }
        }

        // Pass B: record shares & shared-folder ACLs
        for (rec, rt, uid_ref, marker, payload) in &parsed_markers {
            match rt.as_str() {
                "sharing_record_share" => {
                    idx.record_marker_uid_ref(rt, uid_ref, &rec.uid);
                    let email = non_empty_str(payload, "user_email")
                        .or_else(|| {
                            payload
                                .get("grantee")
                                .and_then(Value::as_object)
                                .and_then(|g| non_empty_str(g, "user_email"))
                        })
                        .map(|s| s.to_lowercase());
                    let ruid = non_empty_str(payload, "record_uid")
                        .map(ToOwned::to_owned)
                        .or_else(|| {
                            non_empty_str(payload, "record_uid_ref").and_then(|rref| {
                                rec_uid_by_ref
                                    .get(rref)
                                    .or_else(|| rec_uid_by_ref.get(strip_sharing_ref(rref)))
                                    .cloned()
                            })
                        })
                        .or_else(|| {
                            non_empty_str(payload, "keeper_uid").and_then(|k| {
                                k.split_once('|').map(|(left, _)| left.to_string())
                            })
                        });
                    if let (Some(r), Some(em)) = (ruid, email) {
                        let key = format!("rec_share:{r}:{em}");
                        idx.insert_marker_entry(key, uid_ref.clone(), marker.clone(), &rec.uid);
                    }
                }
                "sharing_share_folder" => {
                    idx.record_marker_uid_ref(rt, uid_ref, &rec.uid);
                    let sf_uid = non_empty_str(payload, "shared_folder_uid")
                        .map(ToOwned::to_owned)
                        .or_else(|| {
                            non_empty_str(payload, "shared_folder_uid_ref").and_then(|sref| {
                                sf_uid_by_ref
                                    .get(sref)
                                    .or_else(|| sf_uid_by_ref.get(strip_sharing_ref(sref)))
                                    .cloned()
                            })
                        })
                        .or_else(|| {
                            non_empty_str(payload, "keeper_uid").and_then(|k| {
                                k.split_once('|').map(|(left, _)| left.to_string())
                            })
                        });
                    if let Some(sfu) = sf_uid {
                        let kind = non_empty_str(payload, "kind").unwrap_or("grantee");
                        let key = if kind == "record" {
                            non_empty_str(payload, "record_uid")
                                .map(ToOwned::to_owned)
                                .or_else(|| {
                                    non_empty_str(payload, "record_uid_ref").and_then(|rref| {
                                        rec_uid_by_ref
                                            .get(rref)
                                            .or_else(|| rec_uid_by_ref.get(strip_sharing_ref(rref)))
                                            .cloned()
                                    })
                                })
                                .map(|ruid| format!("sf_rec:{sfu}:{ruid}"))
                        } else if let Some(em) = non_empty_str(payload, "user_email").or_else(|| {
                            payload
                                .get("grantee")
                                .and_then(Value::as_object)
                                .and_then(|g| non_empty_str(g, "user_email"))
                        }) {
                            Some(format!("sf_user:{sfu}:{}", em.to_lowercase()))
                        } else {
                            non_empty_str(payload, "team_uid_ref")
                                .or_else(|| {
                                    payload
                                        .get("grantee")
                                        .and_then(Value::as_object)
                                        .and_then(|g| non_empty_str(g, "team_uid_ref"))
                                })
                                .map(|t| format!("sf_team:{sfu}:{t}"))
                        };
                        if let Some(k) = key {
                            idx.insert_marker_entry(k, uid_ref.clone(), marker.clone(), &rec.uid);
                        }
                    }
                }
                _ => {}
            }
        }

        idx
    }

    fn record_marker_uid_ref(&mut self, resource_type: &str, uid_ref: &str, rec_uid: &str) {
        let entry = self
            .marker_records_by_uid_ref
            .entry((resource_type.to_string(), uid_ref.to_string()))
            .or_default();
        if !entry.iter().any(|u| u == rec_uid) {
            entry.push(rec_uid.to_string());
        }
    }

    fn insert_marker_entry(
        &mut self,
        key: String,
        uid_ref: String,
        marker: Map<String, Value>,
        rec_uid: &str,
    ) {
        self.entries.insert(key.clone(), (uid_ref, marker));
        let list = self.marker_records_by_key.entry(key).or_default();
        if !list.iter().any(|u| u == rec_uid) {
            list.push(rec_uid.to_string());
        }
    }

    fn get_marker(&self, key: &str) -> Option<(String, Map<String, Value>)> {
        self.entries.get(key).cloned()
    }

    fn first_marker_record_uid(&self, key: &str, resource_type: &str, uid_ref: &str) -> Option<String> {
        self.marker_records_by_key
            .get(key)
            .and_then(|v| v.first())
            .or_else(|| {
                self.marker_records_by_uid_ref
                    .get(&(resource_type.to_string(), uid_ref.to_string()))
                    .and_then(|v| v.first())
            })
            .cloned()
    }

    fn take_marker_record_uids(
        &mut self,
        key: &str,
        resource_type: &str,
        uid_ref: &str,
    ) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(uids) = self.marker_records_by_key.remove(key) {
            for u in uids {
                if !out.iter().any(|x| x == &u) {
                    out.push(u);
                }
            }
        }
        if !uid_ref.is_empty() {
            if let Some(uids) = self
                .marker_records_by_uid_ref
                .remove(&(resource_type.to_string(), uid_ref.to_string()))
            {
                for u in uids {
                    if !out.iter().any(|x| x == &u) {
                        out.push(u);
                    }
                }
            }
        }
        out
    }

    fn remove_key(&mut self, key: &str) {
        self.entries.remove(key);
        for (_, sc, dirty) in &mut self.legacy_sidecars {
            if sc.entries.contains_key(key) {
                sc.remove(key);
                *dirty = true;
            }
        }
    }

    async fn persist_legacy_sidecars(
        &self,
        keeper: &Keeper,
        folder_uid: Option<&str>,
        manifest_name: &str,
    ) -> Result<(), KmError> {
        for (title, sc, dirty) in &self.legacy_sidecars {
            if *dirty {
                sc.persist(keeper, folder_uid, title, manifest_name).await?;
            }
        }
        Ok(())
    }
}

async fn ensure_sharing_marker_folder(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    cached: &mut Option<String>,
    folders: &[Folder],
    sf_uids: &HashSet<&str>,
) -> Result<Option<String>, KmError> {
    if let Some(u) = folder_uid.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(u.to_string()));
    }
    if let Some(ref existing) = *cached {
        return Ok(Some(existing.clone()));
    }
    if let Some(found) = find_sharing_project_folder_uid(folders, sf_uids) {
        *cached = Some(found.clone());
        return Ok(Some(found));
    }
    let proj_name = sharing_project_folder_name();
    let created = keeper
        .vault()
        .folders()
        .create()
        .name(&proj_name)
        .save()
        .await
        .map_err(sdk_to_km_error)?;
    *cached = Some(created.uid.clone());
    Ok(Some(created.uid))
}

#[allow(clippy::too_many_arguments)]
async fn upsert_py_sharing_marker_record(
    keeper: &Keeper,
    ownership: &mut SharingOwnershipIndex,
    marker_folder_uid: Option<&str>,
    key: String,
    uid_ref: &str,
    marker_manifest: &str,
    resource_type: &str,
    parent_uid_ref: Option<&str>,
    mut payload: Map<String, Value>,
) -> Result<(), KmError> {
    payload.remove("marker");
    payload.remove("_sidecar_uid");
    payload.insert("uid_ref".into(), Value::String(uid_ref.to_string()));
    payload.insert(
        "resource_type".into(),
        Value::String(resource_type.to_string()),
    );

    let mut marker = encode_marker(uid_ref, marker_manifest, resource_type, None);
    if let Some(p) = parent_uid_ref.map(str::trim).filter(|s| !s.is_empty()) {
        marker.insert("parent_uid_ref".into(), Value::String(p.to_string()));
    }
    let marker_val = Value::String(serialize_marker(&marker));
    let payload_val = Value::String(serialize_sorted_json_map(&payload));
    let title = format!("{SHARING_MARKER_TITLE_PREFIX}: {marker_manifest}: {uid_ref}");

    let rec_uid = if let Some(existing_uid) =
        ownership.first_marker_record_uid(&key, resource_type, uid_ref)
    {
        keeper
            .vault()
            .records()
            .update(&existing_uid)
            .title(&title)
            .set_custom_field_value("text", MARKER_FIELD_LABEL, marker_val)
            .set_custom_field_value("text", SHARING_PAYLOAD_FIELD_LABEL, payload_val)
            .save()
            .await
            .map_err(sdk_to_km_error)?;
        existing_uid
    } else {
        let mut rb = keeper
            .vault()
            .records()
            .create()
            .title(&title)
            .record_type("login")
            .set_field("login", Value::String("keeper-manifest-sharing-marker".into()))
            .set_custom_field_value("text", MARKER_FIELD_LABEL, marker_val)
            .set_custom_field_value("text", SHARING_PAYLOAD_FIELD_LABEL, payload_val);
        if let Some(mf) = marker_folder_uid.map(str::trim).filter(|s| !s.is_empty()) {
            rb = rb.folder(mf);
        }
        let created = rb.save().await.map_err(sdk_to_km_error)?;
        created.uid
    };

    ownership.remove_key(&key);
    ownership.record_marker_uid_ref(resource_type, uid_ref, &rec_uid);
    ownership.insert_marker_entry(key, uid_ref.to_string(), marker, &rec_uid);
    Ok(())
}

async fn delete_py_sharing_marker_records(
    keeper: &Keeper,
    ownership: &mut SharingOwnershipIndex,
    key: &str,
    resource_type: &str,
    uid_ref: &str,
) -> Result<(), KmError> {
    let scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
    let rec_uids = ownership.take_marker_record_uids(key, resource_type, uid_ref);
    for ruid in rec_uids {
        let rec = match keeper.vault().records().get(&ruid).await {
            Ok(r) => r,
            Err(err) => {
                let msg = err.to_string().to_ascii_lowercase();
                if msg.contains("not found") || msg.contains("does not exist") {
                    continue;
                }
                return Err(sdk_to_km_error(err));
            }
        };
        let ev = crate::write_gate::ProviderWriteEvidence::from_sdk_record(
            &scope,
            &rec,
            "sharing_marker_record",
        );
        let intent = serde_json::json!({
            "key": key,
            "resource_type": resource_type,
            "uid_ref": uid_ref,
        });
        if let Err(err) = crate::write_gate::execute_record_delete(
            &scope,
            &ev,
            &ruid,
            Some(crate::write_gate::sdk_rev_to_i64(rec.revision)),
            &intent,
            || async {
                keeper
                    .vault()
                    .records()
                    .delete(&ruid)
                    .await
                    .map_err(sdk_to_km_error)
            },
        )
        .await
        {
            let msg = err.to_string().to_ascii_lowercase();
            if !msg.contains("not found") && !msg.contains("does not exist") {
                return Err(err);
            }
        }
    }
    ownership.remove_key(key);
    Ok(())
}

#[allow(clippy::type_complexity)]
fn collect_desired_sharing_targets(
    doc: &Value,
) -> (
    HashSet<String>,
    HashSet<String>,
    HashSet<(String, String)>,
    HashSet<(String, String, String)>,
) {
    let mut folder_paths = HashSet::new();
    if let Some(arr) = doc.get("folders").and_then(Value::as_array) {
        for item in arr {
            if let Some(p) = item.get("path").and_then(Value::as_str) {
                folder_paths.insert(normalize_sharing_path(p));
            }
        }
    }
    let mut sf_names = HashSet::new();
    if let Some(arr) = doc.get("shared_folders").and_then(Value::as_array) {
        for item in arr {
            if let Some(p) = item
                .get("name")
                .or_else(|| item.get("path"))
                .and_then(Value::as_str)
            {
                sf_names.insert(normalize_sharing_path(p));
                sf_names.insert(normalize_sharing_path(&leaf_folder_name(p)));
            }
        }
    }
    let mut rec_shares = HashSet::new();
    if let Some(arr) = doc.get("share_records").and_then(Value::as_array) {
        for item in arr {
            let rref = item
                .get("record_uid_ref")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let email = item
                .get("user_email")
                .or_else(|| {
                    item.get("grantee")
                        .and_then(Value::as_object)
                        .and_then(|g| g.get("user_email"))
                })
                .and_then(Value::as_str)
                .map(|s| s.trim().to_lowercase())
                .unwrap_or_default();
            if !rref.is_empty() && !email.is_empty() {
                rec_shares.insert((rref.to_string(), email.clone()));
                rec_shares.insert((strip_sharing_ref(rref).to_string(), email));
            }
        }
    }
    let mut sf_acls = HashSet::new();
    if let Some(arr) = doc.get("share_folders").and_then(Value::as_array) {
        for item in arr {
            let sref = item
                .get("shared_folder_uid_ref")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let kind = item
                .get("kind")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("grantee");
            let id = if kind == "record" {
                item.get("record_uid_ref")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
            } else {
                item.get("user_email")
                    .or_else(|| {
                        item.get("grantee")
                            .and_then(Value::as_object)
                            .and_then(|g| g.get("user_email"))
                    })
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_lowercase())
                    .or_else(|| {
                        item.get("team_uid_ref")
                            .or_else(|| {
                                item.get("grantee")
                                    .and_then(Value::as_object)
                                    .and_then(|g| g.get("team_uid_ref"))
                            })
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_string())
                    })
            };
            if !sref.is_empty() {
                if let Some(ident) = id.filter(|s| !s.is_empty()) {
                    sf_acls.insert((sref.to_string(), kind.to_string(), ident.clone()));
                    sf_acls.insert((
                        strip_sharing_ref(sref).to_string(),
                        kind.to_string(),
                        ident,
                    ));
                }
            }
        }
    }
    (folder_paths, sf_names, rec_shares, sf_acls)
}

async fn discover_vault_sharing(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let (records, folders, _) = keeper.vault().sync().await.map_err(sdk_to_km_error)?;
    let eff_manifest_name = explicit_sharing_manifest_name(doc).unwrap_or(manifest_name);

    let mut rec_ref_by_uid: HashMap<String, String> = HashMap::new();
    let mut rec_uid_by_ref: HashMap<String, String> = HashMap::new();
    for rec in &records {
        let marker = extract_marker_from_sdk_record(rec);
        if marker
            .as_ref()
            .is_some_and(is_sharing_marker_record_marker)
        {
            continue;
        }
        if !rec.owner {
            let canonical_uid = format!("keeper-vault:records:{}", rec.uid);
            rec_ref_by_uid.insert(rec.uid.clone(), canonical_uid);
            continue;
        }
        let uref = marker
            .and_then(|m| m.get("uid_ref").and_then(Value::as_str).map(ToOwned::to_owned))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| rec.uid.clone());
        let canonical_ref = format!("keeper-vault:records:{uref}");
        rec_ref_by_uid.insert(rec.uid.clone(), canonical_ref.clone());
        rec_uid_by_ref.insert(canonical_ref, rec.uid.clone());
        rec_uid_by_ref.insert(uref, rec.uid.clone());
    }

    let sf_list = keeper
        .vault()
        .shared_folders()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    let sf_uids: HashSet<&str> = sf_list.iter().map(|s| s.uid.as_str()).collect();
    let sf_name_by_uid: HashMap<String, String> = sf_list
        .iter()
        .map(|s| (s.uid.clone(), s.name.clone()))
        .collect();

    let ownership = SharingOwnershipIndex::build(
        &records,
        &folders,
        &sf_uids,
        &sf_name_by_uid,
        folder_uid,
        doc,
        eff_manifest_name,
        &rec_uid_by_ref,
    );
    let (desired_folder_paths, desired_sf_names, desired_rec_shares, desired_sf_acls) =
        collect_desired_sharing_targets(doc);

    let folder_paths = compute_folder_paths(&folders);
    let mut folder_ref_by_uid: HashMap<String, String> = HashMap::new();
    for f in &folders {
        if sf_uids.contains(f.uid.as_str()) {
            continue;
        }
        if let Some((uref, _)) = ownership.get_marker(&format!("folder:{}", f.uid)) {
            folder_ref_by_uid.insert(f.uid.clone(), uref);
        }
    }

    let mut live_folders = Vec::new();
    for f in &folders {
        if sf_uids.contains(f.uid.as_str()) {
            continue;
        }
        let path = folder_paths
            .get(&f.uid)
            .cloned()
            .unwrap_or_else(|| format!("/{}", f.name));
        let marker_opt = ownership.get_marker(&format!("folder:{}", f.uid));
        if marker_opt.is_none() && !desired_folder_paths.contains(&normalize_sharing_path(&path)) {
            continue;
        }
        let mut row = Map::new();
        row.insert("keeper_uid".into(), Value::String(f.uid.clone()));
        row.insert("path".into(), Value::String(path));
        if let Some(c) = f.color.as_ref().filter(|s| !s.is_empty()) {
            row.insert("color".into(), Value::String(c.clone()));
        }
        if let Some(puid) = f.parent_uid.as_deref() {
            if let Some(parent_ref) = folder_ref_by_uid.get(puid) {
                row.insert(
                    "parent_folder_uid_ref".into(),
                    Value::String(format!("keeper-vault-sharing:folders:{parent_ref}")),
                );
            }
        }
        if let Some((uref, marker)) = marker_opt {
            row.insert("uid_ref".into(), Value::String(uref));
            row.insert("marker".into(), Value::Object(marker));
        }
        live_folders.push(Value::Object(row));
    }

    let mut live_shared_folders = Vec::new();
    let mut live_share_folders = Vec::new();
    let mut sf_owner_emails = Map::new();

    for sf_info in &sf_list {
        let sf_marker = ownership.get_marker(&format!("sf:{}", sf_info.uid));
        let norm_sf_name = normalize_sharing_path(&sf_info.name);
        let sf_in_desired = desired_sf_names.contains(&norm_sf_name);
        let has_tracked_acl_for_sf = ownership.entries.keys().any(|k| {
            k.starts_with(&format!("sf_user:{}:", sf_info.uid))
                || k.starts_with(&format!("sf_team:{}:", sf_info.uid))
                || k.starts_with(&format!("sf_rec:{}:", sf_info.uid))
        });
        if sf_marker.is_none() && !sf_in_desired && !has_tracked_acl_for_sf && desired_sf_acls.is_empty() {
            continue;
        }

        let detail = keeper
            .vault()
            .shared_folders()
            .get(&sf_info.uid)
            .await
            .map_err(sdk_to_km_error)?;
        let sf_ref_leaf = sf_marker
            .as_ref()
            .map(|(u, _)| u.clone())
            .unwrap_or_else(|| detail.uid.clone());
        let sf_full_ref = format!("keeper-vault-sharing:shared_folders:{sf_ref_leaf}");

        if sf_marker.is_some() || sf_in_desired {
            let declared_sf_path = doc
                .get("shared_folders")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter().find_map(|it| {
                        let obj = it.as_object()?;
                        if non_empty_str(obj, "uid_ref") == Some(sf_ref_leaf.as_str())
                            || non_empty_str(obj, "path")
                                .or_else(|| non_empty_str(obj, "name"))
                                .is_some_and(|p| normalize_sharing_path(p) == norm_sf_name)
                        {
                            non_empty_str(obj, "path")
                                .or_else(|| non_empty_str(obj, "name"))
                                .map(ToOwned::to_owned)
                        } else {
                            None
                        }
                    })
                });
            let sf_path = match declared_sf_path {
                Some(ref p) if !p.starts_with('/') => detail.name.trim_start_matches('/').to_string(),
                _ => format!("/{}", detail.name.trim_start_matches('/')),
            };

            let mut sf_row = Map::new();
            sf_row.insert("keeper_uid".into(), Value::String(detail.uid.clone()));
            sf_row.insert("path".into(), Value::String(sf_path));
            sf_row.insert(
                "default_manage_records".into(),
                Value::Bool(detail.default_manage_records),
            );
            sf_row.insert(
                "default_manage_users".into(),
                Value::Bool(detail.default_manage_users),
            );
            sf_row.insert(
                "default_can_edit".into(),
                Value::Bool(detail.default_can_edit),
            );
            sf_row.insert(
                "default_can_share".into(),
                Value::Bool(detail.default_can_share),
            );
            if let Some((uref, marker)) = sf_marker {
                sf_row.insert("uid_ref".into(), Value::String(uref));
                sf_row.insert("marker".into(), Value::Object(marker));
            }
            live_shared_folders.push(Value::Object(sf_row));
        }

        for member in &detail.users {
            if member.username.trim().is_empty() {
                continue;
            }
            let email_lower = member.username.to_lowercase();
            let key = format!("sf_user:{}:{email_lower}", detail.uid);
            let acl_marker = ownership.get_marker(&key);
            let in_desired = desired_sf_acls.contains(&(
                sf_full_ref.clone(),
                "grantee".to_string(),
                email_lower.clone(),
            )) || desired_sf_acls.contains(&(
                sf_ref_leaf.clone(),
                "grantee".to_string(),
                email_lower.clone(),
            ));
            if acl_marker.is_none() && !in_desired {
                continue;
            }
            let mut acl = Map::new();
            acl.insert(
                "keeper_uid".into(),
                Value::String(format!("{}|user|{email_lower}", detail.uid)),
            );
            acl.insert("kind".into(), Value::String("grantee".into()));
            acl.insert(
                "shared_folder_uid_ref".into(),
                Value::String(sf_full_ref.clone()),
            );
            acl.insert(
                "grantee".into(),
                json!({ "kind": "user", "user_email": member.username }),
            );
            acl.insert("manage_records".into(), Value::Bool(member.manage_records));
            acl.insert("manage_users".into(), Value::Bool(member.manage_users));
            if let Some((uref, marker)) = acl_marker {
                acl.insert("uid_ref".into(), Value::String(uref));
                acl.insert("marker".into(), Value::Object(marker));
            }
            live_share_folders.push(Value::Object(acl));
        }

        for team in &detail.teams {
            if team.team_uid.trim().is_empty() {
                continue;
            }
            let key = format!("sf_team:{}:{}", detail.uid, team.team_uid);
            let acl_marker = ownership.get_marker(&key);
            let in_desired = desired_sf_acls.contains(&(
                sf_full_ref.clone(),
                "grantee".to_string(),
                team.team_uid.clone(),
            )) || desired_sf_acls.contains(&(
                sf_ref_leaf.clone(),
                "grantee".to_string(),
                team.team_uid.clone(),
            ));
            if acl_marker.is_none() && !in_desired {
                continue;
            }
            let mut acl = Map::new();
            acl.insert(
                "keeper_uid".into(),
                Value::String(format!("{}|team|{}", detail.uid, team.team_uid)),
            );
            acl.insert("kind".into(), Value::String("grantee".into()));
            acl.insert(
                "shared_folder_uid_ref".into(),
                Value::String(sf_full_ref.clone()),
            );
            acl.insert(
                "grantee".into(),
                json!({ "kind": "team", "team_uid_ref": team.team_uid }),
            );
            acl.insert("manage_records".into(), Value::Bool(team.manage_records));
            acl.insert("manage_users".into(), Value::Bool(team.manage_users));
            if let Some((uref, marker)) = acl_marker {
                acl.insert("uid_ref".into(), Value::String(uref));
                acl.insert("marker".into(), Value::Object(marker));
            }
            live_share_folders.push(Value::Object(acl));
        }

        for rec_entry in &detail.records {
            if rec_entry.record_uid.trim().is_empty() {
                continue;
            }
            let key = format!("sf_rec:{}:{}", detail.uid, rec_entry.record_uid);
            let rec_ref = rec_ref_by_uid
                .get(&rec_entry.record_uid)
                .cloned()
                .unwrap_or_else(|| format!("keeper-vault:records:{}", rec_entry.record_uid));
            let acl_marker = ownership.get_marker(&key);
            let in_desired = desired_sf_acls.contains(&(
                sf_full_ref.clone(),
                "record".to_string(),
                rec_ref.clone(),
            )) || desired_sf_acls.contains(&(
                sf_ref_leaf.clone(),
                "record".to_string(),
                rec_ref.clone(),
            ));
            if acl_marker.is_none() && !in_desired {
                continue;
            }
            let mut acl = Map::new();
            acl.insert(
                "keeper_uid".into(),
                Value::String(format!("{}|record|{}", detail.uid, rec_entry.record_uid)),
            );
            acl.insert("kind".into(), Value::String("record".into()));
            acl.insert(
                "shared_folder_uid_ref".into(),
                Value::String(sf_full_ref.clone()),
            );
            acl.insert("record_uid_ref".into(), Value::String(rec_ref));
            acl.insert("can_edit".into(), Value::Bool(rec_entry.can_edit));
            acl.insert("can_share".into(), Value::Bool(rec_entry.can_share));
            if let Some((uref, marker)) = acl_marker {
                acl.insert("uid_ref".into(), Value::String(uref));
                acl.insert("marker".into(), Value::Object(marker));
            }
            live_share_folders.push(Value::Object(acl));
        }
        let _ = &mut sf_owner_emails;
    }

    // Inspect direct record shares for desired `share_records[]` + tracked shares
    let mut target_rec_uids: HashSet<String> = HashSet::new();
    if let Some(arr) = doc.get("share_records").and_then(Value::as_array) {
        for sr in arr {
            if let Some(rref) = sr.get("record_uid_ref").and_then(Value::as_str) {
                if let Some(ruid) = rec_uid_by_ref
                    .get(rref.trim())
                    .or_else(|| rec_uid_by_ref.get(strip_sharing_ref(rref)))
                {
                    target_rec_uids.insert(ruid.clone());
                }
            }
        }
    }
    for k in ownership.entries.keys() {
        if let Some(rest) = k.strip_prefix("rec_share:") {
            if let Some((ruid, _)) = rest.split_once(':') {
                target_rec_uids.insert(ruid.to_string());
            }
        }
    }

    let mut live_share_records = Vec::new();
    let mut record_owner_emails = Map::new();
    for ruid in target_rec_uids {
        let Ok(shares) = keeper.vault().records().shares(&ruid).await else {
            continue;
        };
        let rec_ref = rec_ref_by_uid
            .get(&ruid)
            .cloned()
            .unwrap_or_else(|| format!("keeper-vault:records:{ruid}"));
        for up in &shares.user_permissions {
            if up.owner {
                km_core::insert_unique_json(
                    &mut record_owner_emails,
                    rec_ref.clone(),
                    Value::String(up.username.to_lowercase()),
                    "vault sharing record_owner_emails",
                )?;
                continue;
            }
            let email_lower = up.username.to_lowercase();
            let key = format!("rec_share:{ruid}:{email_lower}");
            let share_marker = ownership.get_marker(&key);
            let in_desired = desired_rec_shares.contains(&(rec_ref.clone(), email_lower.clone()))
                || desired_rec_shares.contains(&(ruid.clone(), email_lower.clone()));
            if share_marker.is_none() && !in_desired {
                continue;
            }
            let mut row = Map::new();
            row.insert(
                "keeper_uid".into(),
                Value::String(format!("{ruid}|{email_lower}")),
            );
            row.insert("record_uid_ref".into(), Value::String(rec_ref.clone()));
            row.insert("user_email".into(), Value::String(up.username.clone()));
            row.insert("can_edit".into(), Value::Bool(up.can_edit));
            row.insert("can_share".into(), Value::Bool(up.can_share));
            if let Some((uref, marker)) = share_marker {
                row.insert("uid_ref".into(), Value::String(uref));
                row.insert("marker".into(), Value::Object(marker));
            }
            live_share_records.push(Value::Object(row));
        }
    }

    Ok(json!({
        "folders": live_folders,
        "shared_folders": live_shared_folders,
        "share_records": live_share_records,
        "share_folders": live_share_folders,
        "record_owner_emails": record_owner_emails,
        "sf_owner_emails": sf_owner_emails,
    }))
}

async fn apply_vault_sharing(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let (records, folders, _) = keeper.vault().sync().await.map_err(sdk_to_km_error)?;
    let write_scope = crate::write_gate::derive_provider_scope(keeper, folder_uid, None, false);
    crate::write_gate::verify_active_session_scope(
        &write_scope,
        keeper,
        None,
        folder_uid,
        doc.get("target_mc"),
    )?;
    let eff_manifest_name = explicit_sharing_manifest_name(doc).unwrap_or(&plan.manifest_name);
    let marker_manifest = sharing_marker_manifest_name(doc, eff_manifest_name);

    let mut rec_uid_by_ref: HashMap<String, String> = HashMap::new();
    for rec in &records {
        let marker = extract_marker_from_sdk_record(rec);
        if marker
            .as_ref()
            .is_some_and(is_sharing_marker_record_marker)
        {
            continue;
        }
        if !rec.owner {
            continue;
        }
        rec_uid_by_ref.insert(rec.uid.clone(), rec.uid.clone());
        if let Some(uref) = marker
            .and_then(|m| m.get("uid_ref").and_then(Value::as_str).map(ToOwned::to_owned))
        {
            rec_uid_by_ref.insert(uref.clone(), rec.uid.clone());
            rec_uid_by_ref.insert(format!("keeper-vault:records:{uref}"), rec.uid.clone());
        }
    }

    let sf_list = keeper
        .vault()
        .shared_folders()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    let sf_uids: HashSet<&str> = sf_list.iter().map(|s| s.uid.as_str()).collect();
    let sf_name_by_uid: HashMap<String, String> = sf_list
        .iter()
        .map(|s| (s.uid.clone(), s.name.clone()))
        .collect();
    let mut sf_state_rev_by_uid: HashMap<String, i64> = sf_list
        .iter()
        .map(|s| {
            let rev = crate::write_gate::shared_folder_state_revision(
                &s.uid,
                &s.name,
                s.default_manage_users,
                s.default_manage_records,
                s.default_can_edit,
                s.default_can_share,
                s.user_count,
                s.record_count,
            );
            (s.uid.clone(), rev)
        })
        .collect();

    let mut ownership = SharingOwnershipIndex::build(
        &records,
        &folders,
        &sf_uids,
        &sf_name_by_uid,
        folder_uid,
        doc,
        eff_manifest_name,
        &rec_uid_by_ref,
    );
    let mut cached_marker_folder_uid: Option<String> = None;

    let folder_paths = compute_folder_paths(&folders);
    let mut folder_uid_by_path: HashMap<String, String> = HashMap::new();
    let mut folder_uid_by_ref: HashMap<String, String> = HashMap::new();
    for f in &folders {
        folder_uid_by_ref.insert(f.uid.clone(), f.uid.clone());
        if let Some(p) = folder_paths.get(&f.uid) {
            folder_uid_by_path.insert(normalize_sharing_path(p), f.uid.clone());
        }
        if let Some((uref, _)) = ownership.get_marker(&format!("folder:{}", f.uid)) {
            folder_uid_by_ref.insert(uref.clone(), f.uid.clone());
            folder_uid_by_ref.insert(
                format!("keeper-vault-sharing:folders:{uref}"),
                f.uid.clone(),
            );
        }
    }

    let mut sf_uid_by_ref: HashMap<String, String> = HashMap::new();
    for sf in &sf_list {
        sf_uid_by_ref.insert(sf.uid.clone(), sf.uid.clone());
        folder_uid_by_path
            .entry(normalize_sharing_path(&sf.name))
            .or_insert_with(|| sf.uid.clone());
        if let Some((uref, _)) = ownership.get_marker(&format!("sf:{}", sf.uid)) {
            sf_uid_by_ref.insert(uref.clone(), sf.uid.clone());
            sf_uid_by_ref.insert(
                format!("keeper-vault-sharing:shared_folders:{uref}"),
                sf.uid.clone(),
            );
            folder_uid_by_ref
                .entry(uref.clone())
                .or_insert_with(|| sf.uid.clone());
            folder_uid_by_ref
                .entry(format!("keeper-vault-sharing:shared_folders:{uref}"))
                .or_insert_with(|| sf.uid.clone());
        }
    }

    // Index full desired rows by uid_ref so partial Update `after` deltas retain identity fields
    let mut desired_by_uid: HashMap<String, Map<String, Value>> = HashMap::new();
    for key in ["folders", "shared_folders", "share_records", "share_folders"] {
        if let Some(arr) = doc.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(obj) = item.as_object() {
                    if let Some(u) = non_empty_str(obj, "uid_ref") {
                        desired_by_uid.insert(u.to_string(), obj.clone());
                    }
                }
            }
        }
    }

    let mut outcomes = Vec::new();
    let mut ordered_changes = ordered_plan_changes(plan);
    // RS-04: Ensure shared folders are created before folders nested beneath them,
    // and shallower folder paths are created before deeper subfolders (reverse for delete).
    ordered_changes.sort_by_key(|c| {
        let is_delete = c.kind == ChangeKind::Delete;
        let path_depth = c
            .after
            .get("path")
            .or_else(|| c.before.get("path"))
            .and_then(Value::as_str)
            .map(|p| p.trim_matches('/').split('/').filter(|s| !s.is_empty()).count())
            .unwrap_or(0);
        if is_delete {
            let phase = match c.resource_type.as_str() {
                "sharing_record_share" | "sharing_share_folder" => 10usize,
                "sharing_folder" => 20,
                "sharing_shared_folder" => 30,
                _ => 25,
            };
            (1usize, phase, usize::MAX - path_depth)
        } else {
            let phase = match c.resource_type.as_str() {
                "sharing_shared_folder" => 10usize,
                "sharing_folder" => 20,
                "sharing_record_share" | "sharing_share_folder" => 30,
                _ => 25,
            };
            (0usize, phase, path_depth)
        }
    });
    for change in ordered_changes {
        let uid_ref = change.uid_ref.clone().unwrap_or_default();
        let full_desired = desired_by_uid.get(&uid_ref);
        match change.kind {
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    dry_run,
                ));
            }
            ChangeKind::Skip => continue,
            ChangeKind::Noop => {
                outcomes.push(make_outcome(
                    &change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    dry_run,
                ));
            }
            ChangeKind::Create | ChangeKind::Update => {
                let is_create = change.kind == ChangeKind::Create;
                let action = if is_create { "create" } else { "update" };
                let lookup_str = |k: &str| -> Option<String> {
                    non_empty_str(&change.after, k)
                        .or_else(|| full_desired.and_then(|m| non_empty_str(m, k)))
                        .or_else(|| non_empty_str(&change.before, k))
                        .map(ToOwned::to_owned)
                };
                let lookup_bool = |k: &str, default_val: bool| -> bool {
                    change
                        .after
                        .get(k)
                        .and_then(Value::as_bool)
                        .or_else(|| {
                            full_desired.and_then(|m| {
                                m.get(k).and_then(Value::as_bool).or_else(|| {
                                    m.get("permissions")
                                        .or_else(|| m.get("defaults"))
                                        .and_then(Value::as_object)
                                        .and_then(|p| {
                                            p.get(k).or_else(|| {
                                                k.strip_prefix("default_")
                                                    .and_then(|short| p.get(short))
                                            })
                                        })
                                        .and_then(Value::as_bool)
                                })
                            })
                        })
                        .or_else(|| change.before.get(k).and_then(Value::as_bool))
                        .unwrap_or(default_val)
                };

                match change.resource_type.as_str() {
                    "sharing_folder" => {
                        let raw_path = lookup_str("path").unwrap_or_else(|| change.title.clone());
                        let name = leaf_folder_name(&raw_path);
                        let parent_uid = lookup_str("parent_folder_uid_ref")
                            .and_then(|pref| {
                                folder_uid_by_ref
                                    .get(&pref)
                                    .or_else(|| folder_uid_by_ref.get(strip_sharing_ref(&pref)))
                                    .or_else(|| sf_uid_by_ref.get(&pref))
                                    .or_else(|| sf_uid_by_ref.get(strip_sharing_ref(&pref)))
                                    .cloned()
                            })
                            .or_else(|| {
                                parent_sharing_path(&raw_path)
                                    .and_then(|pp| folder_uid_by_path.get(&pp).cloned())
                            });
                        let parent_ref = lookup_str("parent_folder_uid_ref");
                        let color = lookup_str("color");
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-fld:{uid_ref}")))
                        } else if is_create {
                            let mut b = keeper.vault().folders().create().name(&name);
                            if let Some(p) = parent_uid.as_deref().or(folder_uid) {
                                b = b.parent(p);
                            }
                            if let Some(ref c) = color {
                                b = b.color(c);
                            }
                            let created = b.save().await.map_err(sdk_to_km_error)?;
                            created.uid
                        } else {
                            let kuid = change.keeper_uid.clone().ok_or_else(|| {
                                KmError::capability("sharing_folder update missing keeper_uid", None)
                            })?;
                            if change.after.contains_key("path") {
                                keeper
                                    .vault()
                                    .folders()
                                    .rename(&kuid, &name)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            if let Some(ref c) = color {
                                if change.after.contains_key("color") {
                                    keeper
                                        .vault()
                                        .folders()
                                        .set_color(&kuid, c)
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                }
                            }
                            if change.after.contains_key("parent_folder_uid_ref") {
                                keeper
                                    .vault()
                                    .folders()
                                    .move_folder(&kuid, parent_uid.as_deref())
                                    .await
                                    .map_err(sdk_to_km_error)?;
                            }
                            kuid
                        };
                        if !dry_run {
                            let mf_uid = ensure_sharing_marker_folder(
                                keeper,
                                folder_uid,
                                &mut cached_marker_folder_uid,
                                &folders,
                                &sf_uids,
                            )
                            .await?;
                            let mut payload = Map::new();
                            payload.insert("keeper_uid".into(), Value::String(kuid.clone()));
                            payload.insert("path".into(), Value::String(raw_path.clone()));
                            if let Some(ref pref) = parent_ref {
                                payload.insert(
                                    "parent_folder_uid_ref".into(),
                                    Value::String(pref.clone()),
                                );
                            }
                            if let Some(ref c) = color {
                                payload.insert("color".into(), Value::String(c.clone()));
                            }
                            upsert_py_sharing_marker_record(
                                keeper,
                                &mut ownership,
                                mf_uid.as_deref(),
                                format!("folder:{kuid}"),
                                &uid_ref,
                                marker_manifest,
                                "sharing_folder",
                                parent_ref.as_deref(),
                                payload,
                            )
                            .await?;
                        }
                        folder_uid_by_ref.insert(uid_ref.clone(), kuid.clone());
                        folder_uid_by_ref.insert(
                            format!("keeper-vault-sharing:folders:{uid_ref}"),
                            kuid.clone(),
                        );
                        folder_uid_by_path.insert(normalize_sharing_path(&raw_path), kuid.clone());
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "sharing_shared_folder" => {
                        let raw_name = lookup_str("path")
                            .or_else(|| lookup_str("name"))
                            .unwrap_or_else(|| change.title.clone());
                        let clean_name = leaf_folder_name(&raw_name);
                        let mr = lookup_bool("default_manage_records", false);
                        let mu = lookup_bool("default_manage_users", false);
                        let ce = lookup_bool("default_can_edit", false);
                        let cs = lookup_bool("default_can_share", false);
                        let kuid = if dry_run {
                            change
                                .keeper_uid
                                .clone()
                                .unwrap_or_else(|| stable_uid(&format!("dry-sf:{uid_ref}")))
                        } else if is_create {
                            let mut b = keeper
                                .vault()
                                .shared_folders()
                                .create()
                                .name(&clean_name)
                                .manage_records(mr)
                                .manage_users(mu)
                                .can_edit(ce)
                                .can_share(cs);
                            if let Some(p) = folder_uid {
                                b = b.parent(p);
                            }
                            let created = b.save().await.map_err(sdk_to_km_error)?;
                            sf_state_rev_by_uid.insert(
                                created.uid.clone(),
                                crate::write_gate::shared_folder_state_revision(
                                    &created.uid,
                                    &clean_name,
                                    mu,
                                    mr,
                                    ce,
                                    cs,
                                    0,
                                    0,
                                ),
                            );
                            created.uid
                        } else {
                            let kuid = change.keeper_uid.clone().ok_or_else(|| {
                                KmError::capability(
                                    "sharing_shared_folder update missing keeper_uid",
                                    None,
                                )
                            })?;
                            let expected_rev = sf_state_rev_by_uid.get(&kuid).copied().unwrap_or(-1);
                            let fresh_sfs = keeper
                                .vault()
                                .shared_folders()
                                .list()
                                .await
                                .map_err(sdk_to_km_error)?;
                            let observed_rev = fresh_sfs
                                .iter()
                                .find(|s| s.uid == kuid)
                                .map(|s| {
                                    crate::write_gate::shared_folder_state_revision(
                                        &s.uid,
                                        &s.name,
                                        s.default_manage_users,
                                        s.default_manage_records,
                                        s.default_can_edit,
                                        s.default_can_share,
                                        s.user_count,
                                        s.record_count,
                                    )
                                })
                                .unwrap_or(-1);
                            let sf_owned = ownership.entries.contains_key(&format!("sf:{kuid}"));
                            crate::write_gate::execute_shared_folder_mutation_with_precheck(
                                &write_scope,
                                &kuid,
                                expected_rev,
                                observed_rev,
                                sf_owned,
                                &write_scope.tenant_id,
                                &write_scope.mc_context_id,
                                |_precheck| async {
                                    if change.after.contains_key("name")
                                        || change.after.contains_key("path")
                                    {
                                        keeper
                                            .vault()
                                            .shared_folders()
                                            .rename(&kuid, &clean_name)
                                            .await
                                            .map_err(sdk_to_km_error)?;
                                    }
                                    keeper
                                        .vault()
                                        .shared_folders()
                                        .update_defaults(
                                            &kuid,
                                            DefaultPermissions {
                                                manage_users: Some(mu),
                                                manage_records: Some(mr),
                                                can_edit: Some(ce),
                                                can_share: Some(cs),
                                            },
                                        )
                                        .await
                                        .map_err(sdk_to_km_error)
                                },
                            )
                            .await?;
                            if let Ok(after_sfs) = keeper.vault().shared_folders().list().await {
                                if let Some(s) = km_core::identity::select_unique_by_key(
                                    &after_sfs,
                                    |s| s.uid.as_str(),
                                    &kuid,
                                    "shared folder",
                                    "duplicate shared folder UID returned by Vault",
                                    false,
                                )? {
                                    sf_state_rev_by_uid.insert(
                                        kuid.clone(),
                                        crate::write_gate::shared_folder_state_revision(
                                            &s.uid,
                                            &s.name,
                                            s.default_manage_users,
                                            s.default_manage_records,
                                            s.default_can_edit,
                                            s.default_can_share,
                                            s.user_count,
                                            s.record_count,
                                        ),
                                    );
                                }
                            }
                            kuid
                        };
                        if !dry_run {
                            let mf_uid = ensure_sharing_marker_folder(
                                keeper,
                                folder_uid,
                                &mut cached_marker_folder_uid,
                                &folders,
                                &sf_uids,
                            )
                            .await?;
                            let mut payload = Map::new();
                            payload.insert("keeper_uid".into(), Value::String(kuid.clone()));
                            payload.insert("path".into(), Value::String(raw_name.clone()));
                            payload.insert("name".into(), Value::String(raw_name.clone()));
                            payload.insert("default_manage_records".into(), Value::Bool(mr));
                            payload.insert("default_manage_users".into(), Value::Bool(mu));
                            payload.insert("default_can_edit".into(), Value::Bool(ce));
                            payload.insert("default_can_share".into(), Value::Bool(cs));
                            upsert_py_sharing_marker_record(
                                keeper,
                                &mut ownership,
                                mf_uid.as_deref(),
                                format!("sf:{kuid}"),
                                &uid_ref,
                                marker_manifest,
                                "sharing_shared_folder",
                                None,
                                payload,
                            )
                            .await?;
                        }
                        sf_uid_by_ref.insert(uid_ref.clone(), kuid.clone());
                        sf_uid_by_ref.insert(
                            format!("keeper-vault-sharing:shared_folders:{uid_ref}"),
                            kuid.clone(),
                        );
                        folder_uid_by_path.insert(normalize_sharing_path(&raw_name), kuid.clone());
                        folder_uid_by_path
                            .entry(normalize_sharing_path(&clean_name))
                            .or_insert_with(|| kuid.clone());
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "sharing_record_share" => {
                        let rec_ref = lookup_str("record_uid_ref").unwrap_or_default();
                        let rec_uid = rec_uid_by_ref
                            .get(&rec_ref)
                            .or_else(|| rec_uid_by_ref.get(strip_sharing_ref(&rec_ref)))
                            .cloned()
                            .unwrap_or_else(|| strip_sharing_ref(&rec_ref).to_string());
                        let email = lookup_str("user_email")
                            .or_else(|| {
                                full_desired
                                    .and_then(|m| m.get("grantee"))
                                    .and_then(Value::as_object)
                                    .and_then(|g| non_empty_str(g, "user_email"))
                                    .map(ToOwned::to_owned)
                            })
                            .ok_or_else(|| {
                                KmError::capability(
                                    "sharing_record_share requires a user_email grantee",
                                    None,
                                )
                            })?;
                        let can_edit = lookup_bool("can_edit", false);
                        let can_share = lookup_bool("can_share", false);
                        let email_lower = email.to_lowercase();
                        let kuid = format!("{rec_uid}|{email_lower}");
                        if !dry_run {
                            keeper
                                .vault()
                                .records()
                                .share(&rec_uid, &email, can_edit, can_share)
                                .await
                                .map_err(sdk_to_km_error)?;
                            let mf_uid = ensure_sharing_marker_folder(
                                keeper,
                                folder_uid,
                                &mut cached_marker_folder_uid,
                                &folders,
                                &sf_uids,
                            )
                            .await?;
                            let mut payload = Map::new();
                            payload.insert("keeper_uid".into(), Value::String(kuid.clone()));
                            payload.insert("record_uid".into(), Value::String(rec_uid.clone()));
                            payload.insert("record_uid_ref".into(), Value::String(rec_ref.clone()));
                            payload.insert("user_email".into(), Value::String(email_lower.clone()));
                            payload.insert("can_edit".into(), Value::Bool(can_edit));
                            payload.insert("can_share".into(), Value::Bool(can_share));
                            upsert_py_sharing_marker_record(
                                keeper,
                                &mut ownership,
                                mf_uid.as_deref(),
                                format!("rec_share:{rec_uid}:{email_lower}"),
                                &uid_ref,
                                marker_manifest,
                                "sharing_record_share",
                                Some(&rec_ref),
                                payload,
                            )
                            .await?;
                        }
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "sharing_share_folder" => {
                        let sf_ref = lookup_str("shared_folder_uid_ref").unwrap_or_default();
                        let sf_uid = sf_uid_by_ref
                            .get(&sf_ref)
                            .or_else(|| sf_uid_by_ref.get(strip_sharing_ref(&sf_ref)))
                            .cloned()
                            .unwrap_or_else(|| strip_sharing_ref(&sf_ref).to_string());
                        let kind = lookup_str("kind").unwrap_or_else(|| "grantee".to_string());
                        let kuid = if kind == "record" {
                            let rec_ref = lookup_str("record_uid_ref").unwrap_or_default();
                            let rec_uid = rec_uid_by_ref
                                .get(&rec_ref)
                                .or_else(|| rec_uid_by_ref.get(strip_sharing_ref(&rec_ref)))
                                .cloned()
                                .unwrap_or_else(|| strip_sharing_ref(&rec_ref).to_string());
                            let ce = lookup_bool("can_edit", false);
                            let cs = lookup_bool("can_share", false);
                            let out_kuid = format!("{sf_uid}|record|{rec_uid}");
                            if !dry_run {
                                let expected_rev = sf_state_rev_by_uid.get(&sf_uid).copied().unwrap_or(-1);
                                let fresh_sfs = keeper
                                    .vault()
                                    .shared_folders()
                                    .list()
                                    .await
                                    .map_err(sdk_to_km_error)?;
                                let observed_rev = fresh_sfs
                                    .iter()
                                    .find(|s| s.uid == sf_uid)
                                    .map(|s| {
                                        crate::write_gate::shared_folder_state_revision(
                                            &s.uid,
                                            &s.name,
                                            s.default_manage_users,
                                            s.default_manage_records,
                                            s.default_can_edit,
                                            s.default_can_share,
                                            s.user_count,
                                            s.record_count,
                                        )
                                    })
                                    .unwrap_or(-1);
                                let rec_or_sf_owned = ownership.entries.contains_key(&format!("sf:{sf_uid}"))
                                    || records.iter().any(|r| r.uid == rec_uid && r.owner);
                                crate::write_gate::execute_shared_folder_mutation_with_precheck(
                                    &write_scope,
                                    &sf_uid,
                                    expected_rev,
                                    observed_rev,
                                    rec_or_sf_owned,
                                    &write_scope.tenant_id,
                                    &write_scope.mc_context_id,
                                    |_precheck| async {
                                        keeper
                                            .vault()
                                            .shared_folders()
                                            .add_record(
                                                &sf_uid,
                                                &rec_uid,
                                                RecordPermissions {
                                                    can_edit: Some(ce),
                                                    can_share: Some(cs),
                                                },
                                            )
                                            .await
                                            .map_err(sdk_to_km_error)
                                    },
                                )
                                .await?;
                                if let Ok(after_sfs) = keeper.vault().shared_folders().list().await {
                                    if let Some(s) = km_core::identity::select_unique_by_key(
                                        &after_sfs,
                                        |s| s.uid.as_str(),
                                        &sf_uid,
                                        "shared folder",
                                        "duplicate shared folder UID returned by Vault",
                                        false,
                                    )? {
                                        sf_state_rev_by_uid.insert(
                                            sf_uid.clone(),
                                            crate::write_gate::shared_folder_state_revision(
                                                &s.uid,
                                                &s.name,
                                                s.default_manage_users,
                                                s.default_manage_records,
                                                s.default_can_edit,
                                                s.default_can_share,
                                                s.user_count,
                                                s.record_count,
                                            ),
                                        );
                                    }
                                }
                                let mf_uid = ensure_sharing_marker_folder(
                                    keeper,
                                    folder_uid,
                                    &mut cached_marker_folder_uid,
                                    &folders,
                                    &sf_uids,
                                )
                                .await?;
                                let mut payload = Map::new();
                                payload
                                    .insert("keeper_uid".into(), Value::String(out_kuid.clone()));
                                payload.insert("kind".into(), Value::String("record".into()));
                                payload.insert(
                                    "shared_folder_uid".into(),
                                    Value::String(sf_uid.clone()),
                                );
                                payload.insert(
                                    "shared_folder_uid_ref".into(),
                                    Value::String(sf_ref.clone()),
                                );
                                payload.insert("record_uid".into(), Value::String(rec_uid.clone()));
                                payload.insert(
                                    "record_uid_ref".into(),
                                    Value::String(rec_ref.clone()),
                                );
                                payload.insert("can_edit".into(), Value::Bool(ce));
                                payload.insert("can_share".into(), Value::Bool(cs));
                                upsert_py_sharing_marker_record(
                                    keeper,
                                    &mut ownership,
                                    mf_uid.as_deref(),
                                    format!("sf_rec:{sf_uid}:{rec_uid}"),
                                    &uid_ref,
                                    marker_manifest,
                                    "sharing_share_folder",
                                    Some(&sf_ref),
                                    payload,
                                )
                                .await?;
                            }
                            out_kuid
                        } else {
                            let grantee_obj = change
                                .after
                                .get("grantee")
                                .or_else(|| full_desired.and_then(|m| m.get("grantee")))
                                .or_else(|| change.before.get("grantee"))
                                .and_then(Value::as_object);
                            let mr = lookup_bool("manage_records", false);
                            let mu = lookup_bool("manage_users", false);
                            let uperms = UserPermissions {
                                manage_users: Some(mu),
                                manage_records: Some(mr),
                            };
                            if let Some(email) = lookup_str("user_email").or_else(|| {
                                grantee_obj
                                    .and_then(|g| non_empty_str(g, "user_email"))
                                    .map(ToOwned::to_owned)
                            }) {
                                let email_lower = email.to_lowercase();
                                let out_kuid = format!("{sf_uid}|user|{email_lower}");
                                if !dry_run {
                                    let expected_rev = sf_state_rev_by_uid.get(&sf_uid).copied().unwrap_or(-1);
                                    let fresh_sfs = keeper
                                        .vault()
                                        .shared_folders()
                                        .list()
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                    let observed_rev = fresh_sfs
                                        .iter()
                                        .find(|s| s.uid == sf_uid)
                                        .map(|s| {
                                            crate::write_gate::shared_folder_state_revision(
                                                &s.uid,
                                                &s.name,
                                                s.default_manage_users,
                                                s.default_manage_records,
                                                s.default_can_edit,
                                                s.default_can_share,
                                                s.user_count,
                                                s.record_count,
                                            )
                                        })
                                        .unwrap_or(-1);
                                    let sf_owned = ownership.entries.contains_key(&format!("sf:{sf_uid}"))
                                        || ownership.entries.contains_key(&format!("sf_user:{sf_uid}:{email_lower}"));
                                    crate::write_gate::execute_shared_folder_mutation_with_precheck(
                                        &write_scope,
                                        &sf_uid,
                                        expected_rev,
                                        observed_rev,
                                        sf_owned,
                                        &write_scope.tenant_id,
                                        &write_scope.mc_context_id,
                                        |_precheck| async {
                                            keeper
                                                .vault()
                                                .shared_folders()
                                                .add_user(&sf_uid, &email, uperms)
                                                .await
                                                .map_err(sdk_to_km_error)
                                        },
                                    )
                                    .await?;
                                    if let Ok(after_sfs) = keeper.vault().shared_folders().list().await {
                                        if let Some(s) = km_core::identity::select_unique_by_key(
                                            &after_sfs,
                                            |s| s.uid.as_str(),
                                            &sf_uid,
                                            "shared folder",
                                            "duplicate shared folder UID returned by Vault",
                                            false,
                                        )? {
                                            sf_state_rev_by_uid.insert(
                                                sf_uid.clone(),
                                                crate::write_gate::shared_folder_state_revision(
                                                    &s.uid,
                                                    &s.name,
                                                    s.default_manage_users,
                                                    s.default_manage_records,
                                                    s.default_can_edit,
                                                    s.default_can_share,
                                                    s.user_count,
                                                    s.record_count,
                                                ),
                                            );
                                        }
                                    }
                                    let mf_uid = ensure_sharing_marker_folder(
                                        keeper,
                                        folder_uid,
                                        &mut cached_marker_folder_uid,
                                        &folders,
                                        &sf_uids,
                                    )
                                    .await?;
                                    let mut payload = Map::new();
                                    payload.insert(
                                        "keeper_uid".into(),
                                        Value::String(out_kuid.clone()),
                                    );
                                    payload.insert("kind".into(), Value::String("grantee".into()));
                                    payload.insert(
                                        "shared_folder_uid".into(),
                                        Value::String(sf_uid.clone()),
                                    );
                                    payload.insert(
                                        "shared_folder_uid_ref".into(),
                                        Value::String(sf_ref.clone()),
                                    );
                                    payload.insert(
                                        "grantee".into(),
                                        json!({ "kind": "user", "user_email": email_lower }),
                                    );
                                    payload.insert(
                                        "user_email".into(),
                                        Value::String(email_lower.clone()),
                                    );
                                    payload.insert("manage_records".into(), Value::Bool(mr));
                                    payload.insert("manage_users".into(), Value::Bool(mu));
                                    upsert_py_sharing_marker_record(
                                        keeper,
                                        &mut ownership,
                                        mf_uid.as_deref(),
                                        format!("sf_user:{sf_uid}:{email_lower}"),
                                        &uid_ref,
                                        marker_manifest,
                                        "sharing_share_folder",
                                        Some(&sf_ref),
                                        payload,
                                    )
                                    .await?;
                                }
                                out_kuid
                            } else {
                                let team = lookup_str("team_uid_ref")
                                    .or_else(|| {
                                        grantee_obj
                                            .and_then(|g| non_empty_str(g, "team_uid_ref"))
                                            .map(ToOwned::to_owned)
                                    })
                                    .ok_or_else(|| {
                                        KmError::capability(
                                            "sharing_share_folder grantee missing user_email or team_uid_ref",
                                            None,
                                        )
                                    })?;
                                let out_kuid = format!("{sf_uid}|team|{team}");
                                if !dry_run {
                                    let expected_rev = sf_state_rev_by_uid.get(&sf_uid).copied().unwrap_or(-1);
                                    let fresh_sfs = keeper
                                        .vault()
                                        .shared_folders()
                                        .list()
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                    let observed_rev = fresh_sfs
                                        .iter()
                                        .find(|s| s.uid == sf_uid)
                                        .map(|s| {
                                            crate::write_gate::shared_folder_state_revision(
                                                &s.uid,
                                                &s.name,
                                                s.default_manage_users,
                                                s.default_manage_records,
                                                s.default_can_edit,
                                                s.default_can_share,
                                                s.user_count,
                                                s.record_count,
                                            )
                                        })
                                        .unwrap_or(-1);
                                    let sf_owned = ownership.entries.contains_key(&format!("sf:{sf_uid}"))
                                        || ownership.entries.contains_key(&format!("sf_team:{sf_uid}:{team}"));
                                    crate::write_gate::execute_shared_folder_mutation_with_precheck(
                                        &write_scope,
                                        &sf_uid,
                                        expected_rev,
                                        observed_rev,
                                        sf_owned,
                                        &write_scope.tenant_id,
                                        &write_scope.mc_context_id,
                                        |_precheck| async {
                                            keeper
                                                .vault()
                                                .shared_folders()
                                                .add_team(&sf_uid, &team, uperms)
                                                .await
                                                .map_err(sdk_to_km_error)
                                        },
                                    )
                                    .await?;
                                    if let Ok(after_sfs) = keeper.vault().shared_folders().list().await {
                                        if let Some(s) = km_core::identity::select_unique_by_key(
                                            &after_sfs,
                                            |s| s.uid.as_str(),
                                            &sf_uid,
                                            "shared folder",
                                            "duplicate shared folder UID returned by Vault",
                                            false,
                                        )? {
                                            sf_state_rev_by_uid.insert(
                                                sf_uid.clone(),
                                                crate::write_gate::shared_folder_state_revision(
                                                    &s.uid,
                                                    &s.name,
                                                    s.default_manage_users,
                                                    s.default_manage_records,
                                                    s.default_can_edit,
                                                    s.default_can_share,
                                                    s.user_count,
                                                    s.record_count,
                                                ),
                                            );
                                        }
                                    }
                                    let mf_uid = ensure_sharing_marker_folder(
                                        keeper,
                                        folder_uid,
                                        &mut cached_marker_folder_uid,
                                        &folders,
                                        &sf_uids,
                                    )
                                    .await?;
                                    let mut payload = Map::new();
                                    payload.insert(
                                        "keeper_uid".into(),
                                        Value::String(out_kuid.clone()),
                                    );
                                    payload.insert("kind".into(), Value::String("grantee".into()));
                                    payload.insert(
                                        "shared_folder_uid".into(),
                                        Value::String(sf_uid.clone()),
                                    );
                                    payload.insert(
                                        "shared_folder_uid_ref".into(),
                                        Value::String(sf_ref.clone()),
                                    );
                                    payload.insert(
                                        "grantee".into(),
                                        json!({ "kind": "team", "team_uid_ref": team }),
                                    );
                                    payload.insert("team_uid_ref".into(), Value::String(team.clone()));
                                    payload.insert("manage_records".into(), Value::Bool(mr));
                                    payload.insert("manage_users".into(), Value::Bool(mu));
                                    upsert_py_sharing_marker_record(
                                        keeper,
                                        &mut ownership,
                                        mf_uid.as_deref(),
                                        format!("sf_team:{sf_uid}:{team}"),
                                        &uid_ref,
                                        marker_manifest,
                                        "sharing_share_folder",
                                        Some(&sf_ref),
                                        payload,
                                    )
                                    .await?;
                                }
                                out_kuid
                            }
                        };
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    other => {
                        return Err(KmError::capability(
                            format!("unsupported sharing resource_type '{other}'"),
                            None,
                        ));
                    }
                }
            }
            ChangeKind::Delete => {
                if !dry_run && !plan.allow_delete {
                    return Err(KmError::Ownership {
                        reason: format!(
                            "refusing sharing delete on '{}' because plan.allow_delete is false",
                            change.title
                        ),
                        uid_ref: change.uid_ref.clone(),
                        next_action: Some("re-run with --allow-delete to authorize deletions".to_string()),
                    });
                }
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                if !dry_run {
                    match change.resource_type.as_str() {
                        "sharing_folder" => {
                            if kuid.trim().is_empty() {
                                return Err(KmError::capability(
                                    format!("sharing_folder '{uid_ref}' delete missing keeper_uid"),
                                    None,
                                ));
                            }
                            keeper
                                .vault()
                                .folders()
                                .delete(&kuid)
                                .await
                                .map_err(sdk_to_km_error)?;
                            delete_py_sharing_marker_records(
                                keeper,
                                &mut ownership,
                                &format!("folder:{kuid}"),
                                "sharing_folder",
                                &uid_ref,
                            )
                            .await?;
                        }
                        "sharing_shared_folder" => {
                            if kuid.trim().is_empty() {
                                return Err(KmError::capability(
                                    format!("sharing_shared_folder '{uid_ref}' delete missing keeper_uid"),
                                    None,
                                ));
                            }
                            let expected_rev = sf_state_rev_by_uid.get(&kuid).copied().unwrap_or(-1);
                            let fresh_sfs = keeper
                                .vault()
                                .shared_folders()
                                .list()
                                .await
                                .map_err(sdk_to_km_error)?;
                            let observed_rev = fresh_sfs
                                .iter()
                                .find(|s| s.uid == kuid)
                                .map(|s| {
                                    crate::write_gate::shared_folder_state_revision(
                                        &s.uid,
                                        &s.name,
                                        s.default_manage_users,
                                        s.default_manage_records,
                                        s.default_can_edit,
                                        s.default_can_share,
                                        s.user_count,
                                        s.record_count,
                                    )
                                })
                                .unwrap_or(-1);
                            let sf_owned = ownership.entries.contains_key(&format!("sf:{kuid}"));
                            crate::write_gate::execute_shared_folder_mutation_with_precheck(
                                &write_scope,
                                &kuid,
                                expected_rev,
                                observed_rev,
                                sf_owned,
                                &write_scope.tenant_id,
                                &write_scope.mc_context_id,
                                |_precheck| async {
                                    keeper
                                        .vault()
                                        .shared_folders()
                                        .delete(&kuid)
                                        .await
                                        .map_err(sdk_to_km_error)
                                },
                            )
                            .await?;
                            sf_state_rev_by_uid.remove(&kuid);
                            delete_py_sharing_marker_records(
                                keeper,
                                &mut ownership,
                                &format!("sf:{kuid}"),
                                "sharing_shared_folder",
                                &uid_ref,
                            )
                            .await?;
                        }
                        "sharing_record_share" => {
                            let Some((ruid, email)) = kuid
                                .split_once('|')
                                .filter(|(r, e)| !r.trim().is_empty() && !e.trim().is_empty())
                            else {
                                return Err(KmError::capability(
                                    format!(
                                        "sharing_record_share '{uid_ref}' delete requires 'record_uid|email' keeper_uid"
                                    ),
                                    None,
                                ));
                            };
                            keeper
                                .vault()
                                .records()
                                .unshare(ruid, email)
                                .await
                                .map_err(sdk_to_km_error)?;
                            delete_py_sharing_marker_records(
                                keeper,
                                &mut ownership,
                                &format!("rec_share:{ruid}:{email}"),
                                "sharing_record_share",
                                &uid_ref,
                            )
                            .await?;
                        }
                        "sharing_share_folder" => {
                            let parts: Vec<&str> = kuid.splitn(3, '|').collect();
                            if parts.len() != 3
                                || parts.iter().any(|p| p.trim().is_empty())
                            {
                                return Err(KmError::capability(
                                    format!(
                                        "sharing_share_folder '{uid_ref}' delete requires 'sf_uid|kind|target' keeper_uid"
                                    ),
                                    None,
                                ));
                            }
                            let (sf_uid, sub_kind, target) = (parts[0], parts[1], parts[2]);
                            let expected_rev = sf_state_rev_by_uid.get(sf_uid).copied().unwrap_or(-1);
                            let fresh_sfs = keeper
                                .vault()
                                .shared_folders()
                                .list()
                                .await
                                .map_err(sdk_to_km_error)?;
                            let observed_rev = fresh_sfs
                                .iter()
                                .find(|s| s.uid == sf_uid)
                                .map(|s| {
                                    crate::write_gate::shared_folder_state_revision(
                                        &s.uid,
                                        &s.name,
                                        s.default_manage_users,
                                        s.default_manage_records,
                                        s.default_can_edit,
                                        s.default_can_share,
                                        s.user_count,
                                        s.record_count,
                                    )
                                })
                                .unwrap_or(-1);
                            let marker_key = match sub_kind {
                                "user" => {
                                    let mk = format!("sf_user:{sf_uid}:{target}");
                                    let owned = ownership.entries.contains_key(&format!("sf:{sf_uid}"))
                                        || ownership.entries.contains_key(&mk);
                                    crate::write_gate::execute_shared_folder_mutation_with_precheck(
                                        &write_scope,
                                        sf_uid,
                                        expected_rev,
                                        observed_rev,
                                        owned,
                                        &write_scope.tenant_id,
                                        &write_scope.mc_context_id,
                                        |_precheck| async {
                                            keeper
                                                .vault()
                                                .shared_folders()
                                                .remove_user(sf_uid, target)
                                                .await
                                                .map_err(sdk_to_km_error)
                                        },
                                    )
                                    .await?;
                                    mk
                                }
                                "team" => {
                                    let mk = format!("sf_team:{sf_uid}:{target}");
                                    let owned = ownership.entries.contains_key(&format!("sf:{sf_uid}"))
                                        || ownership.entries.contains_key(&mk);
                                    crate::write_gate::execute_shared_folder_mutation_with_precheck(
                                        &write_scope,
                                        sf_uid,
                                        expected_rev,
                                        observed_rev,
                                        owned,
                                        &write_scope.tenant_id,
                                        &write_scope.mc_context_id,
                                        |_precheck| async {
                                            keeper
                                                .vault()
                                                .shared_folders()
                                                .remove_team(sf_uid, target)
                                                .await
                                                .map_err(sdk_to_km_error)
                                        },
                                    )
                                    .await?;
                                    mk
                                }
                                "record" => {
                                    let mk = format!("sf_rec:{sf_uid}:{target}");
                                    let owned = ownership.entries.contains_key(&format!("sf:{sf_uid}"))
                                        || ownership.entries.contains_key(&mk)
                                        || records.iter().any(|r| r.uid == target && r.owner);
                                    crate::write_gate::execute_shared_folder_mutation_with_precheck(
                                        &write_scope,
                                        sf_uid,
                                        expected_rev,
                                        observed_rev,
                                        owned,
                                        &write_scope.tenant_id,
                                        &write_scope.mc_context_id,
                                        |_precheck| async {
                                            keeper
                                                .vault()
                                                .shared_folders()
                                                .remove_record(sf_uid, target)
                                                .await
                                                .map_err(sdk_to_km_error)
                                        },
                                    )
                                    .await?;
                                    mk
                                }
                                other => {
                                    return Err(KmError::capability(
                                        format!(
                                            "unsupported sharing_share_folder delete target kind '{other}'"
                                        ),
                                        None,
                                    ));
                                }
                            };
                            if let Ok(after_sfs) = keeper.vault().shared_folders().list().await {
                                if let Some(s) = km_core::identity::select_unique_by_key(
                                    &after_sfs,
                                    |s| s.uid.as_str(),
                                    sf_uid,
                                    "shared folder",
                                    "duplicate shared folder UID returned by Vault",
                                    false,
                                )? {
                                    sf_state_rev_by_uid.insert(
                                        sf_uid.to_string(),
                                        crate::write_gate::shared_folder_state_revision(
                                            &s.uid,
                                            &s.name,
                                            s.default_manage_users,
                                            s.default_manage_records,
                                            s.default_can_edit,
                                            s.default_can_share,
                                            s.user_count,
                                            s.record_count,
                                        ),
                                    );
                                }
                            }
                            delete_py_sharing_marker_records(
                                keeper,
                                &mut ownership,
                                &marker_key,
                                "sharing_share_folder",
                                &uid_ref,
                            )
                            .await?;
                        }
                        _ => {}
                    }
                }
                outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
            }
        }
    }

    if !dry_run {
        ownership
            .persist_legacy_sidecars(keeper, folder_uid, eff_manifest_name)
            .await?;
    }
    Ok(outcomes)
}


// ============================================================================
// Family 2: `keeper-drive.v1` (`#[cfg(feature = "nsf")]` Nested Share Folders)
// ============================================================================

#[cfg(feature = "nsf")]
const DRIVE_SIDECAR_PREFIX: &str = "__km_drive_state:";

#[cfg(any(feature = "nsf", test))]
fn resolve_drive_file_delete_folder_uid(
    kuid: &str,
    change: &Change,
    file_folder_by_kuid: &HashMap<String, String>,
    folder_kuid_by_ref: &DriveRefIndex<String>,
) -> Result<String, KmError> {
    if let Some(fld) = file_folder_by_kuid
        .get(kuid)
        .filter(|s| !s.trim().is_empty())
    {
        return Ok(fld.clone());
    }
    if let Some(fr) = non_empty_str(&change.before, "folder_uid_ref") {
        if let Some(fld) = folder_kuid_by_ref
            .resolve_or_err(fr, "folder")?
            .filter(|s| !s.trim().is_empty())
        {
            return Ok(fld.clone());
        }
    }
    Err(KmError::Ownership {
        reason: format!(
            "cannot delete keeper_drive_file '{}' (record_uid '{kuid}'): parent folder_uid could not be resolved; refusing to drop sidecar marker without remote delete",
            change.title
        ),
        uid_ref: change.uid_ref.clone(),
        next_action: Some(
            "verify the file's parent folder membership in Keeper Drive and re-run plan before deleting".to_string(),
        ),
    })
}

#[cfg(feature = "nsf")]
fn drive_permission_to_nsf_role(perm: &str) -> keeper_sdk::NsfFolderShareRole {
    match perm.trim().to_ascii_lowercase().as_str() {
        "write" | "edit" | "content-manager" | "content_manager" => {
            keeper_sdk::NsfFolderShareRole::ContentManager
        }
        "manage" | "admin" | "owner" | "content-share-manager" | "share-manager" => {
            keeper_sdk::NsfFolderShareRole::ContentShareManager
        }
        _ => keeper_sdk::NsfFolderShareRole::Viewer,
    }
}

fn nsf_role_to_drive_permission(role: Option<&str>) -> &'static str {
    match role.unwrap_or("viewer").trim().to_ascii_lowercase().as_str() {
        "content-manager" | "content_manager" | "write" | "edit" => "write",
        "content-share-manager"
        | "content_share_manager"
        | "manager"
        | "share-manager"
        | "manage" => "manage",
        _ => "read",
    }
}

#[cfg(feature = "nsf")]
async fn discover_keeper_drive(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let manifest_name = doc
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(manifest_name);
    let sidecar_title = format!("{DRIVE_SIDECAR_PREFIX}{manifest_name}");
    let sidecar = if folder_uid.is_some() {
        let recs = keeper
            .vault()
            .records()
            .list()
            .await
            .map_err(sdk_to_km_error)?;
        SidecarState::from_records(&recs, folder_uid, &sidecar_title)
    } else {
        SidecarState::default()
    };

    let nsf = keeper.vault().nsf();
    let nsf_folders = nsf.refresh().await.map_err(sdk_to_km_error)?;
    let nsf_records = nsf.records().list(None).await.map_err(sdk_to_km_error)?;

    // Index declared folder/file names -> uid_refs for clean convergence
    let mut doc_folder_ref_by_name: HashMap<String, String> = HashMap::new();
    if let Some(arr) = doc.get("folders").and_then(Value::as_array) {
        for item in arr {
            if let Some(m) = item.as_object() {
                if let (Some(u), Some(n)) = (non_empty_str(m, "uid_ref"), non_empty_str(m, "name"))
                {
                    doc_folder_ref_by_name.insert(n.to_lowercase(), u.to_string());
                }
            }
        }
    }
    let mut doc_file_ref_by_name: HashMap<String, String> = HashMap::new();
    if let Some(arr) = doc.get("files").and_then(Value::as_array) {
        for item in arr {
            if let Some(m) = item.as_object() {
                if let (Some(u), Some(n)) = (non_empty_str(m, "uid_ref"), non_empty_str(m, "name"))
                {
                    doc_file_ref_by_name.insert(n.to_lowercase(), u.to_string());
                }
            }
        }
    }

    let mut folder_ref_by_kuid: HashMap<String, String> = HashMap::new();
    for f in &nsf_folders {
        let kuid = f.uid.to_base64();
        let uref = sidecar
            .get_marker(&format!("drive_fld:{kuid}"))
            .map(|(u, _)| u)
            .or_else(|| doc_folder_ref_by_name.get(&f.name.to_lowercase()).cloned())
            .unwrap_or_else(|| kuid.clone());
        folder_ref_by_kuid.insert(kuid, uref);
    }

    let mut folders_out = Vec::with_capacity(nsf_folders.len());
    for f in &nsf_folders {
        let kuid = f.uid.to_base64();
        let sidecar_hit = sidecar.get_marker(&format!("drive_fld:{kuid}"));
        let uref = folder_ref_by_kuid
            .get(&kuid)
            .cloned()
            .unwrap_or_else(|| kuid.clone());
        let mut row = Map::new();
        row.insert("keeper_uid".to_string(), Value::String(kuid));
        row.insert("uid_ref".to_string(), Value::String(uref));
        row.insert("name".to_string(), Value::String(f.name.clone()));
        if let Some((_, marker_map)) = sidecar_hit {
            row.insert("managed_by".to_string(), Value::String(MANAGER_NAME.to_string()));
            row.insert(
                "manifest".to_string(),
                Value::String(
                    marker_map
                        .get("manifest")
                        .and_then(Value::as_str)
                        .unwrap_or(manifest_name)
                        .to_string(),
                ),
            );
            row.insert("marker".to_string(), Value::Object(marker_map));
        }
        if let Some(ref puid) = f.parent_uid {
            let pb64 = puid.to_base64();
            if let Some(pref) = folder_ref_by_kuid.get(&pb64) {
                row.insert(
                    "parent_folder_uid_ref".to_string(),
                    Value::String(pref.clone()),
                );
            }
        }
        if let Some(ref col) = f.color {
            if !col.is_empty() {
                row.insert("color".to_string(), Value::String(col.clone()));
            }
        }
        folders_out.push(Value::Object(row));
    }

    let mut files_out = Vec::with_capacity(nsf_records.len());
    let mut file_ref_by_kuid: HashMap<String, String> = HashMap::new();
    let mut record_uids: Vec<String> = Vec::with_capacity(nsf_records.len());

    for rec in &nsf_records {
        let view = keeper_sdk::NsfRecordView::from(rec);
        let kuid = view.uid;
        let name = view
            .content
            .as_ref()
            .map(|c| c.title.clone())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| kuid.clone());
        let sidecar_hit = sidecar.get_marker(&format!("drive_file:{kuid}"));
        let uref = sidecar_hit
            .as_ref()
            .map(|(u, _)| u.clone())
            .or_else(|| doc_file_ref_by_name.get(&name.to_lowercase()).cloned())
            .unwrap_or_else(|| kuid.clone());
        file_ref_by_kuid.insert(kuid.clone(), uref.clone());
        record_uids.push(kuid.clone());

        let mut row = Map::new();
        row.insert("keeper_uid".to_string(), Value::String(kuid));
        row.insert("uid_ref".to_string(), Value::String(uref));
        row.insert("name".to_string(), Value::String(name));
        if let Some((_, marker_map)) = sidecar_hit {
            row.insert("managed_by".to_string(), Value::String(MANAGER_NAME.to_string()));
            row.insert(
                "manifest".to_string(),
                Value::String(
                    marker_map
                        .get("manifest")
                        .and_then(Value::as_str)
                        .unwrap_or(manifest_name)
                        .to_string(),
                ),
            );
            row.insert("marker".to_string(), Value::Object(marker_map));
        }
        if let Some(first_fld) = view.folder_uids.first() {
            let fref = folder_ref_by_kuid
                .get(first_fld)
                .cloned()
                .unwrap_or_else(|| first_fld.clone());
            row.insert("folder_uid_ref".to_string(), Value::String(fref));
        }
        files_out.push(Value::Object(row));
    }

    let mut shares_out = Vec::new();
    for f in &nsf_folders {
        let fld_kuid = f.uid.to_base64();
        if let Ok(fld_shares) = nsf.folder_shares(&fld_kuid).await {
            for sh in fld_shares {
                let grantee_trimmed = sh.recipient.trim();
                if grantee_trimmed.is_empty() || sh.role.eq_ignore_ascii_case("owner") {
                    continue;
                }
                let fref = folder_ref_by_kuid
                    .get(&fld_kuid)
                    .cloned()
                    .unwrap_or_else(|| fld_kuid.clone());
                let email_lc = grantee_trimmed.to_lowercase();
                let sidecar_hit = sidecar
                    .get_marker(&format!("drive_fld_share:{fld_kuid}:{email_lc}"))
                    .or_else(|| sidecar.get_marker(&format!("drive_share:{fld_kuid}:{email_lc}")));
                let uref = sidecar_hit
                    .as_ref()
                    .map(|(u, _)| u.clone())
                    .unwrap_or_else(|| format!("{}:{email_lc}", drive_leaf_uid(&fref)));
                let perm = nsf_role_to_drive_permission(Some(&sh.role));
                let mut row = Map::new();
                row.insert(
                    "keeper_uid".to_string(),
                    Value::String(format!("{fld_kuid}|{email_lc}")),
                );
                row.insert("uid_ref".to_string(), Value::String(uref));
                row.insert("folder_uid_ref".to_string(), Value::String(fref.clone()));
                row.insert("file_uid_ref".to_string(), Value::String(fref));
                row.insert(
                    "grantee".to_string(),
                    Value::String(grantee_trimmed.to_string()),
                );
                row.insert("permission".to_string(), Value::String(perm.to_string()));
                if let Some((_, marker_map)) = sidecar_hit {
                    row.insert("managed_by".to_string(), Value::String(MANAGER_NAME.to_string()));
                    row.insert(
                        "manifest".to_string(),
                        Value::String(
                            marker_map
                                .get("manifest")
                                .and_then(Value::as_str)
                                .unwrap_or(manifest_name)
                                .to_string(),
                        ),
                    );
                    row.insert("marker".to_string(), Value::Object(marker_map));
                }
                shares_out.push(Value::Object(row));
            }
        }
    }
    if !record_uids.is_empty() {
        if let Ok(report) = nsf.records().accesses(&record_uids).await {
            for acc in report.accessors {
                if acc.owner || acc.inherited {
                    continue;
                }
                let fref = file_ref_by_kuid
                    .get(&acc.record_uid)
                    .cloned()
                    .unwrap_or_else(|| acc.record_uid.clone());
                let email_lc = acc.email.to_lowercase();
                let skey = format!("drive_share:{}:{email_lc}", acc.record_uid);
                let sidecar_hit = sidecar.get_marker(&skey);
                let uref = sidecar_hit
                    .as_ref()
                    .map(|(u, _)| u.clone())
                    .unwrap_or_else(|| format!("{}:{email_lc}", drive_leaf_uid(&fref)));
                let perm = nsf_role_to_drive_permission(acc.role.as_deref());
                let mut row = Map::new();
                row.insert(
                    "keeper_uid".to_string(),
                    Value::String(format!("{}|{email_lc}", acc.record_uid)),
                );
                row.insert("uid_ref".to_string(), Value::String(uref));
                row.insert("file_uid_ref".to_string(), Value::String(fref));
                row.insert("grantee".to_string(), Value::String(acc.email));
                row.insert("permission".to_string(), Value::String(perm.to_string()));
                if let Some((_, marker_map)) = sidecar_hit {
                    row.insert("managed_by".to_string(), Value::String(MANAGER_NAME.to_string()));
                    row.insert(
                        "manifest".to_string(),
                        Value::String(
                            marker_map
                                .get("manifest")
                                .and_then(Value::as_str)
                                .unwrap_or(manifest_name)
                                .to_string(),
                        ),
                    );
                    row.insert("marker".to_string(), Value::Object(marker_map));
                }
                shares_out.push(Value::Object(row));
            }
        }
    }

    Ok(json!({
        "folders": folders_out,
        "files": files_out,
        "shares": shares_out,
    }))
}

#[cfg(not(feature = "nsf"))]
async fn discover_keeper_drive(
    _keeper: &Keeper,
    _folder_uid: Option<&str>,
    _doc: &Value,
    _manifest_name: &str,
) -> Result<Value, KmError> {
    let _ = drive_leaf_uid("keeper-drive:folders:root");
    let _ = nsf_role_to_drive_permission(None);
    Err(KmError::capability(
        "keeper-drive.v1 live provider requires Cargo feature 'nsf' enabled on km-provider",
        Some("rebuild with `--features km-provider/nsf` or use mock mode".into()),
    ))
}

#[cfg(feature = "nsf")]
async fn apply_keeper_drive(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
    workdir: Option<&Path>,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let drive_scope = crate::write_gate::derive_provider_scope(keeper, folder_uid, None, false);
    crate::write_gate::validate_apply_scope_before_mutation(
        &drive_scope,
        folder_uid,
        doc.get("target_mc"),
        &drive_scope.tenant_id,
        &drive_scope.mc_context_id,
    )?;
    let mut doc_file_source_by_ref: DriveRefIndex<String> = DriveRefIndex::new();
    if let Some(arr) = doc.get("files").and_then(Value::as_array) {
        for item in arr {
            if let Some(m) = item.as_object() {
                if let (Some(u), Some(sp)) = (
                    non_empty_str(m, "uid_ref"),
                    m.get("source_path").and_then(Value::as_str),
                ) {
                    doc_file_source_by_ref.insert(u, sp.to_string());
                }
            }
        }
    }

    for change in ordered_plan_changes(plan) {
        if matches!(change.kind, ChangeKind::Create | ChangeKind::Update)
            && change.resource_type == "keeper_drive_file"
        {
            let uid_ref = change.uid_ref.as_deref().unwrap_or_default();
            let preflight_sp = match change.after.get("source_path").and_then(Value::as_str) {
                Some(sp) => Some(sp),
                None => doc_file_source_by_ref
                    .resolve_or_err(uid_ref, "file")?
                    .map(String::as_str),
            };
            if let Some(sp) = preflight_sp {
                crate::kpr::resolve_attachment_path(sp, workdir)?;
            }
        }
    }

    let sidecar_title = format!("{DRIVE_SIDECAR_PREFIX}{}", plan.manifest_name);
    let mut sidecar = if !dry_run && folder_uid.is_some() {
        let recs = keeper
            .vault()
            .records()
            .list()
            .await
            .map_err(sdk_to_km_error)?;
        SidecarState::from_records(&recs, folder_uid, &sidecar_title)
    } else {
        SidecarState::default()
    };
    let mut sidecar_dirty = false;

    let nsf = keeper.vault().nsf();
    let mut folder_kuid_by_ref: DriveRefIndex<String> = DriveRefIndex::new();
    let mut folder_kuid_by_name: HashMap<String, Vec<String>> = HashMap::new();
    let mut folder_kuid_set: HashSet<String> = HashSet::new();
    let mut file_kuid_by_ref: DriveRefIndex<String> = DriveRefIndex::new();
    let mut file_folder_by_kuid: HashMap<String, String> = HashMap::new();

    if !dry_run {
        if let Ok(existing_folders) = nsf.refresh().await {
            for f in existing_folders {
                let kuid = f.uid.to_base64();
                folder_kuid_set.insert(kuid.clone());
                folder_kuid_by_name
                    .entry(f.name.to_lowercase())
                    .or_default()
                    .push(kuid.clone());
                if let Some((u, _)) = sidecar.get_marker(&format!("drive_fld:{kuid}")) {
                    folder_kuid_by_ref.insert(&u, kuid);
                }
            }
        }
        if let Ok(existing_recs) = nsf.records().list(None).await {
            for rec in &existing_recs {
                let view = keeper_sdk::NsfRecordView::from(rec);
                if let Some(fuid) = view.folder_uids.first() {
                    file_folder_by_kuid.insert(view.uid.clone(), fuid.clone());
                }
                if let Some((u, _)) = sidecar.get_marker(&format!("drive_file:{}", view.uid)) {
                    file_kuid_by_ref.insert(&u, view.uid);
                }
            }
        }
    }

    for c in &plan.changes {
        if let (Some(u), Some(kuid)) = (&c.uid_ref, &c.keeper_uid) {
            match c.resource_type.as_str() {
                "keeper_drive_folder" => {
                    folder_kuid_set.insert(kuid.clone());
                    folder_kuid_by_ref.insert(u, kuid.clone());
                }
                "keeper_drive_file" => {
                    file_kuid_by_ref.insert(u, kuid.clone());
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
                let is_update = change.kind == ChangeKind::Update;
                let action = if is_update { "update" } else { "create" };
                let uid_ref = change.uid_ref.clone().unwrap_or_default();
                match change.resource_type.as_str() {
                    "keeper_drive_folder" => {
                        let name = non_empty_str(&change.after, "name")
                            .unwrap_or(&change.title)
                            .to_string();
                        let color = non_empty_str(&change.after, "color").map(ToOwned::to_owned);
                        let parent_kuid = match non_empty_str(&change.after, "parent_folder_uid_ref")
                        {
                            Some(pr) => folder_kuid_by_ref.resolve_or_err(pr, "folder")?.cloned(),
                            None => None,
                        };
                        let existing_uid =
                            match change.keeper_uid.clone().filter(|s| !s.trim().is_empty()) {
                                Some(k) => Some(k),
                                None => folder_kuid_by_ref
                                    .resolve_or_err(&uid_ref, "folder")?
                                    .cloned(),
                            };
                        let kuid = if dry_run {
                            existing_uid
                                .unwrap_or_else(|| stable_uid(&format!("dry-drive-fld:{uid_ref}")))
                        } else if is_update && existing_uid.is_some() {
                            let target_uid = existing_uid.unwrap_or_default();
                            nsf.rename(&target_uid, &name, color.as_deref())
                                .await
                                .map_err(sdk_to_km_error)?;
                            sidecar.put(
                                format!("drive_fld:{target_uid}"),
                                &uid_ref,
                                &plan.manifest_name,
                                "keeper_drive_folder",
                            );
                            sidecar_dirty = true;
                            target_uid
                        } else {
                            let created_uid = nsf
                                .create(&name, color.as_deref(), parent_kuid.as_deref(), true)
                                .await
                                .map_err(sdk_to_km_error)?;
                            sidecar.put(
                                format!("drive_fld:{created_uid}"),
                                &uid_ref,
                                &plan.manifest_name,
                                "keeper_drive_folder",
                            );
                            sidecar_dirty = true;
                            created_uid
                        };
                        folder_kuid_set.insert(kuid.clone());
                        folder_kuid_by_ref.insert(&uid_ref, kuid.clone());
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "keeper_drive_file" => {
                        let source_path_opt = match change
                            .after
                            .get("source_path")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                        {
                            Some(sp) => Some(sp),
                            None => doc_file_source_by_ref
                                .resolve_or_err(&uid_ref, "file")?
                                .cloned(),
                        };
                        let resolved_source_path = match source_path_opt.as_deref() {
                            Some(sp) => Some(crate::kpr::resolve_attachment_path(sp, workdir)?),
                            None => None,
                        };
                        let name = non_empty_str(&change.after, "name")
                            .unwrap_or(&change.title)
                            .to_string();
                        let folder_ref = non_empty_str(&change.after, "folder_uid_ref")
                            .unwrap_or("")
                            .to_string();
                        let target_fld = match folder_kuid_by_ref
                            .resolve_or_err(&folder_ref, "folder")?
                            .cloned()
                        {
                            Some(k) => k,
                            None => {
                                let cname = drive_leaf_uid(&folder_ref).to_lowercase();
                                match folder_kuid_by_name.get(&cname).map(Vec::as_slice) {
                                    Some([only]) => only.clone(),
                                    Some(many) if many.len() > 1 => {
                                        return Err(KmError::schema(format!(
                                            "ambiguous KeeperDrive folder name '{folder_ref}': matches {} folders",
                                            many.len()
                                        )));
                                    }
                                    _ => drive_leaf_uid(&folder_ref).to_string(),
                                }
                            }
                        };
                        let notes = serde_json::to_string(&change.after).unwrap_or_default();
                        let existing_uid =
                            match change.keeper_uid.clone().filter(|s| !s.trim().is_empty()) {
                                Some(k) => Some(k),
                                None => file_kuid_by_ref.resolve_or_err(&uid_ref, "file")?.cloned(),
                            };
                        let kuid = if dry_run {
                            existing_uid
                                .unwrap_or_else(|| stable_uid(&format!("dry-drive-file:{uid_ref}")))
                        } else {
                            let record_uid = if is_update && existing_uid.is_some() {
                                let target_uid = existing_uid.unwrap_or_default();
                                nsf.records()
                                    .edit(
                                        &target_uid,
                                        keeper_sdk::NsfRecordBuilder::new("file", &name)
                                            .notes(&notes),
                                    )
                                    .await
                                    .map_err(sdk_to_km_error)?;
                                target_uid
                            } else {
                                let created_uid = nsf
                                    .records()
                                    .create(
                                        &target_fld,
                                        keeper_sdk::NsfRecordBuilder::new("file", &name)
                                            .notes(&notes),
                                    )
                                    .await
                                    .map_err(sdk_to_km_error)?;
                                file_folder_by_kuid.insert(created_uid.clone(), target_fld);
                                created_uid
                            };
                            sidecar.put(
                                format!("drive_file:{record_uid}"),
                                &uid_ref,
                                &plan.manifest_name,
                                "keeper_drive_file",
                            );
                            sidecar_dirty = true;

                            if let Some(local_path) = resolved_source_path.as_deref() {
                                let local_len =
                                    km_core::boundaries::fs::stat_nofollow(local_path)
                                        .ok()
                                        .filter(|m| m.is_file() && !km_core::boundaries::fs::is_symlink_or_reparse(m))
                                        .map(|m| m.len());
                                let mut already_uploaded = false;
                                if is_update {
                                    if let Ok(existing_files) =
                                        keeper.vault().files().list(&record_uid).await
                                    {
                                        for ef in existing_files {
                                            if ef.name == name {
                                                if local_len == Some(ef.size) {
                                                    already_uploaded = true;
                                                } else {
                                                    keeper
                                                        .vault()
                                                        .files()
                                                        .delete(&record_uid, &ef.uid)
                                                        .await
                                                        .map_err(sdk_to_km_error)?;
                                                }
                                            }
                                        }
                                    }
                                }
                                if !already_uploaded {
                                    keeper
                                        .vault()
                                        .files()
                                        .upload(&record_uid)
                                        .file(local_path)
                                        .await
                                        .map_err(sdk_to_km_error)?
                                        .name(&name)
                                        .save()
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                }
                            }
                            record_uid
                        };
                        file_kuid_by_ref.insert(&uid_ref, kuid.clone());
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    "keeper_drive_share" => {
                        let folder_ref_opt = non_empty_str(&change.after, "folder_uid_ref")
                            .or_else(|| non_empty_str(&change.before, "folder_uid_ref"));
                        let file_ref = non_empty_str(&change.after, "file_uid_ref")
                            .or_else(|| non_empty_str(&change.before, "file_uid_ref"))
                            .unwrap_or("");
                        let target_ref = folder_ref_opt.unwrap_or(file_ref);
                        let target_canonical = drive_leaf_uid(target_ref);
                        let explicit_folder =
                            folder_ref_opt.is_some() || target_ref.contains(":folders:");
                        let explicit_file = !explicit_folder && target_ref.contains(":files:");
                        let resolved_folder_kuid = if explicit_file {
                            None
                        } else {
                            folder_kuid_by_ref
                                .resolve_or_err(target_ref, "folder")?
                                .cloned()
                        };
                        let resolved_file_kuid = if explicit_folder {
                            None
                        } else {
                            file_kuid_by_ref
                                .resolve_or_err(target_ref, "file")?
                                .cloned()
                        };
                        let is_folder_share = explicit_folder
                            || (!explicit_file
                                && resolved_folder_kuid.is_some()
                                && resolved_file_kuid.is_none())
                            || (!explicit_file && folder_kuid_set.contains(target_canonical));
                        let grantee = non_empty_str(&change.after, "grantee")
                            .or_else(|| non_empty_str(&change.before, "grantee"))
                            .ok_or_else(|| {
                                KmError::capability("keeper_drive_share missing grantee", None)
                            })?
                            .to_string();
                        let perm = non_empty_str(&change.after, "permission").unwrap_or("read");
                        let role = drive_permission_to_nsf_role(perm);
                        let kuid = if is_folder_share {
                            let fld_kuid = resolved_folder_kuid
                                .unwrap_or_else(|| target_canonical.to_string());
                            if !dry_run {
                                nsf.share_folder(&fld_kuid, &grantee, role, None)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                                sidecar.put(
                                    format!("drive_fld_share:{fld_kuid}:{}", grantee.to_lowercase()),
                                    &uid_ref,
                                    &plan.manifest_name,
                                    "keeper_drive_share",
                                );
                                sidecar_dirty = true;
                            }
                            format!("{fld_kuid}|{}", grantee.to_lowercase())
                        } else {
                            let file_kuid = resolved_file_kuid
                                .unwrap_or_else(|| target_canonical.to_string());
                            if !dry_run {
                                nsf.records()
                                    .share_with_role(&file_kuid, &grantee, role, None)
                                    .await
                                    .map_err(sdk_to_km_error)?;
                                sidecar.put(
                                    format!("drive_share:{file_kuid}:{}", grantee.to_lowercase()),
                                    &uid_ref,
                                    &plan.manifest_name,
                                    "keeper_drive_share",
                                );
                                sidecar_dirty = true;
                            }
                            format!("{file_kuid}|{}", grantee.to_lowercase())
                        };
                        outcomes.push(make_outcome(&change, kuid, action, dry_run));
                    }
                    other => {
                        return Err(KmError::capability(
                            format!("unsupported keeper-drive resource_type '{other}'"),
                            None,
                        ));
                    }
                }
            }
            ChangeKind::Delete => {
                if !dry_run && !plan.allow_delete {
                    return Err(KmError::Ownership {
                        reason: format!(
                            "refusing sharing delete on '{}' because plan.allow_delete is false",
                            change.title
                        ),
                        uid_ref: change.uid_ref.clone(),
                        next_action: Some("re-run with --allow-delete to authorize deletions".to_string()),
                    });
                }
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                if !dry_run && !kuid.is_empty() {
                    match change.resource_type.as_str() {
                        "keeper_drive_folder" => {
                            nsf.delete(std::slice::from_ref(&kuid), keeper_sdk::NsfDeleteOperation::Trash)
                                .await
                                .map_err(sdk_to_km_error)?;
                            sidecar.remove(&format!("drive_fld:{kuid}"));
                            sidecar_dirty = true;
                        }
                        "keeper_drive_file" => {
                            let fld_uid = resolve_drive_file_delete_folder_uid(
                                &kuid,
                                &change,
                                &file_folder_by_kuid,
                                &folder_kuid_by_ref,
                            )?;
                            nsf.records()
                                .delete(
                                    std::slice::from_ref(&kuid),
                                    &fld_uid,
                                    keeper_sdk::NsfRecordDeleteOperation::Trash,
                                )
                                .await
                                .map_err(sdk_to_km_error)?;
                            sidecar.remove(&format!("drive_file:{kuid}"));
                            sidecar_dirty = true;
                        }
                        "keeper_drive_share" => {
                            if let Some((target_uid, email)) = kuid.split_once('|') {
                                let is_folder_share = folder_kuid_set.contains(target_uid)
                                    || non_empty_str(&change.before, "folder_uid_ref").is_some()
                                    || non_empty_str(&change.before, "file_uid_ref")
                                        .is_some_and(|r| r.contains(":folders:"))
                                    || sidecar
                                        .get_marker(&format!("drive_fld_share:{target_uid}:{email}"))
                                        .is_some();
                                if is_folder_share {
                                    nsf.unshare_folder(target_uid, email)
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                    sidecar.remove(&format!("drive_fld_share:{target_uid}:{email}"));
                                    sidecar.remove(&format!("drive_share:{target_uid}:{email}"));
                                    sidecar_dirty = true;
                                } else {
                                    nsf.records()
                                        .unshare(target_uid, email)
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                    sidecar.remove(&format!("drive_share:{target_uid}:{email}"));
                                    sidecar_dirty = true;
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

    if !dry_run && sidecar_dirty {
        sidecar
            .persist(keeper, folder_uid, &sidecar_title, &plan.manifest_name)
            .await?;
    }
    Ok(outcomes)
}

#[cfg(not(feature = "nsf"))]
async fn apply_keeper_drive(
    _keeper: &Keeper,
    _folder_uid: Option<&str>,
    _doc: &Value,
    _plan: &Plan,
    _dry_run: bool,
    _workdir: Option<&Path>,
) -> Result<Vec<ApplyOutcome>, KmError> {
    Err(KmError::capability(
        "keeper-drive.v1 live provider requires Cargo feature 'nsf' enabled on km-provider",
        Some("rebuild with `--features km-provider/nsf` or use mock mode".into()),
    ))
}

// ============================================================================
// Families 3-6: Marked Vault-Backed Policy & Spec Collections
// (`keeper-manifest-spec.v1`, `agentic-skill-policy.v1`,
//  `mcp-server-allowlist.v1`, `secret-scanner-bridge.v1`)
// ============================================================================

fn marked_collection_buckets(family: &str) -> &'static [(&'static str, &'static str)] {
    match family {
        "keeper-manifest-spec.v1" => &[("specs", "keeper_manifest_spec")],
        "agentic-skill-policy.v1" => &[
            ("skills", "agentic_skill"),
            ("role_policies", "agentic_skill_role_policy"),
        ],
        "mcp-server-allowlist.v1" => &[("servers", "mcp_server_allowlist")],
        "secret-scanner-bridge.v1" => &[
            ("repos", "secret_scanner_repo"),
            ("mappings", "secret_scanner_mapping"),
        ],
        _ => &[],
    }
}

fn is_supported_marker_manager(manager: Option<&str>) -> bool {
    match manager.map(str::trim) {
        Some(m) => {
            m.eq_ignore_ascii_case(MANAGER_NAME)
                || m.eq_ignore_ascii_case(km_core::LEGACY_MANAGER_NAME)
                || m.eq_ignore_ascii_case("keeper_manifest")
        }
        None => false,
    }
}

fn custom_field_first_str<'a>(rec: &'a Record, labels: &[&str]) -> Option<&'a str> {
    for cf in &rec.custom_fields {
        let lbl = cf.label.trim();
        let ftype = cf.field_type.trim();
        if labels
            .iter()
            .any(|target| field_label_eq(lbl, target) || field_label_eq(ftype, target))
        {
            if let Some(s) = cf.first_value_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s);
            }
        }
    }
    None
}

fn has_cross_engine_policy_fields(rec: &Record) -> bool {
    custom_field_first_str(rec, &["keeper_manifest_policy", "manifest_yaml"]).is_some()
}

fn parse_json_or_yaml_object(raw: &str) -> Option<Map<String, Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > km_schema::DEFAULT_MAX_MANIFEST_BYTES {
        return None;
    }
    if km_schema::check_json_nesting_depth(trimmed, km_schema::DEFAULT_MAX_PARSE_DEPTH).is_ok() {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
            return Some(map);
        }
    }
    if km_schema::check_yaml_alias_budget(trimmed).is_ok() {
        if let Ok(val) = serde_yaml::from_str::<Value>(trimmed) {
            if km_schema::check_value_nesting_depth(&val, km_schema::DEFAULT_MAX_PARSE_DEPTH)
                .is_ok()
            {
                if let Value::Object(map) = val {
                    return Some(map);
                }
            }
        }
    }
    None
}

fn normalize_marked_collection_rtype(rtype: &str) -> &str {
    match rtype.trim() {
        "keeper_manifest_spec" | "manifest_spec" | "spec" => "keeper_manifest_spec",
        "agentic_skill" | "skill" => "agentic_skill",
        "agentic_skill_role_policy" | "skill_role_policy" | "role_policy" => {
            "agentic_skill_role_policy"
        }
        "mcp_server_allowlist" | "allowlist_server" => "mcp_server_allowlist",
        "secret_scanner_repo" | "scanner_repo" => "secret_scanner_repo",
        "secret_scanner_mapping" | "scanner_mapping" => "secret_scanner_mapping",
        other => other,
    }
}

fn parse_marked_record_row(
    rec: &Record,
    manifest_name: &str,
) -> Option<(String, String, Map<String, Value>)> {
    let marker = extract_marker_from_sdk_record(rec)?;
    let has_py_fields = has_cross_engine_policy_fields(rec);
    let mgr = marker.get("manager").and_then(Value::as_str);
    if !(is_supported_marker_manager(mgr) || mgr.is_none() && has_py_fields) {
        return None;
    }
    let mf = marker
        .get("manifest")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let exp_mf = manifest_name.trim();
    if !exp_mf.is_empty() && (mf.is_empty() || mf != exp_mf) {
        return None;
    }

    let mut payload = rec
        .notes
        .as_deref()
        .and_then(|n| serde_json::from_str::<Value>(n).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    if let Some(policy_raw) = custom_field_first_str(rec, &["keeper_manifest_policy"]) {
        if let Some(policy_map) = parse_json_or_yaml_object(policy_raw) {
            for (k, v) in policy_map {
                payload.entry(k).or_insert(v);
            }
        }
    }
    if let Some(yaml_raw) = custom_field_first_str(rec, &["manifest_yaml"]) {
        let had_structured_fields = !payload.is_empty();
        payload
            .entry("manifest_yaml".to_string())
            .or_insert_with(|| Value::String(yaml_raw.to_string()));
        if !had_structured_fields {
            if let Some(yaml_map) = parse_json_or_yaml_object(yaml_raw) {
                for (k, v) in yaml_map {
                    payload.entry(k).or_insert(v);
                }
            }
        }
    }
    if let Some(sha_raw) = custom_field_first_str(rec, &["sha256", "keeper_manifest_sha256"]) {
        payload
            .entry("sha256".to_string())
            .or_insert_with(|| Value::String(sha_raw.to_string()));
    }

    let uid_ref_str = marker
        .get("uid_ref")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            if has_py_fields {
                non_empty_str(&payload, "uid_ref")
                    .or_else(|| non_empty_str(&payload, "name"))
                    .map(ToOwned::to_owned)
                    .or_else(|| {
                        let t = rec.title.trim();
                        if !t.is_empty() {
                            Some(t.to_string())
                        } else if !manifest_name.is_empty() {
                            Some(manifest_name.to_string())
                        } else {
                            None
                        }
                    })
            } else {
                None
            }
        })?;

    let rtype = marker
        .get("resource_type")
        .or_else(|| marker.get("type"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| non_empty_str(&payload, "resource_type"))
        .unwrap_or("")
        .to_string();

    payload.insert("keeper_uid".to_string(), Value::String(rec.uid.clone()));
    payload.insert("uid_ref".to_string(), Value::String(uid_ref_str.clone()));
    payload.insert("marker".to_string(), Value::Object(marker));
    if !payload.contains_key("title") && !rec.title.is_empty() {
        payload.insert("title".to_string(), Value::String(rec.title.clone()));
    }
    Some((uid_ref_str, rtype, payload))
}

async fn discover_marked_vault_collection(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    family: &str,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let buckets = marked_collection_buckets(family);
    let mut out = Map::new();
    for &(bkey, _) in buckets {
        out.insert(bkey.to_string(), Value::Array(Vec::new()));
    }

    let records = keeper
        .vault()
        .records()
        .list()
        .await
        .map_err(sdk_to_km_error)?;
    for rec in &records {
        if !record_in_scope(rec, folder_uid) {
            continue;
        }
        let Some((_, rtype, row)) = parse_marked_record_row(rec, manifest_name) else {
            continue;
        };
        let norm_rt = normalize_marked_collection_rtype(&rtype);
        let mut matched_bucket = false;
        for &(bkey, expected_rt) in buckets {
            if norm_rt == expected_rt {
                if let Some(Value::Array(arr)) = out.get_mut(bkey) {
                    arr.push(Value::Object(row.clone()));
                }
                matched_bucket = true;
                break;
            }
        }
        if !matched_bucket && has_cross_engine_policy_fields(rec) {
            let marker_family = extract_marker_from_sdk_record(rec).and_then(|m| {
                m.get("family")
                    .or_else(|| m.get("schema"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            });
            if let Some(ref mf_fam) = marker_family {
                if mf_fam != family {
                    continue;
                }
            }
            let mut expanded_any = false;
            for &(bkey, _) in buckets {
                if let Some(Value::Array(items)) = row.get(bkey) {
                    expanded_any = true;
                    if let Some(Value::Array(dest)) = out.get_mut(bkey) {
                        for (idx, item) in items.iter().enumerate() {
                            if let Some(item_obj) = item.as_object() {
                                let mut sub = item_obj.clone();
                                sub.entry("keeper_uid".to_string())
                                    .or_insert_with(|| Value::String(rec.uid.clone()));
                                if non_empty_str(&sub, "uid_ref").is_none() {
                                    let fallback_ref = non_empty_str(&sub, "name")
                                        .or_else(|| non_empty_str(&sub, "role_name"))
                                        .or_else(|| non_empty_str(&sub, "server_name"))
                                        .or_else(|| non_empty_str(&sub, "repo"))
                                        .map(ToOwned::to_owned)
                                        .unwrap_or_else(|| {
                                            format!("{manifest_name}.{bkey}.{idx}")
                                        });
                                    sub.insert(
                                        "uid_ref".to_string(),
                                        Value::String(fallback_ref),
                                    );
                                }
                                dest.push(Value::Object(sub));
                            }
                        }
                    }
                }
            }
            if !expanded_any && buckets.len() == 1 {
                let (only_bkey, _) = buckets[0];
                let family_matches = marker_family.as_deref() == Some(family)
                    || non_empty_str(&row, "schema") == Some(family)
                    || (family == "keeper-manifest-spec.v1" && row.contains_key("manifest_yaml"));
                if family_matches {
                    if let Some(Value::Array(dest)) = out.get_mut(only_bkey) {
                        dest.push(Value::Object(row));
                    }
                }
            }
        }
    }
    Ok(Value::Object(out))
}

#[allow(clippy::too_many_arguments)]
async fn write_or_update_marked_record(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    existing_kuid: Option<&str>,
    title: &str,
    record_type_hint: &str,
    uid_ref: &str,
    manifest_name: &str,
    resource_type: &str,
    payload: &Map<String, Value>,
) -> Result<String, KmError> {
    let notes = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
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
            "creating Vault-backed declarative policy/spec records requires --folder-uid or KEEPER_DECLARATIVE_FOLDER",
            Some("specify --folder-uid <FOLDER_UID> or set KEEPER_DECLARATIVE_FOLDER".into()),
        )
    })?;
    let sdk_rtype = commander_vault_record_type(record_type_hint);
    let created = keeper
        .vault()
        .records()
        .create()
        .title(title)
        .record_type(&sdk_rtype)
        .folder(target_folder)
        .notes(&notes)
        .set_custom_field_value("text", MARKER_FIELD_LABEL, marker_val)
        .save()
        .await
        .map_err(sdk_to_km_error)?;
    Ok(created.uid)
}

async fn apply_marked_vault_collection(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    _family: &str,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let col_scope = crate::write_gate::derive_provider_scope(keeper, folder_uid, None, false);
    crate::write_gate::validate_apply_scope_before_mutation(
        &col_scope,
        folder_uid,
        None,
        &col_scope.tenant_id,
        &col_scope.mc_context_id,
    )?;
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
                merged.remove("keeper_uid");
                merged.remove("marker");
                merged.remove("_marker");
                merged.remove("_ownership");
                let rtype_hint = non_empty_str(&merged, "record_type").unwrap_or("generalNote");
                let kuid = if dry_run {
                    change
                        .keeper_uid
                        .clone()
                        .unwrap_or_else(|| stable_uid(&format!("dry-rec:{uid_ref}")))
                } else {
                    write_or_update_marked_record(
                        keeper,
                        folder_uid,
                        if is_create {
                            None
                        } else {
                            change.keeper_uid.as_deref()
                        },
                        &change.title,
                        rtype_hint,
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
                if !dry_run && !plan.allow_delete {
                    return Err(KmError::Ownership {
                        reason: format!(
                            "refusing sharing delete on '{}' because plan.allow_delete is false",
                            change.title
                        ),
                        uid_ref: change.uid_ref.clone(),
                        next_action: Some("re-run with --allow-delete to authorize deletions".to_string()),
                    });
                }
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                if !dry_run && !kuid.is_empty() {
                    keeper
                        .vault()
                        .records()
                        .delete(&kuid)
                        .await
                        .map_err(sdk_to_km_error)?;
                }
                outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
            }
        }
    }
    Ok(outcomes)
}

// ============================================================================
// Family 7: `mcp-secrets-binding.v1` (`keeper.mcp()` + Marked Vault Binding)
// ============================================================================

const MCP_AGENT_UID_FIELD: &str = "__km_mcp_agent_uid";

async fn discover_mcp_secrets_binding(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let mut active_agents: Vec<keeper_sdk::mcp::McpAgent> = Vec::new();
    let mut active_agents_by_name: HashMap<String, String> = HashMap::new();
    match keeper
        .mcp()
        .settings_get(&["records.read", "records.write", "secrets.read"])
        .await
    {
        Ok(snapshot) => {
            for agent in snapshot.agents {
                if agent.status != "revoked" {
                    km_core::insert_unique(
                        &mut active_agents_by_name,
                        agent.client_name.to_lowercase(),
                        agent.agent_uid.clone(),
                        "mcp active_agents_by_name",
                    )?;
                    active_agents.push(agent);
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::FeatureNotAvailable => {}
        Err(err) => return Err(sdk_to_km_error(err)),
    }

    let mut servers = Vec::new();
    let mut covered_names: HashSet<String> = HashSet::new();
    let mut covered_agent_uids: HashSet<String> = HashSet::new();

    if folder_uid.is_some() {
        let records = keeper
            .vault()
            .records()
            .list()
            .await
            .map_err(sdk_to_km_error)?;
        for rec in &records {
            if !record_in_scope(rec, folder_uid) {
                continue;
            }
            let Some((_, rtype, mut row)) = parse_marked_record_row(rec, manifest_name) else {
                continue;
            };
            if rtype != "mcp_server_binding" {
                continue;
            }
            let sname = non_empty_str(&row, "server_name")
                .or_else(|| non_empty_str(&row, "name"))
                .unwrap_or("")
                .to_lowercase();
            if !sname.is_empty() {
                covered_names.insert(sname.clone());
            }
            if let Some(sid) = non_empty_str(&row, "mcp_server_id") {
                covered_names.insert(sid.to_lowercase());
            }
            let stored_auid = custom_field_first_str(rec, &[MCP_AGENT_UID_FIELD])
                .map(ToOwned::to_owned)
                .or_else(|| non_empty_str(&row, MCP_AGENT_UID_FIELD).map(ToOwned::to_owned));
            let resolved_auid = active_agents_by_name
                .get(&sname)
                .cloned()
                .or(stored_auid);
            if let Some(auid) = resolved_auid {
                covered_agent_uids.insert(auid.clone());
                row.insert("agent_uid".to_string(), Value::String(auid));
            }
            row.remove(MCP_AGENT_UID_FIELD);
            servers.push(Value::Object(row));
        }
    } else if let Ok(records) = keeper.vault().records().list().await {
        for rec in &records {
            let Some((_, rtype, mut row)) = parse_marked_record_row(rec, manifest_name) else {
                continue;
            };
            if rtype != "mcp_server_binding" {
                continue;
            }
            let sname = non_empty_str(&row, "server_name")
                .or_else(|| non_empty_str(&row, "name"))
                .unwrap_or("")
                .to_lowercase();
            if !sname.is_empty() {
                covered_names.insert(sname.clone());
            }
            if let Some(sid) = non_empty_str(&row, "mcp_server_id") {
                covered_names.insert(sid.to_lowercase());
            }
            let stored_auid = custom_field_first_str(rec, &[MCP_AGENT_UID_FIELD])
                .map(ToOwned::to_owned)
                .or_else(|| non_empty_str(&row, MCP_AGENT_UID_FIELD).map(ToOwned::to_owned));
            let resolved_auid = active_agents_by_name
                .get(&sname)
                .cloned()
                .or(stored_auid);
            if let Some(auid) = resolved_auid {
                covered_agent_uids.insert(auid.clone());
                row.insert("agent_uid".to_string(), Value::String(auid));
            }
            row.remove(MCP_AGENT_UID_FIELD);
            servers.push(Value::Object(row));
        }
    }

    for agent in active_agents {
        let cname_lc = agent.client_name.trim().to_lowercase();
        if covered_agent_uids.contains(&agent.agent_uid)
            || (!cname_lc.is_empty() && covered_names.contains(&cname_lc))
        {
            continue;
        }
        let mut row = Map::new();
        row.insert(
            "keeper_uid".to_string(),
            Value::String(agent.agent_uid.clone()),
        );
        row.insert("agent_uid".to_string(), Value::String(agent.agent_uid));
        row.insert(
            "server_name".to_string(),
            Value::String(agent.client_name.clone()),
        );
        row.insert("name".to_string(), Value::String(agent.client_name));
        if !agent.client_type.is_empty() {
            row.insert(
                "client_type".to_string(),
                Value::String(agent.client_type),
            );
        }
        if !agent.status.is_empty() {
            row.insert("status".to_string(), Value::String(agent.status));
        }
        servers.push(Value::Object(row));
    }

    Ok(json!({ "servers": servers }))
}

async fn apply_mcp_secrets_binding(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let mcp_scope = crate::write_gate::derive_provider_scope(keeper, folder_uid, None, false);
    crate::write_gate::validate_apply_scope_before_mutation(
        &mcp_scope,
        folder_uid,
        None,
        &mcp_scope.tenant_id,
        &mcp_scope.mc_context_id,
    )?;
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
                let previous_agent_uid = if is_create {
                    None
                } else {
                    non_empty_str(&change.before, "agent_uid").map(ToOwned::to_owned)
                };
                let mut merged = change.before.clone();
                for (k, v) in &change.after {
                    merged.insert(k.clone(), v.clone());
                }
                merged.remove("keeper_uid");
                merged.remove("marker");
                merged.remove("_marker");
                merged.remove("_ownership");
                merged.remove("agent_uid");
                merged.remove("status");

                let client_name = non_empty_str(&merged, "server_name")
                    .or_else(|| non_empty_str(&merged, "name"))
                    .unwrap_or(&change.title)
                    .to_string();
                let client_type = non_empty_str(&merged, "client_type")
                    .or_else(|| non_empty_str(&merged, "platform"))
                    .unwrap_or("other")
                    .to_string();

                let kuid = if dry_run {
                    change
                        .keeper_uid
                        .clone()
                        .unwrap_or_else(|| stable_uid(&format!("dry-mcp:{uid_ref}")))
                } else {
                    let old_agent_uid = if is_create {
                        None
                    } else if previous_agent_uid.is_some() {
                        previous_agent_uid
                    } else if let Some(existing_kuid) =
                        change.keeper_uid.as_deref().filter(|s| !s.trim().is_empty())
                    {
                        if folder_uid.is_some() {
                            if let Ok(rec) = keeper.vault().records().get(existing_kuid).await {
                                custom_field_first_str(&rec, &[MCP_AGENT_UID_FIELD])
                                    .map(ToOwned::to_owned)
                            } else {
                                None
                            }
                        } else {
                            Some(existing_kuid.to_string())
                        }
                    } else {
                        None
                    };

                    let mut minted_agent_uid: Option<String> = None;
                    let client_info = keeper_sdk::mcp::McpClientInfo::new(&client_name, &client_type);
                    match keeper.mcp().agent_register(None, &client_info).await {
                        Ok(reg) => {
                            minted_agent_uid = Some(reg.agent_uid);
                        }
                        Err(err)
                            if err.kind() == ErrorKind::FeatureNotAvailable
                                && folder_uid.is_some() => {}
                        Err(err) => return Err(sdk_to_km_error(err)),
                    }

                    if !is_create {
                        if let (Some(old_uid), Some(new_uid)) =
                            (&old_agent_uid, &minted_agent_uid)
                        {
                            if old_uid != new_uid {
                                let owned_backing = if let Some(existing_kuid) =
                                    change.keeper_uid.as_deref().filter(|s| !s.trim().is_empty())
                                {
                                    keeper
                                        .vault()
                                        .records()
                                        .get(existing_kuid)
                                        .await
                                        .ok()
                                        .is_some_and(|rec| {
                                            rec.owner
                                                && parse_marked_record_row(&rec, &plan.manifest_name)
                                                    .is_some_and(|(_, rt, _)| rt == "mcp_server_binding")
                                        })
                                } else {
                                    false
                                };
                                if owned_backing {
                                    keeper
                                        .mcp()
                                        .agent_revoke(old_uid)
                                        .await
                                        .map_err(sdk_to_km_error)?;
                                } else {
                                    return Err(KmError::Ownership {
                                        reason: format!(
                                            "refusing to revoke unmanaged MCP agent '{old_uid}' for '{}'",
                                            change.title
                                        ),
                                        uid_ref: change.uid_ref.clone(),
                                        next_action: Some(
                                            "ensure the backing mcp_server_binding record is owned and marked by this manifest"
                                                .to_string(),
                                        ),
                                    });
                                }
                            }
                        }
                    }

                    if folder_uid.is_some() {
                        let rec_uid = write_or_update_marked_record(
                            keeper,
                            folder_uid,
                            if is_create {
                                None
                            } else {
                                change.keeper_uid.as_deref()
                            },
                            &client_name,
                            "generalNote",
                            &uid_ref,
                            &plan.manifest_name,
                            "mcp_server_binding",
                            &merged,
                        )
                        .await?;
                        if let Some(ref auid) = minted_agent_uid {
                            keeper
                                .vault()
                                .records()
                                .update(&rec_uid)
                                .set_custom_field_value(
                                    "text",
                                    MCP_AGENT_UID_FIELD,
                                    Value::String(auid.clone()),
                                )
                                .save()
                                .await
                                .map_err(sdk_to_km_error)?;
                        }
                        rec_uid
                    } else {
                        minted_agent_uid.unwrap_or_else(|| stable_uid(&format!("mcp:{uid_ref}")))
                    }
                };
                outcomes.push(make_outcome(&change, kuid, action, dry_run));
            }
            ChangeKind::Delete => {
                if !dry_run && !plan.allow_delete {
                    return Err(KmError::Ownership {
                        reason: format!(
                            "refusing sharing delete on '{}' because plan.allow_delete is false",
                            change.title
                        ),
                        uid_ref: change.uid_ref.clone(),
                        next_action: Some("re-run with --allow-delete to authorize deletions".to_string()),
                    });
                }
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                if !dry_run && !kuid.is_empty() {
                    let rec = keeper
                        .vault()
                        .records()
                        .get(&kuid)
                        .await
                        .map_err(|_| KmError::Ownership {
                            reason: format!(
                                "refusing to revoke MCP agent '{kuid}': no owned backing mcp_server_binding record found"
                            ),
                            uid_ref: change.uid_ref.clone(),
                            next_action: None,
                        })?;
                    if !rec.owner
                        || parse_marked_record_row(&rec, &plan.manifest_name)
                            .is_none_or(|(_, rt, _)| rt != "mcp_server_binding")
                    {
                        return Err(KmError::Ownership {
                            reason: format!(
                                "refusing to delete or revoke unowned/unmarked MCP binding '{kuid}'"
                            ),
                            uid_ref: change.uid_ref.clone(),
                            next_action: None,
                        });
                    }
                    for cf in &rec.custom_fields {
                        if cf.label == MCP_AGENT_UID_FIELD {
                            if let Some(auid) = cf.first_value_str() {
                                keeper.mcp().agent_revoke(auid).await.map_err(sdk_to_km_error)?;
                            }
                        }
                    }
                    keeper
                        .vault()
                        .records()
                        .delete(&kuid)
                        .await
                        .map_err(sdk_to_km_error)?;
                }
                outcomes.push(make_outcome(&change, kuid, "delete", dry_run));
            }
        }
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_path_and_ref_helpers_behave_deterministically() {
        assert_eq!(leaf_folder_name("/Ops/Child/"), "Child");
        assert_eq!(leaf_folder_name("RootOnly"), "RootOnly");
        assert_eq!(
            strip_sharing_ref("keeper-vault-sharing:folders:fld.ops"),
            "fld.ops"
        );
        assert_eq!(
            strip_sharing_ref("keeper-vault-sharing:shared_folders:sf.eng"),
            "sf.eng"
        );
        assert_eq!(
            strip_sharing_ref("keeper-vault:records:rec.db"),
            "rec.db"
        );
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
            drive_leaf_uid("keeper-drive:shares:alpha:sh"),
            "alpha:sh"
        );
    }

    #[test]
    fn keeper_drive_file_delete_fails_closed_when_folder_uid_missing_or_ambiguous() {
        let mut folders = DriveRefIndex::new();
        folders.insert("alpha:shared", "F_ALPHA".to_string());
        folders.insert("beta:shared", "F_BETA".to_string());

        let mut file_folders: HashMap<String, String> = HashMap::new();
        file_folders.insert("REC_LIVE".to_string(), "F_LIVE".to_string());
        file_folders.insert("REC_BLANK".to_string(), "   ".to_string());

        // 1. Live folder mapping wins when present and non-empty
        let ch_live = Change::new(
            ChangeKind::Delete,
            Some("alpha:doc".into()),
            "keeper_drive_file",
            "doc.txt",
        );
        assert_eq!(
            resolve_drive_file_delete_folder_uid("REC_LIVE", &ch_live, &file_folders, &folders)
                .unwrap(),
            "F_LIVE"
        );

        // 2. Canonical folder_uid_ref resolves cleanly without colon collision
        let mut ch_alpha = Change::new(
            ChangeKind::Delete,
            Some("alpha:doc".into()),
            "keeper_drive_file",
            "doc-a.txt",
        );
        ch_alpha.before.insert(
            "folder_uid_ref".to_string(),
            Value::String("keeper-drive:folders:alpha:shared".to_string()),
        );
        assert_eq!(
            resolve_drive_file_delete_folder_uid("REC_A", &ch_alpha, &file_folders, &folders)
                .unwrap(),
            "F_ALPHA"
        );

        let mut ch_beta = Change::new(
            ChangeKind::Delete,
            Some("beta:doc".into()),
            "keeper_drive_file",
            "doc-b.txt",
        );
        ch_beta.before.insert(
            "folder_uid_ref".to_string(),
            Value::String("keeper-drive:folders:beta:shared".to_string()),
        );
        assert_eq!(
            resolve_drive_file_delete_folder_uid("REC_B", &ch_beta, &file_folders, &folders)
                .unwrap(),
            "F_BETA"
        );

        // 3. Empty/blank folder mapping with no fallback fails closed with Ownership error
        let ch_missing = Change::new(
            ChangeKind::Delete,
            Some("orphan:doc".into()),
            "keeper_drive_file",
            "orphan.txt",
        );
        let err = resolve_drive_file_delete_folder_uid(
            "REC_BLANK",
            &ch_missing,
            &file_folders,
            &folders,
        )
        .unwrap_err();
        assert!(
            matches!(err, KmError::Ownership { .. }),
            "expected Ownership error when folder_uid is missing, got: {err:?}"
        );

        // 4. Unknown prefixed folder_uid_ref fails closed with Ownership error
        let mut ch_unknown = Change::new(
            ChangeKind::Delete,
            Some("gamma:doc".into()),
            "keeper_drive_file",
            "gamma.txt",
        );
        ch_unknown.before.insert(
            "folder_uid_ref".to_string(),
            Value::String("keeper-drive:folders:gamma:shared".to_string()),
        );
        let err_unknown = resolve_drive_file_delete_folder_uid(
            "REC_G",
            &ch_unknown,
            &file_folders,
            &folders,
        )
        .unwrap_err();
        assert!(
            matches!(err_unknown, KmError::Ownership { .. }),
            "expected Ownership error for unknown folder_uid_ref, got: {err_unknown:?}"
        );

        // 5. Ambiguous bare short leaf folder_uid_ref fails closed
        let mut ch_ambig = Change::new(
            ChangeKind::Delete,
            Some("doc".into()),
            "keeper_drive_file",
            "doc.txt",
        );
        ch_ambig.before.insert(
            "folder_uid_ref".to_string(),
            Value::String("keeper-drive:folders:shared".to_string()),
        );
        let err_ambig = resolve_drive_file_delete_folder_uid(
            "REC_X",
            &ch_ambig,
            &file_folders,
            &folders,
        )
        .unwrap_err();
        assert!(
            err_ambig.to_string().to_lowercase().contains("ambiguous"),
            "expected ambiguous error, got: {err_ambig}"
        );
    }

    #[test]
    fn nsf_role_to_permission_roundtrip() {
        assert_eq!(nsf_role_to_drive_permission(Some("viewer")), "read");
        assert_eq!(
            nsf_role_to_drive_permission(Some("content-manager")),
            "write"
        );
        assert_eq!(
            nsf_role_to_drive_permission(Some("content-share-manager")),
            "manage"
        );
        assert_eq!(nsf_role_to_drive_permission(None), "read");
    }

    #[test]
    fn ordered_plan_changes_preserves_unlisted_orphans() {
        let c1 = Change::new(
            ChangeKind::Create,
            Some("a".into()),
            "sharing_folder",
            "/A",
        );
        let c2 = Change::new(
            ChangeKind::Delete,
            Some("orphan".into()),
            "sharing_folder",
            "/Orphan",
        );
        let plan = Plan::new("demo", vec![c2, c1], vec!["a".into()]);
        let ordered = ordered_plan_changes(&plan);
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].uid_ref.as_deref(), Some("a"));
        assert_eq!(ordered[1].uid_ref.as_deref(), Some("orphan"));
    }

    #[test]
    fn slice1_family_membership_covers_all_seven_families() {
        assert_eq!(SLICE1_FAMILIES.len(), 7);
        assert!(SLICE1_FAMILIES.contains(&"keeper-vault-sharing.v1"));
        assert!(SLICE1_FAMILIES.contains(&"keeper-drive.v1"));
        assert!(SLICE1_FAMILIES.contains(&"mcp-secrets-binding.v1"));
        assert!(!SLICE1_FAMILIES.contains(&"keeper-enterprise.v1"));
    }

    #[test]
    fn cross_engine_marker_and_json_yaml_policy_helpers_work() {
        use km_core::is_reserved_marker_label;
        assert!(is_reserved_marker_label(MARKER_FIELD_LABEL));
        assert!(is_reserved_marker_label("_keeper_manifest"));
        assert!(is_reserved_marker_label("keeper_manifest"));
        assert!(!is_reserved_marker_label("unrelated_field"));
        assert!(is_supported_marker_manager(Some(MANAGER_NAME)));
        assert!(is_supported_marker_manager(Some("keeper-manifest")));
        assert!(!is_supported_marker_manager(Some("other")));

        let json_obj = parse_json_or_yaml_object(r#"{"uid_ref":"srv.gh","server_name":"github"}"#)
            .expect("json policy object");
        assert_eq!(
            json_obj.get("server_name").and_then(Value::as_str),
            Some("github")
        );

        let yaml_obj = parse_json_or_yaml_object("uid_ref: spec.prod\nname: prod-spec\n")
            .expect("yaml policy object");
        assert_eq!(
            yaml_obj.get("uid_ref").and_then(Value::as_str),
            Some("spec.prod")
        );
        assert_eq!(
            normalize_marked_collection_rtype("spec"),
            "keeper_manifest_spec"
        );
    }

    #[test]
    fn python_login_keeper_manifest_policy_and_rust_general_note_parse_identically() {
        let py_rec: Record = serde_json::from_value(json!({
            "uid": "PY_UID_1",
            "title": "Spec Alpha",
            "record_type": "login",
            "login": null,
            "password": null,
            "url": null,
            "notes": null,
            "folder_uid": null,
            "folder_uids": [],
            "fields": [],
            "custom_fields": [
                {
                    "field_type": "text",
                    "label": MARKER_FIELD_LABEL,
                    "value": ["{\"v\":1,\"uid_ref\":\"spec.alpha\",\"manifest\":\"fleet-spec\",\"type\":\"spec\",\"manager\":\"keeper-manifest\"}"]
                },
                {
                    "field_type": "multiline",
                    "label": "keeper_manifest_policy",
                    "value": ["{\"uid_ref\":\"spec.alpha\",\"title\":\"Spec Alpha\",\"manifest_yaml\":\"schema: ai-token.v1\\n\"}"]
                }
            ],
            "version": 3,
            "revision": 1,
            "shared": false,
            "owner": true,
            "can_edit": true,
            "can_share": true
        }))
        .expect("deserialize python login record");

        let rs_marker = serialize_marker(&encode_marker(
            "spec.alpha",
            "fleet-spec",
            "keeper_manifest_spec",
            None,
        ));
        let rs_rec: Record = serde_json::from_value(json!({
            "uid": "RS_UID_1",
            "title": "Spec Alpha",
            "record_type": "generalNote",
            "login": null,
            "password": null,
            "url": null,
            "notes": "{\"uid_ref\":\"spec.alpha\",\"title\":\"Spec Alpha\",\"manifest_yaml\":\"schema: ai-token.v1\\n\"}",
            "folder_uid": null,
            "folder_uids": [],
            "fields": [],
            "custom_fields": [
                {
                    "field_type": "text",
                    "label": MARKER_FIELD_LABEL,
                    "value": [rs_marker]
                }
            ],
            "version": 3,
            "revision": 1,
            "shared": false,
            "owner": true,
            "can_edit": true,
            "can_share": true
        }))
        .expect("deserialize rust generalNote record");

        let (py_uid_ref, py_rt, py_map) =
            parse_marked_record_row(&py_rec, "fleet-spec").expect("parse python login artifact");
        let (rs_uid_ref, rs_rt, rs_map) =
            parse_marked_record_row(&rs_rec, "fleet-spec").expect("parse rust generalNote artifact");

        assert_eq!(normalize_marked_collection_rtype(&py_rt), "keeper_manifest_spec");
        assert_eq!(normalize_marked_collection_rtype(&rs_rt), "keeper_manifest_spec");
        assert_eq!(py_uid_ref, "spec.alpha");
        assert_eq!(rs_uid_ref, "spec.alpha");
        assert_eq!(py_map.get("manifest_yaml"), rs_map.get("manifest_yaml"));
        assert_eq!(py_map.get("title"), rs_map.get("title"));
    }

    fn make_test_folder(uid: &str, name: &str, folder_type: &str, shared: bool) -> Folder {
        Folder {
            uid: uid.to_string(),
            name: name.to_string(),
            folder_type: folder_type.to_string(),
            parent_uid: None,
            color: None,
            records: vec![],
            subfolders: vec![],
            shared,
        }
    }

    fn make_py_sharing_marker_record(
        rec_uid: &str,
        folder_uid: &str,
        manager: &str,
        manifest: &str,
        uid_ref: &str,
        resource_type: &str,
        payload_json: Value,
    ) -> Record {
        let marker_json = serde_json::to_string(&json!({
            "manager": manager,
            "version": "1",
            "manifest": manifest,
            "uid_ref": uid_ref,
            "resource_type": resource_type,
        }))
        .unwrap();
        let payload_str = serde_json::to_string(&payload_json).unwrap();
        serde_json::from_value(json!({
            "uid": rec_uid,
            "title": format!("{SHARING_MARKER_TITLE_PREFIX}: {manifest}: {uid_ref}"),
            "record_type": "login",
            "login": "keeper-manifest-sharing-marker",
            "password": null,
            "url": null,
            "notes": null,
            "folder_uid": folder_uid,
            "folder_uids": [folder_uid],
            "fields": [],
            "custom_fields": [
                {
                    "field_type": "text",
                    "label": MARKER_FIELD_LABEL,
                    "value": [marker_json]
                },
                {
                    "field_type": "text",
                    "label": SHARING_PAYLOAD_FIELD_LABEL,
                    "value": [payload_str]
                }
            ],
            "version": 3,
            "revision": 1,
            "shared": false,
            "owner": true,
            "can_edit": true,
            "can_share": true
        }))
        .expect("deserialize py sharing marker record")
    }

    #[test]
    fn py_sharing_marker_parsing_legacy_manager_default_alias_and_cleanup() {
        let folders = vec![
            make_test_folder("KM_PROJ_UID", "keeper-manifest", "user_folder", false),
            make_test_folder("FLD_PY_UID", "reval-tfnew02-py-folder", "user_folder", false),
            make_test_folder("SF_PY_UID", "reval-tfnew02-py-sf", "shared_folder", true),
        ];
        let mut sf_uids = HashSet::new();
        sf_uids.insert("SF_PY_UID");
        let mut sf_names = HashMap::new();
        sf_names.insert("SF_PY_UID".to_string(), "reval-tfnew02-py-sf".to_string());

        let rec_fld = make_py_sharing_marker_record(
            "MARKER_REC_FLD",
            "KM_PROJ_UID",
            "keeper-manifest",
            "vault-sharing",
            "tfnew02-py-folder",
            "sharing_folder",
            json!({
                "keeper_uid": "FLD_PY_UID",
                "path": "/reval-tfnew02-py-folder",
                "uid_ref": "tfnew02-py-folder",
                "resource_type": "sharing_folder"
            }),
        );
        // Legacy manager name ("keeper-pam-declarative") must also be accepted
        let rec_sf = make_py_sharing_marker_record(
            "MARKER_REC_SF",
            "KM_PROJ_UID",
            "keeper-pam-declarative",
            "vault-sharing",
            "tfnew02-py-sf",
            "sharing_shared_folder",
            json!({
                "keeper_uid": "SF_PY_UID",
                "path": "/reval-tfnew02-py-sf",
                "name": "/reval-tfnew02-py-sf",
                "uid_ref": "tfnew02-py-sf",
                "resource_type": "sharing_shared_folder"
            }),
        );
        // Foreign manifest marker must NEVER be claimed
        let rec_foreign = make_py_sharing_marker_record(
            "MARKER_REC_FOREIGN",
            "KM_PROJ_UID",
            "keeper-manifest",
            "other-team-manifest",
            "foreign-folder",
            "sharing_folder",
            json!({
                "keeper_uid": "FLD_FOREIGN_UID",
                "path": "/foreign",
                "uid_ref": "foreign-folder",
                "resource_type": "sharing_folder"
            }),
        );

        let records = vec![rec_fld, rec_sf, rec_foreign];
        let rec_uid_by_ref = HashMap::new();

        // 1. Unnamed manifest with explicit stem "sharing_py" is isolated from "vault-sharing"
        // while stem "vault-sharing" (or empty stem) matches legacy canonical markers.
        let unnamed_doc = json!({
            "schema": "keeper-vault-sharing.v1",
            "folders": [{ "uid_ref": "tfnew02-py-folder", "path": "/reval-tfnew02-py-folder" }],
            "shared_folders": [{ "uid_ref": "tfnew02-py-sf", "path": "/reval-tfnew02-py-sf" }]
        });
        assert_eq!(sharing_marker_manifest_name(&unnamed_doc, "sharing_py"), "sharing_py");
        assert_eq!(sharing_marker_manifest_name(&unnamed_doc, ""), "vault-sharing");
        let isolated_idx = SharingOwnershipIndex::build(
            &records,
            &folders,
            &sf_uids,
            &sf_names,
            None,
            &unnamed_doc,
            "sharing_py",
            &rec_uid_by_ref,
        );
        assert!(
            isolated_idx.get_marker("folder:FLD_PY_UID").is_none(),
            "distinct file stem 'sharing_py' must not claim 'vault-sharing' markers"
        );
        let mut idx = SharingOwnershipIndex::build(
            &records,
            &folders,
            &sf_uids,
            &sf_names,
            None,
            &unnamed_doc,
            "vault-sharing",
            &rec_uid_by_ref,
        );
        let (f_uref, f_marker) = idx
            .get_marker("folder:FLD_PY_UID")
            .expect("PY folder marker must be discovered");
        assert_eq!(f_uref, "tfnew02-py-folder");
        assert_eq!(
            f_marker.get("manager").and_then(Value::as_str),
            Some("keeper-manifest")
        );

        let (sf_uref, sf_marker) = idx
            .get_marker("sf:SF_PY_UID")
            .expect("PY legacy shared folder marker must be discovered");
        assert_eq!(sf_uref, "tfnew02-py-sf");
        assert_eq!(
            sf_marker.get("manager").and_then(Value::as_str),
            Some("keeper-pam-declarative")
        );
        assert!(
            idx.get_marker("folder:FLD_FOREIGN_UID").is_none(),
            "foreign manifest marker must not be claimed"
        );

        // Cleanup collects exact PY marker record UIDs for deletion
        assert_eq!(
            idx.take_marker_record_uids("folder:FLD_PY_UID", "sharing_folder", "tfnew02-py-folder"),
            vec!["MARKER_REC_FLD".to_string()]
        );
        assert_eq!(
            idx.take_marker_record_uids("sf:SF_PY_UID", "sharing_shared_folder", "tfnew02-py-sf"),
            vec!["MARKER_REC_SF".to_string()]
        );

        // 2. Explicitly named manifest ("team-alpha") MUST NOT claim "vault-sharing" markers
        let named_doc = json!({
            "schema": "keeper-vault-sharing.v1",
            "name": "team-alpha",
            "folders": []
        });
        assert_eq!(sharing_marker_manifest_name(&named_doc, "sharing_py"), "team-alpha");
        let isolated = SharingOwnershipIndex::build(
            &records,
            &folders,
            &sf_uids,
            &sf_names,
            None,
            &named_doc,
            "sharing_py",
            &rec_uid_by_ref,
        );
        assert!(isolated.get_marker("folder:FLD_PY_UID").is_none());
        assert!(isolated.get_marker("sf:SF_PY_UID").is_none());
    }

    #[test]
    fn sharing_ownership_merges_legacy_rs_sidecar_and_py_markers() {
        let folders = vec![
            make_test_folder("KM_PROJ_UID", "keeper-manifest", "user_folder", false),
            make_test_folder("FLD_RS_OLD", "legacy-rs-folder", "user_folder", false),
            make_test_folder("FLD_PY_NEW", "py-folder", "user_folder", false),
        ];
        let sf_uids = HashSet::new();
        let sf_names = HashMap::new();

        let legacy_notes = serde_json::to_string(&json!({
            "entries": {
                "folder:FLD_RS_OLD": encode_marker("rs-old", "sharing_mix", "sharing_folder", None)
            }
        }))
        .unwrap();
        let legacy_sidecar_rec: Record = serde_json::from_value(json!({
            "uid": "RS_SIDECAR_REC",
            "title": format!("{SHARING_SIDECAR_PREFIX}sharing_mix"),
            "record_type": "general",
            "login": null,
            "password": null,
            "url": null,
            "notes": legacy_notes,
            "folder_uid": null,
            "folder_uids": [],
            "fields": [],
            "custom_fields": [],
            "version": 3,
            "revision": 1,
            "shared": false,
            "owner": true,
            "can_edit": true,
            "can_share": true
        }))
        .unwrap();
        let py_rec = make_py_sharing_marker_record(
            "PY_MARKER_REC",
            "KM_PROJ_UID",
            "keeper-manifest",
            "sharing_mix",
            "py-new",
            "sharing_folder",
            json!({
                "keeper_uid": "FLD_PY_NEW",
                "path": "/py-folder",
                "uid_ref": "py-new",
                "resource_type": "sharing_folder"
            }),
        );

        let doc = json!({ "schema": "keeper-vault-sharing.v1", "folders": [] });
        let mut idx = SharingOwnershipIndex::build(
            &[legacy_sidecar_rec, py_rec],
            &folders,
            &sf_uids,
            &sf_names,
            None,
            &doc,
            "sharing_mix",
            &HashMap::new(),
        );
        assert_eq!(
            idx.get_marker("folder:FLD_RS_OLD").map(|(u, _)| u),
            Some("rs-old".to_string())
        );
        assert_eq!(
            idx.get_marker("folder:FLD_PY_NEW").map(|(u, _)| u),
            Some("py-new".to_string())
        );

        idx.remove_key("folder:FLD_RS_OLD");
        assert!(idx.get_marker("folder:FLD_RS_OLD").is_none());
        assert!(
            idx.legacy_sidecars[0].2,
            "removing entry from legacy sidecar must mark it dirty for cleanup"
        );
        assert!(idx.legacy_sidecars[0].1.entries.is_empty());
    }

    #[test]
    fn sharing_owners_and_mcp_agents_reject_twin_key_collisions() {
        // #23: duplicate rec_ref in record_owner_emails fails closed.
        let mut owners = Map::new();
        km_core::insert_unique_json(
            &mut owners,
            "keeper-vault:records:rec.dup".into(),
            Value::String("alice@acme.com".into()),
            "vault sharing record_owner_emails",
        )
        .unwrap();
        assert!(
            km_core::insert_unique_json(
                &mut owners,
                "keeper-vault:records:rec.dup".into(),
                Value::String("bob@acme.com".into()),
                "vault sharing record_owner_emails",
            )
            .is_err()
        );

        // #24: duplicate active MCP agent client_name fails closed.
        let mut agents = HashMap::new();
        km_core::insert_unique(
            &mut agents,
            "demo-agent".to_string(),
            "AGT1".to_string(),
            "mcp active_agents_by_name",
        )
        .unwrap();
        assert!(
            km_core::insert_unique(
                &mut agents,
                "demo-agent".to_string(),
                "AGT2".to_string(),
                "mcp active_agents_by_name",
            )
            .is_err()
        );
    }
}
