//! Live Keeper provider (`KprProvider`) backed directly by `keeper-sdk` (`CacheMode::Memory`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use keeper_core::entities::AppClientType;
use keeper_sdk::{
    AddClientParams, AddShareParams, BreachStatus, CacheMode, ErrorKind,
    Keeper, KeeperOptions, NhiCategory, NsfTrashItemKind, PasswordStrength, Record,
    RecordRevision, RecordTypeFieldSpec, SecurityEvent, StatusFilter, VaultEvent,
    keeper_password_meter, password_strength,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use km_core::{
    ApplyCheckpoint, ApplyOutcome, Change, ChangeKind, LiveRecord, MARKER_FIELD_LABEL, Plan,
    TrashObservation, decode_marker, encode_marker, extract_field_label_from_map,
    extract_field_label_strict, field_label_eq, generate_random_password,
    is_ownership_marker_label, is_primary_marker_label, is_reserved_marker_label, redact_str,
    serialize_marker, utc_timestamp, validate_field_label,
};
use km_schema::{
    KmError, KsmManifestV1, VaultManifestV1, commander_vault_record_type,
    normalize_vault_field_type, normalize_vault_record_type,
};

use crate::{
    HeadlessCredentials, ensure_session_persisted,
    ksm_client::fetch_ksm_keeper_credentials,
    login_from_commander_config_with_options, login_headless_from_env_with_options,
    login_headless_with_credentials,
};

/// Connection settings for [`KprProvider`].
#[derive(Debug, Clone, Default)]
pub struct KprConnectConfig {
    /// Explicit KPR config file (`--config` or `KEEPER_CONFIG`).
    pub kpr_config_path: Option<PathBuf>,
    /// Explicit Commander JSON config file (`--commander-config` or `KEEPER_COMMANDER_CONFIG`).
    pub commander_config_path: Option<PathBuf>,
    /// Scoped Vault folder UID (`--folder-uid` or `KEEPER_DECLARATIVE_FOLDER`).
    pub folder_uid: Option<String>,
    /// Keeper Secrets Manager record UID containing Keeper login/password/TOTP (`--ksm-creds-record-uid`).
    pub ksm_creds_record_uid: Option<String>,
    /// Optional explicit KSM JSON config path (`--ksm-config` or `KEEPER_MANIFEST_KSM_CONFIG`).
    pub ksm_config_path: Option<PathBuf>,
}

/// Rule-0-safe summary of an existing One-Time Share link on a Vault record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OtsShareEntry {
    pub record_uid: String,
    pub name: String,
    pub share_id: String,
    pub created_on_ms: i64,
    pub first_access_ms: i64,
    pub last_access_ms: i64,
    pub expire_on_ms: i64,
    pub first_access_expire_on_ms: i64,
    pub editable: bool,
    pub accessed: bool,
    pub self_destruct: bool,
    pub status: String,
}

/// Newly created One-Time Share link.
///
/// `secret_url` is skipped during `serde` serialization so `serde_json::to_value`
/// never leaks the `#<client_key>` fragment unless explicitly accessed under `--reveal`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OtsCreatedEntry {
    pub record_uid: String,
    pub name: Option<String>,
    pub expire_on_ms: i64,
    pub editable: bool,
    pub self_destruct: bool,
    #[serde(skip)]
    pub secret_url: Zeroizing<String>,
    pub masked_url: String,
}

impl std::fmt::Debug for OtsCreatedEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtsCreatedEntry")
            .field("record_uid", &self.record_uid)
            .field("name", &self.name)
            .field("expire_on_ms", &self.expire_on_ms)
            .field("editable", &self.editable)
            .field("self_destruct", &self.self_destruct)
            .field("secret_url", &"<redacted>")
            .field("masked_url", &self.masked_url)
            .finish()
    }
}

impl OtsCreatedEntry {
    /// Construct an [`OtsCreatedEntry`] wrapping `secret_url` in [`Zeroizing`].
    pub fn new(
        record_uid: String,
        name: Option<String>,
        expire_on_ms: i64,
        editable: bool,
        self_destruct: bool,
        secret_url: String,
        masked_url: String,
    ) -> Self {
        Self {
            record_uid,
            name,
            expire_on_ms,
            editable,
            self_destruct,
            secret_url: Zeroizing::new(secret_url),
            masked_url,
        }
    }
}

/// Metadata-only entry for a record in the classic Vault trash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrashRecordEntry {
    pub uid: String,
    pub title: String,
    pub record_type: String,
    pub deleted_at: i64,
    pub revision: i64,
    pub restorable: bool,
}

/// Metadata-only entry for a record or folder in Keeper Drive (NSF) trash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NsfTrashEntry {
    pub uid: String,
    pub kind: String,
    pub title: Option<String>,
    pub deleted_at: i64,
    pub source_folder_uid: Option<String>,
}

/// Secret-free revision metadata for a Vault record (`history` / `revert`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordRevisionEntry {
    pub uid: String,
    pub version: u32,
    pub revision: i64,
    pub current: bool,
    pub modified_ms: Option<i64>,
    pub title: Option<String>,
    pub record_type: Option<String>,
    pub decrypted: bool,
}

/// Outcome of awaiting a real-time Keeper WebSocket push notification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PushWaitOutcome {
    Event { summary: String },
    Timeout,
    Unavailable { reason: String },
}

#[derive(Clone)]
pub struct KprProvider {
    keeper: Arc<Keeper>,
    folder_uid: Option<String>,
    ksm_config_path: Option<PathBuf>,
    /// Externally-resolved Managed Company 32-byte `tree_key` when operating in
    /// MSP act-as-MC (`target_mc`) mode (reused by `ProtoSession` for EPM/PEDM).
    mc_tree_key: Option<Arc<Zeroizing<[u8; 32]>>>,
}

pub(crate) fn resolve_unique_ksm_app_uid<'a, I>(
    apps: I,
    title_trimmed: &str,
) -> Result<Option<String>, KmError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut matches: Vec<&str> = Vec::new();
    for (uid, title) in apps {
        if title.trim() == title_trimmed && !matches.contains(&uid) {
            matches.push(uid);
        }
    }
    match matches.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some((*only).to_string())),
        many => Err(KmError::capability(
            format!(
                "ambiguous KSM application title '{title_trimmed}' matches {} applications ({})",
                many.len(),
                many.join(", ")
            ),
            Some("remove or rename duplicate KSM applications before bootstrapping".to_string()),
        )),
    }
}

/// Fail closed when conflicting Keeper authentication sources/env vars are set simultaneously.
///
/// The single allowed multi-flag combination is bootstrapping a not-yet-existing `explicit_kpr`
/// session file from **one** credential source (`ksm_creds_uid` OR `KEEPER_PASSWORD`+email),
/// optionally paired with `explicit_cmdr` as the device seed.
pub fn validate_kpr_auth_env_conflicts(
    explicit_kpr: Option<&Path>,
    explicit_cmdr: Option<&Path>,
    ksm_creds_uid: Option<&str>,
    has_headless_env: bool,
    has_service_url: bool,
) -> Result<(), KmError> {
    let mut sources: Vec<&'static str> = Vec::new();
    let kpr_exists = explicit_kpr.is_some_and(|p| p.exists());
    let same_path = matches!((explicit_kpr, explicit_cmdr), (Some(a), Some(b)) if a == b);

    if has_service_url {
        sources.push("KEEPER_SERVICE_URL");
    }
    if ksm_creds_uid.is_some() {
        sources.push("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID/--ksm-creds-record-uid");
    }
    if has_headless_env {
        sources.push("KEEPER_PASSWORD");
    }

    if has_service_url
        && (explicit_kpr.is_some()
            || explicit_cmdr.is_some()
            || ksm_creds_uid.is_some()
            || has_headless_env)
    {
        return Err(KmError::capability(
            "conflicting Keeper auth configuration: KEEPER_SERVICE_URL cannot be combined with direct config or credential env vars",
            Some("specify a single authentication source and unset the conflicting KEEPER_* variables".to_string()),
        ));
    }

    if ksm_creds_uid.is_some() && has_headless_env {
        return Err(KmError::capability(
            "conflicting Keeper auth configuration: KEEPER_MANIFEST_KSM_CREDS_RECORD_UID and KEEPER_PASSWORD cannot both be set",
            Some("unset one of the conflicting credential sources".to_string()),
        ));
    }

    if explicit_kpr.is_some() && explicit_cmdr.is_some() && !same_path && kpr_exists {
        return Err(KmError::capability(
            "conflicting Keeper auth configuration: both an existing KEEPER_CONFIG/--config and KEEPER_COMMANDER_CONFIG/--commander-config are set",
            Some("specify only one config source (or use KEEPER_DEVICE_SEED_CONFIG for bootstrapping)".to_string()),
        ));
    }

    if kpr_exists && (ksm_creds_uid.is_some() || has_headless_env) {
        return Err(KmError::capability(
            format!(
                "conflicting Keeper auth configuration: existing KEEPER_CONFIG/--config cannot be combined with {}",
                sources.join(", ")
            ),
            Some("unset the credential env vars or remove --config/KEEPER_CONFIG".to_string()),
        ));
    }

    if explicit_kpr.is_none()
        && explicit_cmdr.is_some()
        && (ksm_creds_uid.is_some() || has_headless_env)
    {
        return Err(KmError::capability(
            format!(
                "conflicting Keeper auth configuration: KEEPER_COMMANDER_CONFIG/--commander-config cannot be combined with {}",
                sources.join(", ")
            ),
            Some("use KEEPER_DEVICE_SEED_CONFIG for bootstrapping, or unset one auth source".to_string()),
        ));
    }

    Ok(())
}

impl KprProvider {
    /// Build default SDK options: pure in-memory cache (`CacheMode::Memory`), SQLite disabled.
    pub fn default_sdk_options() -> KeeperOptions {
        KeeperOptions::new().with_cache_mode(CacheMode::Memory)
    }

    /// Authenticate a [`KprProvider`] using KPR config, Commander config (with `config_lock`
    /// and atomic `0600` clone-code persistence), pure-Rust KSM credential record bootstrap,
    /// or environment session variables.
    pub async fn connect(cfg: &KprConnectConfig) -> Result<Self, KmError> {
        let opts = Self::default_sdk_options();

        let explicit_cmdr = cfg.commander_config_path.clone().or_else(|| {
            std::env::var("KEEPER_COMMANDER_CONFIG")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });

        let explicit_kpr = cfg.kpr_config_path.clone().or_else(|| {
            std::env::var("KEEPER_CONFIG")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });

        let ksm_creds_uid = cfg
            .ksm_creds_record_uid
            .clone()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        let has_headless_env = std::env::var("KEEPER_PASSWORD")
            .ok()
            .is_some_and(|s| !s.is_empty())
            && (std::env::var("KEEPER_EMAIL")
                .ok()
                .is_some_and(|s| !s.trim().is_empty())
                || std::env::var("KEEPER_USERNAME")
                    .ok()
                    .is_some_and(|s| !s.trim().is_empty()));

        let env_device_seed = std::env::var("KEEPER_DEVICE_SEED_CONFIG")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let has_service_url = std::env::var("KEEPER_SERVICE_URL")
            .ok()
            .is_some_and(|s| !s.trim().is_empty());

        validate_kpr_auth_env_conflicts(
            explicit_kpr.as_deref(),
            explicit_cmdr.as_deref(),
            ksm_creds_uid.as_deref(),
            has_headless_env,
            has_service_url,
        )?;

        let keeper = if let Some(kpr_path) = explicit_kpr.as_deref() {
            if kpr_path.exists() {
                connect_auto_detect_file(kpr_path, &opts).await?
            } else if let Some(ref record_uid) = ksm_creds_uid {
                let ksm_creds =
                    fetch_ksm_keeper_credentials(record_uid, cfg.ksm_config_path.as_deref())
                        .await?;
                let seed = explicit_cmdr.as_deref().or(env_device_seed.as_deref());
                login_headless_with_credentials(
                    HeadlessCredentials {
                        email: ksm_creds.email,
                        password: ksm_creds.password,
                        totp_secret: ksm_creds.totp_secret,
                        server: Some(ksm_creds.server),
                    },
                    Some(kpr_path),
                    seed,
                    &opts,
                )
                .await
                .map_err(sdk_to_km_error)?
            } else if has_headless_env {
                let seed = explicit_cmdr.as_deref().or(env_device_seed.as_deref());
                login_headless_from_env_with_options(Some(kpr_path), seed, &opts)
                    .await
                    .map_err(sdk_to_km_error)?
            } else {
                connect_auto_detect_file(kpr_path, &opts).await?
            }
        } else if let Some(cmdr_path) = explicit_cmdr.as_deref() {
            login_from_commander_config_with_options(cmdr_path, None, &opts)
                .await
                .map_err(sdk_to_km_error)?
        } else if let Some(ref record_uid) = ksm_creds_uid {
            let ksm_creds =
                fetch_ksm_keeper_credentials(record_uid, cfg.ksm_config_path.as_deref()).await?;
            login_headless_with_credentials(
                HeadlessCredentials {
                    email: ksm_creds.email,
                    password: ksm_creds.password,
                    totp_secret: ksm_creds.totp_secret,
                    server: Some(ksm_creds.server),
                },
                None,
                env_device_seed.as_deref(),
                &opts,
            )
            .await
            .map_err(sdk_to_km_error)?
        } else if has_headless_env {
            login_headless_from_env_with_options(None, env_device_seed.as_deref(), &opts)
                .await
                .map_err(sdk_to_km_error)?
        } else if let Some(discovered) = discover_default_config_path() {
            connect_auto_detect_file(&discovered, &opts).await?
        } else {
            let k = Keeper::from_env().await.map_err(sdk_to_km_error)?;
            ensure_session_persisted(&k).map_err(sdk_to_km_error)?;
            k
        };

        let folder_uid = cfg
            .folder_uid
            .clone()
            .or_else(|| {
                std::env::var("KEEPER_DECLARATIVE_FOLDER")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        Ok(Self {
            keeper: Arc::new(keeper),
            folder_uid,
            ksm_config_path: cfg.ksm_config_path.clone(),
            mc_tree_key: None,
        })
    }

    pub fn from_authenticated(keeper: Keeper, folder_uid: Option<String>) -> Self {
        Self {
            keeper: Arc::new(keeper),
            folder_uid,
            ksm_config_path: None,
            mc_tree_key: None,
        }
    }

    /// Return a lightweight cloned view scoped to a different Vault `folder_uid`.
    pub fn with_folder_uid(&self, folder_uid: Option<String>) -> Self {
        Self {
            keeper: Arc::clone(&self.keeper),
            folder_uid,
            ksm_config_path: self.ksm_config_path.clone(),
            mc_tree_key: self.mc_tree_key.clone(),
        }
    }

    fn mc_tree_key_bytes(&self) -> Option<&[u8; 32]> {
        self.mc_tree_key.as_deref().map(|z| &**z)
    }

    pub fn keeper(&self) -> &Keeper {
        &self.keeper
    }

    pub fn folder_uid(&self) -> Option<&str> {
        self.folder_uid.as_deref()
    }

    /// Return the active `(tenant_id, mc_context_id)` identity derived from this provider session.
    pub fn active_scope_identity(&self) -> (String, String) {
        let s = crate::write_gate::derive_provider_scope(
            &self.keeper,
            self.folder_uid.as_deref(),
            self.mc_tree_key_bytes(),
            false,
        );
        (s.tenant_id, s.mc_context_id)
    }

    /// Discover read-only live governance telemetry across Enterprise (nodes, users, roles,
    /// role members/enforcements, teams), optional MSP Managed Companies, and PAM Gateways/Resources.
    /// Unavailable APIs on standard or non-enterprise tenants degrade gracefully without failing.
    pub async fn discover_governance_snapshot(&self, include_msp: bool) -> Value {
        let mut ent_available = false;
        let mut nodes_json = Vec::new();
        let mut users_json = Vec::new();
        let mut roles_json = Vec::new();
        let mut teams_json = Vec::new();

        if self.keeper.enterprise().sync_data().await.is_ok() {
            ent_available = true;
            if let Ok(nodes) = self.keeper.enterprise().nodes().list().await {
                for n in nodes {
                    nodes_json.push(json!({
                        "node_id": n.node_id,
                        "name": n.display_name,
                        "parent_id": n.parent_id,
                        "is_root": n.is_root,
                        "restrict_visibility": n.restrict_visibility,
                    }));
                }
            }
            if let Ok(users) = self.keeper.enterprise().users_api().list().await {
                for u in users {
                    users_json.push(json!({
                        "enterprise_user_id": u.enterprise_user_id,
                        "email": u.username,
                        "full_name": u.full_name,
                        "job_title": u.job_title,
                        "node_id": u.node_id,
                        "status": format!("{:?}", u.status).to_lowercase(),
                    }));
                }
            }
            if let Ok(roles) = self.keeper.enterprise().roles_api().list().await {
                for r in roles {
                    let mut r_val = json!({
                        "role_id": r.role_id,
                        "name": r.display_name,
                        "node_id": r.node_id,
                        "node_name": r.node_name,
                        "user_count": r.user_count,
                        "team_count": r.team_count,
                        "visible_below": r.visible_below,
                        "new_user_inherit": r.new_user_inherit,
                    });
                    if let Ok(detail) = self
                        .keeper
                        .enterprise()
                        .roles_api()
                        .get(&r.role_id.to_string())
                        .await
                    {
                        if let Some(obj) = r_val.as_object_mut() {
                            obj.insert("users".to_string(), json!(detail.users));
                            obj.insert("teams".to_string(), json!(detail.teams));
                            obj.insert("enforcements".to_string(), json!(detail.enforcements));
                            obj.insert("managed_nodes".to_string(), json!(detail.managed_nodes));
                            obj.insert("privileges".to_string(), json!(detail.privileges));
                            obj.insert(
                                "is_admin".to_string(),
                                Value::Bool(!detail.managed_nodes.is_empty() || !detail.privileges.is_empty()),
                            );
                        }
                    }
                    roles_json.push(r_val);
                }
            }
            if let Ok(teams) = self.keeper.enterprise().teams_api().list().await {
                for t in teams {
                    teams_json.push(json!({
                        "team_uid": t.team_uid,
                        "name": t.name,
                        "node_id": t.node_id,
                        "restrict_edit": t.restrict_edit,
                        "restrict_sharing": t.restrict_sharing,
                        "restrict_view": t.restrict_view,
                    }));
                }
            }
        }

        let mut msp_companies = Vec::new();
        if include_msp {
            if let Ok(companies) = self.keeper.enterprise().msp().list_companies().await {
                for c in companies {
                    let addons: Vec<Value> = c
                        .add_ons
                        .iter()
                        .filter(|a| a.is_enabled)
                        .map(|a| {
                            json!({
                                "name": a.name,
                                "seats": a.seats,
                                "included_in_product": a.included_in_product,
                            })
                        })
                        .collect();
                    msp_companies.push(json!({
                        "mc_enterprise_id": c.mc_enterprise_id,
                        "name": c.name,
                        "plan": c.product_id,
                        "seats": c.number_of_seats,
                        "active_users": c.number_of_users,
                        "is_expired": c.is_expired,
                        "file_plan": c.file_plan_type,
                        "add_on_count": c.add_on_count,
                        "addons": addons,
                    }));
                }
            }
        }

        let mut pam_state = crate::kpr_pam_workflow::discover_slice3_live(
            &self.keeper,
            self.folder_uid.as_deref(),
            "pam-environment.v1",
            &json!({ "schema": "pam-environment.v1" }),
            "live-governance",
        )
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| json!({}));
        if let Ok(gws) = self.keeper.pam().gateways().list().await {
            let gw_arr: Vec<Value> = gws
                .into_iter()
                .map(|gw| {
                    json!({
                        "uid": gw.uid,
                        "gateway_uid": gw.uid,
                        "name": gw.name,
                        "max_instances": gw.max_instances.max(1),
                    })
                })
                .collect();
            if !pam_state.is_object() {
                pam_state = json!({});
            }
            if let Some(obj) = pam_state.as_object_mut() {
                obj.insert("gateways".to_string(), Value::Array(gw_arr));
            }
        }

        json!({
            "enterprise_available": ent_available,
            "nodes": nodes_json,
            "users": users_json,
            "roles": roles_json,
            "teams": teams_json,
            "msp_companies": msp_companies,
            "pam": pam_state,
        })
    }

    /// Delete a single KSM application only after verifying both its exact Keeper UID and title.
    ///
    /// While `apply --allow-delete` on `keeper-ksm.v1` only deletes KSM resources carrying a
    /// verified ownership marker matching the current manifest, this method provides targeted
    /// single-app cleanup verified by exact UID and title.
    pub async fn delete_ksm_app_exact(
        &self,
        app_uid: &str,
        expected_title: &str,
    ) -> Result<(), KmError> {
        let app_uid = app_uid.trim();
        let expected_title = expected_title.trim();
        if app_uid.is_empty() || expected_title.is_empty() {
            return Err(KmError::capability(
                "delete_ksm_app_exact requires non-empty app_uid and expected_title",
                None,
            ));
        }
        // Populate CacheMode::Memory with decrypted application keys/titles before querying KSM apps.
        let _ = self
            .keeper
            .vault()
            .sync()
            .await
            .map_err(sdk_to_km_error)?;
        let apps = self
            .keeper
            .vault()
            .applications()
            .list()
            .await
            .map_err(sdk_to_km_error)?;
        if !apps.iter().any(|a| a.uid == app_uid) {
            return Err(KmError::Ownership {
                reason: format!("KSM application '{app_uid}' not found in live vault"),
                uid_ref: None,
                next_action: Some("verify KSM application UID before deleting".to_string()),
            });
        }
        let details = self
            .keeper
            .vault()
            .applications()
            .get_all(&[app_uid.to_string()])
            .await
            .map_err(sdk_to_km_error)?;
        let actual_title = details
            .iter()
            .find(|d| d.uid == app_uid)
            .map(|d| d.title.trim())
            .unwrap_or("");
        if actual_title != expected_title {
            return Err(KmError::Ownership {
                reason: format!(
                    "KSM application '{app_uid}' title mismatch: expected '{expected_title}', found '{}'",
                    redact_str(actual_title)
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        let scope = crate::write_gate::derive_provider_scope(
            &self.keeper,
            self.folder_uid.as_deref(),
            self.mc_tree_key_bytes(),
            false,
        );
        let ev = crate::write_gate::ProviderWriteEvidence::mint(
            scope.tenant_id.clone(),
            scope.mc_context_id.clone(),
            "ksm_app",
            app_uid,
            0,
            true,
            crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
        );
        let intent = serde_json::json!({ "expected_title": expected_title });
        crate::write_gate::execute_record_delete(
            &scope,
            &ev,
            app_uid,
            Some(0),
            &intent,
            || async {
                self.keeper
                    .vault()
                    .applications()
                    .delete(app_uid)
                    .await
                    .map_err(sdk_to_km_error)
            },
        )
        .await?;
        Ok(())
    }

    /// Switch into an MSP Managed Company tenant context when `target_mc` is specified.
    ///
    /// Supports:
    /// - `"msp"` (case-insensitive), `null`, or empty string -> reuse parent MSP session
    /// - integer or numeric string (`329108` / `"329108"`) -> `login_to_mc(329108)`
    /// - Managed Company name string (`"acme-corp"`) -> resolve case-insensitively via `msp().list_companies()`
    pub async fn with_target_mc(&self, target_mc: &Value) -> Result<Self, KmError> {
        let mc_id = match target_mc {
            Value::Null => return Ok(self.clone()),
            Value::Number(n) => n
                .as_i64()
                .and_then(|v| i32::try_from(v).ok())
                .ok_or_else(|| {
                    KmError::capability(
                        format!(
                            "target_mc value {} must be a valid 32-bit integer managed-company enterprise ID",
                            redact_str(&target_mc.to_string())
                        ),
                        Some("pass an integer MC enterprise ID or MC name in target_mc".to_string()),
                    )
                })?,
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("msp") {
                    return Ok(self.clone());
                }
                if let Ok(id) = trimmed.parse::<i32>() {
                    id
                } else {
                    let companies = self
                        .keeper
                        .enterprise()
                        .msp()
                        .list_companies()
                        .await
                        .map_err(sdk_to_km_error)?;
                    let matches: Vec<_> = companies
                        .iter()
                        .filter(|c| c.name.trim().eq_ignore_ascii_case(trimmed))
                        .collect();
                    match matches.as_slice() {
                        [single] => single.mc_enterprise_id,
                        [] => {
                            return Err(KmError::capability(
                                format!(
                                    "managed company '{}' not found in MSP tenant",
                                    redact_str(trimmed)
                                ),
                                Some(
                                    "verify the Managed Company name or numeric enterprise ID in target_mc"
                                        .to_string(),
                                ),
                            ));
                        }
                        many => {
                            let ids: Vec<String> =
                                many.iter().map(|c| c.mc_enterprise_id.to_string()).collect();
                            return Err(KmError::capability(
                                format!(
                                    "managed company name '{}' is ambiguous (matches enterprise IDs: {})",
                                    redact_str(trimmed),
                                    ids.join(", ")
                                ),
                                Some(
                                    "specify the numeric Managed Company enterprise ID in target_mc"
                                        .to_string(),
                                ),
                            ));
                        }
                    }
                }
            }
            _ => {
                return Err(KmError::capability(
                    format!(
                        "target_mc value {} must be a managed-company name, integer ID, or 'msp'",
                        redact_str(&target_mc.to_string())
                    ),
                    Some("pass the MC name or numeric MC enterprise ID in target_mc".to_string()),
                ));
            }
        };

        // Resolve the MC 32-byte tree_key from the MSP session BEFORE calling SDK
        // `login_to_mc` so the SDK's returned MC session remains the newest active
        // MC session while `ProtoSession` (PEDM/EPM/Automator) can reuse the exact
        // MC tree key without failing RSA decryption on the MSP admin key.
        let mc_tree_key = crate::kpr_proto_workflows::resolve_mc_tree_key_from_msp(
            &self.keeper,
            mc_id,
        )
        .await
        .ok()
        .map(Arc::new);

        let mc_keeper = self
            .keeper
            .enterprise()
            .msp()
            .login_to_mc(mc_id)
            .await
            .map_err(sdk_to_km_error)?;
        Ok(Self {
            keeper: Arc::new(mc_keeper),
            folder_uid: self.folder_uid.clone(),
            ksm_config_path: self.ksm_config_path.clone(),
            mc_tree_key,
        })
    }

    /// Return capability gaps for a `VaultManifestV1` on the live provider.
    pub fn unsupported_vault_capabilities(&self, manifest: &VaultManifestV1) -> Vec<String> {
        let mut gaps = Vec::new();
        if !manifest.shared_folders.is_empty() {
            gaps.push(
                "keeper-vault.v1 shared_folders[] live management is deferred; use keeper-vault-sharing.v1 or omit shared_folders"
                    .to_string(),
            );
        }
        for (idx, att) in manifest.attachments.iter().enumerate() {
            let Some(obj) = att.as_object() else {
                gaps.push(format!(
                    "keeper-vault.v1 attachments[{idx}] must be an object with source_path or inline content"
                ));
                continue;
            };
            if !attachment_has_source_or_content(obj) {
                let uref = obj
                    .get("uid_ref")
                    .and_then(Value::as_str)
                    .unwrap_or("unnamed");
                gaps.push(format!(
                    "keeper-vault.v1 attachment '{uref}' lacks a valid local source_path or inline content"
                ));
            }
        }
        for rec in &manifest.records {
            if let Some(atts) = rec.extra.get("attachments").and_then(Value::as_array) {
                for (idx, att) in atts.iter().enumerate() {
                    let Some(obj) = att.as_object() else {
                        gaps.push(format!(
                            "keeper-vault.v1 record '{}' attachments[{idx}] must be an object with source_path or inline content",
                            rec.uid_ref
                        ));
                        continue;
                    };
                    if !attachment_has_source_or_content(obj) {
                        gaps.push(format!(
                            "keeper-vault.v1 record '{}' attachment[{idx}] lacks a valid local source_path or inline content",
                            rec.uid_ref
                        ));
                    }
                }
            }
        }
        if manifest.keeper_fill.is_some() {
            gaps.push(
                "keeper-vault.v1 keeper_fill is not supported in this slice".to_string(),
            );
        }
        gaps
    }

    /// Resolve a `value_ksm_ref` / `password_ksm_ref` secret from a Vault record by UID.
    pub async fn resolve_vault_secret_ref(
        &self,
        uid: &str,
        field_type: &str,
        label: Option<&str>,
    ) -> Result<String, KmError> {
        let rec = self
            .keeper
            .vault()
            .records()
            .get(uid)
            .await
            .map_err(sdk_to_km_error)?;

        let ft_norm = normalize_vault_field_type(field_type);
        if let Some(lbl) = label.filter(|s| !s.is_empty()) {
            if let Some(f) = rec.labeled_field(&ft_norm, lbl) {
                if let Some(v) = f.raw_value() {
                    return Ok(v);
                }
            }
            if let Some(cf) = rec.get_custom_field(lbl) {
                if let Some(v) = cf.raw_value() {
                    return Ok(v);
                }
            }
        }

        match ft_norm.as_str() {
            "password" => {
                if let Some(p) = rec.password() {
                    return Ok(p.to_string());
                }
            }
            "login" => {
                if let Some(u) = rec.login() {
                    return Ok(u.to_string());
                }
            }
            "url" => {
                if let Some(u) = rec.url() {
                    return Ok(u.to_string());
                }
            }
            "notes" | "note" => {
                if let Some(n) = rec.notes() {
                    return Ok(n.to_string());
                }
            }
            "private_key" | "private_pem_key" | "privatepemkey" | "privatekey" | "keypair" => {
                if let Some(v) = rec
                    .labeled_field("secret", "privatePEMKey")
                    .or_else(|| rec.get_field("privatePEMKey"))
                    .and_then(|f| f.raw_value())
                    .filter(|s| !s.is_empty())
                {
                    return Ok(v);
                }
                if let Some(pk) = rec
                    .get_field("keyPair")
                    .and_then(|f| f.value.first())
                    .and_then(Value::as_object)
                    .and_then(|o| o.get("privateKey").or_else(|| o.get("private_key")))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return Ok(pk.to_string());
                }
            }
            _ => {}
        }

        if let Some(f) = rec.get_field(&ft_norm) {
            if let Some(v) = f.raw_value() {
                return Ok(v);
            }
        }
        if let Some(cf) = rec.get_custom_field(&ft_norm) {
            if let Some(v) = cf.raw_value() {
                return Ok(v);
            }
        }

        Err(KmError::manifest(format!(
            "secret field '{field_type}' not found on Keeper record '{uid}'"
        )))
    }

    // ========================================================================
    // `keeper-vault.v1` Live Discovery & Apply
    // ========================================================================

    pub async fn discover_vault_records(&self) -> Result<Vec<LiveRecord>, KmError> {
        const VAULT_SUPPORTED_RECORD_TYPES: &[&str] = &[
            "login",
            "bankAccount",
            "address",
            "paymentCard",
            "contact",
            "ssnCard",
            "healthInsurance",
            "photo",
            "file",
            "generalNote",
            "sshKeys",
            "databaseCredentials",
            "serverCredentials",
            "softwareLicense",
            "passport",
            "driverLicense",
            "membership",
            "propertyFile",
        ];

        let (records, folders, shared_folders) = self
            .keeper
            .vault()
            .sync()
            .await
            .map_err(sdk_to_km_error)?;

        let direct_folder_uid = if let Some(root_fuid) = self.folder_uid.as_deref() {
            let exists_in_folders = folders.iter().any(|f| f.uid == root_fuid)
                || shared_folders.iter().any(|sf| sf.uid == root_fuid);
            if !exists_in_folders {
                return Err(KmError::capability(
                    format!("target folder '{root_fuid}' was not found in Keeper vault"),
                    Some(
                        "verify --folder-uid / KEEPER_DECLARATIVE_FOLDER and sharing permissions"
                            .to_string(),
                    ),
                ));
            }
            Some(root_fuid)
        } else {
            None
        };

        let mut out = Vec::new();
        for rec in records {
            if let Some(target_uid) = direct_folder_uid {
                let in_scope = rec.folder_uids.iter().any(|u| u == target_uid)
                    || rec.folder_uid.as_deref() == Some(target_uid);
                if !in_scope {
                    continue;
                }
            }
            if rec.version == 5 || rec.record_type == "app" {
                continue;
            }
            let norm_type = normalize_vault_record_type(&rec.record_type);
            if is_pam_or_internal_vault_type(&norm_type) {
                continue;
            }
            let is_stock_type = VAULT_SUPPORTED_RECORD_TYPES.contains(&norm_type.as_str());
            if !is_stock_type {
                // Allow custom v3 record types when carrying a valid ownership marker.
                let Some(marker) = extract_marker_from_sdk_record(&rec) else {
                    continue;
                };
                let m_rtype = marker
                    .get("resource_type")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if rec.version != 3 || m_rtype == "km_sidecar_index" {
                    continue;
                }
            }

            let mut live_rec = sdk_record_to_live_record(&rec, self.folder_uid.as_deref());
            let has_file_ref = rec.record_type.eq_ignore_ascii_case("file")
                || rec.fields.iter().any(|f| {
                    f.field_type.eq_ignore_ascii_case("fileRef") && !f.value.is_empty()
                });
            if has_file_ref {
                if let Ok(files) = self.keeper.vault().files().list(&rec.uid).await {
                    if !files.is_empty() {
                        let att_meta: Vec<Value> = files
                            .into_iter()
                            .map(|f| {
                                json!({
                                    "uid": f.uid,
                                    "name": f.name,
                                    "title": f.title,
                                    "size": f.size,
                                    "mime_type": f.mime_type,
                                    "last_modified": f.last_modified,
                                })
                            })
                            .collect();
                        live_rec
                            .payload
                            .insert("attachments".to_string(), Value::Array(att_meta));
                    }
                }
            }
            out.push(live_rec);
        }
        Ok(out)
    }

    pub async fn apply_vault_plan(
        &self,
        manifest: &VaultManifestV1,
        plan: &Plan,
        dry_run: bool,
        checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        self.apply_vault_plan_with_workdir(manifest, plan, dry_run, None, checkpoint)
            .await
    }

    pub async fn apply_vault_plan_with_workdir(
        &self,
        manifest: &VaultManifestV1,
        plan: &Plan,
        dry_run: bool,
        workdir: Option<&Path>,
        mut checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        let gaps = self.unsupported_vault_capabilities(manifest);
        if let Some(first_gap) = gaps.first() {
            return Err(KmError::capability(
                first_gap.clone(),
                Some("remove unsupported blocks before live apply".to_string()),
            ));
        }

        let needs_folder = !manifest.records.is_empty()
            || !manifest.attachments.is_empty()
            || !plan.changes.is_empty();
        let target_folder_opt = self.folder_uid.as_deref();
        if needs_folder && target_folder_opt.is_none() {
            return Err(KmError::capability(
                "live keeper-vault.v1 apply requires --folder-uid or KEEPER_DECLARATIVE_FOLDER",
                Some("pass --folder-uid <FOLDER_UID> to scope vault mutations".to_string()),
            ));
        }
        let target_folder = target_folder_opt.unwrap_or("");
        let write_scope = crate::write_gate::derive_provider_scope(
            &self.keeper,
            target_folder_opt,
            self.mc_tree_key_bytes(),
            false,
        );
        crate::write_gate::verify_active_session_scope(
            &write_scope,
            &self.keeper,
            self.mc_tree_key_bytes(),
            target_folder_opt,
            None,
        )?;

        let mut outcomes = Vec::new();

        // 1. Reconcile custom v3 record type schemas explicitly planned for create/update
        //    before creating/updating records.
        let planned_record_types =
            filter_planned_record_types(&manifest.record_types, &plan.changes)?;
        if !planned_record_types.is_empty() {
            let rt_outcomes = reconcile_vault_record_types(
                &self.keeper,
                &planned_record_types,
                dry_run,
            )
            .await?;
            outcomes.extend(rt_outcomes);
        }

        let mut record_kuid_by_ref: HashMap<String, String> = HashMap::new();
        let mut deleted_attachment_uids: HashSet<String> = HashSet::new();
        for ch in &plan.changes {
            if ch.resource_type == "attachment" {
                continue;
            }
            if let (Some(uref), Some(kuid)) = (ch.uid_ref.as_deref(), ch.keeper_uid.as_deref()) {
                if !uref.is_empty() && !kuid.is_empty() {
                    record_kuid_by_ref.insert(uref.to_string(), kuid.to_string());
                }
            }
        }

        for change in plan.ordered() {
            if !dry_run {
                if let (Some(cp), Some(uref)) = (checkpoint.as_deref(), change.uid_ref.as_deref()) {
                    if matches!(
                        change.kind,
                        ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete
                    ) && cp.is_applied(uref)
                    {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(false));
                        details.insert(
                            "skipped".to_string(),
                            Value::String("checkpoint_resumed".to_string()),
                        );
                        outcomes.push(ApplyOutcome {
                            uid_ref: uref.to_string(),
                            keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                            action: "noop".to_string(),
                            details,
                        });
                        continue;
                    }
                }
            }

            if change.resource_type == "record_type" || change.resource_type == "custom_record_type"
            {
                if change.kind == ChangeKind::Delete && plan.allow_delete {
                    let raw_id = change
                        .keeper_uid
                        .as_deref()
                        .and_then(|s| s.parse::<i32>().ok())
                        .or_else(|| {
                            change
                                .before
                                .get("record_type_id")
                                .and_then(Value::as_i64)
                                .map(|n| n as i32)
                        });
                    let mut deleted_id = raw_id.unwrap_or_default();
                    if !dry_run {
                        let resolved_id = if let Some(id) = raw_id {
                            Some(id)
                        } else {
                            let existing = self
                                .keeper
                                .vault()
                                .record_types()
                                .list()
                                .await
                                .map_err(sdk_to_km_error)?;
                            existing
                                .iter()
                                .find(|rt| {
                                    rt.scope == 2 && rt.id.eq_ignore_ascii_case(&change.title)
                                })
                                .map(|rt| rt.record_type_id)
                        };
                        if let Some(rt_id) = resolved_id {
                            deleted_id = rt_id;
                            self.keeper
                                .vault()
                                .record_types()
                                .delete(rt_id)
                                .await
                                .map_err(sdk_to_km_error)?;
                        }
                        if let (Some(cp), Some(uref)) =
                            (checkpoint.as_deref_mut(), change.uid_ref.as_deref())
                        {
                            cp.record_applied(uref);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: if deleted_id > 0 {
                            deleted_id.to_string()
                        } else {
                            change.keeper_uid.clone().unwrap_or_default()
                        },
                        action: "delete".to_string(),
                        details,
                    });
                }
                continue;
            }

            if change.resource_type == "attachment" {
                match change.kind {
                    ChangeKind::Delete if plan.allow_delete => {
                        let file_uid = change.keeper_uid.clone().unwrap_or_default();
                        let rec_uid = change
                            .before
                            .get("record_uid")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if !dry_run {
                            if !rec_uid.is_empty() && !file_uid.is_empty() {
                                let att_ev = crate::write_gate::ProviderWriteEvidence::mint(
                                    write_scope.tenant_id.clone(),
                                    write_scope.mc_context_id.clone(),
                                    "attachment",
                                    &file_uid,
                                    0,
                                    true,
                                    crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                                );
                                let att_intent = serde_json::json!({
                                    "record_uid": rec_uid,
                                    "file_uid": file_uid,
                                });
                                crate::write_gate::execute_record_delete(
                                    &write_scope,
                                    &att_ev,
                                    &file_uid,
                                    Some(0),
                                    &att_intent,
                                    || async {
                                        self.keeper
                                            .vault()
                                            .files()
                                            .delete(&rec_uid, &file_uid)
                                            .await
                                            .map_err(sdk_to_km_error)
                                    },
                                )
                                .await?;
                            }
                            if !file_uid.is_empty() {
                                let rec_ev = crate::write_gate::ProviderWriteEvidence::mint(
                                    write_scope.tenant_id.clone(),
                                    write_scope.mc_context_id.clone(),
                                    "attachment_record",
                                    &file_uid,
                                    0,
                                    true,
                                    crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                                );
                                let rec_intent = serde_json::json!({ "file_uid": file_uid });
                                if let Err(err) = crate::write_gate::execute_record_delete(
                                    &write_scope,
                                    &rec_ev,
                                    &file_uid,
                                    Some(0),
                                    &rec_intent,
                                    || async {
                                        self.keeper
                                            .vault()
                                            .records()
                                            .delete(&file_uid)
                                            .await
                                            .map_err(sdk_to_km_error)
                                    },
                                )
                                .await
                                {
                                    // Tolerate vault delete failure on orphaned attachment record.
                                    eprintln!("warning: attachment record delete failed: {}", km_core::redact_str(&err.to_string()));
                                }
                                deleted_attachment_uids.insert(file_uid.clone());
                            }
                            if let (Some(cp), Some(uref)) =
                                (checkpoint.as_deref_mut(), change.uid_ref.as_deref())
                            {
                                cp.record_applied(uref);
                            }
                        }
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(dry_run));
                        if !rec_uid.is_empty() {
                            details.insert("record_uid".to_string(), Value::String(rec_uid));
                        }
                        details.insert("name".to_string(), Value::String(change.title.clone()));
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid: file_uid,
                            action: "delete".to_string(),
                            details,
                        });
                    }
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
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                            action: "conflict".to_string(),
                            details,
                        });
                    }
                    _ => {}
                }
                continue;
            }

            match change.kind {
                ChangeKind::Create => {
                    let uid_ref_str = change.uid_ref.as_deref().unwrap_or(&change.title);
                    if dry_run {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(true));
                        details.insert(
                            "folder_uid".to_string(),
                            Value::String(target_folder.to_string()),
                        );
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid: String::new(),
                            action: "create".to_string(),
                            details,
                        });
                        continue;
                    }

                    let desired_folder = change
                        .after
                        .get("folder_uid")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(target_folder);
                    let kpr_type = commander_vault_record_type(&change.resource_type);
                    let mut builder = self
                        .keeper
                        .vault()
                        .records()
                        .create()
                        .title(&change.title)
                        .record_type(&kpr_type)
                        .folder(desired_folder);

                    if let Some(notes) = change.after.get("notes").and_then(Value::as_str) {
                        builder = builder.notes(notes);
                    }

                    let is_generate = change.after.get("generate") == Some(&Value::Bool(true));
                    let mut has_non_empty_password = false;
                    let mut multivalue_labeled_fields: Vec<(String, String, Vec<Value>)> =
                        Vec::new();
                    let mut multivalue_custom_fields: Vec<(String, String, Vec<Value>)> =
                        Vec::new();

                    if let Some(fields) = change.after.get("fields").and_then(Value::as_array) {
                        for entry in fields {
                            let Some(obj) = entry.as_object() else {
                                continue;
                            };
                            let ft = obj
                                .get("type")
                                .and_then(Value::as_str)
                                .map(normalize_vault_field_type)
                                .unwrap_or_default();
                            let lbl = obj
                                .get("label")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .trim();
                            let field_generate =
                                obj.get("generate") == Some(&Value::Bool(true));
                            let mut vals = extract_field_value_vec(obj.get("value"));
                            let mut non_empty = vals
                                .iter()
                                .any(|v| !v.is_null() && v.as_str() != Some(""));
                            if field_generate && !non_empty {
                                vals = vec![Value::String(generate_random_password())];
                                non_empty = true;
                            }
                            if ft == "password" && lbl.is_empty() && non_empty {
                                has_non_empty_password = true;
                            }
                            if vals.is_empty() {
                                continue;
                            }
                            builder = if lbl.is_empty() {
                                if vals.len() == 1 {
                                    builder.set_field(&ft, vals[0].clone())
                                } else {
                                    builder.set_field_values(&ft, Value::Array(vals))
                                }
                            } else if let Some(first) = vals.first() {
                                let b = builder.set_field_labeled(&ft, lbl, first.clone());
                                if vals.len() > 1 {
                                    multivalue_labeled_fields.push((
                                        ft.clone(),
                                        lbl.to_string(),
                                        vals,
                                    ));
                                }
                                b
                            } else {
                                builder
                            };
                        }
                    }

                    if is_generate && !has_non_empty_password {
                        builder = builder.password(generate_random_password());
                    }

                    if let Some(customs) = change.after.get("custom").and_then(Value::as_array) {
                        for (c_ft, c_lbl, c_vals) in validate_and_collect_user_custom_entries(customs)? {
                            let seed_val = c_vals
                                .first()
                                .cloned()
                                .unwrap_or_else(|| Value::String(String::new()));
                            builder = builder.set_custom_field_value(&c_ft, &c_lbl, seed_val);
                            if c_vals.len() != 1 {
                                multivalue_custom_fields.push((c_ft, c_lbl, c_vals));
                            }
                        }
                    }

                    let marker = encode_marker(
                        uid_ref_str,
                        &plan.manifest_name,
                        &change.resource_type,
                        None,
                    );
                    builder = builder.set_custom_field_value(
                        "text",
                        MARKER_FIELD_LABEL,
                        Value::String(serialize_marker(&marker)),
                    );

                    let created = builder.save().await.map_err(sdk_to_km_error)?;
                    if !multivalue_labeled_fields.is_empty() || !multivalue_custom_fields.is_empty()
                    {
                        patch_multivalue_v3_record(
                            &self.keeper,
                            &created.uid,
                            &multivalue_labeled_fields,
                            &multivalue_custom_fields,
                            &[],
                        )
                        .await?;
                    }
                    if let Some(uref) = change.uid_ref.as_deref() {
                        record_kuid_by_ref.insert(uref.to_string(), created.uid.clone());
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(uref);
                        }
                    }

                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(false));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: created.uid,
                        action: "create".to_string(),
                        details,
                    });
                }
                ChangeKind::Update => {
                    let keeper_uid = change.keeper_uid.clone().ok_or_else(|| {
                        KmError::capability(
                            format!(
                                "vault update row '{}' missing keeper_uid",
                                change.uid_ref.as_deref().unwrap_or(&change.title)
                            ),
                            None,
                        )
                    })?;
                    if dry_run {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(true));
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid,
                            action: "update".to_string(),
                            details,
                        });
                        continue;
                    }

                    let existing_rec = self
                        .keeper
                        .vault()
                        .records()
                        .get(&keeper_uid)
                        .await
                        .map_err(sdk_to_km_error)?;
                    if !existing_rec.owner {
                        return Err(KmError::Ownership {
                            reason: format!(
                                "refusing to move or update unowned Vault record '{keeper_uid}'"
                            ),
                            uid_ref: change.uid_ref.clone(),
                            next_action: Some(
                                "only owner records may be moved or updated by keeper-manifest"
                                    .to_string(),
                            ),
                        });
                    }
                    let existing_marker = extract_marker_from_sdk_record(&existing_rec);

                    let desired_folder = change
                        .after
                        .get("folder_uid")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| (!target_folder.is_empty()).then_some(target_folder));
                    let mut moved_record = false;
                    if let Some(dest_fld) = desired_folder {
                        let already_in_folder = existing_rec.folder_uid.as_deref()
                            == Some(dest_fld)
                            || existing_rec.folder_uids.iter().any(|u| u == dest_fld);
                        if !already_in_folder {
                            self.keeper
                                .vault()
                                .folders()
                                .move_record(&keeper_uid, dest_fld)
                                .await
                                .map_err(sdk_to_km_error)?;
                            moved_record = true;
                        }
                    }

                    let mut builder = self
                        .keeper
                        .vault()
                        .records()
                        .update(&keeper_uid)
                        .title(&change.title);
                    if !moved_record {
                        builder = builder.expect_revision(existing_rec.revision);
                    }

                    if let Some(notes_val) = change.after.get("notes") {
                        builder = builder.notes(notes_val.as_str().unwrap_or(""));
                    }

                    let mut multivalue_labeled_fields: Vec<(String, String, Vec<Value>)> =
                        Vec::new();
                    let mut multivalue_custom_fields: Vec<(String, String, Vec<Value>)> =
                        Vec::new();

                    if let Some(fields) = change.after.get("fields").and_then(Value::as_array) {
                        for entry in fields {
                            let Some(obj) = entry.as_object() else {
                                continue;
                            };
                            let ft = obj
                                .get("type")
                                .and_then(Value::as_str)
                                .map(normalize_vault_field_type)
                                .unwrap_or_default();
                            let lbl = obj
                                .get("label")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .trim();
                            let vals = extract_field_value_vec(obj.get("value"));
                            let is_blank = vals.is_empty()
                                || vals
                                    .iter()
                                    .all(|v| v.is_null() || v.as_str() == Some(""));
                            // Never overwrite existing write-only secrets with blank values
                            if matches!(ft.as_str(), "password" | "secret" | "pinCode") && is_blank
                            {
                                continue;
                            }
                            builder = if lbl.is_empty() {
                                if vals.len() == 1 {
                                    builder.set_field(&ft, vals[0].clone())
                                } else {
                                    builder.set_field_values(&ft, Value::Array(vals))
                                }
                            } else if let Some(first) = vals.first() {
                                let b = builder.set_field_labeled(&ft, lbl, first.clone());
                                if vals.len() > 1 {
                                    multivalue_labeled_fields.push((
                                        ft.clone(),
                                        lbl.to_string(),
                                        vals,
                                    ));
                                }
                                b
                            } else {
                                multivalue_labeled_fields.push((
                                    ft.clone(),
                                    lbl.to_string(),
                                    vals,
                                ));
                                builder
                            };
                        }
                    }

                    let uid_ref_str = change.uid_ref.as_deref().unwrap_or(&change.title);
                    let mut marker = existing_marker.unwrap_or_else(|| {
                        encode_marker(
                            uid_ref_str,
                            &plan.manifest_name,
                            &change.resource_type,
                            None,
                        )
                    });
                    marker.insert(
                        "manifest".to_string(),
                        Value::String(plan.manifest_name.clone()),
                    );
                    marker.insert(
                        "resource_type".to_string(),
                        Value::String(change.resource_type.clone()),
                    );
                    marker.insert("last_applied_at".to_string(), Value::String(utc_timestamp()));

                    let mut preserved_multivalue_markers: Vec<(String, String, Vec<Value>)> =
                        Vec::new();
                    if let Some(customs) = change.after.get("custom").and_then(Value::as_array) {
                        let user_customs = validate_and_collect_user_custom_entries(customs)?;
                        let preserved_markers = collect_preserved_secondary_markers(&existing_rec);
                        builder = builder.clear_custom_fields();
                        for (m_ft, m_lbl, m_vals) in preserved_markers {
                            let seed_val = m_vals
                                .first()
                                .cloned()
                                .unwrap_or_else(|| Value::String(String::new()));
                            builder = builder.set_custom_field_value(&m_ft, &m_lbl, seed_val);
                            if m_vals.len() != 1 {
                                preserved_multivalue_markers.push((m_ft, m_lbl, m_vals));
                            }
                        }
                        for (c_ft, c_lbl, c_vals) in user_customs {
                            let seed_val = c_vals
                                .first()
                                .cloned()
                                .unwrap_or_else(|| Value::String(String::new()));
                            builder = builder.set_custom_field_value(&c_ft, &c_lbl, seed_val);
                            if c_vals.len() != 1 {
                                multivalue_custom_fields.push((c_ft, c_lbl, c_vals));
                            }
                        }
                    }

                    builder = builder.set_custom_field_value(
                        "text",
                        MARKER_FIELD_LABEL,
                        Value::String(serialize_marker(&marker)),
                    );

                    let upd_ev = crate::write_gate::ProviderWriteEvidence::from_sdk_record(
                        &write_scope,
                        &existing_rec,
                        &change.resource_type,
                    );
                    let upd_intent = serde_json::json!({
                        "title": change.title,
                        "resource_type": change.resource_type,
                        "moved_record": moved_record,
                    });
                    crate::write_gate::execute_record_update(
                        &write_scope,
                        &upd_ev,
                        &keeper_uid,
                        Some(crate::write_gate::sdk_rev_to_i64(existing_rec.revision)),
                        &upd_intent,
                        || async { builder.save().await.map_err(sdk_to_km_error) },
                    )
                    .await?;
                    if !multivalue_labeled_fields.is_empty()
                        || !multivalue_custom_fields.is_empty()
                        || !preserved_multivalue_markers.is_empty()
                    {
                        patch_multivalue_v3_record(
                            &self.keeper,
                            &keeper_uid,
                            &multivalue_labeled_fields,
                            &multivalue_custom_fields,
                            &preserved_multivalue_markers,
                        )
                        .await?;
                    }
                    if let Some(uref) = change.uid_ref.as_deref() {
                        record_kuid_by_ref.insert(uref.to_string(), keeper_uid.clone());
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(uref);
                        }
                    }

                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(false));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid,
                        action: "update".to_string(),
                        details,
                    });
                }
                ChangeKind::Delete => {
                    if !dry_run && !plan.allow_delete {
                        return Err(KmError::Ownership {
                            reason: format!(
                                "refusing vault delete on '{}' because plan.allow_delete is false",
                                change.title
                            ),
                            uid_ref: change.uid_ref.clone(),
                            next_action: Some("re-run with --allow-delete to authorize deletions".to_string()),
                        });
                    }
                    let keeper_uid = change.keeper_uid.clone().ok_or_else(|| {
                        KmError::capability("vault delete row missing keeper_uid", None)
                    })?;
                    if !dry_run {
                        let existing = self
                            .keeper
                            .vault()
                            .records()
                            .get(&keeper_uid)
                            .await
                            .map_err(sdk_to_km_error)?;
                        if !existing.owner {
                            return Err(KmError::Ownership {
                                reason: format!(
                                    "refusing vault delete on '{keeper_uid}': current session is not the native record owner"
                                ),
                                uid_ref: change.uid_ref.clone(),
                                next_action: None,
                            });
                        }
                        let del_ev = crate::write_gate::ProviderWriteEvidence::from_sdk_record(
                            &write_scope,
                            &existing,
                            &change.resource_type,
                        );
                        let del_intent = serde_json::json!({
                            "resource_type": change.resource_type,
                            "title": change.title,
                        });
                        crate::write_gate::execute_record_delete(
                            &write_scope,
                            &del_ev,
                            &keeper_uid,
                            Some(crate::write_gate::sdk_rev_to_i64(existing.revision)),
                            &del_intent,
                            || async {
                                self.keeper
                                    .vault()
                                    .records()
                                    .delete(&keeper_uid)
                                    .await
                                    .map_err(sdk_to_km_error)
                            },
                        )
                        .await?;
                        if let (Some(cp), Some(uref)) =
                            (checkpoint.as_deref_mut(), change.uid_ref.as_deref())
                        {
                            cp.record_applied(uref);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid,
                        action: "delete".to_string(),
                        details,
                    });
                }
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
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                        action: "conflict".to_string(),
                        details,
                    });
                }
                ChangeKind::Noop | ChangeKind::Skip => {
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                        action: "noop".to_string(),
                        details: Map::new(),
                    });
                }
            }
        }

        // 2. Reconcile manifest-level and record-level file attachments.
        let att_outcomes = reconcile_vault_attachments(
            &self.keeper,
            manifest,
            &record_kuid_by_ref,
            &deleted_attachment_uids,
            workdir,
            plan.allow_delete,
            dry_run,
            checkpoint.as_deref_mut(),
        )
        .await?;
        outcomes.extend(att_outcomes);

        if !dry_run {
            if let Some(cp) = checkpoint {
                cp.clear();
            }
        }
        Ok(outcomes)
    }

    // ========================================================================
    // `keeper-ksm.v1` Live Discovery & Apply
    // ========================================================================

    pub async fn discover_ksm_state(
        &self,
        desired: &KsmManifestV1,
        manifest_name: &str,
    ) -> Result<BTreeMap<String, Vec<Map<String, Value>>>, KmError> {
        let (vault_records, _, _) = self
            .keeper
            .vault()
            .sync()
            .await
            .map_err(sdk_to_km_error)?;

        let mut record_marker_by_uid: HashMap<String, Map<String, Value>> = HashMap::new();
        for rec in &vault_records {
            if let Some(m) = extract_marker_from_sdk_record(rec) {
                record_marker_by_uid.insert(rec.uid.clone(), m);
            }
        }

        let desired_apps_by_name = index_desired_ksm_apps(&desired.apps)?;
        let desired_clients_by_key = index_desired_ksm_clients(&desired.clients)?;

        // Index desired share refs so if operator wrote a raw Keeper UID (`keeper-vault:records:<UID>`),
        // readback preserves that exact reference shape alongside marker-based `uid_ref` resolution.
        let mut desired_share_refs_for_app: HashMap<String, HashSet<String>> = HashMap::new();
        for s in &desired.record_shares {
            desired_share_refs_for_app
                .entry(s.app_uid_ref.clone())
                .or_default()
                .insert(s.share_secret_ref().to_string());
        }

        let apps = self
            .keeper
            .vault()
            .applications()
            .list()
            .await
            .map_err(sdk_to_km_error)?;
        let app_uids: Vec<String> = apps.iter().map(|a| a.uid.clone()).collect();
        let details = self
            .keeper
            .vault()
            .applications()
            .get_all(&app_uids)
            .await
            .map_err(sdk_to_km_error)?;
        let mut detail_by_uid: HashMap<String, _> = details
            .into_iter()
            .map(|d| (d.uid.clone(), d))
            .collect();

        let mut app_rows = Vec::new();
        let mut client_rows = Vec::new();
        let mut share_rows = Vec::new();

        for app_info in apps {
            let app_uid = app_info.uid;
            let detail_opt = detail_by_uid.remove(&app_uid);
            let app_name = detail_opt
                .as_ref()
                .map(|d| d.title.trim())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| app_info.title.trim())
                .to_string();

            let marker = record_marker_by_uid.get(&app_uid);
            let parent_owned_marker =
                marker.filter(|m| km_core::marker_owned_by_manifest(m, manifest_name));
            let uid_ref = resolve_live_ksm_app_uid_ref(
                &app_uid,
                &app_name,
                marker,
                manifest_name,
                &desired_apps_by_name,
            );
            let app_uid_ref = format!("keeper-ksm:apps:{uid_ref}");

            let mut app_row = Map::new();
            app_row.insert("uid_ref".to_string(), Value::String(uid_ref.clone()));
            app_row.insert(
                "name".to_string(),
                Value::String(if app_name.is_empty() {
                    uid_ref.clone()
                } else {
                    app_name.clone()
                }),
            );
            app_row.insert("keeper_uid".to_string(), Value::String(app_uid.clone()));
            app_row.insert("scopes".to_string(), Value::Array(vec![]));
            app_row.insert("allowed_ips".to_string(), Value::Array(vec![]));
            if let Some(m) = marker {
                app_row.insert("marker".to_string(), Value::Object(m.clone()));
            }
            app_rows.push(app_row);

            if let Some(detail) = detail_opt {
                let desired_refs = desired_share_refs_for_app.get(&app_uid_ref);
                for share in detail.shares {
                    let sec_uid = share.secret_uid.trim().to_string();
                    if sec_uid.is_empty() {
                        continue;
                    }
                    let mut s_row = Map::new();
                    s_row.insert("app_uid_ref".to_string(), Value::String(app_uid_ref.clone()));
                    s_row.insert("editable".to_string(), Value::Bool(share.editable));
                    s_row.insert(
                        "keeper_uid".to_string(),
                        Value::String(format!("{app_uid}|{sec_uid}")),
                    );

                    if share.share_type.to_ascii_uppercase().contains("FOLDER") {
                        let candidate_sf = format!("keeper-vault:shared_folders:{sec_uid}");
                        let candidate_vs = format!("keeper-vault-sharing:shared_folders:{sec_uid}");
                        let chosen = if desired_refs
                            .is_some_and(|set| set.contains(&candidate_vs))
                        {
                            candidate_vs
                        } else {
                            candidate_sf
                        };
                        s_row.insert("shared_folder_uid_ref".to_string(), Value::String(chosen));
                        s_row.insert("record_uid_ref".to_string(), s_row["shared_folder_uid_ref"].clone());
                    } else {
                        let raw_ref = format!("keeper-vault:records:{sec_uid}");
                        let marker_ref = record_marker_by_uid
                            .get(&sec_uid)
                            .and_then(|m| m.get("uid_ref"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(|u| format!("keeper-vault:records:{u}"));
                        let chosen = if desired_refs.is_some_and(|set| set.contains(&raw_ref)) {
                            raw_ref
                        } else {
                            marker_ref.unwrap_or(raw_ref)
                        };
                        s_row.insert("record_uid_ref".to_string(), Value::String(chosen));
                    }
                    if let Some(pm) = parent_owned_marker {
                        s_row.insert("marker".to_string(), Value::Object(pm.clone()));
                    }
                    share_rows.push(s_row);
                }

                for cli in detail.clients {
                    let name = cli.id.trim().to_string();
                    let short_id = cli.client_id_short.trim().to_string();
                    if name.is_empty() && short_id.is_empty() {
                        continue;
                    }
                    let matched_desired =
                        desired_clients_by_key.get(&(app_uid_ref.clone(), name.to_lowercase())).copied();
                    let cli_uid_ref = matched_desired
                        .map(|d| d.uid_ref.clone())
                        .unwrap_or_else(|| {
                            if !name.is_empty() {
                                name.clone()
                            } else {
                                short_id.clone()
                            }
                        });
                    let id_part = if !short_id.is_empty() {
                        &short_id
                    } else {
                        &name
                    };

                    let mut c_row = Map::new();
                    c_row.insert("uid_ref".to_string(), Value::String(cli_uid_ref));
                    c_row.insert("app_uid_ref".to_string(), Value::String(app_uid_ref.clone()));
                    c_row.insert(
                        "keeper_uid".to_string(),
                        Value::String(format!("{app_uid}|{id_part}")),
                    );
                    if !name.is_empty() {
                        c_row.insert("name".to_string(), Value::String(name));
                    }
                    if !short_id.is_empty() {
                        c_row.insert("short_id".to_string(), Value::String(short_id));
                    }
                    let unlock_ip = !cli.lock_ip;
                    c_row.insert("unlock_ip".to_string(), Value::Bool(unlock_ip));
                    let allowed_ips = if unlock_ip || cli.ip_address.trim().is_empty() {
                        vec![]
                    } else {
                        vec![Value::String(cli.ip_address.trim().to_string())]
                    };
                    c_row.insert("allowed_ips".to_string(), Value::Array(allowed_ips));

                    if let Some(d_cli) = matched_desired {
                        c_row.insert("count".to_string(), json!(d_cli.count));
                        c_row.insert(
                            "first_access_expires_in_min".to_string(),
                            json!(d_cli.first_access_expires_in_min),
                        );
                        if let Some(aexp) = d_cli.access_expires_in_min {
                            c_row.insert("access_expires_in_min".to_string(), json!(aexp));
                        }
                        if let Some(ref ci) = d_cli.config_init {
                            c_row.insert("config_init".to_string(), json!(ci));
                        }
                        c_row.insert("client_type".to_string(), json!(d_cli.client_type));
                    } else {
                        c_row.insert("count".to_string(), json!(1));
                        c_row.insert("first_access_expires_in_min".to_string(), json!(60));
                        c_row.insert("client_type".to_string(), json!(1));
                    }
                    if let Some(pm) = parent_owned_marker {
                        c_row.insert("marker".to_string(), Value::Object(pm.clone()));
                    }
                    client_rows.push(c_row);
                }
            }
        }

        let mut state = BTreeMap::new();
        state.insert("apps".to_string(), app_rows);
        state.insert("tokens".to_string(), Vec::new());
        state.insert("clients".to_string(), client_rows);
        state.insert("record_shares".to_string(), share_rows);
        state.insert("config_outputs".to_string(), Vec::new());
        Ok(state)
    }

    /// Unified 58-family live state discovery across all supported Keeper Manifest domains,
    /// including automatic MSP Managed Company context switching via `target_mc`.
    pub async fn discover_any_family(
        &self,
        family: &str,
        doc: &Value,
        manifest_name: &str,
        workdir: &Path,
    ) -> Result<Value, KmError> {
        km_schema::check_live_family_supported(family)?;

        if family == km_core::domains_enterprise_msp::APPLY_ENVELOPE_FAMILY {
            let ordered = km_core::domains_enterprise_msp::ordered_envelope_contexts(doc)?;
            let base_stem = if manifest_name.trim().is_empty() {
                "apply-envelope"
            } else {
                manifest_name.trim()
            };
            let mut out = Map::new();
            let mut pending_mc_names: HashSet<String> = HashSet::new();
            for ctx_val in &ordered {
                let ctx_name = ctx_val
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("vault");
                let sub_doc = ctx_val.get("manifest").unwrap_or(&Value::Null);
                let sub_family = km_schema::validate_manifest_document(sub_doc)?;
                let sub_stem = format!("{base_stem}-{ctx_name}");

                if sub_family == km_core::domains_enterprise_msp::MSP_ENVIRONMENT_FAMILY {
                    if let Some(mcs) = sub_doc.get("managed_companies").and_then(Value::as_array) {
                        for mc in mcs {
                            if let Some(n) = mc.get("name").and_then(Value::as_str) {
                                let trimmed = n.trim();
                                if !trimmed.is_empty() {
                                    pending_mc_names.insert(trimmed.to_ascii_lowercase());
                                }
                            }
                        }
                    }
                }

                let mut ctx_provider = self.clone();
                if let Some(fuid) = ctx_val
                    .get("folder_uid")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    ctx_provider = ctx_provider.with_folder_uid(Some(fuid.to_string()));
                }

                let target_mc_val = sub_doc
                    .get("target_mc")
                    .filter(|v| !v.is_null())
                    .or_else(|| ctx_val.get("target_mc").filter(|v| !v.is_null()));
                let is_pending_mc = target_mc_val
                    .and_then(Value::as_str)
                    .map(|s| pending_mc_names.contains(&s.trim().to_ascii_lowercase()))
                    .unwrap_or(false);

                if let Some(outer_mc) = ctx_val.get("target_mc").filter(|v| !v.is_null()) {
                    if sub_doc.get("target_mc").is_none_or(Value::is_null) {
                        match ctx_provider.with_target_mc(outer_mc).await {
                            Ok(switched) => ctx_provider = switched,
                            Err(e) if is_pending_mc && e.to_string().contains("not found in MSP tenant") => {
                                out.insert(ctx_name.to_string(), Value::Object(Map::new()));
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }

                let sub_live = match ctx_provider
                    .discover_single_family_inner(
                        &sub_family,
                        sub_doc,
                        &sub_stem,
                        workdir,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) if is_pending_mc && e.to_string().contains("not found in MSP tenant") => {
                        Value::Object(Map::new())
                    }
                    Err(e) => return Err(e),
                };
                out.insert(ctx_name.to_string(), sub_live);
            }
            return Ok(Value::Object(out));
        }

        self.discover_single_family_inner(family, doc, manifest_name, workdir)
            .await
    }

    async fn discover_single_family_inner(
        &self,
        family: &str,
        doc: &Value,
        manifest_name: &str,
        workdir: &Path,
    ) -> Result<Value, KmError> {
        km_schema::check_live_family_supported(family)?;

        let switched = if let Some(tc) = doc.get("target_mc").filter(|v| !v.is_null()) {
            Some(self.with_target_mc(tc).await?)
        } else {
            None
        };
        let eff = switched.as_ref().unwrap_or(self);

        if family == km_schema::VAULT_FAMILY {
            let recs = eff.discover_vault_records().await?;
            return serde_json::to_value(recs)
                .map_err(|e| KmError::manifest(format!("failed serializing vault records: {e}")));
        }
        if family == km_schema::KSM_FAMILY {
            let km = KsmManifestV1::from_document(doc)?;
            let map = eff.discover_ksm_state(&km, manifest_name).await?;
            return serde_json::to_value(map)
                .map_err(|e| KmError::manifest(format!("failed serializing KSM state: {e}")));
        }

        // Align discovery's `manifest_name` with the canonical `plan.manifest_name` produced by
        // `compute_any_family_plan` (e.g. `doc["name"]` for families whose marker tracks `name:`
        // rather than the YAML file stem).
        let resolved_manifest_name = km_core::compute_any_family_plan(
            family,
            doc,
            &Value::Null,
            manifest_name,
            false,
            false,
        )
        .ok()
        .map(|p| p.manifest_name)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            doc.get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(manifest_name)
                .to_string()
        });
        let manifest_name = resolved_manifest_name.as_str();

        if let Some(v) = crate::kpr_vault_sharing_drive::discover_slice1_live(
            &eff.keeper,
            eff.folder_uid.as_deref(),
            family,
            doc,
            manifest_name,
        )
        .await?
        {
            return Ok(v);
        }
        if let Some(v) = crate::kpr_enterprise_msp::discover_slice2_live(
            &eff.keeper,
            eff.folder_uid.as_deref(),
            family,
            doc,
            manifest_name,
        )
        .await?
        {
            return Ok(v);
        }
        if let Some(v) = crate::kpr_pam_workflow::discover_slice3_live(
            &eff.keeper,
            eff.folder_uid.as_deref(),
            family,
            doc,
            manifest_name,
        )
        .await?
        {
            return Ok(v);
        }
        if let Some(v) = crate::kpr_proto_workflows::discover_slice4_live_with_tree_key(
            Some(&eff.keeper),
            eff.mc_tree_key_bytes(),
            eff.folder_uid.as_deref(),
            family,
            doc,
            manifest_name,
            workdir,
        )
        .await?
        {
            return Ok(v);
        }

        Err(KmError::capability(
            format!("live discovery is not implemented for family '{family}'"),
            Some("use `--provider mock` for offline schema/plan simulation".to_string()),
        ))
    }

    /// Unified 58-family live plan execution across all supported Keeper Manifest domains,
    /// including automatic MSP Managed Company context switching via `target_mc` and checkpoints.
    pub async fn apply_any_family(
        &self,
        family: &str,
        doc: &Value,
        plan: &Plan,
        dry_run: bool,
        workdir: &Path,
        checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        let unrestricted = crate::write_gate::derive_provider_scope(
            &self.keeper,
            self.folder_uid.as_deref(),
            self.mc_tree_key_bytes(),
            false,
        );
        self.apply_any_family_scoped(family, doc, plan, dry_run, workdir, checkpoint, &unrestricted)
            .await
    }

    /// Unified live plan execution enforcing an immutable [`crate::write_gate::StartupWriteScope`]
    /// before any folder override, `target_mc` context switch, or mutation dispatch.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_any_family_scoped(
        &self,
        family: &str,
        doc: &Value,
        plan: &Plan,
        dry_run: bool,
        workdir: &Path,
        mut checkpoint: Option<&mut ApplyCheckpoint>,
        scope: &crate::write_gate::StartupWriteScope,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        let (active_tenant, active_mc) = self.active_scope_identity();
        crate::write_gate::validate_apply_scope_before_mutation(
            scope,
            doc.get("folder_uid").and_then(Value::as_str),
            doc.get("target_mc"),
            &active_tenant,
            &active_mc,
        )?;
        km_schema::check_live_family_supported(family)?;

        if family == km_core::domains_enterprise_msp::APPLY_ENVELOPE_FAMILY {
            // Check raw envelope contexts BEFORE schema parsing so cross-folder/cross-MC expansion
            // always fails closed with an Ownership error prior to any dispatch.
            if let Some(raw_contexts) = doc.get("contexts").and_then(Value::as_array) {
                for ctx_val in raw_contexts {
                    let sub_doc = ctx_val.get("manifest").unwrap_or(&Value::Null);
                    crate::write_gate::validate_apply_scope_before_mutation(
                        scope,
                        ctx_val.get("folder_uid").and_then(Value::as_str),
                        ctx_val.get("target_mc"),
                        &active_tenant,
                        &active_mc,
                    )?;
                    crate::write_gate::validate_apply_scope_before_mutation(
                        scope,
                        sub_doc.get("folder_uid").and_then(Value::as_str),
                        sub_doc.get("target_mc"),
                        &active_tenant,
                        &active_mc,
                    )?;
                }
            }
            let ordered = km_core::domains_enterprise_msp::ordered_envelope_contexts(doc)?;
            // Pre-validate every envelope context against startup scope before any mutation or switch.
            for ctx_val in &ordered {
                let sub_doc = ctx_val.get("manifest").unwrap_or(&Value::Null);
                crate::write_gate::validate_apply_scope_before_mutation(
                    scope,
                    ctx_val.get("folder_uid").and_then(Value::as_str),
                    ctx_val.get("target_mc"),
                    &active_tenant,
                    &active_mc,
                )?;
                crate::write_gate::validate_apply_scope_before_mutation(
                    scope,
                    sub_doc.get("folder_uid").and_then(Value::as_str),
                    sub_doc.get("target_mc"),
                    &active_tenant,
                    &active_mc,
                )?;
            }
            let is_msp_change = |c: &Change| {
                matches!(
                    c.resource_type.as_str(),
                    "managed_company" | "msp_target_admin_bootstrap"
                )
            };
            let mut all_outcomes = Vec::new();
            let mut applied_prior_live_context = false;
            for ctx_val in &ordered {
                let ctx_name = ctx_val
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("vault");
                let sub_doc = ctx_val.get("manifest").unwrap_or(&Value::Null);
                let sub_family = km_schema::validate_manifest_document(sub_doc)?;
                let has_depends_on = ctx_val
                    .get("depends_on")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let sub_changes: Vec<Change> = plan
                    .changes
                    .iter()
                    .filter(|c| match c.context.as_deref() {
                        Some(tagged) => tagged == ctx_name,
                        None => {
                            if ctx_name == "msp" {
                                is_msp_change(c)
                            } else {
                                !is_msp_change(c)
                            }
                        }
                    })
                    .cloned()
                    .collect();
                let sub_name = sub_changes
                    .iter()
                    .find_map(|c| c.manifest_name.clone())
                    .or_else(|| {
                        sub_doc
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| format!("{}-{ctx_name}", plan.manifest_name));

                let mut ctx_provider = self.clone();
                if let Some(fuid) = ctx_val
                    .get("folder_uid")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    ctx_provider = ctx_provider.with_folder_uid(Some(fuid.to_string()));
                }
                if let Some(outer_mc) = ctx_val.get("target_mc").filter(|v| !v.is_null()) {
                    if sub_doc.get("target_mc").is_none_or(Value::is_null) {
                        ctx_provider = ctx_provider.with_target_mc(outer_mc).await?;
                    }
                }

                // RS-07: Re-discover and re-plan downstream envelope contexts right before
                // applying them so changes committed by `depends_on` predecessors are visible.
                let sub_plan = if !dry_run && (has_depends_on || applied_prior_live_context) {
                    let fresh_live = ctx_provider
                        .discover_any_family(&sub_family, sub_doc, &sub_name, workdir)
                        .await?;
                    let mut replanned = km_core::compute_any_family_plan(
                        &sub_family,
                        sub_doc,
                        &fresh_live,
                        &sub_name,
                        plan.allow_delete,
                        true,
                    )?;
                    replanned.allow_delete = plan.allow_delete;
                    replanned
                } else {
                    if sub_changes.is_empty() {
                        continue;
                    }
                    let sub_uids: HashSet<&str> = sub_changes
                        .iter()
                        .filter_map(|c| c.uid_ref.as_deref())
                        .collect();
                    let sub_order: Vec<String> = plan
                        .order
                        .iter()
                        .filter(|u| sub_uids.contains(u.as_str()))
                        .cloned()
                        .collect();
                    let mut p = Plan::new(sub_name.clone(), sub_changes, sub_order);
                    p.allow_delete = plan.allow_delete;
                    p
                };

                if sub_plan.changes.is_empty() {
                    continue;
                }

                let mut sub_outs = ctx_provider
                    .apply_single_family(
                        &sub_family,
                        sub_doc,
                        &sub_plan,
                        dry_run,
                        workdir,
                        checkpoint.as_deref_mut(),
                        false,
                        scope,
                    )
                    .await?;
                if !dry_run
                    && sub_outs
                        .iter()
                        .any(|o| matches!(o.action.as_str(), "create" | "update" | "delete"))
                {
                    applied_prior_live_context = true;
                }
                for o in &mut sub_outs {
                    o.details
                        .entry("context".to_string())
                        .or_insert_with(|| Value::String(ctx_name.to_string()));
                }
                all_outcomes.extend(sub_outs);
            }
            if !dry_run {
                if let Some(cp) = checkpoint {
                    cp.clear();
                }
            }
            return Ok(all_outcomes);
        }

        self.apply_single_family(family, doc, plan, dry_run, workdir, checkpoint, true, scope)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_single_family(
        &self,
        family: &str,
        doc: &Value,
        plan: &Plan,
        dry_run: bool,
        workdir: &Path,
        mut checkpoint: Option<&mut ApplyCheckpoint>,
        clear_checkpoint_on_done: bool,
        scope: &crate::write_gate::StartupWriteScope,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        let (active_tenant, active_mc) = self.active_scope_identity();
        crate::write_gate::validate_apply_scope_before_mutation(
            scope,
            doc.get("folder_uid").and_then(Value::as_str),
            doc.get("target_mc"),
            &active_tenant,
            &active_mc,
        )?;
        km_schema::check_live_family_supported(family)?;

        let switched = if let Some(tc) = doc.get("target_mc").filter(|v| !v.is_null()) {
            Some(self.with_target_mc(tc).await?)
        } else {
            None
        };
        let eff = switched.as_ref().unwrap_or(self);

        if family == km_schema::VAULT_FAMILY {
            let vm = VaultManifestV1::from_document(doc)?;
            let res = eff
                .apply_vault_plan_with_workdir(
                    &vm,
                    plan,
                    dry_run,
                    Some(workdir),
                    checkpoint.as_deref_mut(),
                )
                .await?;
            if clear_checkpoint_on_done && !dry_run {
                if let Some(cp) = checkpoint {
                    cp.clear();
                }
            }
            return Ok(res);
        }
        if family == km_schema::KSM_FAMILY {
            let res = eff
                .apply_ksm_plan_with_doc(plan, Some(doc), dry_run, checkpoint.as_deref_mut())
                .await?;
            if clear_checkpoint_on_done && !dry_run {
                if let Some(cp) = checkpoint {
                    cp.clear();
                }
            }
            return Ok(res);
        }

        // Filter out changes already recorded in checkpoint when resuming non-Vault/KSM slices.
        let mut resumed_outcomes = Vec::new();
        let filtered_plan = if !dry_run {
            if let Some(cp) = checkpoint.as_deref() {
                let mut rem_changes = Vec::with_capacity(plan.changes.len());
                for ch in &plan.changes {
                    let ck_key = ch
                        .uid_ref
                        .clone()
                        .unwrap_or_else(|| format!("{}:{}", ch.resource_type, ch.title));
                    if matches!(
                        ch.kind,
                        ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete
                    ) && cp.is_applied(&ck_key)
                    {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(false));
                        details.insert(
                            "skipped".to_string(),
                            Value::String("checkpoint_resumed".to_string()),
                        );
                        resumed_outcomes.push(ApplyOutcome {
                            uid_ref: ch.uid_ref.clone().unwrap_or_default(),
                            keeper_uid: ch.keeper_uid.clone().unwrap_or_default(),
                            action: "noop".to_string(),
                            details,
                        });
                    } else {
                        rem_changes.push(ch.clone());
                    }
                }
                let mut fp = Plan::new(plan.manifest_name.clone(), rem_changes, plan.order.clone());
                fp.allow_delete = plan.allow_delete;
                fp
            } else {
                plan.clone()
            }
        } else {
            plan.clone()
        };

        let slice_outs = if let Some(v) = crate::kpr_vault_sharing_drive::apply_slice1_live(
            &eff.keeper,
            eff.folder_uid.as_deref(),
            family,
            doc,
            &filtered_plan,
            dry_run,
            Some(workdir),
        )
        .await?
        {
            v
        } else if let Some(v) = crate::kpr_enterprise_msp::apply_slice2_live(
            &eff.keeper,
            eff.folder_uid.as_deref(),
            family,
            doc,
            &filtered_plan,
            dry_run,
        )
        .await?
        {
            v
        } else if let Some(v) = crate::kpr_pam_workflow::apply_slice3_live(
            &eff.keeper,
            eff.folder_uid.as_deref(),
            eff.ksm_config_path.as_deref(),
            family,
            doc,
            &filtered_plan,
            dry_run,
        )
        .await?
        {
            v
        } else if let Some(v) = crate::kpr_proto_workflows::apply_slice4_live_with_tree_key(
            Some(&eff.keeper),
            eff.mc_tree_key_bytes(),
            eff.folder_uid.as_deref(),
            family,
            doc,
            &filtered_plan,
            dry_run,
            workdir,
        )
        .await?
        {
            v
        } else {
            return Err(KmError::capability(
                format!("live apply is not implemented for family '{family}'"),
                Some("use `--provider mock` for offline schema/plan simulation".to_string()),
            ));
        };

        if !dry_run {
            if let Some(cp) = checkpoint {
                for o in &slice_outs {
                    if matches!(o.action.as_str(), "create" | "update" | "delete")
                        && !o.uid_ref.is_empty()
                    {
                        cp.record_applied(&o.uid_ref);
                    }
                }
                if clear_checkpoint_on_done {
                    cp.clear();
                }
            }
        }

        resumed_outcomes.extend(slice_outs);
        Ok(resumed_outcomes)
    }

    pub async fn apply_ksm_plan(
        &self,
        plan: &Plan,
        dry_run: bool,
        checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        self.apply_ksm_plan_with_doc(plan, None, dry_run, checkpoint)
            .await
    }

    async fn apply_ksm_plan_with_doc(
        &self,
        plan: &Plan,
        doc: Option<&Value>,
        dry_run: bool,
        mut checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        let mut outcomes = Vec::new();
        let doc_apps_by_ref = index_ksm_doc_apps(doc);

        // Map `uid_ref` leaf -> live `app_uid` (seeded from NOOP/UPDATE rows + newly created apps)
        let mut app_uid_by_ref: HashMap<String, String> = HashMap::new();
        for ch in &plan.changes {
            if ch.resource_type == "ksm_app" {
                if let (Some(uref), Some(kuid)) = (ch.uid_ref.as_deref(), ch.keeper_uid.as_deref())
                {
                    if !kuid.is_empty() {
                        let leaf = strip_prefix_ref(uref, "keeper-ksm:apps:");
                        app_uid_by_ref.insert(leaf.to_string(), kuid.to_string());
                    }
                }
            }
        }

        // Map vault record `uid_ref` -> `keeper_uid` in case `record_shares` references a marker `uid_ref`
        let mut vault_uid_by_ref: HashMap<String, String> = HashMap::new();
        if !dry_run {
            if let Ok((records, _, _)) = self.keeper.vault().sync().await {
                for r in &records {
                    if let Some(m) = extract_marker_from_sdk_record(r) {
                        if let Some(u) = m.get("uid_ref").and_then(Value::as_str) {
                            vault_uid_by_ref.insert(u.to_string(), r.uid.clone());
                        }
                    }
                }
            }
        }

        for change in all_ksm_changes_ordered(plan) {
            let ck_key = change
                .uid_ref
                .clone()
                .unwrap_or_else(|| format!("{}:{}", change.resource_type, change.title));

            if !dry_run {
                if let Some(cp) = checkpoint.as_deref() {
                    if matches!(
                        change.kind,
                        ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete
                    ) && cp.is_applied(&ck_key)
                    {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(false));
                        details.insert(
                            "skipped".to_string(),
                            Value::String("checkpoint_resumed".to_string()),
                        );
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                            action: "noop".to_string(),
                            details,
                        });
                        continue;
                    }
                }
            }

            if change.kind == ChangeKind::Conflict {
                let mut details = Map::new();
                details.insert(
                    "reason".to_string(),
                    Value::String(change.reason.clone().unwrap_or_default()),
                );
                outcomes.push(ApplyOutcome {
                    uid_ref: change.uid_ref.clone().unwrap_or_default(),
                    keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                    action: "conflict".to_string(),
                    details,
                });
                continue;
            }

            match (change.kind, change.resource_type.as_str()) {
                (ChangeKind::Create, "ksm_app") => {
                    let app_title = change
                        .after
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or(&change.title)
                        .trim();
                    if dry_run {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(true));
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid: String::new(),
                            action: "create".to_string(),
                            details,
                        });
                        continue;
                    }
                    let created = self
                        .keeper
                        .vault()
                        .applications()
                        .create(app_title)
                        .await
                        .map_err(sdk_to_km_error)?;
                    if let Some(uref) = change.uid_ref.as_deref() {
                        let leaf = strip_prefix_ref(uref, "keeper-ksm:apps:");
                        app_uid_by_ref.insert(leaf.to_string(), created.uid.clone());
                        reconcile_ksm_app_admins(
                            &self.keeper,
                            &created.uid,
                            &change.after,
                            &Map::new(),
                            doc_apps_by_ref.get(leaf),
                            plan.allow_delete,
                        )
                        .await?;
                    } else {
                        reconcile_ksm_app_admins(
                            &self.keeper,
                            &created.uid,
                            &change.after,
                            &Map::new(),
                            None,
                            plan.allow_delete,
                        )
                        .await?;
                    }
                    if let Some(cp) = checkpoint.as_deref_mut() {
                        cp.record_applied(&ck_key);
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(false));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: created.uid,
                        action: "create".to_string(),
                        details,
                    });
                }
                (ChangeKind::Update, "ksm_app") => {
                    let app_uid = change
                        .keeper_uid
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            KmError::capability(
                                format!(
                                    "KSM app update '{}' missing keeper_uid; refusing title-based fallback",
                                    change.title
                                ),
                                None,
                            )
                        })?
                        .to_string();
                    let new_name = change
                        .after
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or(&change.title)
                        .trim()
                        .to_string();
                    if !dry_run {
                        self.keeper
                            .vault()
                            .applications()
                            .update(&app_uid, &new_name)
                            .await
                            .map_err(sdk_to_km_error)?;
                        let doc_app = change
                            .uid_ref
                            .as_deref()
                            .map(|u| strip_prefix_ref(u, "keeper-ksm:apps:"))
                            .and_then(|leaf| doc_apps_by_ref.get(leaf));
                        reconcile_ksm_app_admins(
                            &self.keeper,
                            &app_uid,
                            &change.after,
                            &change.before,
                            doc_app,
                            plan.allow_delete,
                        )
                        .await?;
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(&ck_key);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    details.insert("new_name".to_string(), Value::String(new_name));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: app_uid,
                        action: "update".to_string(),
                        details,
                    });
                }
                (ChangeKind::Delete, "ksm_app") => {
                    if !dry_run && !plan.allow_delete {
                        return Err(KmError::Ownership {
                            reason: format!(
                                "refusing ksm_app delete on '{}' because plan.allow_delete is false",
                                change.title
                            ),
                            uid_ref: change.uid_ref.clone(),
                            next_action: Some("re-run with --allow-delete to authorize deletions".to_string()),
                        });
                    }
                    let app_uid = change
                        .keeper_uid
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            KmError::capability(
                                format!(
                                    "KSM app delete '{}' missing keeper_uid; refusing title-based fallback",
                                    change.title
                                ),
                                None,
                            )
                        })?
                        .to_string();
                    if !dry_run {
                        let ksm_scope = crate::write_gate::derive_provider_scope(
                            &self.keeper,
                            self.folder_uid.as_deref(),
                            self.mc_tree_key_bytes(),
                            false,
                        );
                        let live_apps = self
                            .keeper
                            .vault()
                            .applications()
                            .list()
                            .await
                            .map_err(sdk_to_km_error)?;
                        let exists = live_apps.iter().any(|a| a.uid == app_uid);
                        let app_ev = crate::write_gate::ProviderWriteEvidence::mint(
                            ksm_scope.tenant_id.clone(),
                            ksm_scope.mc_context_id.clone(),
                            "ksm_app",
                            &app_uid,
                            0,
                            exists,
                            crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                        );
                        let app_intent = serde_json::json!({ "title": change.title });
                        crate::write_gate::execute_record_delete(
                            &ksm_scope,
                            &app_ev,
                            &app_uid,
                            Some(0),
                            &app_intent,
                            || async {
                                self.keeper
                                    .vault()
                                    .applications()
                                    .delete(&app_uid)
                                    .await
                                    .map_err(sdk_to_km_error)
                            },
                        )
                        .await?;
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(&ck_key);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    details.insert("removed".to_string(), Value::Bool(!dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: app_uid,
                        action: "delete".to_string(),
                        details,
                    });
                }
                (ChangeKind::Create, "ksm_record_share") => {
                    let (raw_app, raw_sec) = extract_share_refs(&change);
                    let app_uid = app_uid_by_ref
                        .get(&raw_app)
                        .cloned()
                        .unwrap_or(raw_app);
                    let secret_uid = vault_uid_by_ref
                        .get(&raw_sec)
                        .cloned()
                        .unwrap_or(raw_sec);
                    let editable = change
                        .after
                        .get("editable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);

                    if !dry_run {
                        self.keeper
                            .vault()
                            .applications()
                            .shares()
                            .add(AddShareParams {
                                app: app_uid.clone(),
                                secret_uid: secret_uid.clone(),
                                editable,
                            })
                            .await
                            .map_err(sdk_to_km_error)?;
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(&ck_key);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    details.insert("app_uid".to_string(), Value::String(app_uid.clone()));
                    details.insert("secret_uid".to_string(), Value::String(secret_uid.clone()));
                    details.insert("editable".to_string(), Value::Bool(editable));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: format!("{app_uid}|{secret_uid}"),
                        action: "create".to_string(),
                        details,
                    });
                }
                (ChangeKind::Update, "ksm_record_share") => {
                    let (raw_app, raw_sec) = extract_share_refs(&change);
                    let app_uid = app_uid_by_ref.get(&raw_app).cloned().unwrap_or(raw_app);
                    let secret_uid = vault_uid_by_ref.get(&raw_sec).cloned().unwrap_or(raw_sec);
                    let editable = change
                        .after
                        .get("editable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if !dry_run {
                        self.keeper
                            .vault()
                            .applications()
                            .shares()
                            .update_share(&app_uid, &secret_uid, editable)
                            .await
                            .map_err(sdk_to_km_error)?;
                        let detail = self
                            .keeper
                            .vault()
                            .applications()
                            .get(&app_uid)
                            .await
                            .map_err(sdk_to_km_error)?;
                        let verified_share = detail
                            .shares
                            .iter()
                            .find(|s| s.secret_uid.trim() == secret_uid);
                        match verified_share {
                            Some(s) if s.editable == editable => {}
                            Some(s) => {
                                return Err(KmError::capability(
                                    format!(
                                        "KSM share permission verification failed for app '{app_uid}' secret '{secret_uid}': requested editable={editable}, observed editable={}",
                                        s.editable
                                    ),
                                    Some("verify ownership/edit rights on the KSM application and shared secret".to_string()),
                                ));
                            }
                            None => {
                                return Err(KmError::capability(
                                    format!(
                                        "KSM share permission verification failed for app '{app_uid}' secret '{secret_uid}': share missing on readback"
                                    ),
                                    None,
                                ));
                            }
                        }
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(&ck_key);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    details.insert("app_uid".to_string(), Value::String(app_uid.clone()));
                    details.insert("secret_uid".to_string(), Value::String(secret_uid.clone()));
                    details.insert("editable".to_string(), Value::Bool(editable));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: format!("{app_uid}|{secret_uid}"),
                        action: "update".to_string(),
                        details,
                    });
                }
                (ChangeKind::Delete, "ksm_record_share") => {
                    if !dry_run && !plan.allow_delete {
                        return Err(KmError::Ownership {
                            reason: format!(
                                "refusing ksm_record_share delete on '{}' because plan.allow_delete is false",
                                change.title
                            ),
                            uid_ref: change.uid_ref.clone(),
                            next_action: Some("re-run with --allow-delete to authorize deletions".to_string()),
                        });
                    }
                    let (raw_app, raw_sec) = extract_share_refs(&change);
                    let app_uid = app_uid_by_ref.get(&raw_app).cloned().unwrap_or(raw_app);
                    let secret_uid = vault_uid_by_ref.get(&raw_sec).cloned().unwrap_or(raw_sec);
                    if !dry_run {
                        self.keeper
                            .vault()
                            .applications()
                            .shares()
                            .remove(&app_uid, &secret_uid)
                            .await
                            .map_err(sdk_to_km_error)?;
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(&ck_key);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    details.insert("app_uid".to_string(), Value::String(app_uid.clone()));
                    details.insert("secret_uid".to_string(), Value::String(secret_uid.clone()));
                    details.insert("removed".to_string(), Value::Bool(!dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: format!("{app_uid}|{secret_uid}"),
                        action: "delete".to_string(),
                        details,
                    });
                }
                (ChangeKind::Create, "ksm_client") => {
                    let raw_app_ref = change
                        .after
                        .get("app_uid_ref")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let app_leaf = strip_prefix_ref(raw_app_ref, "keeper-ksm:apps:");
                    let app_uid = app_uid_by_ref
                        .get(app_leaf)
                        .cloned()
                        .unwrap_or_else(|| app_leaf.to_string());

                    let count = change
                        .after
                        .get("count")
                        .and_then(Value::as_i64)
                        .unwrap_or(1)
                        .max(1) as usize;
                    let unlock_ip = change
                        .after
                        .get("unlock_ip")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let first_exp = change
                        .after
                        .get("first_access_expires_in_min")
                        .and_then(Value::as_u64)
                        .unwrap_or(60) as u32;
                    let access_exp = change
                        .after
                        .get("access_expires_in_min")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32);
                    let cli_name = change
                        .after
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    let client_type = match change.after.get("client_type").and_then(Value::as_i64)
                    {
                        Some(2) => Some(AppClientType::DiscoveryAndRotation),
                        _ => Some(AppClientType::General),
                    };

                    if !dry_run {
                        for idx in 0..count {
                            let iter_name = match (&cli_name, count) {
                                (Some(n), c) if c > 1 => Some(format!("{n}-{}", idx + 1)),
                                (Some(n), _) => Some(n.clone()),
                                _ => None,
                            };
                            let _res = self
                                .keeper
                                .vault()
                                .applications()
                                .clients()
                                .add(AddClientParams {
                                    app: app_uid.clone(),
                                    name: iter_name,
                                    lock_ip: !unlock_ip,
                                    first_access_expires_in_min: first_exp,
                                    access_expires_in_min: access_exp,
                                    client_type,
                                })
                                .await
                                .map_err(sdk_to_km_error)?;
                            // Never log or persist `_res.token` in plaintext outcomes!
                        }
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(&ck_key);
                        }
                    }

                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    details.insert("app_uid".to_string(), Value::String(app_uid.clone()));
                    details.insert("token_count".to_string(), json!(count));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: app_uid,
                        action: "create".to_string(),
                        details,
                    });
                }
                (ChangeKind::Delete, "ksm_client") => {
                    if !dry_run && !plan.allow_delete {
                        return Err(KmError::Ownership {
                            reason: format!(
                                "refusing ksm_client delete on '{}' because plan.allow_delete is false",
                                change.title
                            ),
                            uid_ref: change.uid_ref.clone(),
                            next_action: Some("re-run with --allow-delete to authorize deletions".to_string()),
                        });
                    }
                    let (app_uid, cli_id) = extract_client_delete_ids(&change, &app_uid_by_ref)?;
                    if !dry_run {
                        self.keeper
                            .vault()
                            .applications()
                            .clients()
                            .remove(&app_uid, &cli_id)
                            .await
                            .map_err(sdk_to_km_error)?;
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(&ck_key);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    details.insert("app_uid".to_string(), Value::String(app_uid.clone()));
                    details.insert("removed".to_string(), Value::Bool(!dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: format!("{app_uid}|{cli_id}"),
                        action: "delete".to_string(),
                        details,
                    });
                }
                (ChangeKind::Create, "ksm_config_output") => {
                    let mut details = Map::new();
                    details.insert(
                        "reason".to_string(),
                        Value::String(
                            "ksm_config_output file materialization requires one-time token exchange; skipped"
                                .to_string(),
                        ),
                    );
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: String::new(),
                        action: "noop".to_string(),
                        details,
                    });
                }
                (ChangeKind::Noop | ChangeKind::Skip, _) => {
                    if !dry_run
                        && change.kind == ChangeKind::Noop
                        && change.resource_type == "ksm_app"
                    {
                        if let Some(app_uid) = change.keeper_uid.as_deref().filter(|s| !s.is_empty())
                        {
                            let doc_app = change
                                .uid_ref
                                .as_deref()
                                .map(|u| strip_prefix_ref(u, "keeper-ksm:apps:"))
                                .and_then(|leaf| doc_apps_by_ref.get(leaf));
                            if doc_app.is_some() {
                                reconcile_ksm_app_admins(
                                    &self.keeper,
                                    app_uid,
                                    &change.after,
                                    &change.before,
                                    doc_app,
                                    plan.allow_delete,
                                )
                                .await?;
                            }
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    if let Some(r) = &change.reason {
                        details.insert("reason".to_string(), Value::String(r.clone()));
                    }
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                        action: "noop".to_string(),
                        details,
                    });
                }
                (kind, rtype) => {
                    return Err(KmError::Capability {
                        reason: format!(
                            "live keeper-ksm.v1 {rtype} {} is not supported",
                            kind.as_str()
                        ),
                        uid_ref: change.uid_ref.clone(),
                        resource_type: Some(rtype.to_string()),
                        next_action: Some(
                            "use ksm_client or mock provider for unsupported KSM operations"
                                .to_string(),
                        ),
                    });
                }
            }
        }

        if !dry_run {
            if let Some(cp) = checkpoint {
                cp.clear();
            }
        }
        Ok(outcomes)
    }

    // ========================================================================
    // Live SDK Telemetry & Provisioning Methods
    // ========================================================================

    /// Summarize BreachWatch status across the Vault and (best-effort) enterprise report.
    /// Never includes plaintext passwords in returned JSON.
    pub async fn breach_watch_summary(&self) -> Result<Value, KmError> {
        if let Err(err) = self.keeper.vault().sync().await {
            // Tolerate sync errors to allow breach watch summary caching to succeed offline.
            eprintln!("warning: failed breach watch sync: {}", redact_str(&err.to_string()));
        }
        let items = match self.keeper.breach_watch().list_status(StatusFilter::All).await {
            Ok(list) => list,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::FeatureNotAvailable
                        | ErrorKind::AccessDenied
                        | ErrorKind::PermissionDenied
                        | ErrorKind::NotEnterprise
                ) =>
            {
                return Ok(json!({
                    "enabled": false,
                    "reason": redact_str(&err.to_string()),
                    "total_scanned": 0,
                    "at_risk_count": 0,
                    "weak_count": 0,
                    "breached_count": 0,
                    "good_count": 0,
                    "resolved_count": 0,
                    "ignored_count": 0,
                    "enterprise_summary": Value::Null,
                    "records": [],
                }));
            }
            Err(err) => {
                let lower = err.to_string().to_ascii_lowercase();
                if lower.contains("breachwatch")
                    || lower.contains("not enabled")
                    || lower.contains("access_denied")
                    || lower.contains("not available")
                {
                    return Ok(json!({
                        "enabled": false,
                        "reason": redact_str(&err.to_string()),
                        "total_scanned": 0,
                        "at_risk_count": 0,
                        "weak_count": 0,
                        "breached_count": 0,
                        "good_count": 0,
                        "resolved_count": 0,
                        "ignored_count": 0,
                        "enterprise_summary": Value::Null,
                        "records": [],
                    }));
                }
                return Err(sdk_to_km_error(err));
            }
        };

        let mut weak_count = 0usize;
        let mut breached_count = 0usize;
        let mut good_count = 0usize;
        let mut resolved_count = 0usize;
        let mut ignored_count = 0usize;
        let mut records_json = Vec::with_capacity(items.len());

        for item in &items {
            match item.status {
                BreachStatus::Weak => weak_count += 1,
                BreachStatus::Breached => breached_count += 1,
                BreachStatus::Good => good_count += 1,
                BreachStatus::Changed => resolved_count += 1,
                BreachStatus::Ignored => ignored_count += 1,
            }
            records_json.push(json!({
                "uid": item.uid,
                "status": item.status,
                "resolved": item.resolved,
            }));
        }

        let at_risk_count = weak_count + breached_count;
        let enterprise_summary = match self.keeper.breach_watch().enterprise_report().await {
            Ok(rep) => json!({
                "total_users": rep.total_users,
                "at_risk_total": rep.at_risk_total,
                "passed_total": rep.passed_total,
                "ignored_total": rep.ignored_total,
            }),
            Err(_) => Value::Null,
        };

        Ok(json!({
            "enabled": true,
            "total_scanned": items.len(),
            "at_risk_count": at_risk_count,
            "weak_count": weak_count,
            "breached_count": breached_count,
            "good_count": good_count,
            "resolved_count": resolved_count,
            "ignored_count": ignored_count,
            "enterprise_summary": enterprise_summary,
            "records": records_json,
        }))
    }

    /// Compute real Vault Security Audit summary (`security_score`, `weak_count`,
    /// `reused_count`, `two_fa_enabled`, `total_audited_records`).
    pub async fn security_audit_summary(&self) -> Result<Value, KmError> {
        let rep = self
            .keeper
            .security_audit()
            .report()
            .await
            .map_err(sdk_to_km_error)?;

        let weak_records: Vec<Value> = rep
            .weak_records
            .iter()
            .map(|r| {
                json!({
                    "uid": r.uid,
                    "rating": r.rating,
                    "score": r.total,
                    "reuse_count": r.reuse_count,
                })
            })
            .collect();

        Ok(json!({
            "security_score": rep.score,
            "label": rep.label,
            "total_audited_records": rep.total_records,
            "total_records": rep.total_records,
            "strong_count": rep.strong,
            "weak_count": rep.weak,
            "reused_count": rep.reused,
            "two_fa_enabled": rep.two_factor.unwrap_or(false),
            "two_factor": rep.two_factor,
            "reused_group_count": rep.reused_groups.len(),
            "weak_records": weak_records,
        }))
    }

    /// Fetch recent enterprise audit events filtered by optional `username` and `days` window,
    /// capped at `limit`.
    pub async fn audit_events_recent(
        &self,
        username: Option<&str>,
        days: Option<u32>,
        limit: usize,
    ) -> Result<Value, KmError> {
        let cap = limit.max(1);
        let min_ts_opt = days.map(|d| {
            let secs = i64::from(d.max(1)).saturating_mul(86_400);
            chrono::Utc::now().timestamp().saturating_sub(secs)
        });

        let mut canned = keeper_sdk::enterprise::AuditEventFilter::recent_activity();
        if let Some(u) = username.map(str::trim).filter(|s| !s.is_empty()) {
            canned.usernames = vec![u.to_string()];
        }

        let rows_res = if days.is_some_and(|d| d > 30)
            || cap > keeper_sdk::enterprise::RAW_ROW_LIMIT
        {
            let mut extended = canned.clone();
            if days.is_some_and(|d| d > 30) {
                extended.preset = None;
                extended.date_from = min_ts_opt;
            }
            if cap > keeper_sdk::enterprise::RAW_ROW_LIMIT {
                extended.max_events = Some(cap);
            }
            match self.keeper.enterprise().audit_events().list(&extended).await {
                Ok(rows) => Ok(rows),
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::AccessDenied
                            | ErrorKind::PermissionDenied
                            | ErrorKind::FeatureNotAvailable
                    ) =>
                {
                    self.keeper.enterprise().audit_events().list(&canned).await
                }
                Err(err) => Err(err),
            }
        } else {
            self.keeper.enterprise().audit_events().list(&canned).await
        };

        let rows = match rows_res {
            Ok(r) => r,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::NotEnterprise
                        | ErrorKind::AccessDenied
                        | ErrorKind::PermissionDenied
                        | ErrorKind::FeatureNotAvailable
                ) =>
            {
                return Ok(json!({
                    "available": false,
                    "reason": redact_str(&err.to_string()),
                    "count": 0,
                    "events": [],
                }));
            }
            Err(err) => return Err(sdk_to_km_error(err)),
        };

        let events: Vec<Value> = rows
            .into_iter()
            .filter(|r| min_ts_opt.is_none_or(|min_ts| r.created >= min_ts))
            .take(cap)
            .map(|r| {
                json!({
                    "id": r.id,
                    "created": r.created,
                    "event_type": r.event_type,
                    "category": r.category,
                    "username": r.username,
                    "ip_address": r.ip_address,
                    "node_id": r.node_id,
                    "record_uid": r.record_uid,
                    "shared_folder_uid": r.shared_folder_uid,
                    "device": r.device,
                    "version": r.version,
                    "location": r.location,
                    "activity": redact_str(&r.activity),
                })
            })
            .collect();

        Ok(json!({
            "available": true,
            "count": events.len(),
            "events": events,
        }))
    }

    /// Retrieve server-side Non-Human Identity (NHI) metrics and categorized UID inventory
    /// across all `NhiCategory` variants (best-effort when non-enterprise).
    pub async fn enterprise_nhi_inventory(&self) -> Result<Value, KmError> {
        let metrics = match self.keeper.enterprise().nhi().metrics_recent().await {
            Ok(m) => m,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::NotEnterprise
                        | ErrorKind::AccessDenied
                        | ErrorKind::PermissionDenied
                        | ErrorKind::FeatureNotAvailable
                ) =>
            {
                let mut empty_cats = Map::new();
                for &cat in NhiCategory::all() {
                    empty_cats.insert(cat.wire_name().to_string(), Value::Array(Vec::new()));
                }
                return Ok(json!({
                    "enterprise_available": false,
                    "reason": redact_str(&err.to_string()),
                    "metrics": Value::Null,
                    "total_uids": 0,
                    "categories": Value::Object(empty_cats),
                }));
            }
            Err(err) => return Err(sdk_to_km_error(err)),
        };

        let now_ms = chrono::Utc::now().timestamp_millis();
        let start_ms = if metrics.start_time > 0 {
            metrics.start_time
        } else {
            now_ms.saturating_sub(30_i64 * 24 * 60 * 60 * 1000)
        };
        let end_ms = if metrics.end_time > start_ms {
            metrics.end_time
        } else {
            now_ms
        };

        let mut categories = Map::new();
        let mut total_uids = 0usize;
        for &cat in NhiCategory::all() {
            let items = self
                .keeper
                .enterprise()
                .nhi()
                .uids_in_category(start_ms, end_ms, cat)
                .await
                .unwrap_or_default();
            total_uids += items.len();
            let serialized: Vec<Value> = items
                .into_iter()
                .map(|u| {
                    json!({
                        "uid": u.uid,
                        "category": cat.wire_name(),
                        "ksm_nhi": u.ksm_nhi,
                        "app_uid": u.app_uid,
                    })
                })
                .collect();
            categories.insert(cat.wire_name().to_string(), Value::Array(serialized));
        }

        let metrics_val = serde_json::to_value(&metrics).unwrap_or(Value::Null);
        Ok(json!({
            "enterprise_available": true,
            "metrics": metrics_val,
            "total_uids": total_uids,
            "categories": Value::Object(categories),
        }))
    }

    /// Evaluate Vault record password health in memory using `keeper_sdk::password_strength`
    /// and `keeper_password_meter`, combined with best-effort account enforcements and license.
    /// NEVER includes plaintext passwords in the returned JSON.
    pub async fn password_health_summary(&self, min_length: Option<usize>) -> Result<Value, KmError> {
        let enforcements = self.keeper.account().enforcements().await.ok();
        let license = self.keeper.account().license().await.ok();

        let enforced_rule = enforcements
            .as_ref()
            .and_then(|e| e.password_complexity())
            .map(|pc| pc.find_for_domain("_default_"));
        let enforced_min_length = enforced_rule.as_ref().map(|r| r.length);
        let effective_min_length = min_length.or(enforced_min_length).unwrap_or(12);

        let (records, _, _) = self
            .keeper
            .vault()
            .sync()
            .await
            .map_err(sdk_to_km_error)?;

        let mut total_records = 0usize;
        let mut records_with_password = 0usize;
        let mut very_weak_count = 0usize;
        let mut weak_bucket_count = 0usize;
        let mut fair_count = 0usize;
        let mut strong_count = 0usize;
        let mut very_strong_count = 0usize;
        let mut policy_violations = Vec::new();

        for rec in &records {
            if rec.version == 5 || rec.record_type == "app" {
                continue;
            }
            if let Some(target_fuid) = self.folder_uid.as_deref() {
                let in_scope = rec.folder_uids.iter().any(|u| u == target_fuid)
                    || rec.folder_uid.as_deref() == Some(target_fuid);
                if !in_scope {
                    continue;
                }
            }
            total_records += 1;

            let pw_opt = rec.password().filter(|s| !s.is_empty()).or_else(|| {
                rec.fields.iter().find_map(|f| {
                    if f.field_type.eq_ignore_ascii_case("password") {
                        f.first_value_str().filter(|s| !s.is_empty())
                    } else {
                        None
                    }
                })
            });
            let Some(pw) = pw_opt else {
                continue;
            };
            records_with_password += 1;

            let char_len = pw.chars().count();
            let strength = password_strength(pw);
            let meter = keeper_password_meter(pw);
            let strength_label = match strength {
                PasswordStrength::VeryWeak => {
                    very_weak_count += 1;
                    "very_weak"
                }
                PasswordStrength::Weak => {
                    weak_bucket_count += 1;
                    "weak"
                }
                PasswordStrength::Fair => {
                    fair_count += 1;
                    "fair"
                }
                PasswordStrength::Strong => {
                    strong_count += 1;
                    "strong"
                }
                PasswordStrength::VeryStrong => {
                    very_strong_count += 1;
                    "very_strong"
                }
            };

            let mut reasons = Vec::new();
            if char_len < effective_min_length {
                reasons.push(format!(
                    "length {char_len} below minimum {effective_min_length}"
                ));
            }
            if let Some(ref rule) = enforced_rule {
                let lower_c = pw.chars().filter(|c| c.is_ascii_lowercase()).count();
                let upper_c = pw.chars().filter(|c| c.is_ascii_uppercase()).count();
                let digit_c = pw.chars().filter(|c| c.is_ascii_digit()).count();
                let special_c = pw
                    .chars()
                    .filter(|c| !c.is_ascii_alphanumeric())
                    .count();
                if rule.lower_min > 0 && lower_c < rule.lower_min {
                    reasons.push("insufficient_lowercase".to_string());
                }
                if rule.upper_min > 0 && upper_c < rule.upper_min {
                    reasons.push("insufficient_uppercase".to_string());
                }
                if rule.digit_min > 0 && digit_c < rule.digit_min {
                    reasons.push("insufficient_digits".to_string());
                }
                if rule.special_min > 0 && special_c < rule.special_min {
                    reasons.push("insufficient_symbols".to_string());
                }
            }

            if !reasons.is_empty() {
                policy_violations.push(json!({
                    "uid": rec.uid,
                    "record_type": rec.record_type,
                    "length": char_len,
                    "required_min_length": effective_min_length,
                    "strength": strength_label,
                    "meter_score": meter.total.clamp(0, 100),
                    "reasons": reasons,
                }));
            }
        }

        let weak_count = very_weak_count + weak_bucket_count;
        let license_summary = license.map(|l| {
            json!({
                "product_type_name": l.product_type_name,
                "subscription_code": l.subscription_code,
                "account_type": l.account_type,
                "is_pam_enabled": l.is_pam_enabled,
                "is_ksm_enabled": l.is_ksm_enabled,
                "is_breach_watch_enabled": l.is_breach_watch_enabled,
            })
        });

        Ok(json!({
            "total_records": total_records,
            "records_with_password": records_with_password,
            "effective_min_length": effective_min_length,
            "enforced_min_length": enforced_min_length,
            "weak_count": weak_count,
            "violation_count": policy_violations.len(),
            "score_distribution": {
                "very_weak": very_weak_count,
                "weak": weak_bucket_count,
                "fair": fair_count,
                "strong": strong_count,
                "very_strong": very_strong_count,
            },
            "policy_violations": policy_violations,
            "license": license_summary,
        }))
    }

    /// Adopt existing live Vault records by writing the canonical ownership marker
    /// (`_keeper_manifest` and `keeper_declarative_manager`) onto each `(keeper_uid, uid_ref, resource_type)`.
    pub async fn adopt_records_live(
        &self,
        targets: &[(String, String, String)],
        manifest_name: &str,
    ) -> Result<Value, KmError> {
        if !targets.is_empty() {
            let _ = self
                .keeper
                .vault()
                .sync()
                .await
                .map_err(sdk_to_km_error)?;
        }

        let manifest_trimmed = manifest_name.trim();
        let mut adopted_uids = Vec::with_capacity(targets.len());
        let mut adopted = Vec::with_capacity(targets.len());

        for (keeper_uid, uid_ref, resource_type) in targets {
            let kuid = keeper_uid.trim();
            let uref = uid_ref.trim();
            if kuid.is_empty() || uref.is_empty() {
                return Err(KmError::capability(
                    "adopt_records_live requires non-empty keeper_uid and uid_ref",
                    None,
                ));
            }
            let rec = self
                .keeper
                .vault()
                .records()
                .get(kuid)
                .await
                .map_err(sdk_to_km_error)?;
            if !rec.owner {
                return Err(KmError::Ownership {
                    reason: format!("refusing to adopt unowned Vault record '{kuid}'"),
                    uid_ref: Some(uref.to_string()),
                    next_action: Some(
                        "only records owned by the active Keeper identity may be adopted"
                            .to_string(),
                    ),
                });
            }
            if let Some(existing_marker) = extract_marker_from_sdk_record(&rec) {
                if let Some(mgr) = existing_marker.get("manager").and_then(Value::as_str) {
                    if !mgr.trim().is_empty()
                        && !km_core::is_supported_marker_manager_name(mgr.trim())
                    {
                        return Err(KmError::Ownership {
                            reason: format!(
                                "refusing to adopt Vault record '{kuid}': managed by '{mgr}'"
                            ),
                            uid_ref: Some(uref.to_string()),
                            next_action: None,
                        });
                    }
                }
                if let Some(existing_manifest) =
                    existing_marker.get("manifest").and_then(Value::as_str)
                {
                    if !existing_manifest.trim().is_empty()
                        && !manifest_trimmed.is_empty()
                        && existing_manifest.trim() != manifest_trimmed
                    {
                        return Err(KmError::Ownership {
                            reason: format!(
                                "refusing to adopt Vault record '{kuid}': already owned by manifest '{existing_manifest}'"
                            ),
                            uid_ref: Some(uref.to_string()),
                            next_action: None,
                        });
                    }
                }
            }
            let rtype = if resource_type.trim().is_empty() {
                normalize_vault_record_type(&rec.record_type)
            } else {
                resource_type.trim().to_string()
            };
            let now = utc_timestamp();
            let marker = encode_marker(uref, manifest_trimmed, &rtype, Some(&now));
            let serialized = serialize_marker(&marker);

            self.keeper
                .vault()
                .records()
                .update(kuid)
                .set_custom_field_value(
                    "text",
                    MARKER_FIELD_LABEL,
                    Value::String(serialized.clone()),
                )
                .set_custom_field_value("text", "_keeper_manifest", Value::String(serialized))
                .save()
                .await
                .map_err(sdk_to_km_error)?;

            adopted_uids.push(kuid.to_string());
            adopted.push(json!({
                "keeper_uid": kuid,
                "uid_ref": uref,
                "resource_type": rtype,
            }));
        }

        Ok(json!({
            "count": adopted_uids.len(),
            "adopted_count": adopted_uids.len(),
            "manifest": manifest_trimmed,
            "adopted_uids": adopted_uids,
            "adopted": adopted,
        }))
    }

    /// Bootstrap (or reuse by exact title) a KSM application, optionally share `folder_uid`,
    /// and mint a one-time client token.
    pub async fn bootstrap_ksm_live(
        &self,
        app_title: &str,
        folder_uid: Option<&str>,
        client_name: &str,
        unlock_ip: bool,
    ) -> Result<Value, KmError> {
        let title_trimmed = app_title.trim();
        if title_trimmed.is_empty() {
            return Err(KmError::capability(
                "bootstrap_ksm_live requires a non-empty app_title",
                None,
            ));
        }
        let eff_client_name = {
            let trimmed = client_name.trim();
            if trimmed.is_empty() {
                "default"
            } else {
                trimmed
            }
        };

        // Sync first so CacheMode::Memory resolves existing v5 application titles.
        let _ = self
            .keeper
            .vault()
            .sync()
            .await
            .map_err(sdk_to_km_error)?;
        let apps = self
            .keeper
            .vault()
            .applications()
            .list()
            .await
            .map_err(sdk_to_km_error)?;

        let app_uid = if let Some(existing_uid) = resolve_unique_ksm_app_uid(
            apps.iter().map(|a| (a.uid.as_str(), a.title.as_str())),
            title_trimmed,
        )? {
            existing_uid
        } else {
            let created = self
                .keeper
                .vault()
                .applications()
                .create(title_trimmed)
                .await
                .map_err(sdk_to_km_error)?;
            created.uid
        };

        let clean_folder = folder_uid.map(str::trim).filter(|s| !s.is_empty());
        if let Some(fuid) = clean_folder {
            if let Err(err) = self
                .keeper
                .vault()
                .applications()
                .shares()
                .add(AddShareParams {
                    app: app_uid.clone(),
                    secret_uid: fuid.to_string(),
                    editable: false,
                })
                .await
            {
                let lower = err.to_string().to_ascii_lowercase();
                if !lower.contains("already") && err.kind() != ErrorKind::Conflict {
                    return Err(sdk_to_km_error(err));
                }
            }
        }

        let created_client = self
            .keeper
            .vault()
            .applications()
            .clients()
            .add(AddClientParams {
                app: app_uid.clone(),
                name: Some(eff_client_name.to_string()),
                lock_ip: !unlock_ip,
                first_access_expires_in_min: 60,
                access_expires_in_min: None,
                client_type: Some(AppClientType::General),
            })
            .await
            .map_err(sdk_to_km_error)?;

        let otat = created_client.token.expose_secret().to_string();
        Ok(json!({
            "app_uid": app_uid,
            "app_title": title_trimmed,
            "folder_uid": clean_folder,
            "client_name": created_client.name,
            "one_time_token": otat,
        }))
    }

    /// Live KSM bootstrap that also redeems the freshly issued one-time access token
    /// into a standard bound KSM SDK JSON config (`hostname`, `clientId`, `privateKey`,
    /// `appKey`, `serverPublicKeyId`) when `init_config` is true.
    pub async fn bootstrap_ksm_live_with_init(
        &self,
        app_title: &str,
        folder_uid: Option<&str>,
        client_name: &str,
        unlock_ip: bool,
        init_config: bool,
    ) -> Result<Value, KmError> {
        let mut out = self
            .bootstrap_ksm_live(app_title, folder_uid, client_name, unlock_ip)
            .await?;
        if init_config {
            if let Some(otat) = out.get("one_time_token").and_then(Value::as_str) {
                let ksm_cfg = self
                    .keeper
                    .vault()
                    .applications()
                    .clients()
                    .init_config(otat)
                    .await
                    .map_err(sdk_to_km_error)?;
                let cfg_json: Value = serde_json::from_str(&ksm_cfg.to_json()).map_err(|e| {
                    KmError::capability(format!("failed serializing initialized KSM config: {e}"), None)
                })?;
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("ksm_config".to_string(), cfg_json);
                }
            }
        }
        Ok(out)
    }

    /// Sync the Vault and check which `uids` exist across records, shared folders, or KSM applications.
    pub async fn verify_secret_refs_live(&self, uids: &[String]) -> Result<Value, KmError> {
        let (records, _folders, shared_folders) = self
            .keeper
            .vault()
            .sync()
            .await
            .map_err(sdk_to_km_error)?;
        let apps = self
            .keeper
            .vault()
            .applications()
            .list()
            .await
            .unwrap_or_default();

        let mut record_set: HashSet<&str> = HashSet::with_capacity(records.len());
        let mut app_set: HashSet<&str> = HashSet::with_capacity(apps.len());
        for rec in &records {
            if rec.version == 5 || rec.record_type == "app" {
                app_set.insert(rec.uid.as_str());
            } else {
                record_set.insert(rec.uid.as_str());
            }
        }
        for app in &apps {
            app_set.insert(app.uid.as_str());
        }
        let sf_set: HashSet<&str> = shared_folders.iter().map(|sf| sf.uid.as_str()).collect();

        let mut present = Vec::new();
        let mut missing = Vec::new();
        let mut locations = Map::new();

        for raw in uids {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let leaf = trimmed
                .strip_prefix("keeper-vault:records:")
                .or_else(|| trimmed.strip_prefix("keeper-vault:shared_folders:"))
                .or_else(|| trimmed.strip_prefix("keeper-vault:shared-folders:"))
                .or_else(|| trimmed.strip_prefix("keeper-vault-sharing:shared_folders:"))
                .or_else(|| trimmed.strip_prefix("keeper-ksm:apps:"))
                .unwrap_or(trimmed)
                .trim();

            if record_set.contains(leaf) || record_set.contains(trimmed) {
                present.push(trimmed.to_string());
                locations.insert(trimmed.to_string(), Value::String("record".to_string()));
            } else if sf_set.contains(leaf) || sf_set.contains(trimmed) {
                present.push(trimmed.to_string());
                locations.insert(
                    trimmed.to_string(),
                    Value::String("shared_folder".to_string()),
                );
            } else if app_set.contains(leaf) || app_set.contains(trimmed) {
                present.push(trimmed.to_string());
                locations.insert(
                    trimmed.to_string(),
                    Value::String("application".to_string()),
                );
            } else {
                missing.push(trimmed.to_string());
            }
        }

        Ok(json!({
            "present": present,
            "missing": missing,
            "locations": Value::Object(locations),
        }))
    }

    // ------------------------------------------------------------------------
    // Tier P2 #2A: One-Time Share (`vault().one_time_share()`)
    // ------------------------------------------------------------------------

    /// List existing One-Time Share links on a Vault record.
    pub async fn ots_list(&self, record: &str) -> Result<Vec<OtsShareEntry>, KmError> {
        let infos = self
            .keeper
            .vault()
            .one_time_share()
            .list(record.trim())
            .await
            .map_err(sdk_to_km_error)?;
        Ok(infos
            .into_iter()
            .map(|i| OtsShareEntry {
                record_uid: i.record_uid,
                name: i.name,
                share_id: i.share_id,
                created_on_ms: i.created_on_ms,
                first_access_ms: i.first_access_ms,
                last_access_ms: i.last_access_ms,
                expire_on_ms: i.expire_on_ms,
                first_access_expire_on_ms: i.first_access_expire_on_ms,
                editable: i.editable,
                accessed: i.accessed,
                self_destruct: i.self_destruct,
                status: i.status,
            })
            .collect())
    }

    /// Create a One-Time Share link for a Vault record.
    ///
    /// Rule 0: moves the `#<client_key>` share URL into [`Zeroizing<String>`]
    /// (`#[serde(skip)]`) and populates `masked_url` with `#[REDACTED]`.
    pub async fn ots_create(
        &self,
        record: &str,
        expire_secs: i64,
        name: Option<&str>,
        editable: bool,
        self_destruct: bool,
    ) -> Result<OtsCreatedEntry, KmError> {
        let clean_name = name.map(str::trim).filter(|s| !s.is_empty());
        let mut created = self
            .keeper
            .vault()
            .one_time_share()
            .create(record.trim(), expire_secs, clean_name, editable, self_destruct)
            .await
            .map_err(sdk_to_km_error)?;
        let masked_url = mask_ots_share_url(&created.url);
        let secret_url = Zeroizing::new(std::mem::take(&mut created.url));
        Ok(OtsCreatedEntry {
            record_uid: created.record_uid,
            name: created.name,
            expire_on_ms: created.expire_on_ms,
            editable: created.editable,
            self_destruct,
            secret_url,
            masked_url,
        })
    }

    /// Remove a One-Time Share link (`share_id`, unique prefix, or share name) from a record.
    pub async fn ots_remove(&self, record: &str, share_id: &str) -> Result<(), KmError> {
        self.keeper
            .vault()
            .one_time_share()
            .remove(record.trim(), share_id.trim())
            .await
            .map(|_| ())
            .map_err(sdk_to_km_error)
    }

    // ------------------------------------------------------------------------
    // Tier P2 #2B: Vault Trash & Keeper Drive (NSF) Trash
    // ------------------------------------------------------------------------

    /// List records currently in the classic Vault trash.
    pub async fn trash_list(&self) -> Result<Vec<TrashRecordEntry>, KmError> {
        let items = self
            .keeper
            .vault()
            .records()
            .list_deleted()
            .await
            .map_err(sdk_to_km_error)?;
        Ok(items
            .into_iter()
            .map(|d| TrashRecordEntry {
                uid: d.uid,
                title: d.title,
                record_type: d.record_type,
                deleted_at: d.deleted_at.unwrap_or(0),
                revision: d.revision,
                restorable: d.restorable,
            })
            .collect())
    }

    /// Query classic Vault Trash and return a typed observation that never
    /// conflates a failed query with an empty Trash bin.
    pub async fn observe_vault_trash(&self) -> TrashObservation {
        match self.trash_list().await {
            Ok(items) => TrashObservation::Verified(
                items
                    .into_iter()
                    .map(|d| (d.uid, d.record_type, d.title, None))
                    .collect(),
            ),
            Err(err) => TrashObservation::Unavailable(redact_str(&err.to_string())),
        }
    }

    /// Restore one or more records from the classic Vault trash and refresh in-memory cache.
    pub async fn trash_restore(&self, uids: &[String]) -> Result<Vec<String>, KmError> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let refs: Vec<&str> = uids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if refs.is_empty() {
            return Err(KmError::capability(
                "at least one non-empty record UID is required to restore from trash",
                None,
            ));
        }
        let restored = self
            .keeper
            .vault()
            .records()
            .restore_batch(&refs)
            .await
            .map_err(sdk_to_km_error)?;
        verify_trash_restore_1to1(&refs, &restored)?;
        if let Err(err) = self.keeper.vault().sync().await {
            // Tolerate sync down failure to allow trash restore loop.
            eprintln!("warning: failed trash restore sync: {}", redact_str(&err.to_string()));
        }
        Ok(restored)
    }

    /// Hard-delete a single live owned record across all shares by UID (or unique prefix) via
    /// `keeper_sdk::Records::purge` (`record_update` / `delete_records`, moving it to the owner's
    /// Vault trash).
    ///
    /// Note: Keeper's backend API has no per-record trash eviction endpoint (`purge_deleted_records`
    /// empties the entire Vault trash at once). When `uid` is already in `list_deleted()`, this
    /// method fails closed with `KmError::Capability` (`exit 5`) rather than restoring and
    /// re-deleting the record back into trash.
    pub async fn trash_purge_record(&self, uid: &str) -> Result<(), KmError> {
        let trimmed = uid.trim();
        if trimmed.is_empty() {
            return Err(KmError::capability(
                "a non-empty record UID or unique prefix is required to purge",
                None,
            ));
        }

        match self.keeper.vault().records().purge(trimmed).await {
            Ok(()) => Ok(()),
            Err(err) => {
                let msg = err.to_string();
                let missing_from_live = err.kind() == ErrorKind::NotFound
                    || msg.contains("not found in local cache");
                if !missing_from_live {
                    return Err(sdk_to_km_error(err));
                }

                let deleted = self
                    .keeper
                    .vault()
                    .records()
                    .list_deleted()
                    .await
                    .map_err(sdk_to_km_error)?;

                let deleted_uids: Vec<&str> = deleted.iter().map(|d| d.uid.as_str()).collect();
                if let Some(trash_err) =
                    classify_already_trashed_purge_target(trimmed, &deleted_uids)
                {
                    return Err(trash_err);
                }
                Err(sdk_to_km_error(err))
            }
        }
    }

    /// Permanently purge **all** records currently in the classic Vault trash.
    pub async fn trash_purge_all(&self) -> Result<(), KmError> {
        self.keeper
            .vault()
            .records()
            .purge_deleted()
            .await
            .map_err(sdk_to_km_error)
    }

    /// List records and folders currently in Keeper Drive (NSF) trash.
    pub async fn nsf_trash_list(&self) -> Result<Vec<NsfTrashEntry>, KmError> {
        let items = self
            .keeper
            .vault()
            .nsf()
            .trash()
            .list()
            .await
            .map_err(sdk_to_km_error)?;
        Ok(items
            .into_iter()
            .map(|item| NsfTrashEntry {
                uid: item.uid,
                kind: nsf_trash_kind_label(item.kind).to_string(),
                title: item.title,
                deleted_at: item.deleted_at,
                source_folder_uid: item.source_folder_uid,
            })
            .collect())
    }

    /// Restore a record from Keeper Drive (NSF) trash to `to_folder` (or Drive root when `None`).
    pub async fn nsf_trash_restore(
        &self,
        record_uid: &str,
        to_folder: Option<&str>,
    ) -> Result<(), KmError> {
        let target_folder = to_folder.map(str::trim).filter(|s| !s.is_empty());
        self.keeper
            .vault()
            .nsf()
            .trash()
            .restore_record(record_uid.trim(), target_folder)
            .await
            .map_err(sdk_to_km_error)
    }

    // ------------------------------------------------------------------------
    // Tier P2 #2C: Record Revision History & Revert
    // ------------------------------------------------------------------------

    /// List revision history for a Vault record (newest first), returning secret-free metadata.
    pub async fn record_history_list(
        &self,
        uid: &str,
    ) -> Result<Vec<RecordRevisionEntry>, KmError> {
        let trimmed = uid.trim();
        let revisions = self
            .keeper
            .vault()
            .records()
            .history(trimmed)
            .await
            .map_err(sdk_to_km_error)?;
        let canonical_uid = revisions
            .iter()
            .find_map(|r| r.record.as_ref().map(|rec| rec.uid.clone()))
            .unwrap_or_else(|| trimmed.to_string());
        Ok(revisions
            .iter()
            .map(|rev| record_revision_to_entry(rev, &canonical_uid))
            .collect())
    }

    /// Revert a Vault record to an earlier `version` (`1..len-1`), returning secret-free metadata.
    pub async fn record_history_revert(
        &self,
        uid: &str,
        version: u32,
    ) -> Result<RecordRevisionEntry, KmError> {
        let trimmed = uid.trim();
        let reverted = self
            .keeper
            .vault()
            .records()
            .revert(trimmed, version)
            .await
            .map_err(sdk_to_km_error)?;
        let canonical_uid = reverted
            .record
            .as_ref()
            .map(|rec| rec.uid.clone())
            .unwrap_or_else(|| trimmed.to_string());
        Ok(record_revision_to_entry(&reverted, &canonical_uid))
    }

    // ------------------------------------------------------------------------
    // Tier P2 #2D: Real-Time Push Notifications (`keeper.notifications()`)
    // ------------------------------------------------------------------------

    /// Connect to Keeper's WebSocket push server, await a single vault or security push event
    /// up to `timeout`, and disconnect cleanly before returning.
    pub async fn wait_for_push_event(
        &self,
        timeout: Duration,
    ) -> Result<PushWaitOutcome, KmError> {
        let mut notifications = self.keeper.notifications();
        match notifications.try_connect().await {
            Ok(true) => {}
            Ok(false) => {
                notifications.disconnect().await;
                return Ok(PushWaitOutcome::Unavailable {
                    reason: "push websocket unavailable or disabled".to_string(),
                });
            }
            Err(e) => {
                notifications.disconnect().await;
                return Ok(PushWaitOutcome::Unavailable {
                    reason: redact_str(&e.to_string()),
                });
            }
        }

        let Some(mut vault_rx) = notifications.subscribe() else {
            notifications.disconnect().await;
            return Ok(PushWaitOutcome::Unavailable {
                reason: "push event subscription unavailable".to_string(),
            });
        };
        let mut sec_rx = notifications.subscribe_security().await;

        let waited = tokio::time::timeout(timeout, async {
            loop {
                tokio::select! {
                    ev_res = vault_rx.recv() => {
                        match ev_res {
                            Ok(ev) => break Ok(summarize_vault_event(&ev)),
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                break Ok(format!("vault_lagged(missed={skipped})"));
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                break Err("push event channel closed".to_string());
                            }
                        }
                    }
                    sec_opt = async {
                        match sec_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match sec_opt {
                            Some(sec_ev) => break Ok(summarize_security_event(&sec_ev)),
                            None => {
                                sec_rx = None;
                            }
                        }
                    }
                }
            }
        })
        .await;

        notifications.disconnect().await;

        match waited {
            Ok(Ok(summary)) => Ok(PushWaitOutcome::Event { summary }),
            Ok(Err(reason)) => Ok(PushWaitOutcome::Unavailable { reason }),
            Err(_) => Ok(PushWaitOutcome::Timeout),
        }
    }

    /// Briefly connect to Keeper's WebSocket push server, wait for handshake settlement,
    /// capture connection state and metrics, and disconnect cleanly.
    pub async fn push_status_probe(&self) -> Result<Value, KmError> {
        let mut notifications = self.keeper.notifications();
        let available = match notifications.try_connect().await {
            Ok(ok) => ok,
            Err(err) => {
                notifications.disconnect().await;
                return Ok(json!({
                    "connected": false,
                    "available": false,
                    "state": "Disconnected",
                    "subscriber_count": 0usize,
                    "metrics": Value::Null,
                    "error": redact_str(&err.to_string()),
                }));
            }
        };

        if !available {
            notifications.disconnect().await;
            return Ok(json!({
                "connected": false,
                "available": false,
                "state": "Disconnected",
                "subscriber_count": 0usize,
                "metrics": Value::Null,
            }));
        }

        // `try_connect` spawns the background WebSocket handshake asynchronously; wait briefly
        // for the first state transition out of `Connecting` so `connected` reflects live WSS.
        let mut state_rx = notifications.subscribe_state();
        if !notifications.is_connected().await {
            if let Some(ref mut rx) = state_rx {
                if let Err(err) = tokio::time::timeout(Duration::from_secs(3), async {
                    if !notifications.is_connected().await {
                        let _ = rx.recv().await;
                    }
                })
                .await
                {
                    // Tolerate probe timeout.
                    eprintln!("warning: push status probe timeout: {}", redact_str(&err.to_string()));
                }
            }
        }
        drop(state_rx);

        let connected = notifications.is_connected().await;
        let state = notifications.state().await.to_string();
        let subscriber_count = notifications.subscriber_count();
        let metrics_val = match notifications.metrics() {
            Some(m) => json!({
                "messages_received": m.messages_received,
                "messages_sent": m.messages_sent,
                "bytes_received": m.bytes_received,
                "bytes_sent": m.bytes_sent,
                "reconnect_count": m.reconnect_count,
                "last_ping_latency_us": m.last_ping_latency.map(|d| d.as_micros() as u64),
                "connected_since_ms": m.connected_since_ms,
            }),
            None => Value::Null,
        };

        notifications.disconnect().await;

        Ok(json!({
            "connected": connected,
            "available": available,
            "state": state,
            "subscriber_count": subscriber_count,
            "metrics": metrics_val,
        }))
    }

    // ------------------------------------------------------------------------
    // Keeper Endpoint Privilege Manager (PEDM / EPM) Live Inspection & Actions
    // ------------------------------------------------------------------------

    /// Inspect the live Keeper Endpoint Privilege Manager (PEDM / EPM) state.
    pub async fn epm_inspect(&self) -> Result<Value, KmError> {
        crate::kpr_proto_workflows::epm_inspect_live_with_tree_key(
            &self.keeper,
            self.mc_tree_key_bytes(),
        )
        .await
    }

    /// Approve, deny, or remove one or more PEDM approval requests (`approve` | `deny` | `remove`).
    pub async fn epm_act_approval(
        &self,
        action: &str,
        approval_uids: &[String],
    ) -> Result<Value, KmError> {
        crate::kpr_proto_workflows::epm_act_approval_live_with_tree_key(
            &self.keeper,
            self.mc_tree_key_bytes(),
            action,
            approval_uids,
        )
        .await
    }
}

// ============================================================================
// Internal Helpers
// ============================================================================

async fn connect_auto_detect_file(path: &Path, opts: &KeeperOptions) -> Result<Keeper, KmError> {
    if is_commander_json_file(path) {
        login_from_commander_config_with_options(path, None, opts)
            .await
            .map_err(sdk_to_km_error)
    } else {
        let k = Keeper::from_config_with_reauth_and_options(path, None, opts)
            .await
            .map_err(sdk_to_km_error)?;
        ensure_session_persisted(&k).map_err(sdk_to_km_error)?;
        Ok(k)
    }
}

fn is_commander_json_file(path: &Path) -> bool {
    let Ok(raw) = km_schema::read_file_nofollow_bounded(path, 1024 * 1024, "Commander config")
    else {
        return false;
    };
    if km_schema::check_json_nesting_depth(&raw, km_schema::DEFAULT_MAX_PARSE_DEPTH).is_err() {
        return false;
    }
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    val.get("user").and_then(Value::as_str).is_some()
        && val.get("device_token").and_then(Value::as_str).is_some()
        && val.get("clone_code").and_then(Value::as_str).is_some()
}

fn discover_default_config_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let candidates = [
        home.join(".config/keeper/config.json"),
        home.join(".keeper/config.json"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn sdk_to_km_error(err: keeper_sdk::Error) -> KmError {
    let msg = redact_str(&err.to_string());
    let next_action = match err.kind() {
        ErrorKind::Config
        | ErrorKind::ConfigNotFound
        | ErrorKind::InvalidCredentials
        | ErrorKind::SessionExpired => {
            Some("verify Keeper credentials / commander-config.json and write permissions".to_string())
        }
        ErrorKind::RevisionConflict => {
            Some("record changed concurrently; re-run plan/apply against the latest revision".to_string())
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

fn is_vault_marker_label(label: &str) -> bool {
    is_reserved_marker_label(label)
}

/// Collect all existing reserved/internal marker custom fields from `rec`
/// except the primary `keeper_declarative_manager` marker rewritten on update.
fn collect_preserved_secondary_markers(rec: &Record) -> Vec<(String, String, Vec<Value>)> {
    collect_preserved_secondary_markers_from_tuples(
        rec.custom_fields
            .iter()
            .map(|cf| (cf.field_type.as_str(), cf.label.as_str(), cf.value.as_slice())),
    )
}

fn collect_preserved_secondary_markers_from_tuples<'a>(
    fields: impl IntoIterator<Item = (&'a str, &'a str, &'a [Value])>,
) -> Vec<(String, String, Vec<Value>)> {
    let mut preserved = Vec::new();
    for (ft, lbl, vals) in fields {
        if !(is_vault_marker_label(lbl) || is_vault_marker_label(ft)) {
            continue;
        }
        if is_primary_marker_label(lbl) || is_primary_marker_label(ft) {
            continue;
        }
        preserved.push((ft.to_string(), lbl.to_string(), vals.to_vec()));
    }
    preserved
}

/// Validate declarative user `custom` entries before mutating a record.
/// Fails closed if any entry is malformed, empty/whitespace, contains
/// disallowed Unicode control/format chars, is punctuation-only, collides with
/// another entry, or attempts to supply/overwrite a reserved system marker.
fn validate_and_collect_user_custom_entries(
    customs: &[Value],
) -> Result<Vec<(String, String, Vec<Value>)>, KmError> {
    let mut seen_keys = HashSet::new();
    let mut out = Vec::with_capacity(customs.len());
    for (idx, c_entry) in customs.iter().enumerate() {
        let ctx = format!("custom[{idx}]");
        let Some(c_obj) = c_entry.as_object() else {
            return Err(KmError::schema(format!("{ctx} must be an object")));
        };
        let c_ft = c_obj
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("text");
        if is_vault_marker_label(c_ft) {
            return Err(KmError::schema(format!(
                "{ctx}.type '{}' is a reserved system marker label and cannot be supplied by user manifests",
                c_ft.trim()
            )));
        }
        let Some(raw_lbl) = extract_field_label_strict(c_obj, &ctx)? else {
            return Err(KmError::schema(format!(
                "{ctx} must declare a non-empty 'label', 'name', or 'key'"
            )));
        };
        let key = validate_field_label(&raw_lbl, &format!("{ctx}.label"))?;
        if !seen_keys.insert(key.clone()) {
            return Err(KmError::schema(format!(
                "duplicate custom field label '{}' (normalized collision key '{key}')",
                raw_lbl.trim()
            )));
        }
        let c_vals = extract_field_value_vec(c_obj.get("value"));
        out.push((c_ft.to_string(), raw_lbl.trim().to_string(), c_vals));
    }
    Ok(out)
}

fn is_pam_or_internal_vault_type(norm_type: &str) -> bool {
    matches!(
        norm_type.trim().to_ascii_lowercase().as_str(),
        "pamuser"
            | "pammachine"
            | "pamdatabase"
            | "pamdirectory"
            | "pamremotebrowser"
            | "pamnetworkconfiguration"
            | "pamgithubconfiguration"
            | "pamhashicorpconfiguration"
            | "app"
    )
}

fn extract_field_value_vec(val_opt: Option<&Value>) -> Vec<Value> {
    match val_opt {
        Some(Value::Array(arr)) => arr.clone(),
        Some(Value::Null) | None => Vec::new(),
        Some(scalar) => vec![scalar.clone()],
    }
}

fn apply_multivalue_v3_patch(
    raw: &mut Value,
    labeled_fields: &[(String, String, Vec<Value>)],
    custom_fields: &[(String, String, Vec<Value>)],
    preserved_markers: &[(String, String, Vec<Value>)],
) {
    let Some(root_obj) = raw.as_object_mut() else {
        return;
    };

    if !labeled_fields.is_empty() {
        let fields_val = root_obj
            .entry("fields".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = fields_val.as_array_mut() {
            for (ft, lbl, vals) in labeled_fields {
                let mut matched = false;
                for item in arr.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        let i_ft = obj
                            .get("type")
                            .and_then(Value::as_str)
                            .map(normalize_vault_field_type)
                            .unwrap_or_default();
                        let i_lbl = obj
                            .get("label")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        if i_ft == *ft && field_label_eq(i_lbl, lbl) {
                            obj.insert("value".to_string(), Value::Array(vals.clone()));
                            matched = true;
                            break;
                        }
                    }
                }
                if !matched {
                    arr.push(json!({
                        "type": ft,
                        "label": lbl,
                        "value": vals,
                    }));
                }
            }
        }
    }

    if !custom_fields.is_empty() || !preserved_markers.is_empty() {
        let custom_val = root_obj
            .entry("custom".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = custom_val.as_array_mut() {
            for (c_ft, c_lbl, c_vals) in custom_fields {
                let mut matched = false;
                for item in arr.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        let i_ft = obj
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        let i_lbl = extract_field_label_from_map(obj)
                            .unwrap_or("")
                            .trim();
                        if !(is_vault_marker_label(i_lbl) || is_vault_marker_label(i_ft))
                            && field_label_eq(i_lbl, c_lbl)
                        {
                            obj.insert("value".to_string(), Value::Array(c_vals.clone()));
                            matched = true;
                            break;
                        }
                    }
                }
                if !matched {
                    arr.push(json!({
                        "type": c_ft,
                        "label": c_lbl,
                        "value": c_vals,
                    }));
                }
            }
            for (m_ft, m_lbl, m_vals) in preserved_markers {
                let mut matched = false;
                for item in arr.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        let i_ft = obj
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        let i_lbl = extract_field_label_from_map(obj)
                            .unwrap_or("")
                            .trim();
                        if field_label_eq(i_ft, m_ft) && field_label_eq(i_lbl, m_lbl) {
                            obj.insert("value".to_string(), Value::Array(m_vals.clone()));
                            matched = true;
                            break;
                        }
                    }
                }
                if !matched {
                    arr.push(json!({
                        "type": m_ft,
                        "label": m_lbl,
                        "value": m_vals,
                    }));
                }
            }
        }
    }
}

async fn patch_multivalue_v3_record(
    keeper: &Keeper,
    uid: &str,
    labeled_fields: &[(String, String, Vec<Value>)],
    custom_fields: &[(String, String, Vec<Value>)],
    preserved_markers: &[(String, String, Vec<Value>)],
) -> Result<(), KmError> {
    let mut raw = keeper
        .vault()
        .records()
        .raw_record_data(uid)
        .await
        .map_err(sdk_to_km_error)?;
    apply_multivalue_v3_patch(&mut raw, labeled_fields, custom_fields, preserved_markers);

    keeper
        .vault()
        .records()
        .update(uid)
        .replace_record_data(raw)
        .save()
        .await
        .map_err(sdk_to_km_error)?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttachmentReconcileDecision {
    Create,
    Noop,
    Replace,
}

#[allow(clippy::too_many_arguments)]
fn decide_attachment_reconcile(
    matching_count: usize,
    existing_size: Option<u64>,
    expected_size: u64,
    title_matches: bool,
    existing_sha256: Option<&str>,
    expected_sha256: &str,
    item_name: &str,
    record_kuid: &str,
) -> Result<AttachmentReconcileDecision, KmError> {
    if matching_count == 0 {
        return Ok(AttachmentReconcileDecision::Create);
    }
    if matching_count > 1 {
        return Err(KmError::capability(
            format!(
                "ambiguous duplicate attachment name '{item_name}' on record '{record_kuid}' ({matching_count} matches)"
            ),
            Some("remove duplicate attachments with the same filename before re-applying".to_string()),
        ));
    }
    if existing_size == Some(expected_size) && title_matches {
        let Some(actual_sha) = existing_sha256.filter(|s| !s.is_empty()) else {
            return Err(KmError::capability(
                format!(
                    "missing downloaded content digest for attachment '{item_name}' on record '{record_kuid}'"
                ),
                Some("refusing to treat attachment as unchanged without verifying its SHA-256 digest".to_string()),
            ));
        };
        if actual_sha.eq_ignore_ascii_case(expected_sha256) {
            return Ok(AttachmentReconcileDecision::Noop);
        }
    }
    Ok(AttachmentReconcileDecision::Replace)
}

fn verify_and_hash_attachment_bytes(
    obj: &Map<String, Value>,
    uid_ref: &str,
    bytes: &[u8],
) -> Result<String, KmError> {
    let actual = hex::encode(Sha256::digest(bytes));
    if let Some(exp_sha) = obj
        .get("content_sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !actual.eq_ignore_ascii_case(exp_sha) {
            return Err(KmError::capability(
                format!(
                    "attachment '{uid_ref}' content_sha256 mismatch (expected {exp_sha}, got {actual})"
                ),
                None,
            ));
        }
    }
    Ok(actual)
}

fn attachment_has_source_or_content(obj: &Map<String, Value>) -> bool {
    let has_path = ["source_path", "path", "file_path"].iter().any(|k| {
        obj.get(*k)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    });
    let has_inline = ["content", "content_base64", "data_base64"].iter().any(|k| {
        obj.get(*k)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    });
    has_path || has_inline
}

#[allow(clippy::type_complexity)]
fn parse_record_type_spec(
    rt_val: &Value,
) -> Result<(String, Option<i32>, String, String, Vec<String>, Vec<RecordTypeFieldSpec>), KmError> {
    let Some(obj) = rt_val.as_object() else {
        return Err(KmError::manifest(
            "keeper-vault.v1 record_types[] entry must be a JSON object",
        ));
    };
    let uid_ref = obj
        .get("uid_ref")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let explicit_id = obj
        .get("record_type_id")
        .and_then(Value::as_i64)
        .map(|n| n as i32);
    let content = obj.get("content").and_then(Value::as_object).unwrap_or(obj);
    let title = content
        .get("$id")
        .or_else(|| content.get("name"))
        .or_else(|| content.get("title"))
        .or_else(|| obj.get("name"))
        .or_else(|| obj.get("title"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            KmError::manifest("keeper-vault.v1 record_types[] entry requires content.$id or name")
        })?
        .to_string();
    let description = content
        .get("description")
        .or_else(|| obj.get("description"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let categories: Vec<String> = content
        .get("categories")
        .or_else(|| obj.get("categories"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut fields = Vec::new();
    if let Some(f_arr) = content
        .get("fields")
        .or_else(|| obj.get("fields"))
        .and_then(Value::as_array)
    {
        for f_item in f_arr {
            if let Some(s) = f_item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                fields.push(RecordTypeFieldSpec::new(s));
            } else if let Some(f_obj) = f_item.as_object() {
                let f_ref = f_obj
                    .get("$ref")
                    .or_else(|| f_obj.get("ref"))
                    .or_else(|| f_obj.get("type"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        KmError::manifest(format!(
                            "record_type '{title}' field entry requires non-empty $ref"
                        ))
                    })?
                    .to_string();
                let label = f_obj
                    .get("label")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let required = f_obj
                    .get("required")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                fields.push(RecordTypeFieldSpec {
                    field_ref: f_ref,
                    label,
                    required,
                });
            }
        }
    }
    if fields.is_empty() {
        fields.push(RecordTypeFieldSpec::new("text"));
    }

    let eff_uid_ref = if uid_ref.is_empty() {
        format!("record_type.{title}")
    } else {
        uid_ref
    };
    Ok((eff_uid_ref, explicit_id, title, description, categories, fields))
}

fn filter_planned_record_types(
    record_types: &[Value],
    plan_changes: &[Change],
) -> Result<Vec<Value>, KmError> {
    if record_types.is_empty() {
        return Ok(Vec::new());
    }
    let planned: Vec<&Change> = plan_changes
        .iter()
        .filter(|ch| {
            matches!(
                ch.resource_type.as_str(),
                "record_type" | "custom_record_type"
            ) && matches!(ch.kind, ChangeKind::Create | ChangeKind::Update)
        })
        .collect();
    if planned.is_empty() {
        return Ok(Vec::new());
    }
    let mut selected = Vec::new();
    for rt_val in record_types {
        let (eff_uid_ref, _explicit_id, title, _, _, _) = parse_record_type_spec(rt_val)?;
        let is_planned = planned.iter().any(|ch| match ch.uid_ref.as_deref() {
            Some(u) if !u.is_empty() => u == eff_uid_ref,
            _ => ch.title.eq_ignore_ascii_case(&title),
        });
        if is_planned {
            selected.push(rt_val.clone());
        }
    }
    Ok(selected)
}

async fn reconcile_vault_record_types(
    keeper: &Keeper,
    record_types: &[Value],
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let mut parsed = Vec::with_capacity(record_types.len());
    for rt_val in record_types {
        parsed.push(parse_record_type_spec(rt_val)?);
    }

    let mut outcomes = Vec::with_capacity(parsed.len());
    if dry_run {
        for (uid_ref, explicit_id, title, _, _, _) in parsed {
            let mut details = Map::new();
            details.insert("dry_run".to_string(), Value::Bool(true));
            details.insert("record_type".to_string(), Value::String(title));
            outcomes.push(ApplyOutcome {
                uid_ref,
                keeper_uid: explicit_id.map(|id| id.to_string()).unwrap_or_default(),
                action: "create".to_string(),
                details,
            });
        }
        return Ok(outcomes);
    }

    let existing = keeper
        .vault()
        .record_types()
        .list()
        .await
        .map_err(sdk_to_km_error)?;

    for (uid_ref, explicit_id, title, description, categories, fields) in parsed {
        let matched = km_core::identity::select_unique_matching(
            &existing,
            |rt| {
                rt.scope == 2
                    && (explicit_id.is_some_and(|id| rt.record_type_id == id)
                        || rt.id.eq_ignore_ascii_case(&title))
            },
            "custom record type",
            &title,
            "pin an explicit record_type_id or deduplicate record type titles",
        )?;

        let mut details = Map::new();
        details.insert("dry_run".to_string(), Value::Bool(false));
        details.insert("record_type".to_string(), Value::String(title.clone()));

        if let Some(live_rt) = matched {
            let live_fields: Vec<(&str, Option<&str>, bool)> = live_rt
                .fields
                .iter()
                .map(|f| (f.field_type.as_str(), f.label.as_deref(), f.required))
                .collect();
            let desired_fields: Vec<(&str, Option<&str>, bool)> = fields
                .iter()
                .map(|f| (f.field_ref.as_str(), f.label.as_deref(), f.required))
                .collect();
            let unchanged = live_rt.id == title
                && live_rt.description == description
                && live_rt.categories == categories
                && live_fields == desired_fields;

            if unchanged {
                outcomes.push(ApplyOutcome {
                    uid_ref,
                    keeper_uid: live_rt.record_type_id.to_string(),
                    action: "noop".to_string(),
                    details,
                });
            } else {
                let updated_id = keeper
                    .vault()
                    .record_types()
                    .update(
                        live_rt.record_type_id,
                        &title,
                        &fields,
                        &description,
                        &categories,
                    )
                    .await
                    .map_err(sdk_to_km_error)?;
                outcomes.push(ApplyOutcome {
                    uid_ref,
                    keeper_uid: updated_id.to_string(),
                    action: "update".to_string(),
                    details,
                });
            }
        } else {
            let created_id = keeper
                .vault()
                .record_types()
                .create(&title, &fields, &description, &categories)
                .await
                .map_err(sdk_to_km_error)?;
            outcomes.push(ApplyOutcome {
                uid_ref,
                keeper_uid: created_id.to_string(),
                action: "create".to_string(),
                details,
            });
        }
    }

    Ok(outcomes)
}

pub(crate) fn resolve_attachment_path(
    raw_path: &str,
    workdir: Option<&Path>,
) -> Result<PathBuf, KmError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(KmError::manifest(
            "source_path must be a non-empty relative path beneath the manifest directory",
        ));
    }
    let Some(base_dir) = workdir else {
        return Err(KmError::manifest(format!(
            "source_path '{}' requires an explicit manifest directory (unanchored resolution is prohibited)",
            redact_str(trimmed)
        )));
    };
    let rel = Path::new(trimmed);
    if rel.is_absolute() {
        return Err(KmError::manifest(format!(
            "source_path '{}' must be relative to the manifest directory; absolute paths are rejected",
            redact_str(trimmed)
        )));
    }

    let mut normal_parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => normal_parts.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(KmError::manifest(format!(
                    "source_path '{}' must stay within the manifest directory ('..' and root prefixes are rejected)",
                    redact_str(trimmed)
                )));
            }
        }
    }
    if normal_parts.is_empty() {
        return Err(KmError::manifest(format!(
            "source_path '{}' must point to a regular file beneath the manifest directory",
            redact_str(trimmed)
        )));
    }

    let canon_base = km_core::boundaries::fs::canonicalize_path(base_dir).map_err(|e| {
        KmError::capability(
            format!(
                "manifest directory '{}' is not accessible: {}",
                redact_str(&base_dir.display().to_string()),
                redact_str(&e.to_string())
            ),
            Some("ensure the manifest resides in an existing local directory".to_string()),
        )
    })?;
    let base_meta = km_core::boundaries::fs::stat_follow(&canon_base).map_err(|e| {
        KmError::capability(
            format!(
                "manifest directory '{}' metadata error: {}",
                redact_str(&base_dir.display().to_string()),
                redact_str(&e.to_string())
            ),
            None,
        )
    })?;
    if !base_meta.is_dir() {
        return Err(KmError::manifest(format!(
            "manifest base path '{}' is not a directory",
            redact_str(&base_dir.display().to_string())
        )));
    }

    let mut cur = canon_base.clone();
    for (idx, seg) in normal_parts.iter().enumerate() {
        cur.push(seg);
        let meta = km_core::boundaries::fs::stat_nofollow(&cur).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                KmError::capability(
                    format!(
                        "local source_path '{}' does not exist beneath manifest directory",
                        redact_str(trimmed)
                    ),
                    Some(
                        "ensure source_path points to an existing regular file beneath the manifest directory"
                            .to_string(),
                    ),
                )
            } else {
                KmError::capability(
                    format!(
                        "local source_path '{}' could not be inspected: {}",
                        redact_str(trimmed),
                        redact_str(&e.to_string())
                    ),
                    None,
                )
            }
        })?;
        if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
            return Err(KmError::manifest(format!(
                "source_path '{}' resolves through a symlink, which is rejected",
                redact_str(trimmed)
            )));
        }
        let is_last = idx + 1 == normal_parts.len();
        if is_last {
            if !meta.file_type().is_file() {
                return Err(KmError::manifest(format!(
                    "source_path '{}' must reference a regular file",
                    redact_str(trimmed)
                )));
            }
        } else if !meta.file_type().is_dir() {
            return Err(KmError::manifest(format!(
                "source_path '{}' traverses non-directory intermediate component",
                redact_str(trimmed)
            )));
        }
    }

    let canon_target = km_core::boundaries::fs::canonicalize_path(&cur).map_err(|e| {
        KmError::capability(
            format!(
                "source_path '{}' canonicalization failed: {}",
                redact_str(trimmed),
                redact_str(&e.to_string())
            ),
            None,
        )
    })?;
    if !canon_target.starts_with(&canon_base) || canon_target == canon_base {
        return Err(KmError::manifest(format!(
            "source_path '{}' escapes the manifest directory",
            redact_str(trimmed)
        )));
    }
    Ok(canon_target)
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_vault_attachments(
    keeper: &Keeper,
    manifest: &VaultManifestV1,
    record_kuid_by_ref: &HashMap<String, String>,
    already_deleted_uids: &HashSet<String>,
    workdir: Option<&Path>,
    allow_delete: bool,
    dry_run: bool,
    mut checkpoint: Option<&mut ApplyCheckpoint>,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let mut desired_entries: Vec<(String, String, Map<String, Value>)> = Vec::new();
    for (idx, att_val) in manifest.attachments.iter().enumerate() {
        let Some(obj) = att_val.as_object() else {
            continue;
        };
        let uref = obj
            .get("uid_ref")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("attachment.{idx}"));
        let rec_ref = obj
            .get("record_uid_ref")
            .or_else(|| obj.get("record_uid"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        desired_entries.push((uref, rec_ref, obj.clone()));
    }
    for rec in &manifest.records {
        if let Some(atts) = rec.extra.get("attachments").and_then(Value::as_array) {
            for (idx, att_val) in atts.iter().enumerate() {
                if let Some(obj) = att_val.as_object() {
                    let uref = obj
                        .get("uid_ref")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| format!("{}.att.{idx}", rec.uid_ref));
                    desired_entries.push((uref, rec.uid_ref.clone(), obj.clone()));
                }
            }
        }
    }

    if desired_entries.is_empty() {
        return Ok(Vec::new());
    }

    let mut outcomes = Vec::new();
    let mut live_uid_map = record_kuid_by_ref.clone();
    if !dry_run {
        let missing_ref = desired_entries.iter().any(|(_, rr, _)| {
            let leaf = strip_prefix_ref(rr, "keeper-vault:records:");
            !leaf.is_empty() && !live_uid_map.contains_key(leaf)
        });
        if missing_ref {
            if let Ok(live_recs) = keeper.vault().records().list().await {
                for r in &live_recs {
                    if let Some(m) = extract_marker_from_sdk_record(r) {
                        if let Some(u) = m.get("uid_ref").and_then(Value::as_str) {
                            live_uid_map
                                .entry(u.trim().to_string())
                                .or_insert_with(|| r.uid.clone());
                        }
                    }
                }
            }
        }
    }

    // Validate local paths / inline content up front before mutating attachments.
    enum AttachmentSource {
        LocalFile(PathBuf, u64),
        InlineBytes(Vec<u8>),
    }
    struct PreparedAttachment {
        uid_ref: String,
        record_kuid: String,
        name: String,
        title: Option<String>,
        mime_type: Option<String>,
        expected_sha256: String,
        source: AttachmentSource,
    }

    let mut prepared = Vec::with_capacity(desired_entries.len());
    for (uid_ref, raw_rec_ref, obj) in desired_entries {
        let leaf_ref = strip_prefix_ref(&raw_rec_ref, "keeper-vault:records:");
        if leaf_ref.is_empty() {
            return Err(KmError::capability(
                format!("attachment '{uid_ref}' missing record_uid_ref"),
                None,
            ));
        }
        let record_kuid = live_uid_map
            .get(leaf_ref)
            .cloned()
            .unwrap_or_else(|| leaf_ref.to_string());

        let raw_path = ["source_path", "path", "file_path"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str).map(str::trim))
            .filter(|s| !s.is_empty());
        let inline_b64 = obj
            .get("content_base64")
            .or_else(|| obj.get("data_base64"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let inline_text = obj
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());

        let (source, expected_sha256, fallback_name) = if let Some(b64) = inline_b64 {
            let bytes = BASE64_STANDARD.decode(b64.trim()).map_err(|e| {
                KmError::capability(
                    format!("attachment '{uid_ref}' invalid content_base64: {e}"),
                    None,
                )
            })?;
            let digest = verify_and_hash_attachment_bytes(&obj, &uid_ref, &bytes)?;
            (AttachmentSource::InlineBytes(bytes), digest, uid_ref.clone())
        } else if let Some(txt) = inline_text {
            let bytes = txt.as_bytes().to_vec();
            let digest = verify_and_hash_attachment_bytes(&obj, &uid_ref, &bytes)?;
            (AttachmentSource::InlineBytes(bytes), digest, uid_ref.clone())
        } else if let Some(sp) = raw_path {
            let resolved = resolve_attachment_path(sp, workdir)?;
            let bytes =
                km_schema::read_bytes_nofollow_bounded(&resolved, 64 * 1024 * 1024, "attachment")
                    .map_err(|e| {
                        KmError::capability(
                            format!(
                                "attachment '{uid_ref}' failed reading '{}': {}",
                                redact_str(&resolved.display().to_string()),
                                redact_str(&e.to_string())
                            ),
                            None,
                        )
                    })?;
            let digest = verify_and_hash_attachment_bytes(&obj, &uid_ref, &bytes)?;
            let fname = resolved
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&uid_ref)
                .to_string();
            (
                AttachmentSource::LocalFile(resolved, bytes.len() as u64),
                digest,
                fname,
            )
        } else {
            return Err(KmError::capability(
                format!("attachment '{uid_ref}' lacks a valid local source_path or inline content"),
                Some("specify source_path or content on the attachment entry".to_string()),
            ));
        };

        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or(fallback_name);
        let title = obj
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let mime_type = obj
            .get("mime_type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        prepared.push(PreparedAttachment {
            uid_ref,
            record_kuid,
            name,
            title,
            mime_type,
            expected_sha256,
            source,
        });
    }

    if dry_run {
        for item in prepared {
            let mut details = Map::new();
            details.insert("dry_run".to_string(), Value::Bool(true));
            details.insert(
                "record_uid".to_string(),
                Value::String(item.record_kuid.clone()),
            );
            details.insert("name".to_string(), Value::String(item.name));
            outcomes.push(ApplyOutcome {
                uid_ref: item.uid_ref,
                keeper_uid: String::new(),
                action: "create".to_string(),
                details,
            });
        }
        return Ok(outcomes);
    }

    let mut files_by_record: HashMap<String, Vec<keeper_sdk::File>> = HashMap::new();
    let mut kept_file_uids_by_record: HashMap<String, HashSet<String>> = HashMap::new();

    for item in prepared {
        if !files_by_record.contains_key(&item.record_kuid) {
            let existing = keeper
                .vault()
                .files()
                .list(&item.record_kuid)
                .await
                .map_err(sdk_to_km_error)?;
            files_by_record.insert(item.record_kuid.clone(), existing);
        }
        let expected_size = match &item.source {
            AttachmentSource::LocalFile(_, sz) => *sz,
            AttachmentSource::InlineBytes(b) => b.len() as u64,
        };
        let existing_list = files_by_record
            .get(&item.record_kuid)
            .cloned()
            .unwrap_or_default();
        let matching_files: Vec<&keeper_sdk::File> = existing_list
            .iter()
            .filter(|f| f.name == item.name)
            .collect();
        let same_name = if matching_files.len() == 1 {
            Some(matching_files[0])
        } else {
            None
        };

        let mut details = Map::new();
        details.insert("dry_run".to_string(), Value::Bool(false));
        details.insert(
            "record_uid".to_string(),
            Value::String(item.record_kuid.clone()),
        );
        details.insert("name".to_string(), Value::String(item.name.clone()));

        let title_matches = same_name.is_some_and(|hit| match item.title.as_deref() {
            Some(t) => hit.title.as_deref() == Some(t),
            None => true,
        });
        let existing_sha256 = match same_name {
            Some(hit) if hit.size == expected_size && title_matches => {
                let (existing_bytes, _meta) = keeper
                    .vault()
                    .files()
                    .download(&hit.uid)
                    .await
                    .map_err(sdk_to_km_error)?;
                Some(hex::encode(Sha256::digest(&existing_bytes)))
            }
            _ => None,
        };
        let decision = decide_attachment_reconcile(
            matching_files.len(),
            same_name.map(|h| h.size),
            expected_size,
            title_matches,
            existing_sha256.as_deref(),
            &item.expected_sha256,
            &item.name,
            &item.record_kuid,
        )?;
        if decision == AttachmentReconcileDecision::Noop {
            let hit = same_name.expect("single matching attachment required for noop");
            kept_file_uids_by_record
                .entry(item.record_kuid.clone())
                .or_default()
                .insert(hit.uid.clone());
            outcomes.push(ApplyOutcome {
                uid_ref: item.uid_ref,
                keeper_uid: hit.uid.clone(),
                action: "noop".to_string(),
                details,
            });
            continue;
        }

        let uploaded = match item.source {
            AttachmentSource::LocalFile(path, _) => {
                let mut up = keeper
                    .vault()
                    .files()
                    .upload(&item.record_kuid)
                    .file(&path)
                    .await
                    .map_err(sdk_to_km_error)?
                    .name(&item.name);
                if let Some(ref t) = item.title {
                    up = up.title(t);
                }
                if let Some(ref mt) = item.mime_type {
                    up = up.mime_type(mt);
                }
                up.save().await.map_err(sdk_to_km_error)?
            }
            AttachmentSource::InlineBytes(bytes) => {
                let mut up = keeper
                    .vault()
                    .files()
                    .upload(&item.record_kuid)
                    .name(&item.name)
                    .data(bytes);
                if let Some(ref t) = item.title {
                    up = up.title(t);
                }
                if let Some(ref mt) = item.mime_type {
                    up = up.mime_type(mt);
                }
                up.save().await.map_err(sdk_to_km_error)?
            }
        };

        let att_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
        let action = if let Some(stale_same_name) = same_name {
            let stale_ev = crate::write_gate::ProviderWriteEvidence::mint(
                att_scope.tenant_id.clone(),
                att_scope.mc_context_id.clone(),
                "attachment",
                &stale_same_name.uid,
                0,
                true,
                crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
            );
            let stale_intent = serde_json::json!({
                "record_uid": item.record_kuid,
                "stale_file_uid": stale_same_name.uid,
            });
            crate::write_gate::execute_record_delete(
                &att_scope,
                &stale_ev,
                &stale_same_name.uid,
                Some(0),
                &stale_intent,
                || async {
                    keeper
                        .vault()
                        .files()
                        .delete(&item.record_kuid, &stale_same_name.uid)
                        .await
                        .map_err(sdk_to_km_error)
                },
            )
            .await?;
            let stale_rec_ev = crate::write_gate::ProviderWriteEvidence::mint(
                att_scope.tenant_id.clone(),
                att_scope.mc_context_id.clone(),
                "attachment_record",
                &stale_same_name.uid,
                0,
                true,
                crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
            );
            if let Err(err) = crate::write_gate::execute_record_delete(
                &att_scope,
                &stale_rec_ev,
                &stale_same_name.uid,
                Some(0),
                &stale_intent,
                || async {
                    keeper
                        .vault()
                        .records()
                        .delete(&stale_same_name.uid)
                        .await
                        .map_err(sdk_to_km_error)
                },
            )
            .await
            {
                // Tolerate delete failure on orphaned attachment.
                eprintln!("warning: failed to delete stale attachment {}: {}", stale_same_name.uid, redact_str(&err.to_string()));
            }
            "update"
        } else {
            "create"
        };

        kept_file_uids_by_record
            .entry(item.record_kuid.clone())
            .or_default()
            .insert(uploaded.uid.clone());
        if let Some(cp) = checkpoint.as_deref_mut() {
            cp.record_applied(&item.uid_ref);
        }

        outcomes.push(ApplyOutcome {
            uid_ref: item.uid_ref,
            keeper_uid: uploaded.uid,
            action: action.to_string(),
            details,
        });
    }

    if allow_delete {
        let att_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
        for (rec_kuid, existing_files) in files_by_record {
            let kept = kept_file_uids_by_record
                .get(&rec_kuid)
                .cloned()
                .unwrap_or_default();
            for f in existing_files {
                if kept.contains(&f.uid) || already_deleted_uids.contains(&f.uid) {
                    continue;
                }
                let del_ev = crate::write_gate::ProviderWriteEvidence::mint(
                    att_scope.tenant_id.clone(),
                    att_scope.mc_context_id.clone(),
                    "attachment",
                    &f.uid,
                    0,
                    true,
                    crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                );
                let del_intent = serde_json::json!({
                    "record_uid": rec_kuid,
                    "file_uid": f.uid,
                });
                crate::write_gate::execute_record_delete(
                    &att_scope,
                    &del_ev,
                    &f.uid,
                    Some(0),
                    &del_intent,
                    || async {
                        keeper
                            .vault()
                            .files()
                            .delete(&rec_kuid, &f.uid)
                            .await
                            .map_err(sdk_to_km_error)
                    },
                )
                .await?;
                let rec_ev = crate::write_gate::ProviderWriteEvidence::mint(
                    att_scope.tenant_id.clone(),
                    att_scope.mc_context_id.clone(),
                    "attachment_record",
                    &f.uid,
                    0,
                    true,
                    crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                );
                if let Err(err) = crate::write_gate::execute_record_delete(
                    &att_scope,
                    &rec_ev,
                    &f.uid,
                    Some(0),
                    &del_intent,
                    || async {
                        keeper
                            .vault()
                            .records()
                            .delete(&f.uid)
                            .await
                            .map_err(sdk_to_km_error)
                    },
                )
                .await
                {
                    // Tolerate delete failure on target attachment.
                    eprintln!("warning: failed to delete matched attachment {}: {}", f.uid, redact_str(&err.to_string()));
                }
                let mut details = Map::new();
                details.insert("dry_run".to_string(), Value::Bool(false));
                details.insert("record_uid".to_string(), Value::String(rec_kuid.clone()));
                details.insert("name".to_string(), Value::String(f.name.clone()));
                outcomes.push(ApplyOutcome {
                    uid_ref: format!("attachment:{}", f.uid),
                    keeper_uid: f.uid,
                    action: "delete".to_string(),
                    details,
                });
            }
        }
    }

    Ok(outcomes)
}

fn index_ksm_doc_apps(doc: Option<&Value>) -> HashMap<String, Map<String, Value>> {
    let mut map = HashMap::new();
    let Some(arr) = doc.and_then(|d| d.get("apps")).and_then(Value::as_array) else {
        return map;
    };
    for item in arr {
        if let Some(obj) = item.as_object() {
            if let Some(uref) = obj
                .get("uid_ref")
                .and_then(Value::as_str)
                .map(|s| strip_prefix_ref(s, "keeper-ksm:apps:"))
                .filter(|s| !s.is_empty())
            {
                map.insert(uref.to_string(), obj.clone());
            }
        }
    }
    map
}

fn collect_ksm_admin_refs(src: &Map<String, Value>, out: &mut BTreeSet<String>) {
    if let Some(owner) = src
        .get("owner_user_uid_ref")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let cleaned = strip_prefix_ref(owner, "keeper-enterprise:users:");
        if !cleaned.is_empty() {
            out.insert(cleaned.to_ascii_lowercase());
        }
    }
    for key in ["admin_users", "co_admins", "user_grants"] {
        if let Some(arr) = src.get(key).and_then(Value::as_array) {
            for v in arr {
                if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    let cleaned = strip_prefix_ref(s, "keeper-enterprise:users:");
                    if !cleaned.is_empty() {
                        out.insert(cleaned.to_ascii_lowercase());
                    }
                }
            }
        }
    }
}

async fn reconcile_ksm_app_admins(
    keeper: &Keeper,
    app_uid: &str,
    after: &Map<String, Value>,
    before: &Map<String, Value>,
    doc_app: Option<&Map<String, Value>>,
    allow_delete: bool,
) -> Result<(), KmError> {
    let mut desired = BTreeSet::new();
    collect_ksm_admin_refs(after, &mut desired);
    if let Some(da) = doc_app {
        collect_ksm_admin_refs(da, &mut desired);
    }

    let mut previous = BTreeSet::new();
    collect_ksm_admin_refs(before, &mut previous);

    if desired.is_empty() && previous.is_empty() {
        return Ok(());
    }

    // Resolve any non-email enterprise user references if needed.
    let needs_ent_lookup = desired
        .iter()
        .chain(previous.iter())
        .any(|s| !s.contains('@'));
    let mut email_by_id: HashMap<String, String> = HashMap::new();
    if needs_ent_lookup {
        let users = keeper.enterprise().users_api().list().await.map_err(sdk_to_km_error)?;
        for u in users {
            email_by_id.insert(
                u.enterprise_user_id.to_string(),
                u.username.trim().to_ascii_lowercase(),
            );
        }
    }
    let resolve_email = |raw: &str| -> Option<String> {
        if raw.contains('@') {
            Some(raw.to_string())
        } else {
            email_by_id.get(raw).cloned()
        }
    };

    let mut desired_emails = BTreeSet::new();
    for r in &desired {
        let email = resolve_email(r).ok_or_else(|| {
            KmError::capability(
                format!(
                    "KSM app '{app_uid}' admin reference '{}' could not be resolved to an enterprise email",
                    redact_str(r)
                ),
                None,
            )
        })?;
        desired_emails.insert(email);
    }
    let mut previous_emails = BTreeSet::new();
    for r in &previous {
        if let Some(email) = resolve_email(r) {
            previous_emails.insert(email);
        }
    }

    for email in &desired_emails {
        keeper.vault().applications().grant(app_uid, email).await.map_err(sdk_to_km_error)?;
    }
    if allow_delete || !previous_emails.is_empty() {
        for old_email in previous_emails.difference(&desired_emails) {
            keeper
                .vault()
                .applications()
                .revoke(app_uid, old_email)
                .await
                .map_err(sdk_to_km_error)?;
        }
    }
    Ok(())
}

pub(crate) fn extract_marker_from_sdk_record(rec: &Record) -> Option<Map<String, Value>> {
    for cf in &rec.custom_fields {
        if is_ownership_marker_label(&cf.label) || is_ownership_marker_label(&cf.field_type) {
            if let Some(raw) = cf.first_value_str() {
                if let Some(m) = decode_marker(raw) {
                    return Some(m);
                }
            }
        }
    }
    None
}

fn sdk_record_to_live_record(rec: &Record, preferred_folder_uid: Option<&str>) -> LiveRecord {
    let norm_type = normalize_vault_record_type(&rec.record_type);
    let marker = extract_marker_from_sdk_record(rec);

    let mut payload = Map::new();
    payload.insert("type".to_string(), Value::String(norm_type.clone()));
    payload.insert("title".to_string(), Value::String(rec.title.clone()));
    if let Some(ref n) = rec.notes {
        if !n.is_empty() {
            payload.insert("notes".to_string(), Value::String(n.clone()));
        }
    }

    let mut fields_arr = Vec::new();
    for f in &rec.fields {
        let mut f_obj = Map::new();
        f_obj.insert(
            "type".to_string(),
            Value::String(normalize_vault_field_type(&f.field_type)),
        );
        if !f.label.trim().is_empty() {
            f_obj.insert("label".to_string(), Value::String(f.label.trim().to_string()));
        }
        f_obj.insert("value".to_string(), Value::Array(f.value.clone()));
        fields_arr.push(Value::Object(f_obj));
    }
    if !fields_arr.is_empty() {
        payload.insert("fields".to_string(), Value::Array(fields_arr));
    }

    let mut custom_arr = Vec::new();
    let mut custom_fields_map = Map::new();
    for cf in &rec.custom_fields {
        if is_vault_marker_label(&cf.label) || is_vault_marker_label(&cf.field_type) {
            if is_ownership_marker_label(&cf.label) || is_ownership_marker_label(&cf.field_type) {
                if let Some(raw) = cf.first_value_str() {
                    custom_fields_map
                        .entry(MARKER_FIELD_LABEL.to_string())
                        .or_insert_with(|| Value::String(raw.to_string()));
                }
            }
            continue;
        }
        let mut c_obj = Map::new();
        c_obj.insert(
            "type".to_string(),
            Value::String(normalize_vault_field_type(&cf.field_type)),
        );
        if !cf.label.trim().is_empty() {
            c_obj.insert("label".to_string(), Value::String(cf.label.trim().to_string()));
        }
        c_obj.insert("value".to_string(), Value::Array(cf.value.clone()));
        custom_arr.push(Value::Object(c_obj));
    }
    if !custom_arr.is_empty() {
        payload.insert("custom".to_string(), Value::Array(custom_arr));
    }
    if !custom_fields_map.is_empty() {
        payload.insert("custom_fields".to_string(), Value::Object(custom_fields_map));
    }

    let folder_uid = preferred_folder_uid
        .filter(|pf| rec.folder_uids.iter().any(|u| u == *pf))
        .map(ToOwned::to_owned)
        .or_else(|| rec.folder_uid.clone());

    LiveRecord {
        keeper_uid: rec.uid.clone(),
        title: rec.title.clone(),
        resource_type: norm_type,
        folder_uid,
        payload,
        marker,
        owned: rec.owner,
    }
}

fn resolve_live_ksm_app_uid_ref(
    app_uid: &str,
    app_name: &str,
    marker: Option<&Map<String, Value>>,
    manifest_name: &str,
    desired_apps_by_name: &HashMap<String, String>,
) -> String {
    if let Some(m) = marker {
        let m_uid = m
            .get("uid_ref")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let m_type = m
            .get("resource_type")
            .and_then(Value::as_str)
            .unwrap_or("");
        let m_manifest = m.get("manifest").and_then(Value::as_str).unwrap_or("");
        if !m_uid.is_empty()
            && m_type == "ksm_app"
            && (manifest_name.is_empty() || m_manifest.is_empty() || m_manifest == manifest_name)
        {
            return m_uid.to_string();
        }
    }
    if !app_name.is_empty() {
        if let Some(desired_ref) = desired_apps_by_name.get(&app_name.to_lowercase()) {
            return desired_ref.clone();
        }
    }
    app_uid.to_string()
}

fn strip_prefix_ref<'a>(raw: &'a str, prefix: &str) -> &'a str {
    raw.strip_prefix(prefix).unwrap_or(raw).trim()
}

fn extract_share_refs(change: &Change) -> (String, String) {
    if let Some(kuid) = change.keeper_uid.as_deref() {
        if let Some((a, s)) = kuid.split_once('|') {
            if !a.is_empty() && !s.is_empty() {
                return (a.to_string(), s.to_string());
            }
        }
    }
    let src = if !change.after.is_empty() {
        &change.after
    } else {
        &change.before
    };
    let app_raw = src
        .get("app_uid_ref")
        .and_then(Value::as_str)
        .unwrap_or("");
    let sec_raw = src
        .get("record_uid_ref")
        .or_else(|| src.get("secret_uid_ref"))
        .or_else(|| src.get("shared_folder_uid_ref"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let app = strip_prefix_ref(app_raw, "keeper-ksm:apps:").to_string();
    let sec = sec_raw
        .strip_prefix("keeper-vault:records:")
        .or_else(|| sec_raw.strip_prefix("keeper-vault:shared_folders:"))
        .or_else(|| sec_raw.strip_prefix("keeper-vault:shared-folders:"))
        .or_else(|| sec_raw.strip_prefix("keeper-vault-sharing:shared_folders:"))
        .unwrap_or(sec_raw)
        .trim()
        .to_string();
    (app, sec)
}

fn validate_ksm_client_id_for_delete(cli_id: &str) -> Result<String, KmError> {
    let trimmed = cli_id.trim();
    if trimmed.is_empty() {
        return Err(KmError::capability(
            "KSM client delete requires a non-empty client ID",
            None,
        ));
    }
    if trimmed.eq_ignore_ascii_case("all") || trimmed == "*" {
        return Err(KmError::capability(
            format!(
                "refusing KSM client delete with wildcard/reserved selector '{trimmed}'; specify an exact client ID"
            ),
            None,
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(KmError::capability(
            "KSM client delete ID must not contain whitespace or control characters",
            None,
        ));
    }
    Ok(trimmed.to_string())
}

fn extract_client_delete_ids(
    change: &Change,
    app_uid_by_ref: &HashMap<String, String>,
) -> Result<(String, String), KmError> {
    if let Some(kuid) = change.keeper_uid.as_deref() {
        if let Some((a, c)) = kuid.split_once('|') {
            if !a.trim().is_empty() && !c.trim().is_empty() {
                let safe_c = validate_ksm_client_id_for_delete(c)?;
                return Ok((a.trim().to_string(), safe_c));
            }
        }
    }
    let app_raw = change
        .before
        .get("app_uid_ref")
        .or_else(|| change.after.get("app_uid_ref"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let app_leaf = strip_prefix_ref(app_raw, "keeper-ksm:apps:");
    let app_uid = app_uid_by_ref
        .get(app_leaf)
        .cloned()
        .unwrap_or_else(|| app_leaf.to_string());
    let raw_cli_id = change
        .before
        .get("short_id")
        .or_else(|| change.before.get("client_id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if app_uid.is_empty() {
        return Err(KmError::capability(
            "KSM client delete requires resolvable app UID and exact client ID",
            None,
        ));
    }
    let cli_id = validate_ksm_client_id_for_delete(raw_cli_id)?;
    Ok((app_uid, cli_id))
}

fn all_ksm_changes_ordered(plan: &Plan) -> Vec<Change> {
    let ordered = plan.ordered();
    let mut seen = HashSet::new();
    for c in &ordered {
        seen.insert((
            c.kind.as_str(),
            c.uid_ref.clone(),
            c.resource_type.clone(),
            c.title.clone(),
        ));
    }
    let mut out = ordered;
    for c in &plan.changes {
        let sig = (
            c.kind.as_str(),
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

fn mask_ots_share_url(url: &str) -> String {
    match url.split_once('#') {
        Some((prefix, _)) => format!("{prefix}#[REDACTED]"),
        None => "https://keepersecurity.com/vault/share/#[REDACTED]".to_string(),
    }
}

fn nsf_trash_kind_label(kind: NsfTrashItemKind) -> &'static str {
    match kind {
        NsfTrashItemKind::Record => "record",
        NsfTrashItemKind::Folder => "folder",
        _ => "other",
    }
}

fn record_revision_to_entry(rev: &RecordRevision, fallback_uid: &str) -> RecordRevisionEntry {
    match rev.record.as_ref() {
        Some(rec) => RecordRevisionEntry {
            uid: rec.uid.clone(),
            version: rev.version,
            revision: rev.revision,
            current: rev.current,
            modified_ms: rev.modified_ms,
            title: Some(rec.title.clone()),
            record_type: Some(rec.record_type.clone()),
            decrypted: true,
        },
        None => RecordRevisionEntry {
            uid: fallback_uid.to_string(),
            version: rev.version,
            revision: rev.revision,
            current: rev.current,
            modified_ms: rev.modified_ms,
            title: None,
            record_type: None,
            decrypted: false,
        },
    }
}

fn summarize_vault_event(ev: &VaultEvent) -> String {
    match ev {
        VaultEvent::Sync(sync) => format!("vault_sync(full_sync={})", sync.full_sync),
        VaultEvent::SharingRequest(_) => "sharing_request".to_string(),
        VaultEvent::SharingNotice(notice) => {
            match notice.action.as_deref().filter(|a| !a.is_empty()) {
                Some(act) => format!("sharing_notice(action={})", redact_str(act)),
                None => "sharing_notice".to_string(),
            }
        }
        VaultEvent::ShareAccepted(_) => "share_accepted".to_string(),
        VaultEvent::ShareDenied(_) => "share_denied".to_string(),
        VaultEvent::SharedFolder(_) => "shared_folder".to_string(),
        VaultEvent::DeviceApproved(_) => "device_approved".to_string(),
        VaultEvent::DeviceApprovalRequest(_) => "device_approval_request".to_string(),
        VaultEvent::DeviceVerified(_) => "device_verified".to_string(),
        VaultEvent::MasterPasswordChanged => "master_password_changed".to_string(),
        VaultEvent::TwoFactorChanged => "two_factor_changed".to_string(),
        VaultEvent::UserLocked(_) => "user_locked".to_string(),
        VaultEvent::DeviceLocked(_) => "device_locked".to_string(),
        VaultEvent::UsernameChanged(_) => "username_changed".to_string(),
        // Rule 0: never format `ReceivedTotp` payload, which carries live 2FA codes.
        VaultEvent::ReceivedTotp(_) => "received_totp".to_string(),
        VaultEvent::EmailAccepted => "email_accepted".to_string(),
        VaultEvent::UserCreated(_) => "user_created".to_string(),
        VaultEvent::ImportPassword(_) => "import_password".to_string(),
        VaultEvent::Unknown { command, .. } => format!("unknown({})", redact_str(command)),
        _ => "vault_event".to_string(),
    }
}

fn summarize_security_event(ev: &SecurityEvent) -> String {
    match ev {
        SecurityEvent::MasterPasswordChanged => "security:master_password_changed".to_string(),
        SecurityEvent::UserLocked(reason) => {
            format!("security:user_locked({})", redact_str(reason))
        }
        SecurityEvent::DeviceLocked(reason) => {
            format!("security:device_locked({})", redact_str(reason))
        }
        SecurityEvent::TwoFactorChanged => "security:two_factor_changed".to_string(),
    }
}

fn classify_already_trashed_purge_target(trimmed: &str, deleted_uids: &[&str]) -> Option<KmError> {
    if let Some(&exact) = deleted_uids.iter().find(|&&u| u == trimmed) {
        return Some(KmError::capability(
            format!(
                "record {exact} is already in Vault trash; Keeper API only supports emptying all trashed records at once via 'trash purge --all' (purge_deleted_records)"
            ),
            Some("use 'trash purge --all --auto-approve' on dedicated tenants to empty Vault trash".to_string()),
        ));
    }
    let prefix_matches: Vec<&str> = deleted_uids
        .iter()
        .copied()
        .filter(|u| u.starts_with(trimmed))
        .collect();
    match prefix_matches.as_slice() {
        [] => None,
        [single] => Some(KmError::capability(
            format!(
                "record {single} is already in Vault trash; Keeper API only supports emptying all trashed records at once via 'trash purge --all' (purge_deleted_records)"
            ),
            Some("use 'trash purge --all --auto-approve' on dedicated tenants to empty Vault trash".to_string()),
        )),
        many => Some(KmError::capability(
            format!(
                "UID prefix '{}' matches {} trashed records — specify the full 22-character UID or use 'trash purge --all'",
                redact_str(trimmed),
                many.len()
            ),
            Some("specify the full 22-character record UID".to_string()),
        )),
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::items_after_test_module)]
mod tests {
    use super::*;

    #[test]
    fn update_preserves_all_secondary_reserved_markers_and_rejects_user_reserved() {
        let secondary_labels = [
            "_keeper_manifest",
            "__keeper_manifest",
            "keeper_manifest",
            "keeper_declarative_payload",
            "km_policy_payload",
            "__km_mcp_agent_uid",
            "keeper_manifest_email",
            "__email_config__",
            "keeper_manifest_policy",
            "keeper_manifest_sha256",
        ];
        let mut raw_entries: Vec<(&str, &str, Vec<Value>)> = vec![
            (
                "text",
                MARKER_FIELD_LABEL,
                vec![json!(r#"{"manager":"keeper-manifest"}"#)],
            ),
            ("text", "user_old", vec![json!("old")]),
        ];
        for lbl in secondary_labels {
            raw_entries.push(("text", lbl, vec![json!(format!("val:{lbl}"))]));
        }
        // Also ensure a multi-value secondary marker is preserved intact
        raw_entries.push((
            "text",
            "$text:keeper_manifest_policy",
            vec![json!("p1"), json!("p2")],
        ));

        let preserved = collect_preserved_secondary_markers_from_tuples(
            raw_entries
                .iter()
                .map(|(ft, lbl, vals)| (*ft, *lbl, vals.as_slice())),
        );
        let preserved_labels: Vec<&str> = preserved.iter().map(|(_, l, _)| l.as_str()).collect();
        for lbl in secondary_labels {
            assert!(
                preserved_labels.contains(&lbl),
                "expected secondary marker '{lbl}' to be preserved"
            );
        }
        assert!(preserved_labels.contains(&"$text:keeper_manifest_policy"));
        assert!(!preserved_labels.contains(&MARKER_FIELD_LABEL));
        assert!(!preserved_labels.contains(&"user_old"));

        // User custom entries cannot supply reserved markers (including $type: prefix)
        assert!(validate_and_collect_user_custom_entries(&[json!({
            "type": "text",
            "label": "keeper_declarative_manager",
            "value": ["spoof"]
        })])
        .is_err());
        assert!(validate_and_collect_user_custom_entries(&[json!({
            "type": "text",
            "label": "$text:keeper_declarative_manager",
            "value": ["spoof"]
        })])
        .is_err());
        assert!(validate_and_collect_user_custom_entries(&[json!({
            "type": "text",
            "label": "__keeper_manifest",
            "value": ["spoof"]
        })])
        .is_err());
        assert!(validate_and_collect_user_custom_entries(&[json!({
            "type": "text",
            "label": "---",
            "value": ["bad"]
        })])
        .is_err());
        assert!(validate_and_collect_user_custom_entries(&[
            json!({"type": "text", "label": "API-Key", "value": ["a"]}),
            json!({"type": "text", "label": "api key", "value": ["b"]}),
        ])
        .is_err());

        let valid = validate_and_collect_user_custom_entries(&[
            json!({"type": "text", "label": "秘密", "value": ["s1"]}),
            json!({"type": "text", "key": "机密", "value": ["s2"]}),
        ])
        .expect("distinct non-Latin labels must pass");
        assert_eq!(valid.len(), 2);
        assert_eq!(valid[0].1, "秘密");
        assert_eq!(valid[1].1, "机密");
    }

    #[test]
    fn multivalue_patch_unifies_key_name_label_unicode_and_preserved_markers() {
        let mut raw = json!({
            "fields": [
                {"type": "text", "label": "Пароль", "value": ["seed"]}
            ],
            "custom": [
                {"type": "text", "key": "env_tags", "value": ["a"]},
                {"type": "text", "label": "keeper_manifest_policy", "value": ["p1"]}
            ]
        });
        apply_multivalue_v3_patch(
            &mut raw,
            &[(
                "text".to_string(),
                "пароль".to_string(),
                vec![json!("v1"), json!("v2")],
            )],
            &[(
                "text".to_string(),
                "ENV_TAGS".to_string(),
                vec![json!("a"), json!("b")],
            )],
            &[(
                "text".to_string(),
                "keeper_manifest_policy".to_string(),
                vec![json!("p1"), json!("p2")],
            )],
        );
        assert_eq!(
            raw["fields"][0]["value"],
            json!(["v1", "v2"]),
            "Unicode casefold must patch field in place"
        );
        assert_eq!(raw["custom"].as_array().unwrap().len(), 2, "must not duplicate");
        assert_eq!(raw["custom"][0]["value"], json!(["a", "b"]));
        assert_eq!(raw["custom"][1]["value"], json!(["p1", "p2"]));
    }

    #[test]
    fn update_and_create_reject_reserved_aliases_and_fold_nfc_casefold() {
        let reserved_aliases = [
            "keeper declarative manager",
            "keeper-declarative-manager",
            "keeper.declarative.manager",
            "KEEPER:DECLARATIVE:MANAGER",
            "$text:keeper-declarative-manager",
            "$keeper-declarative-manager:foo",
            "keeper\u{200b}_declarative_manager",
            "keeper manifest",
            "keeper-manifest",
            "email config",
            "email-config",
            "km policy payload",
            "km-mcp-agent-uid",
            "keeper-manifest-sha256",
        ];
        for alias in reserved_aliases {
            assert!(
                validate_and_collect_user_custom_entries(&[json!({
                    "type": "text",
                    "label": alias,
                    "value": ["spoof"]
                })])
                .is_err(),
                "custom label alias {:?} must be rejected",
                alias
            );
            assert!(
                validate_and_collect_user_custom_entries(&[json!({
                    "type": alias,
                    "label": "ok_label",
                    "value": ["spoof"]
                })])
                .is_err(),
                "custom type alias {:?} must be rejected",
                alias
            );
        }

        // Disallowed Unicode General Categories (Cc/Cf/Co/Cn) must be rejected
        for bad_label in [
            "API\u{00AD}Key",
            "API\u{061C}Key",
            "API\u{180E}Key",
            "API\u{200B}Key",
            "API\u{0378}Key",
            "API\u{E000}Key",
            "API\u{0007}Key",
        ] {
            assert!(
                validate_and_collect_user_custom_entries(&[json!({
                    "type": "text",
                    "label": bad_label,
                    "value": ["x"]
                })])
                .is_err(),
                "custom label {:?} must be rejected",
                bad_label
            );
        }

        // Duplicate collision across NFC and full Unicode case folding
        for (a, b) in [
            ("Maße", "Masse"),
            ("Straße", "STRASSE"),
            ("Café", "Cafe\u{0301}"),
            ("ﬁle", "file"),
            ("µs", "μs"),
            ("Όσος", "όσοσ"),
        ] {
            assert!(
                validate_and_collect_user_custom_entries(&[
                    json!({"type": "text", "label": a, "value": ["1"]}),
                    json!({"type": "text", "label": b, "value": ["2"]}),
                ])
                .is_err(),
                "expected collision for ({:?}, {:?})",
                a,
                b
            );
        }

        // Primary marker aliases are NOT preserved as secondary; secondary aliases ARE preserved
        let raw_entries: Vec<(&str, &str, Vec<Value>)> = vec![
            ("text", "keeper-declarative-manager", vec![json!("p1")]),
            ("text", "$keeper-declarative-manager:foo", vec![json!("p2")]),
            ("text", "keeper\u{200b}_declarative_manager", vec![json!("p3")]),
            ("text", "keeper-manifest-policy", vec![json!("sec1")]),
            ("text", "email-config", vec![json!("sec2")]),
            ("keeper-manifest-sha256", "sha_alias", vec![json!("sec3")]),
            ("text", "user_normal", vec![json!("u1")]),
        ];
        let preserved = collect_preserved_secondary_markers_from_tuples(
            raw_entries
                .iter()
                .map(|(ft, lbl, vals)| (*ft, *lbl, vals.as_slice())),
        );
        let preserved_labels: Vec<&str> = preserved.iter().map(|(_, l, _)| l.as_str()).collect();
        assert_eq!(
            preserved_labels,
            vec!["keeper-manifest-policy", "email-config", "sha_alias"]
        );

        // apply_multivalue_v3_patch matches NFC + full casefold in place and protects type-stored markers
        let mut raw = json!({
            "fields": [
                {"type": "text", "label": "Cafe\u{0301}", "value": ["old"]}
            ],
            "custom": [
                {"type": "keeper-manifest-policy", "label": "Maße", "value": ["marker"]},
                {"type": "text", "label": "Straße", "value": ["old"]}
            ]
        });
        apply_multivalue_v3_patch(
            &mut raw,
            &[("text".to_string(), "café".to_string(), vec![json!("new")])],
            &[
                ("text".to_string(), "MASSE".to_string(), vec![json!("user")]),
                ("text".to_string(), "STRASSE".to_string(), vec![json!("new_str")]),
            ],
            &[],
        );
        assert_eq!(raw["fields"][0]["value"], json!(["new"]));
        assert_eq!(
            raw["custom"][0]["value"],
            json!(["marker"]),
            "marker stored in type must not be overwritten by user custom field"
        );
        assert_eq!(raw["custom"][1]["value"], json!(["new_str"]));
        assert_eq!(raw["custom"].as_array().unwrap().len(), 3);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "live tenant helper: requires KEEPER_CONFIG, KM_LIVE_DELETE_KSM_APP_UID, and KM_LIVE_DELETE_KSM_APP_TITLE"]
    async fn live_delete_ksm_app_exact_env() {
        let app_uid = std::env::var("KM_LIVE_DELETE_KSM_APP_UID")
            .expect("KM_LIVE_DELETE_KSM_APP_UID must be set");
        let expected_title = std::env::var("KM_LIVE_DELETE_KSM_APP_TITLE")
            .expect("KM_LIVE_DELETE_KSM_APP_TITLE must be set");
        let provider = KprProvider::connect(&KprConnectConfig::default())
            .await
            .expect("connect KprProvider");
        provider
            .delete_ksm_app_exact(&app_uid, &expected_title)
            .await
            .expect("delete_ksm_app_exact succeeded");
    }

    #[test]
    fn ots_created_entry_redacts_fragment_key_on_serialization() {
        let raw_url = "https://keepersecurity.eu/vault/share/?editable=true#clientKeySecretXYZ123";
        let entry = OtsCreatedEntry {
            record_uid: "AbCdEfGhIjKlMnOpQrStUv".to_string(),
            name: Some("vendor-handoff".to_string()),
            expire_on_ms: 1_700_086_400_000,
            editable: true,
            self_destruct: true,
            secret_url: Zeroizing::new(raw_url.to_string()),
            masked_url: mask_ots_share_url(raw_url),
        };
        assert_eq!(
            entry.masked_url,
            "https://keepersecurity.eu/vault/share/?editable=true#[REDACTED]"
        );
        let serialized = serde_json::to_value(&entry).expect("serialize OtsCreatedEntry");
        assert!(serialized.get("secret_url").is_none());
        let json_text = serialized.to_string();
        assert!(!json_text.contains("clientKeySecretXYZ123"));
        assert_eq!(entry.secret_url.as_str(), raw_url);

        let round_trip: OtsCreatedEntry =
            serde_json::from_value(serialized).expect("deserialize OtsCreatedEntry");
        assert!(round_trip.secret_url.is_empty());
        assert_eq!(round_trip.masked_url, entry.masked_url);
    }

    #[test]
    fn record_revision_and_push_helpers_strip_secrets() {
        use keeper_sdk::SyncEvent;

        let rec = Record {
            uid: "AbCdEfGhIjKlMnOpQrStUv".to_string(),
            title: "DB Prod".to_string(),
            record_type: "databaseCredentials".to_string(),
            login: Some("dbadmin".to_string()),
            password: Some("super-secret-db-pass-999".to_string()),
            url: None,
            notes: Some("internal secret note".to_string()),
            folder_uid: None,
            folder_uids: Vec::new(),
            fields: Vec::new(),
            custom_fields: Vec::new(),
            version: 3,
            revision: 42,
            shared: false,
            owner: true,
            can_edit: true,
            can_share: true,
            color: None,
        };
        let rev = RecordRevision {
            version: 2,
            current: true,
            revision: 42,
            modified_by: Some("admin@example.com".to_string()),
            modified_ms: Some(1_700_000_000_000),
            record: Some(rec),
        };
        let dto = record_revision_to_entry(&rev, "fallback");
        assert_eq!(dto.uid, "AbCdEfGhIjKlMnOpQrStUv");
        assert_eq!(dto.version, 2);
        assert!(dto.decrypted);
        let dto_json = serde_json::to_string(&dto).expect("serialize RecordRevisionEntry");
        assert!(!dto_json.contains("super-secret-db-pass-999"));
        assert!(!dto_json.contains("internal secret note"));

        assert_eq!(nsf_trash_kind_label(NsfTrashItemKind::Record), "record");
        assert_eq!(nsf_trash_kind_label(NsfTrashItemKind::Folder), "folder");

        assert_eq!(
            summarize_vault_event(&VaultEvent::Sync(SyncEvent { full_sync: true })),
            "vault_sync(full_sync=true)"
        );
        assert_eq!(
            summarize_vault_event(&VaultEvent::Unknown {
                command: "custom_cmd".to_string(),
                raw: json!({ "totp": "654321" }),
            }),
            "unknown(custom_cmd)"
        );
        assert_eq!(
            summarize_security_event(&SecurityEvent::MasterPasswordChanged),
            "security:master_password_changed"
        );

        let ev_out = PushWaitOutcome::Event {
            summary: "vault_sync(full_sync=false)".to_string(),
        };
        let ev_val = serde_json::to_value(&ev_out).unwrap();
        assert_eq!(ev_val["outcome"], "event");
        let parsed: PushWaitOutcome = serde_json::from_value(ev_val).unwrap();
        assert_eq!(parsed, ev_out);

        assert!(classify_already_trashed_purge_target("missingUid", &["tr_01", "tr_02"]).is_none());
        let single_err = classify_already_trashed_purge_target("tr_01", &["tr_01", "tr_02"])
            .expect("already trashed exact match must refuse fake per-record eviction");
        assert!(single_err.to_string().contains("already in Vault trash"));
        assert!(single_err.to_string().contains("trash purge --all"));
        let ambig_err = classify_already_trashed_purge_target("tr_", &["tr_01", "tr_02"])
            .expect("ambiguous trashed prefix must fail closed");
        assert!(ambig_err.to_string().contains("matches 2 trashed records"));
    }

    #[test]
    fn filter_planned_record_types_gates_on_plan_changes() {
        let record_types = vec![
            json!({
                "uid_ref": "rt.alpha",
                "scope": "enterprise",
                "content": { "$id": "alphaType" }
            }),
            json!({
                "uid_ref": "rt.beta",
                "scope": "enterprise",
                "content": { "$id": "betaType" }
            }),
        ];

        // Absent from plan.changes -> zero dispatch
        assert!(filter_planned_record_types(&record_types, &[]).unwrap().is_empty());

        // Delete/Skip/Noop only -> zero Create/Update dispatch
        let non_upsert = vec![
            Change::new(ChangeKind::Delete, Some("rt.alpha".into()), "record_type", "alphaType"),
            Change::new(ChangeKind::Skip, Some("rt.beta".into()), "record_type", "betaType"),
            Change::new(ChangeKind::Noop, Some("rt.alpha".into()), "record_type", "alphaType"),
        ];
        assert!(filter_planned_record_types(&record_types, &non_upsert).unwrap().is_empty());

        // Single planned Create selects only that record_type
        let only_alpha = vec![Change::new(
            ChangeKind::Create,
            Some("rt.alpha".into()),
            "record_type",
            "alphaType",
        )];
        let selected = filter_planned_record_types(&record_types, &only_alpha).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0]["uid_ref"], "rt.alpha");

        // custom_record_type alias with missing uid_ref matches by title
        let by_title = vec![Change::new(
            ChangeKind::Update,
            None,
            "custom_record_type",
            "BETATYPE",
        )];
        let selected_beta = filter_planned_record_types(&record_types, &by_title).unwrap();
        assert_eq!(selected_beta.len(), 1);
        assert_eq!(selected_beta[0]["uid_ref"], "rt.beta");
    }

    #[tokio::test]
    async fn apply_vault_record_types_zero_dispatch_when_absent_from_plan() {
        use base64::engine::general_purpose::STANDARD as BASE64;
        use base64::Engine;
        use keeper_sdk::{CacheMode, KeeperOptions, SessionData, TlsSettings};
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        use std::sync::{Arc, Mutex};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();
        let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (_private_key, public_key) = keeper_crypto::generate_ec_keypair().unwrap();
        let hits = Arc::new(Mutex::new(0usize));
        let hits_bg = hits.clone();

        let accept_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let hits_bg = hits_bg.clone();
                tokio::spawn(async move {
                    if acceptor.accept(tcp).await.is_ok() {
                        *hits_bg.lock().unwrap() += 1;
                    }
                });
            }
        });

        let (dev_priv, _) = keeper_crypto::generate_ec_keypair().unwrap();
        let ca_pem = ca.pem();
        let opts = KeeperOptions::new()
            .with_cache_mode(CacheMode::Off)
            .with_tls(TlsSettings::new().with_ca_cert(ca_pem.clone()));
        let session = SessionData {
            username: "rt-test@example.com".to_string(),
            server: format!("localhost:{port}"),
            session_token: BASE64.encode([0xAAu8; 32]),
            data_key: BASE64.encode([0x42u8; 32]),
            device_token: BASE64.encode([0x11u8; 32]),
            private_key: BASE64.encode(dev_priv),
            clone_code: None,
            rsa_private_key: None,
            ec_private_key: None,
            account_uid: None,
            server_key_id: 7,
            server_public_key: Some(BASE64.encode(&public_key)),
            router_url: None,
            tls: TlsSettings::new().with_ca_cert(ca_pem),
            session_expires: Some(chrono::Utc::now() + chrono::Duration::hours(2)),
            message_session_uid: None,
        };
        let keeper = Keeper::from_session_with_options(session, &opts)
            .await
            .expect("in-memory Keeper session");
        let provider = KprProvider {
            keeper: Arc::new(keeper),
            folder_uid: None,
            ksm_config_path: None,
            mc_tree_key: None,
        };
        let manifest = VaultManifestV1::from_document(&json!({
            "schema": "keeper-vault.v1",
            "record_types": [{
                "uid_ref": "rt.alpha",
                "scope": "enterprise",
                "content": { "$id": "alphaType" }
            }]
        }))
        .expect("valid manifest");
        let empty_plan = Plan::new("rt-manifest", Vec::new(), Vec::new());

        let outcomes = provider
            .apply_vault_plan_with_workdir(&manifest, &empty_plan, false, None, None)
            .await
            .expect("empty plan must not dispatch record_types");
        accept_task.abort();
        assert!(outcomes.is_empty(), "expected zero outcomes, got {outcomes:?}");
        assert_eq!(
            *hits.lock().unwrap(),
            0,
            "expected zero HTTP connections when record_types are absent from plan.changes"
        );
    }

    #[test]
    fn resolve_attachment_path_enforces_manifest_dir_and_rejects_symlinks_and_dot_dot() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mdir = tmp.path().join("mdir");
        let files = mdir.join("files");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&files).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let cert = files.join("cert.pem");
        std::fs::write(&cert, b"PEM\n").unwrap();
        let out_file = outside.join("secret.txt");
        std::fs::write(&out_file, b"SECRET\n").unwrap();

        let ok_path = resolve_attachment_path("files/cert.pem", Some(&mdir))
            .expect("valid relative file under manifest dir");
        assert_eq!(ok_path, std::fs::canonicalize(&cert).unwrap());

        assert!(resolve_attachment_path("../outside/secret.txt", Some(&mdir)).is_err());
        assert!(resolve_attachment_path("files/../../outside/secret.txt", Some(&mdir)).is_err());
        assert!(
            resolve_attachment_path(&out_file.to_string_lossy(), Some(&mdir)).is_err(),
            "absolute path must be rejected"
        );
        assert!(
            resolve_attachment_path("files/cert.pem", None).is_err(),
            "missing workdir must fail closed"
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&cert, files.join("intra_symlink.pem")).unwrap();
            std::os::unix::fs::symlink(&out_file, files.join("escape_symlink.pem")).unwrap();
            assert!(
                resolve_attachment_path("files/intra_symlink.pem", Some(&mdir)).is_err(),
                "intra-dir symlink must be rejected"
            );
            assert!(
                resolve_attachment_path("files/escape_symlink.pem", Some(&mdir)).is_err(),
                "escaping symlink must be rejected"
            );
        }
    }

    #[test]
    fn ksm_client_delete_rejects_wildcard_and_name_fallback() {
        assert!(validate_ksm_client_id_for_delete("").is_err());
        assert!(validate_ksm_client_id_for_delete("all").is_err());
        assert!(validate_ksm_client_id_for_delete("ALL").is_err());
        assert!(validate_ksm_client_id_for_delete("*").is_err());
        assert!(validate_ksm_client_id_for_delete("bad id").is_err());
        assert_eq!(
            validate_ksm_client_id_for_delete("AbCd1234").unwrap(),
            "AbCd1234"
        );

        let app_map = HashMap::from([("my-app".to_string(), "APP_UID_1".to_string())]);
        let mut name_only = Change::new(ChangeKind::Delete, Some("c.1".into()), "ksm_client", "all");
        name_only.before.insert("app_uid_ref".into(), Value::String("keeper-ksm:apps:my-app".into()));
        name_only.before.insert("name".into(), Value::String("all".into()));
        assert!(extract_client_delete_ids(&name_only, &app_map).is_err());

        let mut wildcard_kuid = Change::new(ChangeKind::Delete, Some("c.2".into()), "ksm_client", "cli");
        wildcard_kuid.keeper_uid = Some("APP_UID_1|all".to_string());
        assert!(extract_client_delete_ids(&wildcard_kuid, &app_map).is_err());
        wildcard_kuid.keeper_uid = Some("APP_UID_1|*".to_string());
        assert!(extract_client_delete_ids(&wildcard_kuid, &app_map).is_err());

        let mut exact = Change::new(ChangeKind::Delete, Some("c.3".into()), "ksm_client", "cli");
        exact.keeper_uid = Some("APP_UID_1|SHORT123".to_string());
        assert_eq!(
            extract_client_delete_ids(&exact, &app_map).unwrap(),
            ("APP_UID_1".to_string(), "SHORT123".to_string())
        );
    }

    #[test]
    fn ots_created_entry_debug_redacts_secret_url() {
        let entry = OtsCreatedEntry::new(
            "REC1".to_string(),
            Some("share".to_string()),
            0,
            false,
            true,
            "https://keepersecurity.com/vault/share#SUPERSECRETKEY1234567890".to_string(),
            "https://keepersecurity.com/vault/share#<redacted>".to_string(),
        );
        let dbg = format!("{entry:?}");
        assert!(!dbg.contains("SUPERSECRETKEY1234567890"), "Debug leaked OTS key: {dbg}");
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn ksm_bootstrap_rejects_duplicate_app_titles() {
        let dup_apps = [("APP_ATTACKER", "prod-ksm"), ("APP_VICTIM", " prod-ksm ")];
        let err = resolve_unique_ksm_app_uid(dup_apps.iter().copied(), "prod-ksm")
            .expect_err("duplicate equal-title KSM apps must fail closed");
        assert!(err.to_string().contains("ambiguous"), "{err}");
        assert!(err.to_string().contains("APP_ATTACKER"), "{err}");
        assert!(err.to_string().contains("APP_VICTIM"), "{err}");

        // Unique match succeeds; zero matches returns None (create path).
        assert_eq!(
            resolve_unique_ksm_app_uid(dup_apps[1..].iter().copied(), "prod-ksm").unwrap(),
            Some("APP_VICTIM".to_string())
        );
        assert_eq!(
            resolve_unique_ksm_app_uid(dup_apps.iter().copied(), "other-app").unwrap(),
            None
        );
    }

    #[test]
    fn attachment_reconcile_requires_unique_name_and_matching_digest() {
        let exp = "a".repeat(64);
        let other = "b".repeat(64);

        // No existing match -> Create.
        assert_eq!(
            decide_attachment_reconcile(0, None, 10, false, None, &exp, "f.txt", "REC1").unwrap(),
            AttachmentReconcileDecision::Create
        );

        // Duplicate same-name attachments -> Err.
        assert!(
            decide_attachment_reconcile(2, Some(10), 10, true, Some(&exp), &exp, "f.txt", "REC1")
                .is_err()
        );

        // Same name, same size, different SHA-256 -> Replace (not Noop).
        assert_eq!(
            decide_attachment_reconcile(1, Some(10), 10, true, Some(&other), &exp, "f.txt", "REC1")
                .unwrap(),
            AttachmentReconcileDecision::Replace
        );

        // Same name, same size, matching title and SHA-256 -> Noop.
        assert_eq!(
            decide_attachment_reconcile(
                1,
                Some(10),
                10,
                true,
                Some(&exp.to_ascii_uppercase()),
                &exp,
                "f.txt",
                "REC1"
            )
            .unwrap(),
            AttachmentReconcileDecision::Noop
        );

        // Title mismatch even with matching size & SHA-256 -> Replace.
        assert_eq!(
            decide_attachment_reconcile(1, Some(10), 10, false, Some(&exp), &exp, "f.txt", "REC1")
                .unwrap(),
            AttachmentReconcileDecision::Replace
        );

        // Size mismatch -> Replace without requiring download digest.
        assert_eq!(
            decide_attachment_reconcile(1, Some(9), 10, true, None, &exp, "f.txt", "REC1").unwrap(),
            AttachmentReconcileDecision::Replace
        );

        // Missing download digest when size and title match -> Err (fail closed).
        assert!(
            decide_attachment_reconcile(1, Some(10), 10, true, None, &exp, "f.txt", "REC1")
                .is_err()
        );
    }

    #[test]
    fn ksm_desired_indexing_rejects_twin_case_insensitive_names() {
        let app_a: km_schema::KsmApp = serde_json::from_value(serde_json::json!({
            "uid_ref": "app.a",
            "name": "Prod-App"
        }))
        .unwrap();
        let app_b: km_schema::KsmApp = serde_json::from_value(serde_json::json!({
            "uid_ref": "app.b",
            "name": "prod-app"
        }))
        .unwrap();
        assert!(index_desired_ksm_apps(&[app_a.clone(), app_b]).is_err());
        assert_eq!(
            index_desired_ksm_apps(&[app_a]).unwrap().get("prod-app").map(String::as_str),
            Some("app.a")
        );

        let cli_a: km_schema::KsmClient = serde_json::from_value(serde_json::json!({
            "uid_ref": "cli.a",
            "app_uid_ref": "keeper-ksm:apps:app.a",
            "name": "CI-Bot"
        }))
        .unwrap();
        let cli_b: km_schema::KsmClient = serde_json::from_value(serde_json::json!({
            "uid_ref": "cli.b",
            "app_uid_ref": "keeper-ksm:apps:app.a",
            "name": "ci-bot"
        }))
        .unwrap();
        assert!(index_desired_ksm_clients(&[cli_a.clone(), cli_b]).is_err());
        assert_eq!(
            index_desired_ksm_clients(&[cli_a])
                .unwrap()
                .get(&("keeper-ksm:apps:app.a".to_string(), "ci-bot".to_string()))
                .map(|c| c.uid_ref.as_str()),
            Some("cli.a")
        );
    }

    #[test]
    fn trash_restore_1to1_rejects_partial_dup_and_unexpected_uids() {
        let u1 = "AAAAAAAAAAAAAAAAAAAAAA";
        let u2 = "BBBBBBBBBBBBBBBBBBBBBB";
        let u3 = "CCCCCCCCCCCCCCCCCCCCCC";
        assert!(verify_trash_restore_1to1(&[u1, u2], &[u1.into(), u2.into()]).is_ok());
        assert!(verify_trash_restore_1to1(&[u1, u2], &[]).is_err());
        assert!(verify_trash_restore_1to1(&[u1, u2], &[u1.into()]).is_err());
        assert!(verify_trash_restore_1to1(&[u1, u2], &[u1.into(), u1.into(), u2.into()]).is_err());
        assert!(verify_trash_restore_1to1(&[u1, u2], &[u1.into(), u2.into(), u3.into()]).is_err());
        // Unique prefix ref resolves 1:1 to its full 22-char UID.
        assert!(verify_trash_restore_1to1(&["AAAAAA", "BBBBBB"], &[u1.into(), u2.into()]).is_ok());
        assert!(verify_trash_restore_1to1(&["AAAAAA", "BBBBBB"], &[u1.into(), u3.into()]).is_err());
    }
}

fn index_desired_ksm_apps(apps: &[km_schema::KsmApp]) -> Result<HashMap<String, String>, KmError> {
    let mut desired_apps_by_name: HashMap<String, String> = HashMap::new();
    for app in apps {
        let n = app.name.trim();
        if !n.is_empty() && !app.uid_ref.trim().is_empty() {
            km_core::insert_unique(
                &mut desired_apps_by_name,
                n.to_lowercase(),
                app.uid_ref.trim().to_string(),
                "ksm desired_apps_by_name",
            )?;
        }
    }
    Ok(desired_apps_by_name)
}

fn index_desired_ksm_clients(
    clients: &[km_schema::KsmClient],
) -> Result<HashMap<(String, String), &km_schema::KsmClient>, KmError> {
    let mut desired_clients_by_key: HashMap<(String, String), &km_schema::KsmClient> =
        HashMap::new();
    for cli in clients {
        if let Some(name) = cli.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            km_core::insert_unique(
                &mut desired_clients_by_key,
                (cli.app_uid_ref.trim().to_string(), name.to_lowercase()),
                cli,
                "ksm desired_clients_by_key",
            )?;
        }
    }
    Ok(desired_clients_by_key)
}

fn verify_trash_restore_1to1(requested: &[&str], restored: &[String]) -> Result<(), KmError> {
    let mut unique_req: Vec<&str> = Vec::new();
    for r in requested {
        if !unique_req.contains(r) {
            unique_req.push(*r);
        }
    }
    if unique_req.iter().all(|r| r.len() >= 22) {
        let expected: std::collections::BTreeSet<String> =
            unique_req.iter().map(|s| (*s).to_string()).collect();
        crate::write_gate::verify_batch_uids_1to1(
            "trash_restore",
            &expected,
            restored,
            None,
            0,
        )?;
        return Ok(());
    }
    // Prefix mode: still enforce exact 1:1 bijection with zero duplicates/unexpected/missing.
    let mut seen_out: HashSet<&str> = HashSet::new();
    for u in restored {
        if !seen_out.insert(u.as_str()) {
            return Err(KmError::capability(
                format!("trash_restore returned duplicate UID '{u}'"),
                None,
            ));
        }
        if !unique_req.iter().any(|pref| u.starts_with(pref)) {
            return Err(KmError::capability(
                format!("trash_restore returned unexpected UID '{u}'"),
                None,
            ));
        }
    }
    if restored.len() != unique_req.len() {
        return Err(KmError::capability(
            format!(
                "trash_restore partial result: expected {} record(s), restored {}",
                unique_req.len(),
                restored.len()
            ),
            None,
        ));
    }
    for pref in &unique_req {
        if restored.iter().filter(|u| u.starts_with(pref)).count() != 1 {
            return Err(KmError::capability(
                format!("trash_restore did not resolve 1:1 for requested ref '{pref}'"),
                None,
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod auth_env_conflict_tests {
    use super::*;

    #[test]
    fn auth_env_conflicts_fail_closed_and_allow_bootstrap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let existing_kpr = tmp.path().join("kpr.json");
        std::fs::write(&existing_kpr, "{}").expect("write");
        let new_kpr = tmp.path().join("new-kpr.json");
        let cmdr = tmp.path().join("config.json");
        std::fs::write(&cmdr, "{}").expect("write");

        // Conflicting combos fail closed.
        assert!(validate_kpr_auth_env_conflicts(None, Some(&cmdr), None, true, false).is_err());
        assert!(validate_kpr_auth_env_conflicts(None, Some(&cmdr), Some("UID1"), false, false).is_err());
        assert!(validate_kpr_auth_env_conflicts(None, None, Some("UID1"), true, false).is_err());
        assert!(validate_kpr_auth_env_conflicts(Some(&existing_kpr), Some(&cmdr), None, false, false).is_err());
        assert!(validate_kpr_auth_env_conflicts(Some(&existing_kpr), None, None, true, false).is_err());
        assert!(validate_kpr_auth_env_conflicts(Some(&existing_kpr), None, None, false, true).is_err());
        assert!(validate_kpr_auth_env_conflicts(None, Some(&cmdr), None, false, true).is_err());

        // Single sources succeed.
        assert!(validate_kpr_auth_env_conflicts(Some(&existing_kpr), None, None, false, false).is_ok());
        assert!(validate_kpr_auth_env_conflicts(None, Some(&cmdr), None, false, false).is_ok());
        assert!(validate_kpr_auth_env_conflicts(None, None, Some("UID1"), false, false).is_ok());
        assert!(validate_kpr_auth_env_conflicts(None, None, None, true, false).is_ok());
        assert!(validate_kpr_auth_env_conflicts(None, None, None, false, true).is_ok());

        // Intentional bootstrap (non-existing output session + one source + optional seed) succeeds.
        assert!(validate_kpr_auth_env_conflicts(Some(&new_kpr), Some(&cmdr), Some("UID1"), false, false).is_ok());
        assert!(validate_kpr_auth_env_conflicts(Some(&new_kpr), Some(&cmdr), None, true, false).is_ok());
    }
}
