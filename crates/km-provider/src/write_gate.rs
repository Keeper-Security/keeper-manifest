//! Single typed write gate for live Keeper provider mutations.
//!
//! Enforces three compile-time and runtime invariants across `km-provider`:
//! 1. **Immutable startup scope preservation (`StartupWriteScope`)**: when pinned
//!    (`enforce_scope_pin == true`), manifest-selected `folder_uid` and `target_mc`
//!    cannot expand beyond startup authority, and tenant/MC context IDs must match.
//!    When `enforce_scope_pin == false`, unrestricted operator CLI multi-context
//!    envelopes remain allowed.
//! 2. **Unforgeable provider evidence & linear single-use leases**:
//!    [`ProviderWriteEvidence`] keeps all fields private with `pub(crate)` constructors
//!    so external crates cannot synthesize ownership or revision proofs.
//!    [`WriteLease`], [`CreateLease`], and [`BatchWriteLease`] consume `self` by value
//!    in `consume(self, ...)`, making double-consumption a compile-time error.
//! 3. **Client-side shared-folder revision & ownership precheck**:
//!    Upstream `keeper-sdk` (`rev 6773599a45706c5478e71471399d35757acc0d64`,
//!    `crates/keeper-sdk/src/vault/shared_folders.rs:767,977,1080,1189,1339,1486,1592`)
//!    hardcodes `force_update: true`, bypassing server-side optimistic concurrency
//!    (`revision: 0`). Additionally, `SharedFolderInfo` in `keeper-sdk` does not expose
//!    a server revision integer or `owner` boolean. Therefore `km-provider` computes a
//!    deterministic state fingerprint revision and verifies both expected revision and
//!    manifest/provider ownership proof via [`SharedFolderRevisionPrecheck::verify`]
//!    BEFORE every shared-folder mutation, failing closed on mismatch or missing proof.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::time::{Duration, Instant};

use keeper_sdk::{Keeper, Record};
use km_schema::KmError;
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};

/// Default monotonic TTL for freshly observed [`ProviderWriteEvidence`] and write leases.
pub const DEFAULT_WRITE_LEASE_TTL: Duration = Duration::from_secs(30);

/// Mutating action authorized by a [`WriteLease`] or [`BatchWriteLease`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAction {
    Update,
    Delete,
}

impl WriteAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

/// Immutable startup scope pinned before live apply mutations execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupWriteScope {
    pub tenant_id: String,
    pub mc_context_id: String,
    pub startup_folder_uid: Option<String>,
    pub allowed_target_mcs: Vec<String>,
    pub enforce_scope_pin: bool,
}

impl StartupWriteScope {
    /// Construct an unrestricted scope for explicit operator CLI multi-context envelopes.
    pub fn unrestricted(
        tenant_id: impl Into<String>,
        mc_context_id: impl Into<String>,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            mc_context_id: mc_context_id.into(),
            startup_folder_uid: None,
            allowed_target_mcs: Vec::new(),
            enforce_scope_pin: false,
        }
    }

    /// Construct a pinned scope that refuses cross-tenant, cross-MC, or cross-folder expansion.
    pub fn pinned(
        tenant_id: impl Into<String>,
        mc_context_id: impl Into<String>,
        startup_folder_uid: Option<String>,
        allowed_target_mcs: Vec<String>,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            mc_context_id: mc_context_id.into(),
            startup_folder_uid: startup_folder_uid
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            allowed_target_mcs: allowed_target_mcs
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            enforce_scope_pin: true,
        }
    }

    /// Verify that a candidate folder, optional `target_mc`, and active tenant/MC identity
    /// remain within the startup scope envelope.
    pub fn assert_scope_preserved(
        &self,
        target_folder_uid: Option<&str>,
        target_mc: Option<&Value>,
        active_tenant_id: &str,
        active_mc_context_id: &str,
    ) -> Result<(), KmError> {
        if !self.enforce_scope_pin {
            return Ok(());
        }

        let pinned_tenant = self.tenant_id.trim();
        let pinned_mc = self.mc_context_id.trim();
        let cur_tenant = active_tenant_id.trim();
        let cur_mc = active_mc_context_id.trim();

        if pinned_tenant.is_empty() || cur_tenant.is_empty() || pinned_tenant != cur_tenant {
            return Err(KmError::Ownership {
                reason: "write gate refused mutation: tenant_id missing or differs from pinned startup scope".to_string(),
                uid_ref: None,
                next_action: Some("run the apply against the pinned startup tenant".to_string()),
            });
        }
        if pinned_mc.is_empty() || cur_mc.is_empty() || pinned_mc != cur_mc {
            return Err(KmError::Ownership {
                reason: "write gate refused mutation: mc_context_id missing or differs from pinned startup scope".to_string(),
                uid_ref: None,
                next_action: Some("run the apply within the pinned startup MC context".to_string()),
            });
        }

        if let Some(candidate_folder) = target_folder_uid.map(str::trim).filter(|s| !s.is_empty()) {
            let startup_folder = self
                .startup_folder_uid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if startup_folder != Some(candidate_folder) {
                return Err(KmError::Ownership {
                    reason: format!(
                        "write gate refused cross-folder mutation: target folder_uid '{candidate_folder}' differs from pinned startup_folder_uid"
                    ),
                    uid_ref: None,
                    next_action: Some("remove manifest folder_uid override or re-pin startup scope".to_string()),
                });
            }
        }

        if let Some(mc_val) = target_mc.filter(|v| !v.is_null()) {
            let mc_token = canonical_target_mc_token(mc_val).ok_or_else(|| KmError::Ownership {
                reason: "write gate refused invalid target_mc value under pinned startup scope".to_string(),
                uid_ref: None,
                next_action: Some("specify an allowlisted string or integer target_mc".to_string()),
            })?;
            let allowed = self
                .allowed_target_mcs
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .any(|entry| entry.eq_ignore_ascii_case(&mc_token));
            if !allowed {
                return Err(KmError::Ownership {
                    reason: format!(
                        "write gate refused cross-MC mutation: target_mc '{mc_token}' is not in pinned allowed_target_mcs"
                    ),
                    uid_ref: None,
                    next_action: Some("add the target MC to startup allowed_target_mcs or remove target_mc".to_string()),
                });
            }
        }

        Ok(())
    }

    /// Verify that the live session tenant/MC identity matches this scope.
    ///
    /// When `enforce_scope_pin` is true, both fields must be non-empty and match exactly.
    /// Even when `enforce_scope_pin` is false, any non-empty scope identity must still
    /// match the active session (catching mid-apply tenant/MC switching).
    pub fn assert_session_binding(
        &self,
        active_tenant_id: &str,
        active_mc_context_id: &str,
    ) -> Result<(), KmError> {
        let pinned_tenant = self.tenant_id.trim();
        let pinned_mc = self.mc_context_id.trim();
        let cur_tenant = active_tenant_id.trim();
        let cur_mc = active_mc_context_id.trim();

        if self.enforce_scope_pin {
            return self.assert_scope_preserved(None, None, cur_tenant, cur_mc);
        }
        if !pinned_tenant.is_empty() && (cur_tenant.is_empty() || pinned_tenant != cur_tenant) {
            return Err(KmError::Ownership {
                reason: "write gate refused mutation: active session tenant_id differs from bound scope".to_string(),
                uid_ref: None,
                next_action: Some("re-authenticate against the expected tenant and re-plan".to_string()),
            });
        }
        if !pinned_mc.is_empty() && (cur_mc.is_empty() || pinned_mc != cur_mc) {
            return Err(KmError::Ownership {
                reason: "write gate refused mutation: active session mc_context_id differs from bound scope".to_string(),
                uid_ref: None,
                next_action: Some("re-select the expected MC context and re-plan".to_string()),
            });
        }
        Ok(())
    }
}

/// Verify that the live `Keeper` session (and optional MC tree key) still matches `scope`
/// and that optional folder/`target_mc` arguments remain within scope.
pub(crate) fn verify_active_session_scope(
    scope: &StartupWriteScope,
    keeper: &Keeper,
    mc_tree_key: Option<&[u8; 32]>,
    target_folder_uid: Option<&str>,
    target_mc: Option<&Value>,
) -> Result<(), KmError> {
    let live = derive_provider_scope(keeper, None, mc_tree_key, false);
    scope.assert_session_binding(&live.tenant_id, &live.mc_context_id)?;
    scope.assert_scope_preserved(
        target_folder_uid,
        target_mc,
        &live.tenant_id,
        &live.mc_context_id,
    )
}

/// Single status entry returned by a batched record mutation (`records_add` / `records_update`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRecordStatus {
    pub record_uid: String,
    pub status: String,
    pub message: Option<String>,
}

/// Require an exact 1:1 `"RS_SUCCESS"` status entry for every UID in `expected_uids`.
///
/// Fails closed before returning `Ok(...)` if any response is empty (when expecting entries),
/// contains a duplicate UID, contains an unexpected UID, is missing an expected UID, or reports
/// any status other than `"RS_SUCCESS"`.
pub fn verify_batch_rs_success_1to1(
    op_label: &str,
    expected_uids: &BTreeSet<String>,
    entries: &[BatchRecordStatus],
) -> Result<BTreeSet<String>, KmError> {
    if expected_uids.is_empty() {
        if !entries.is_empty() {
            return Err(KmError::capability(
                format!("{op_label} returned {} unexpected status entries for empty batch", entries.len()),
                None,
            ));
        }
        return Ok(BTreeSet::new());
    }
    if entries.is_empty() {
        return Err(KmError::capability(
            format!("{op_label} returned empty status response for {} expected record(s)", expected_uids.len()),
            Some("inspect Keeper API response and retry".to_string()),
        ));
    }

    let mut seen: BTreeMap<&str, &BatchRecordStatus> = BTreeMap::new();
    for entry in entries {
        let uid = entry.record_uid.trim();
        if uid.is_empty() {
            return Err(KmError::capability(
                format!("{op_label} returned status entry with empty record_uid"),
                Some("inspect Keeper API response and retry".to_string()),
            ));
        }
        if seen.contains_key(uid) {
            return Err(KmError::capability(
                format!("{op_label} returned duplicate status entry for {uid}"),
                Some("inspect Keeper API response and retry".to_string()),
            ));
        }
        if !expected_uids.contains(uid) {
            return Err(KmError::capability(
                format!("{op_label} returned unexpected status entry for {uid}"),
                Some("inspect Keeper API response and retry".to_string()),
            ));
        }
        seen.insert(uid, entry);
    }

    let missing: Vec<&str> = expected_uids
        .iter()
        .map(String::as_str)
        .filter(|uid| !seen.contains_key(uid))
        .collect();
    if !missing.is_empty() {
        return Err(KmError::capability(
            format!("{op_label} missing status entry for {}", missing.join(", ")),
            Some("inspect Keeper API response and retry".to_string()),
        ));
    }

    for uid in expected_uids {
        let entry = seen[uid.as_str()];
        if entry.status != "RS_SUCCESS" {
            let detail = entry
                .message
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|m| format!(": {}", km_core::redact_str(m)))
                .unwrap_or_default();
            return Err(KmError::capability(
                format!(
                    "{op_label} failed for {uid} (status={}){detail}",
                    entry.status
                ),
                Some("inspect Keeper API permissions/response and retry".to_string()),
            ));
        }
    }

    Ok(expected_uids.clone())
}

/// Require an exact 1:1 set of returned UIDs matching `expected_uids` with zero failures,
/// zero duplicates, zero unexpected UIDs, and zero missing UIDs.
pub fn verify_batch_uids_1to1(
    op_label: &str,
    expected_uids: &BTreeSet<String>,
    returned_uids: &[String],
    reported_total: Option<usize>,
    failed_count: usize,
) -> Result<BTreeSet<String>, KmError> {
    if failed_count > 0 {
        return Err(KmError::capability(
            format!("{op_label} reported {failed_count} failed item(s)"),
            Some("inspect Keeper API response and retry".to_string()),
        ));
    }
    if let Some(total) = reported_total {
        if total != expected_uids.len() {
            return Err(KmError::capability(
                format!(
                    "{op_label} total mismatch (expected {}, reported {total})",
                    expected_uids.len()
                ),
                Some("inspect Keeper API response and retry".to_string()),
            ));
        }
    }
    let synthetic: Vec<BatchRecordStatus> = returned_uids
        .iter()
        .map(|u| BatchRecordStatus {
            record_uid: u.clone(),
            status: "RS_SUCCESS".to_string(),
            message: None,
        })
        .collect();
    verify_batch_rs_success_1to1(op_label, expected_uids, &synthetic)
}

fn canonical_target_mc_token(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Derive a [`StartupWriteScope`] identity from an authenticated [`Keeper`] session.
///
/// Uses `server` (and `account_uid` when populated, falling back to `email`) for
/// `tenant_id`, and `"mc:<server>:<email>"` or `"mc-tree:<hex8>"` for `mc_context_id`.
pub(crate) fn derive_provider_scope(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    mc_tree_key: Option<&[u8; 32]>,
    enforce_scope_pin: bool,
) -> StartupWriteScope {
    let server = keeper.server().trim();
    let account = keeper
        .session_data()
        .ok()
        .and_then(|s| s.account_uid)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| keeper.email().trim().to_string());
    let tenant_id = if server.is_empty() && account.is_empty() {
        String::new()
    } else {
        format!("{server}:{account}")
    };
    let mc_context_id = if let Some(tk) = mc_tree_key {
        let mut h = Sha256::new();
        h.update(b"km-mc-ctx:");
        h.update(tk);
        let digest = hex::encode(h.finalize());
        format!("mc-tree:{}", &digest[..16])
    } else if server.is_empty() && account.is_empty() {
        String::new()
    } else {
        format!("primary:{server}:{account}")
    };

    if enforce_scope_pin {
        StartupWriteScope::pinned(
            tenant_id,
            mc_context_id,
            folder_uid.map(ToOwned::to_owned),
            Vec::new(),
        )
    } else {
        StartupWriteScope::unrestricted(tenant_id, mc_context_id)
    }
}

/// Private-field, provider-minted evidence of resource ownership and revision freshness.
///
/// All fields are private and constructors are `pub(crate)`, preventing external crates
/// from forging ownership proofs or stale revision observations.
#[derive(Debug, Clone)]
pub struct ProviderWriteEvidence {
    tenant_id: String,
    mc_context_id: String,
    resource_type: String,
    native_uid: String,
    observed_revision: i64,
    owner_proof: bool,
    observed_at: Instant,
    ttl: Duration,
}

/// Convert an unsigned SDK record revision into a signed gate revision, failing closed
/// (`-1`) if a value ever exceeds `i64::MAX`.
pub(crate) fn sdk_rev_to_i64(rev: u64) -> i64 {
    i64::try_from(rev).unwrap_or(-1)
}

impl ProviderWriteEvidence {
    /// Mint provider write evidence observed right now inside `km-provider`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mint(
        tenant_id: impl Into<String>,
        mc_context_id: impl Into<String>,
        resource_type: impl Into<String>,
        native_uid: impl Into<String>,
        observed_revision: i64,
        owner_proof: bool,
        ttl: Duration,
    ) -> Self {
        Self::mint_at(
            tenant_id,
            mc_context_id,
            resource_type,
            native_uid,
            observed_revision,
            owner_proof,
            Instant::now(),
            ttl,
        )
    }

    /// Mint provider write evidence with an explicit monotonic observation timestamp.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mint_at(
        tenant_id: impl Into<String>,
        mc_context_id: impl Into<String>,
        resource_type: impl Into<String>,
        native_uid: impl Into<String>,
        observed_revision: i64,
        owner_proof: bool,
        observed_at: Instant,
        ttl: Duration,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            mc_context_id: mc_context_id.into(),
            resource_type: resource_type.into(),
            native_uid: native_uid.into(),
            observed_revision,
            owner_proof,
            observed_at,
            ttl,
        }
    }

    /// Build evidence from a live `keeper_sdk::Record` observed in `scope`.
    pub(crate) fn from_sdk_record(
        scope: &StartupWriteScope,
        rec: &Record,
        resource_type: &str,
    ) -> Self {
        Self::mint(
            scope.tenant_id.clone(),
            scope.mc_context_id.clone(),
            resource_type.to_string(),
            rec.uid.clone(),
            sdk_rev_to_i64(rec.revision),
            rec.owner,
            DEFAULT_WRITE_LEASE_TTL,
        )
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn mc_context_id(&self) -> &str {
        &self.mc_context_id
    }

    pub fn resource_type(&self) -> &str {
        &self.resource_type
    }

    pub fn native_uid(&self) -> &str {
        &self.native_uid
    }

    pub fn observed_revision(&self) -> i64 {
        self.observed_revision
    }

    pub fn owner_proof(&self) -> bool {
        self.owner_proof
    }

    pub fn expires_at(&self) -> Instant {
        self.observed_at.checked_add(self.ttl).unwrap_or(self.observed_at)
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        self.ttl.is_zero() || now.saturating_duration_since(self.observed_at) >= self.ttl
    }

    fn verify_for(
        &self,
        action: &str,
        scope: &StartupWriteScope,
        expected_revision: Option<i64>,
        now: Instant,
    ) -> Result<(), KmError> {
        if self.tenant_id.trim().is_empty()
            || self.mc_context_id.trim().is_empty()
            || self.resource_type.trim().is_empty()
            || self.native_uid.trim().is_empty()
        {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused {action}: evidence missing required tenant/mc/resource/uid fields"
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        if !self.owner_proof {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused {action} on '{}': owner_proof is false",
                    self.native_uid
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        if self.observed_revision < 0 {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused {action} on '{}': negative observed_revision {}",
                    self.native_uid, self.observed_revision
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        if self.is_expired(now) {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused {action} on '{}': write evidence expired",
                    self.native_uid
                ),
                uid_ref: None,
                next_action: Some("re-fetch live state before retrying the mutation".to_string()),
            });
        }
        if scope.enforce_scope_pin {
            if scope.tenant_id.trim().is_empty() || self.tenant_id.trim() != scope.tenant_id.trim()
            {
                return Err(KmError::Ownership {
                    reason: format!(
                        "write gate refused {action} on '{}': evidence tenant_id mismatch",
                        self.native_uid
                    ),
                    uid_ref: None,
                    next_action: None,
                });
            }
            if scope.mc_context_id.trim().is_empty()
                || self.mc_context_id.trim() != scope.mc_context_id.trim()
            {
                return Err(KmError::Ownership {
                    reason: format!(
                        "write gate refused {action} on '{}': evidence mc_context_id mismatch",
                        self.native_uid
                    ),
                    uid_ref: None,
                    next_action: None,
                });
            }
        } else {
            if !scope.tenant_id.trim().is_empty() && self.tenant_id.trim() != scope.tenant_id.trim()
            {
                return Err(KmError::Ownership {
                    reason: format!(
                        "write gate refused {action} on '{}': evidence tenant_id mismatch",
                        self.native_uid
                    ),
                    uid_ref: None,
                    next_action: None,
                });
            }
            if !scope.mc_context_id.trim().is_empty()
                && self.mc_context_id.trim() != scope.mc_context_id.trim()
            {
                return Err(KmError::Ownership {
                    reason: format!(
                        "write gate refused {action} on '{}': evidence mc_context_id mismatch",
                        self.native_uid
                    ),
                    uid_ref: None,
                    next_action: None,
                });
            }
        }
        if let Some(exp_rev) = expected_revision {
            if self.observed_revision != exp_rev {
                return Err(KmError::Ownership {
                    reason: format!(
                        "write gate refused {action} on '{}': revision mismatch (expected {exp_rev}, observed {})",
                        self.native_uid, self.observed_revision
                    ),
                    uid_ref: None,
                    next_action: Some("re-plan from live state before retrying the mutation".to_string()),
                });
            }
        }
        Ok(())
    }
}

/// Canonicalize JSON values recursively so object key ordering never alters digests.
fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Compute a deterministic lowercase SHA-256 hex digest over sorted targets, action,
/// resource type, and canonicalized payload summary.
pub fn canonical_intent_digest(
    action: &str,
    resource_type: &str,
    sorted_uids: &BTreeSet<String>,
    payload_summary: &Value,
) -> String {
    let uids: Vec<&str> = sorted_uids.iter().map(String::as_str).collect();
    let canonical = json!({
        "action": action,
        "payload_summary": canonicalize_json(payload_summary),
        "resource_type": resource_type,
        "uids": uids,
    });
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(encoded);
    hex::encode(hasher.finalize())
}

/// Single-use linear write lease binding one verified target UID, action, revision, and intent.
///
/// [`WriteLease::consume`] takes `self` by value, making double-consumption a compile error.
#[derive(Debug)]
pub struct WriteLease {
    native_uid: String,
    action: WriteAction,
    tenant_id: String,
    mc_context_id: String,
    observed_revision: i64,
    owner_proof: bool,
    expires_at: Instant,
    resource_type: String,
    intent_digest: String,
}

impl WriteLease {
    /// Issue a single-use [`WriteLease`] from verified [`ProviderWriteEvidence`].
    pub fn issue(
        scope: &StartupWriteScope,
        evidence: &ProviderWriteEvidence,
        action: WriteAction,
        expected_revision: Option<i64>,
        payload_summary: &Value,
    ) -> Result<Self, KmError> {
        Self::issue_at(
            scope,
            evidence,
            action,
            expected_revision,
            payload_summary,
            Instant::now(),
        )
    }

    pub fn issue_at(
        scope: &StartupWriteScope,
        evidence: &ProviderWriteEvidence,
        action: WriteAction,
        expected_revision: Option<i64>,
        payload_summary: &Value,
        now: Instant,
    ) -> Result<Self, KmError> {
        evidence.verify_for(action.as_str(), scope, expected_revision, now)?;
        let mut uids = BTreeSet::new();
        uids.insert(evidence.native_uid.clone());
        let intent_digest = canonical_intent_digest(
            action.as_str(),
            &evidence.resource_type,
            &uids,
            payload_summary,
        );
        Ok(Self {
            native_uid: evidence.native_uid.clone(),
            action,
            tenant_id: evidence.tenant_id.clone(),
            mc_context_id: evidence.mc_context_id.clone(),
            observed_revision: evidence.observed_revision,
            owner_proof: evidence.owner_proof,
            expires_at: evidence.expires_at(),
            resource_type: evidence.resource_type.clone(),
            intent_digest,
        })
    }

    pub fn native_uid(&self) -> &str {
        &self.native_uid
    }

    pub fn action(&self) -> WriteAction {
        self.action
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn mc_context_id(&self) -> &str {
        &self.mc_context_id
    }

    pub fn observed_revision(&self) -> i64 {
        self.observed_revision
    }

    pub fn owner_proof(&self) -> bool {
        self.owner_proof
    }

    pub fn resource_type(&self) -> &str {
        &self.resource_type
    }

    pub fn intent_digest(&self) -> &str {
        &self.intent_digest
    }

    /// Consume this lease exactly once, verifying target UID, action, expiry, ownership,
    /// and `intent_digest` before executing `op`.
    pub async fn consume<F, Fut, T>(
        self,
        expected_uid: &str,
        expected_action: WriteAction,
        expected_intent_digest: &str,
        now: Instant,
        op: F,
    ) -> Result<T, KmError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, KmError>>,
    {
        if !self.owner_proof {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused {}: lease missing owner_proof",
                    expected_action.as_str()
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        if self.tenant_id.trim().is_empty()
            || self.mc_context_id.trim().is_empty()
            || self.resource_type.trim().is_empty()
        {
            return Err(KmError::Ownership {
                reason: "write gate refused mutation: lease missing tenant/mc/resource identity"
                    .to_string(),
                uid_ref: None,
                next_action: None,
            });
        }
        if now >= self.expires_at {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused {} on '{}': write lease expired",
                    self.action.as_str(),
                    self.native_uid
                ),
                uid_ref: None,
                next_action: Some("re-acquire live evidence before retrying".to_string()),
            });
        }
        if self.action != expected_action {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused action mismatch: lease is for '{}', caller requested '{}'",
                    self.action.as_str(),
                    expected_action.as_str()
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        if self.native_uid != expected_uid.trim() {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused target mismatch: lease bound to '{}', caller passed '{expected_uid}'",
                    self.native_uid
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        if self.intent_digest != expected_intent_digest {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused {} on '{}': intent_digest mismatch",
                    self.action.as_str(),
                    self.native_uid
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        op().await
    }
}

/// Single-use linear lease authorizing creation of a new resource.
#[derive(Debug)]
pub struct CreateLease {
    resource_type: String,
    uid_ref: String,
    tenant_id: String,
    mc_context_id: String,
    observed_revision: i64,
    expires_at: Instant,
    intent_digest: String,
}

impl CreateLease {
    pub fn issue(
        scope: &StartupWriteScope,
        resource_type: impl Into<String>,
        uid_ref: impl Into<String>,
        observed_revision: i64,
        ttl: Duration,
        payload_summary: &Value,
    ) -> Result<Self, KmError> {
        let now = Instant::now();
        let resource_type = resource_type.into();
        let uid_ref = uid_ref.into();
        if resource_type.trim().is_empty()
            || uid_ref.trim().is_empty()
            || (scope.enforce_scope_pin
                && (scope.tenant_id.trim().is_empty() || scope.mc_context_id.trim().is_empty()))
            || ttl.is_zero()
            || observed_revision < 0
        {
            return Err(KmError::Ownership {
                reason: "write gate refused create lease: missing scope/resource/uid_ref or invalid revision/ttl".to_string(),
                uid_ref: (!uid_ref.trim().is_empty()).then_some(uid_ref),
                next_action: None,
            });
        }
        let mut uids = BTreeSet::new();
        uids.insert(uid_ref.clone());
        let intent_digest =
            canonical_intent_digest("create", &resource_type, &uids, payload_summary);
        Ok(Self {
            resource_type,
            uid_ref,
            tenant_id: scope.tenant_id.clone(),
            mc_context_id: scope.mc_context_id.clone(),
            observed_revision,
            expires_at: now.checked_add(ttl).unwrap_or(now),
            intent_digest,
        })
    }

    pub fn intent_digest(&self) -> &str {
        &self.intent_digest
    }

    pub fn observed_revision(&self) -> i64 {
        self.observed_revision
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn mc_context_id(&self) -> &str {
        &self.mc_context_id
    }

    pub fn resource_type(&self) -> &str {
        &self.resource_type
    }

    pub async fn consume<F, Fut, T>(
        self,
        expected_uid_ref: &str,
        expected_intent_digest: &str,
        now: Instant,
        op: F,
    ) -> Result<T, KmError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, KmError>>,
    {
        if now >= self.expires_at {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused create for '{}': create lease expired",
                    self.uid_ref
                ),
                uid_ref: Some(self.uid_ref),
                next_action: None,
            });
        }
        if self.uid_ref != expected_uid_ref.trim() {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused create mismatch: lease bound to '{}', caller passed '{expected_uid_ref}'",
                    self.uid_ref
                ),
                uid_ref: Some(self.uid_ref),
                next_action: None,
            });
        }
        if self.intent_digest != expected_intent_digest {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused create for '{}': intent_digest mismatch",
                    self.uid_ref
                ),
                uid_ref: Some(self.uid_ref),
                next_action: None,
            });
        }
        op().await
    }
}

/// Single-use linear batch lease binding EVERY target UID to verified [`ProviderWriteEvidence`].
///
/// Refuses the entire batch if even one UID lacks `owner_proof == true`, is expired, or has
/// mismatched tenant/MC/resource/revision.
#[derive(Debug)]
pub struct BatchWriteLease {
    native_uids: BTreeSet<String>,
    action: WriteAction,
    tenant_id: String,
    mc_context_id: String,
    resource_type: String,
    observed_revisions: BTreeMap<String, i64>,
    expires_at: Instant,
    intent_digest: String,
}

impl BatchWriteLease {
    pub fn issue(
        scope: &StartupWriteScope,
        evidences: &[ProviderWriteEvidence],
        expected_revisions: Option<&BTreeMap<String, i64>>,
        action: WriteAction,
        payload_summary: &Value,
    ) -> Result<Self, KmError> {
        Self::issue_at(
            scope,
            evidences,
            expected_revisions,
            action,
            payload_summary,
            Instant::now(),
        )
    }

    pub fn issue_at(
        scope: &StartupWriteScope,
        evidences: &[ProviderWriteEvidence],
        expected_revisions: Option<&BTreeMap<String, i64>>,
        action: WriteAction,
        payload_summary: &Value,
        now: Instant,
    ) -> Result<Self, KmError> {
        if evidences.is_empty() {
            return Err(KmError::Ownership {
                reason: "write gate refused empty BatchWriteLease".to_string(),
                uid_ref: None,
                next_action: None,
            });
        }

        let first = &evidences[0];
        let tenant_id = first.tenant_id.clone();
        let mc_context_id = first.mc_context_id.clone();
        let resource_type = first.resource_type.clone();
        let mut min_expires_at = first.expires_at();
        let mut native_uids = BTreeSet::new();
        let mut observed_revisions = BTreeMap::new();

        for ev in evidences {
            let exp_rev = expected_revisions.and_then(|m| m.get(&ev.native_uid).copied());
            ev.verify_for(action.as_str(), scope, exp_rev, now)?;
            if ev.tenant_id != tenant_id
                || ev.mc_context_id != mc_context_id
                || ev.resource_type != resource_type
            {
                return Err(KmError::Ownership {
                    reason: format!(
                        "write gate refused batch {}: inconsistent tenant/mc/resource for '{}'",
                        action.as_str(),
                        ev.native_uid
                    ),
                    uid_ref: None,
                    next_action: None,
                });
            }
            if !native_uids.insert(ev.native_uid.clone()) {
                return Err(KmError::Ownership {
                    reason: format!(
                        "write gate refused batch {}: duplicate UID '{}'",
                        action.as_str(),
                        ev.native_uid
                    ),
                    uid_ref: None,
                    next_action: None,
                });
            }
            observed_revisions.insert(ev.native_uid.clone(), ev.observed_revision);
            if ev.expires_at() < min_expires_at {
                min_expires_at = ev.expires_at();
            }
        }

        if let Some(exp_map) = expected_revisions {
            if exp_map.len() != native_uids.len()
                || !exp_map.keys().all(|k| native_uids.contains(k))
            {
                return Err(KmError::Ownership {
                    reason: "write gate refused batch: expected_revisions key set does not match evidence UIDs".to_string(),
                    uid_ref: None,
                    next_action: None,
                });
            }
        }

        let intent_digest = canonical_intent_digest(
            action.as_str(),
            &resource_type,
            &native_uids,
            payload_summary,
        );

        Ok(Self {
            native_uids,
            action,
            tenant_id,
            mc_context_id,
            resource_type,
            observed_revisions,
            expires_at: min_expires_at,
            intent_digest,
        })
    }

    pub fn native_uids(&self) -> &BTreeSet<String> {
        &self.native_uids
    }

    pub fn observed_revisions(&self) -> &BTreeMap<String, i64> {
        &self.observed_revisions
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn mc_context_id(&self) -> &str {
        &self.mc_context_id
    }

    pub fn resource_type(&self) -> &str {
        &self.resource_type
    }

    pub fn intent_digest(&self) -> &str {
        &self.intent_digest
    }

    /// Consume this batch lease once, verifying exact target UID set, action, expiry,
    /// and `intent_digest` before executing `op`.
    pub async fn consume<F, Fut, T>(
        self,
        target_uids: &BTreeSet<String>,
        expected_action: WriteAction,
        expected_intent_digest: &str,
        now: Instant,
        op: F,
    ) -> Result<T, KmError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, KmError>>,
    {
        if now >= self.expires_at {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused batch {}: lease expired",
                    self.action.as_str()
                ),
                uid_ref: None,
                next_action: Some("re-fetch live state for all batch targets".to_string()),
            });
        }
        if self.action != expected_action {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused batch action mismatch: lease is for '{}', caller requested '{}'",
                    self.action.as_str(),
                    expected_action.as_str()
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        if &self.native_uids != target_uids {
            return Err(KmError::Ownership {
                reason: "write gate refused batch target mismatch: UID set differs from bound lease"
                    .to_string(),
                uid_ref: None,
                next_action: None,
            });
        }
        if self.intent_digest != expected_intent_digest {
            return Err(KmError::Ownership {
                reason: format!(
                    "write gate refused batch {}: intent_digest mismatch",
                    self.action.as_str()
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        op().await
    }
}

/// Client-side shared-folder revision and ownership precheck.
///
/// Upstream `keeper-sdk` (`rev 6773599a45706c5478e71471399d35757acc0d64`,
/// `crates/keeper-sdk/src/vault/shared_folders.rs:767,977,1080,1189,1339,1486,1592`)
/// hardcodes `force_update: true`, bypassing server-side optimistic concurrency
/// (`revision: 0`). Because `keeper-sdk` bypasses server revision checks on every
/// shared-folder mutation, `km-provider` MUST execute
/// [`SharedFolderRevisionPrecheck::verify`] BEFORE every shared-folder update,
/// rename, permission change, member/record removal, or delete, failing closed on
/// stale revision or missing ownership proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderRevisionPrecheck {
    pub shared_folder_uid: String,
    pub verified_revision: i64,
    pub owner_proof: bool,
}

impl SharedFolderRevisionPrecheck {
    /// Verify that a shared folder mutation matches expected revision and carries ownership proof.
    pub fn verify(
        expected_rev: i64,
        observed_rev: i64,
        owner_proof: bool,
    ) -> Result<Self, KmError> {
        Self::verify_for_uid("shared_folder", expected_rev, observed_rev, owner_proof)
    }

    /// Verify a shared folder mutation bound to a specific non-empty `shared_folder_uid`.
    pub fn verify_for_uid(
        shared_folder_uid: &str,
        expected_rev: i64,
        observed_rev: i64,
        owner_proof: bool,
    ) -> Result<Self, KmError> {
        let uid = shared_folder_uid.trim();
        if uid.is_empty() {
            return Err(KmError::Ownership {
                reason: "shared-folder precheck refused mutation: empty shared_folder_uid"
                    .to_string(),
                uid_ref: None,
                next_action: None,
            });
        }
        if !owner_proof {
            return Err(KmError::Ownership {
                reason: format!(
                    "shared-folder precheck refused mutation on '{uid}': missing ownership proof (keeper-sdk sends force_update: true)"
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        if expected_rev < 0 || observed_rev < 0 {
            return Err(KmError::Ownership {
                reason: format!(
                    "shared-folder precheck refused mutation on '{uid}': invalid negative revision"
                ),
                uid_ref: None,
                next_action: None,
            });
        }
        if expected_rev != observed_rev {
            return Err(KmError::Ownership {
                reason: format!(
                    "shared-folder precheck refused mutation on '{uid}': stale revision (expected {expected_rev}, observed {observed_rev}; keeper-sdk sends force_update: true)"
                ),
                uid_ref: None,
                next_action: Some("re-sync shared folders and re-plan before retrying".to_string()),
            });
        }
        Ok(Self {
            shared_folder_uid: uid.to_string(),
            verified_revision: observed_rev,
            owner_proof: true,
        })
    }
}

/// Compute a deterministic non-negative client-side state revision from a `SharedFolderInfo`
/// snapshot, used with [`SharedFolderRevisionPrecheck`] because `keeper-sdk`'s
/// `SharedFolderInfo` does not expose a native server revision integer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn shared_folder_state_revision(
    uid: &str,
    name: &str,
    default_manage_users: bool,
    default_manage_records: bool,
    default_can_edit: bool,
    default_can_share: bool,
    user_count: usize,
    record_count: usize,
) -> i64 {
    let mut h = Sha256::new();
    h.update(b"km-sf-state-rev:");
    h.update(uid.as_bytes());
    h.update(b"\0");
    h.update(name.as_bytes());
    h.update([
        u8::from(default_manage_users),
        u8::from(default_manage_records),
        u8::from(default_can_edit),
        u8::from(default_can_share),
    ]);
    h.update((user_count as u64).to_le_bytes());
    h.update((record_count as u64).to_le_bytes());
    let digest = h.finalize();
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&digest[..8]);
    let raw = u64::from_le_bytes(first8) & (i64::MAX as u64);
    if raw == 0 { 1 } else { raw as i64 }
}

/// Validate apply scope before any mutation or context switch is attempted.
pub fn validate_apply_scope_before_mutation(
    scope: &StartupWriteScope,
    target_folder_uid: Option<&str>,
    target_mc: Option<&Value>,
    active_tenant_id: &str,
    active_mc_context_id: &str,
) -> Result<(), KmError> {
    scope.assert_scope_preserved(
        target_folder_uid,
        target_mc,
        active_tenant_id,
        active_mc_context_id,
    )
}

/// Execute a single record delete through the typed [`WriteLease`] gate.
pub async fn execute_record_delete<F, Fut, T>(
    scope: &StartupWriteScope,
    evidence: &ProviderWriteEvidence,
    expected_uid: &str,
    expected_revision: Option<i64>,
    payload_summary: &Value,
    op: F,
) -> Result<T, KmError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, KmError>>,
{
    let lease = WriteLease::issue(
        scope,
        evidence,
        WriteAction::Delete,
        expected_revision,
        payload_summary,
    )?;
    let digest = lease.intent_digest().to_string();
    lease
        .consume(expected_uid, WriteAction::Delete, &digest, Instant::now(), op)
        .await
}

/// Execute a single record update through the typed [`WriteLease`] gate.
pub async fn execute_record_update<F, Fut, T>(
    scope: &StartupWriteScope,
    evidence: &ProviderWriteEvidence,
    expected_uid: &str,
    expected_revision: Option<i64>,
    payload_summary: &Value,
    op: F,
) -> Result<T, KmError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, KmError>>,
{
    let lease = WriteLease::issue(
        scope,
        evidence,
        WriteAction::Update,
        expected_revision,
        payload_summary,
    )?;
    let digest = lease.intent_digest().to_string();
    lease
        .consume(expected_uid, WriteAction::Update, &digest, Instant::now(), op)
        .await
}

/// Execute a shared-folder mutation guarded by [`SharedFolderRevisionPrecheck`] and
/// scope verification.
#[allow(clippy::too_many_arguments)]
pub async fn execute_shared_folder_mutation_with_precheck<F, Fut, T>(
    scope: &StartupWriteScope,
    shared_folder_uid: &str,
    expected_rev: i64,
    observed_rev: i64,
    owner_proof: bool,
    active_tenant_id: &str,
    active_mc_context_id: &str,
    op: F,
) -> Result<T, KmError>
where
    F: FnOnce(SharedFolderRevisionPrecheck) -> Fut,
    Fut: Future<Output = Result<T, KmError>>,
{
    scope.assert_scope_preserved(None, None, active_tenant_id, active_mc_context_id)?;
    let precheck = SharedFolderRevisionPrecheck::verify_for_uid(
        shared_folder_uid,
        expected_rev,
        observed_rev,
        owner_proof,
    )?;
    op(precheck).await
}

/// Execute a batch mutation through the typed [`BatchWriteLease`] gate.
pub async fn execute_batch_mutation<F, Fut, T>(
    scope: &StartupWriteScope,
    evidences: &[ProviderWriteEvidence],
    expected_revisions: Option<&BTreeMap<String, i64>>,
    action: WriteAction,
    target_uids: &BTreeSet<String>,
    payload_summary: &Value,
    op: F,
) -> Result<T, KmError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, KmError>>,
{
    let lease = BatchWriteLease::issue(scope, evidences, expected_revisions, action, payload_summary)?;
    let digest = lease.intent_digest().to_string();
    lease
        .consume(target_uids, action, &digest, Instant::now(), op)
        .await
}

/// Convenience helper for `km-provider` unit/integration tests in external test binaries:
/// exposes a strictly test-gated factory? No — external crates MUST NOT be able to forge
/// evidence in production builds, so `ProviderWriteEvidence` constructors remain `pub(crate)`.
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn sample_scope() -> StartupWriteScope {
        StartupWriteScope::pinned(
            "keepersecurity.com:acct-1",
            "primary:keepersecurity.com:acct-1",
            Some("folder-A".to_string()),
            vec!["mc-1".to_string()],
        )
    }

    #[tokio::test]
    async fn single_lease_refuses_unowned_expired_wrong_scope_and_tampered_digest() {
        let scope = sample_scope();
        let now = Instant::now();
        let calls = Arc::new(AtomicUsize::new(0));

        // 1. Unowned
        let unowned = ProviderWriteEvidence::mint_at(
            &scope.tenant_id,
            &scope.mc_context_id,
            "record",
            "uid-1",
            3,
            false,
            now,
            Duration::from_secs(30),
        );
        let c = Arc::clone(&calls);
        assert!(execute_record_delete(&scope, &unowned, "uid-1", Some(3), &json!({"k":1}), || async move {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .is_err());

        // 2. Expired
        let expired = ProviderWriteEvidence::mint_at(
            &scope.tenant_id,
            &scope.mc_context_id,
            "record",
            "uid-1",
            3,
            true,
            now - Duration::from_secs(60),
            Duration::from_secs(30),
        );
        let c = Arc::clone(&calls);
        assert!(execute_record_delete(&scope, &expired, "uid-1", Some(3), &json!({"k":1}), || async move {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .is_err());

        // 3. Wrong tenant
        let wrong_tenant = ProviderWriteEvidence::mint_at(
            "keepersecurity.eu:acct-2",
            &scope.mc_context_id,
            "record",
            "uid-1",
            3,
            true,
            now,
            Duration::from_secs(30),
        );
        let c = Arc::clone(&calls);
        assert!(execute_record_delete(&scope, &wrong_tenant, "uid-1", Some(3), &json!({"k":1}), || async move {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .is_err());

        // 4. Wrong MC context
        let wrong_mc = ProviderWriteEvidence::mint_at(
            &scope.tenant_id,
            "mc-tree:deadbeef",
            "record",
            "uid-1",
            3,
            true,
            now,
            Duration::from_secs(30),
        );
        let c = Arc::clone(&calls);
        assert!(execute_record_delete(&scope, &wrong_mc, "uid-1", Some(3), &json!({"k":1}), || async move {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .is_err());

        // 5. Wrong revision
        let ok_ev = ProviderWriteEvidence::mint_at(
            &scope.tenant_id,
            &scope.mc_context_id,
            "record",
            "uid-1",
            3,
            true,
            now,
            Duration::from_secs(30),
        );
        let c = Arc::clone(&calls);
        assert!(execute_record_update(&scope, &ok_ev, "uid-1", Some(4), &json!({"k":1}), || async move {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .is_err());

        // 6. Tampered intent_digest
        let lease = WriteLease::issue_at(&scope, &ok_ev, WriteAction::Delete, Some(3), &json!({"a":1,"b":2}), now).unwrap();
        let c = Arc::clone(&calls);
        assert!(lease
            .consume("uid-1", WriteAction::Delete, "0000tampered", now, || async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await
            .is_err());

        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn batch_lease_fails_closed_if_one_of_three_lacks_owner_or_rev() {
        let scope = sample_scope();
        let now = Instant::now();
        let calls = Arc::new(AtomicUsize::new(0));

        let evs_unowned = vec![
            ProviderWriteEvidence::mint_at(&scope.tenant_id, &scope.mc_context_id, "record", "u1", 1, true, now, Duration::from_secs(30)),
            ProviderWriteEvidence::mint_at(&scope.tenant_id, &scope.mc_context_id, "record", "u2", 2, false, now, Duration::from_secs(30)),
            ProviderWriteEvidence::mint_at(&scope.tenant_id, &scope.mc_context_id, "record", "u3", 3, true, now, Duration::from_secs(30)),
        ];
        let targets: BTreeSet<String> = ["u1", "u2", "u3"].into_iter().map(String::from).collect();
        let c = Arc::clone(&calls);
        assert!(execute_batch_mutation(
            &scope,
            &evs_unowned,
            None,
            WriteAction::Delete,
            &targets,
            &json!({"batch": true}),
            || async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .is_err());

        let evs_rev = vec![
            ProviderWriteEvidence::mint_at(&scope.tenant_id, &scope.mc_context_id, "record", "u1", 1, true, now, Duration::from_secs(30)),
            ProviderWriteEvidence::mint_at(&scope.tenant_id, &scope.mc_context_id, "record", "u2", 99, true, now, Duration::from_secs(30)),
            ProviderWriteEvidence::mint_at(&scope.tenant_id, &scope.mc_context_id, "record", "u3", 3, true, now, Duration::from_secs(30)),
        ];
        let exp: BTreeMap<String, i64> = [("u1".into(), 1), ("u2".into(), 2), ("u3".into(), 3)].into_iter().collect();
        let c = Arc::clone(&calls);
        assert!(execute_batch_mutation(
            &scope,
            &evs_rev,
            Some(&exp),
            WriteAction::Delete,
            &targets,
            &json!({"batch": true}),
            || async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .is_err());

        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn canonical_intent_digest_is_key_order_independent() {
        let uids: BTreeSet<String> = ["b", "a"].into_iter().map(String::from).collect();
        let d1 = canonical_intent_digest("update", "record", &uids, &json!({"z": 1, "a": {"y": 2, "x": 3}}));
        let d2 = canonical_intent_digest("update", "record", &uids, &json!({"a": {"x": 3, "y": 2}, "z": 1}));
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);
    }

    #[test]
    fn shared_folder_precheck_fails_closed() {
        assert!(SharedFolderRevisionPrecheck::verify(5, 5, true).is_ok());
        assert!(SharedFolderRevisionPrecheck::verify(5, 4, true).is_err());
        assert!(SharedFolderRevisionPrecheck::verify(5, 5, false).is_err());
        assert!(SharedFolderRevisionPrecheck::verify(-1, -1, true).is_err());
    }

    #[test]
    fn scope_pinning_blocks_cross_folder_and_cross_mc_and_allows_unrestricted() {
        let pinned = sample_scope();
        assert!(pinned
            .assert_scope_preserved(
                Some("folder-A"),
                Some(&json!("mc-1")),
                &pinned.tenant_id,
                &pinned.mc_context_id
            )
            .is_ok());
        assert!(pinned
            .assert_scope_preserved(
                Some("folder-B"),
                None,
                &pinned.tenant_id,
                &pinned.mc_context_id
            )
            .is_err());
        assert!(pinned
            .assert_scope_preserved(
                Some("folder-A"),
                Some(&json!("mc-2")),
                &pinned.tenant_id,
                &pinned.mc_context_id
            )
            .is_err());

        let empty_mc_allow = StartupWriteScope::pinned("t", "m", Some("f".into()), Vec::new());
        assert!(empty_mc_allow
            .assert_scope_preserved(Some("f"), Some(&json!("mc-1")), "t", "m")
            .is_err());

        let unres = StartupWriteScope::unrestricted("", "");
        assert!(unres
            .assert_scope_preserved(Some("folder-B"), Some(&json!("mc-999")), "other-t", "other-m")
            .is_ok());
    }

    #[test]
    fn session_binding_blocks_drift_in_pinned_and_nonempty_unrestricted_scopes() {
        let pinned = sample_scope();
        assert!(pinned
            .assert_session_binding(&pinned.tenant_id, &pinned.mc_context_id)
            .is_ok());
        assert!(pinned
            .assert_session_binding("other-tenant", &pinned.mc_context_id)
            .is_err());
        assert!(pinned
            .assert_session_binding(&pinned.tenant_id, "other-mc")
            .is_err());
        assert!(pinned.assert_session_binding("", &pinned.mc_context_id).is_err());

        let unres_bound = StartupWriteScope::unrestricted("tenant-a", "mc-a");
        assert!(unres_bound.assert_session_binding("tenant-a", "mc-a").is_ok());
        assert!(unres_bound.assert_session_binding("tenant-b", "mc-a").is_err());
        assert!(unres_bound.assert_session_binding("tenant-a", "mc-b").is_err());
        assert!(unres_bound.assert_session_binding("", "mc-a").is_err());
    }

    #[test]
    fn batch_rs_success_1to1_rejects_empty_partial_dup_unexpected_and_non_success() {
        let expected: BTreeSet<String> = ["u1", "u2"].into_iter().map(String::from).collect();
        let ok = |u: &str| BatchRecordStatus {
            record_uid: u.to_string(),
            status: "RS_SUCCESS".to_string(),
            message: None,
        };

        // Exact 1:1 succeeds.
        assert_eq!(
            verify_batch_rs_success_1to1("batch_op", &expected, &[ok("u1"), ok("u2")]).unwrap(),
            expected
        );

        // Empty response refused.
        assert!(verify_batch_rs_success_1to1("batch_op", &expected, &[]).is_err());

        // Partial (missing u2) refused.
        assert!(verify_batch_rs_success_1to1("batch_op", &expected, &[ok("u1")]).is_err());

        // Duplicate u1 refused even if u2 is also present.
        assert!(
            verify_batch_rs_success_1to1("batch_op", &expected, &[ok("u1"), ok("u1"), ok("u2")])
                .is_err()
        );

        // Unexpected UID refused.
        assert!(
            verify_batch_rs_success_1to1("batch_op", &expected, &[ok("u1"), ok("u2"), ok("u3")])
                .is_err()
        );

        // Non-RS_SUCCESS status refused.
        let denied = BatchRecordStatus {
            record_uid: "u2".to_string(),
            status: "RS_ACCESS_DENIED".to_string(),
            message: Some("access denied".to_string()),
        };
        assert!(verify_batch_rs_success_1to1("batch_op", &expected, &[ok("u1"), denied]).is_err());

        // Empty expected set with unexpected entry refused.
        assert!(verify_batch_rs_success_1to1("batch_op", &BTreeSet::new(), &[ok("u1")]).is_err());

        // verify_batch_uids_1to1 rejects mismatched total and failed_count > 0.
        assert!(verify_batch_uids_1to1(
            "del",
            &expected,
            &["u1".into(), "u2".into()],
            Some(2),
            0
        )
        .is_ok());
        assert!(verify_batch_uids_1to1(
            "del",
            &expected,
            &["u1".into(), "u2".into()],
            Some(3),
            0
        )
        .is_err());
        assert!(verify_batch_uids_1to1(
            "del",
            &expected,
            &["u1".into(), "u2".into()],
            Some(2),
            1
        )
        .is_err());
    }
}
