//! Core declarative engine: UUIDv5 stable IDs, ownership markers, dependency DAG,
//! Vault & KSM diffing, lock enforcement, Tier 0/1/2 credential guards, redaction,
//! and apply checkpoints.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::Utc;
use rand::Rng;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};

use km_schema::{
    KmError, KsmManifestV1, LockIntent, LockIntentMap, LockMode, LockUnlock, VaultManifestV1,
    normalize_vault_field_type, normalize_vault_record_type,
};

pub mod domains_vault_sharing_drive;
pub mod domains_enterprise_msp;
pub mod domains_pam_workflow;
pub mod domains_remaining;
pub mod governance;
pub mod migrate_and_gen;
pub mod tenant;

pub const MANAGER_NAME: &str = "keeper-manifest";
pub const LEGACY_MANAGER_NAME: &str = "keeper-pam-declarative";
pub const MARKER_VERSION: &str = "1";
pub const MARKER_FIELD_LABEL: &str = "keeper_declarative_manager";
pub const REDACTED_SENTINEL: &str = "***redacted***";

// ============================================================================
// Deterministic UUIDv5 (`keeper-declarative://<seed>` hex[:22])
// ============================================================================

/// Matches Python `uuid.uuid5(uuid.NAMESPACE_URL, f"keeper-declarative://{seed}").hex[:22]`.
pub fn stable_uid(seed: &str) -> String {
    const NAMESPACE_URL: [u8; 16] = [
        0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30,
        0xc8,
    ];
    let name = format!("keeper-declarative://{seed}");
    let mut hasher = Sha1::new();
    hasher.update(NAMESPACE_URL);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50; // version 5
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    let full_hex = hex::encode(bytes);
    full_hex[..22].to_string()
}

pub fn utc_timestamp() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

// ============================================================================
// Ownership Marker (`keeper_declarative_manager`)
// ============================================================================

pub fn encode_marker(
    uid_ref: &str,
    manifest: &str,
    resource_type: &str,
    applied_at: Option<&str>,
) -> Map<String, Value> {
    let ts = applied_at
        .map(ToOwned::to_owned)
        .unwrap_or_else(utc_timestamp);
    let mut m = Map::new();
    m.insert("applied_by".to_string(), Value::String("keeper-manifest-rs".to_string()));
    m.insert("first_applied_at".to_string(), Value::String(ts.clone()));
    m.insert("last_applied_at".to_string(), Value::String(ts));
    m.insert("manager".to_string(), Value::String(MANAGER_NAME.to_string()));
    m.insert("manifest".to_string(), Value::String(manifest.to_string()));
    m.insert("parent_uid_ref".to_string(), Value::Null);
    m.insert("resource_type".to_string(), Value::String(resource_type.to_string()));
    m.insert("uid_ref".to_string(), Value::String(uid_ref.to_string()));
    m.insert("version".to_string(), Value::String(MARKER_VERSION.to_string()));
    m
}

pub fn serialize_marker(marker: &Map<String, Value>) -> String {
    let sorted: BTreeMap<&String, &Value> = marker.iter().collect();
    serde_json::to_string(&sorted).unwrap_or_else(|_| "{}".to_string())
}

pub fn decode_marker(raw: &str) -> Option<Map<String, Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match serde_json::from_str::<Value>(trimmed).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

pub fn is_supported_marker_manager_name(mgr: &str) -> bool {
    let m = mgr.trim();
    m == MANAGER_NAME || m == LEGACY_MANAGER_NAME
}

pub fn marker_owned_by_manifest(marker: &Map<String, Value>, expected_manifest: &str) -> bool {
    let exp = expected_manifest.trim();
    if exp.is_empty() {
        return false;
    }
    let Some(mgr) = marker.get("manager").and_then(Value::as_str) else {
        return false;
    };
    if !is_supported_marker_manager_name(mgr) {
        return false;
    }
    let Some(mf) = marker.get("manifest").and_then(Value::as_str).map(str::trim) else {
        return false;
    };
    !mf.is_empty() && mf == exp
}

pub fn extract_row_marker_map(row: &Map<String, Value>) -> Option<Map<String, Value>> {
    for key in ["marker", "_marker", "_ownership"] {
        match row.get(key) {
            Some(Value::Object(m)) => return Some(m.clone()),
            Some(Value::String(s)) => {
                if let Some(m) = decode_marker(s) {
                    return Some(m);
                }
            }
            _ => {}
        }
    }
    None
}

pub fn row_owned_by_manifest(row: &Map<String, Value>, expected_manifest: &str) -> bool {
    extract_row_marker_map(row)
        .as_ref()
        .is_some_and(|m| marker_owned_by_manifest(m, expected_manifest))
}

// ============================================================================
// Core Data Structures (`LiveRecord`, `Change`, `Plan`, `ApplyOutcome`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRecord {
    pub keeper_uid: String,
    pub title: String,
    pub resource_type: String,
    #[serde(default)]
    pub folder_uid: Option<String>,
    #[serde(default)]
    pub payload: Map<String, Value>,
    #[serde(default)]
    pub marker: Option<Map<String, Value>>,
    /// Native server ownership flag (`false` blocks destructive orphan delete
    /// independently of editable marker metadata; defaults to `false` when absent).
    #[serde(default)]
    pub owned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Create,
    Update,
    Delete,
    Noop,
    Skip,
    Conflict,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Noop => "noop",
            Self::Skip => "skip",
            Self::Conflict => "conflict",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub kind: ChangeKind,
    pub uid_ref: Option<String>,
    pub resource_type: String,
    pub title: String,
    pub keeper_uid: Option<String>,
    pub before: Map<String, Value>,
    pub after: Map<String, Value>,
    pub reason: Option<String>,
    pub manifest_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

impl Change {
    pub fn new(
        kind: ChangeKind,
        uid_ref: Option<String>,
        resource_type: impl Into<String>,
        title: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            uid_ref,
            resource_type: resource_type.into(),
            title: title.into(),
            keeper_uid: None,
            before: Map::new(),
            after: Map::new(),
            reason: None,
            manifest_name: None,
            context: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyOutcome {
    pub uid_ref: String,
    pub keeper_uid: String,
    pub action: String,
    pub details: Map<String, Value>,
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub manifest_name: String,
    pub changes: Vec<Change>,
    pub order: Vec<String>,
    pub allow_delete: bool,
}

impl Plan {
    pub fn new(manifest_name: impl Into<String>, changes: Vec<Change>, order: Vec<String>) -> Self {
        Self {
            manifest_name: manifest_name.into(),
            changes,
            order,
            allow_delete: false,
        }
    }

    pub fn creates(&self) -> Vec<&Change> {
        self.changes.iter().filter(|c| c.kind == ChangeKind::Create).collect()
    }

    pub fn updates(&self) -> Vec<&Change> {
        self.changes.iter().filter(|c| c.kind == ChangeKind::Update).collect()
    }

    pub fn deletes(&self) -> Vec<&Change> {
        self.changes.iter().filter(|c| c.kind == ChangeKind::Delete).collect()
    }

    pub fn conflicts(&self) -> Vec<&Change> {
        self.changes.iter().filter(|c| c.kind == ChangeKind::Conflict).collect()
    }

    pub fn noops(&self) -> Vec<&Change> {
        self.changes.iter().filter(|c| c.kind == ChangeKind::Noop).collect()
    }

    pub fn skips(&self) -> Vec<&Change> {
        self.changes.iter().filter(|c| c.kind == ChangeKind::Skip).collect()
    }

    pub fn is_clean(&self) -> bool {
        !self.changes.iter().any(|c| {
            matches!(
                c.kind,
                ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete | ChangeKind::Conflict
            )
        })
    }

    pub fn exit_code(&self) -> i32 {
        if !self.conflicts().is_empty() {
            4
        } else if self.is_clean() {
            0
        } else {
            2
        }
    }

    pub fn ordered(&self) -> Vec<Change> {
        let index: HashMap<&str, isize> = self
            .order
            .iter()
            .enumerate()
            .map(|(idx, u)| (u.as_str(), idx as isize))
            .collect();

        let mut forward: Vec<Change> = self
            .changes
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::Create | ChangeKind::Update))
            .cloned()
            .collect();
        forward.sort_by(|a, b| {
            let ra = a
                .uid_ref
                .as_deref()
                .and_then(|u| index.get(u).copied())
                .unwrap_or(10_000);
            let rb = b
                .uid_ref
                .as_deref()
                .and_then(|u| index.get(u).copied())
                .unwrap_or(10_000);
            (0isize, ra, &a.title).cmp(&(0isize, rb, &b.title))
        });

        let mut deletes: Vec<Change> = self
            .changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Delete)
            .cloned()
            .collect();
        deletes.sort_by(|a, b| {
            let ca = if a.resource_type == "attachment" {
                0isize
            } else {
                1isize
            };
            let cb = if b.resource_type == "attachment" {
                0isize
            } else {
                1isize
            };
            let ra = a
                .uid_ref
                .as_deref()
                .and_then(|u| index.get(u).copied())
                .unwrap_or(10_000);
            let rb = b
                .uid_ref
                .as_deref()
                .and_then(|u| index.get(u).copied())
                .unwrap_or(10_000);
            (ca, -ra, &a.title).cmp(&(cb, -rb, &b.title))
        });

        forward.extend(deletes);
        forward
    }

    pub fn to_json_value(&self, explain: bool) -> Value {
        let changes_json: Vec<Value> = self
            .changes
            .iter()
            .map(|c| {
                let mut m = Map::new();
                m.insert("kind".to_string(), Value::String(c.kind.as_str().to_string()));
                m.insert(
                    "uid_ref".to_string(),
                    c.uid_ref
                        .as_ref()
                        .map(|s| redact_value(&Value::String(s.clone())))
                        .unwrap_or(Value::Null),
                );
                m.insert(
                    "resource_type".to_string(),
                    Value::String(c.resource_type.clone()),
                );
                m.insert(
                    "title".to_string(),
                    redact_value(&Value::String(c.title.clone())),
                );
                m.insert(
                    "keeper_uid".to_string(),
                    c.keeper_uid
                        .as_ref()
                        .map(|s| redact_value(&Value::String(s.clone())))
                        .unwrap_or(Value::Null),
                );
                m.insert(
                    "before".to_string(),
                    redact_value(&Value::Object(c.before.clone())),
                );
                m.insert(
                    "after".to_string(),
                    redact_value(&Value::Object(c.after.clone())),
                );
                m.insert(
                    "reason".to_string(),
                    c.reason
                        .as_ref()
                        .map(|s| redact_value(&Value::String(s.clone())))
                        .unwrap_or(Value::Null),
                );
                if explain {
                    let expl = explain_change(c, self.allow_delete);
                    m.insert("explanation".to_string(), Value::String(expl));
                }
                Value::Object(m)
            })
            .collect();

        let mut summary = Map::new();
        summary.insert("create".to_string(), json!(self.creates().len()));
        summary.insert("update".to_string(), json!(self.updates().len()));
        summary.insert("delete".to_string(), json!(self.deletes().len()));
        summary.insert("conflict".to_string(), json!(self.conflicts().len()));
        summary.insert("noop".to_string(), json!(self.noops().len()));
        summary.insert("skip".to_string(), json!(self.skips().len()));

        json!({
            "manifest_name": redact_str(&self.manifest_name),
            "summary": Value::Object(summary),
            "warnings": [],
            "order": self.order,
            "changes": changes_json,
        })
    }
}

fn explain_change(change: &Change, allow_delete: bool) -> String {
    match change.kind {
        ChangeKind::Create => format!(
            "Resource '{}' ({}) is absent from live state and will be created.",
            change.uid_ref.as_deref().unwrap_or(&change.title),
            change.resource_type
        ),
        ChangeKind::Update => {
            let mut keys: Vec<&String> = change.before.keys().chain(change.after.keys()).collect();
            keys.sort();
            keys.dedup();
            let joined = keys.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
            format!("Managed fields drifted on {}: [{}].", change.title, joined)
        }
        ChangeKind::Delete => format!(
            "Managed resource '{}' is absent from manifest and allow_delete={allow_delete}.",
            change.uid_ref.as_deref().unwrap_or(&change.title)
        ),
        ChangeKind::Noop => change
            .reason
            .clone()
            .unwrap_or_else(|| "Desired state matches live state.".to_string()),
        ChangeKind::Skip => change
            .reason
            .clone()
            .unwrap_or_else(|| "Skipped non-managed object.".to_string()),
        ChangeKind::Conflict => change
            .reason
            .clone()
            .unwrap_or_else(|| "Conflict requires operator resolution.".to_string()),
    }
}

// ============================================================================
// Redaction (`core/redact.py` parity)
// ============================================================================

const NON_SECRET_KEYS: &[&str] = &[
    "uid_ref",
    "keeper_uid",
    "record_uid",
    "folder_uid",
    "folder_ref",
    "app_uid",
    "app_uid_ref",
    "record_uid_ref",
    "secret_ref",
    "secret_uid_ref",
    "shared_folder_uid_ref",
    "value_ksm_ref",
    "value_env_ref",
    "password_ksm_ref",
    "password_env_ref",
    "otp_ksm_ref",
    "otp_env_ref",
    "owner_user_uid_ref",
    "resource_type",
    "type",
    "title",
    "name",
    "manifest",
    "manifest_name",
    "manager",
    "version",
    "client_name",
    "client_type",
    "client_count",
    "client_id",
    "short_id",
    "count",
    "unlock_ip",
    "editable",
    "one_time",
    "format",
    "output_path",
    "first_access_expires_in_min",
    "access_expires_in_min",
    "scopes",
    "allowed_ips",
    "generate",
    "labels",
    "required",
    "label",
    "dry_run",
    "marker_written",
    "action",
    "kind",
    "reason",
];

const SECRET_FIELD_TYPES: &[&str] = &[
    "password",
    "secret",
    "pincode",
    "securityquestion",
    "secretquestion",
    "keypair",
    "privatekey",
    "sshkey",
    "sshkeys",
    "apikey",
    "paymentcard",
    "creditcard",
    "bankaccount",
    "ssncard",
    "note",
    "encryptednotes",
    "multiline",
    "file",
    "fileref",
    "softwarelicense",
    "onetimecode",
    "otp",
];

fn compact_alnum_lower(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn split_identifier_tokens(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in s.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
        prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        cur.push(ch.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

pub fn is_secret_key_name(key: &str) -> bool {
    if NON_SECRET_KEYS.iter().any(|k| k.eq_ignore_ascii_case(key)) {
        return false;
    }
    let low = key.trim().to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "scim_and_api_keys"
            | "totp_issuer"
            | "snapshot_path"
            | "bearer_fingerprint"
            | "token_count"
            | "secret_count"
            | "password_count"
            | "key_count"
            | "api_key_count"
            | "public_key"
            | "public_key_b64"
            | "minisign_pubkey"
            | "server_public_key"
            | "server_key_id"
            | "has_password"
            | "has_totp"
    ) {
        return false;
    }

    let tokens = split_identifier_tokens(key);
    if tokens.is_empty() {
        return false;
    }
    if let Some(last) = tokens.last().map(String::as_str) {
        if matches!(
            last,
            "count"
                | "counts"
                | "total"
                | "issuer"
                | "path"
                | "paths"
                | "dir"
                | "enabled"
                | "disabled"
                | "required"
                | "days"
                | "percent"
                | "pct"
                | "score"
                | "status"
                | "mode"
                | "fingerprint"
                | "len"
                | "length"
                | "limit"
        ) {
            return false;
        }
    }

    const SINGLE_WORD_SECRETS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "passphrase",
        "totp",
        "otp",
        "pincode",
        "token",
        "privatekey",
        "apikey",
        "accesskey",
        "clientsecret",
        "clonecode",
        "sessiontoken",
        "datakey",
        "onetimecode",
        "authorization",
        "cookie",
    ];
    for t in &tokens {
        if SINGLE_WORD_SECRETS.contains(&t.as_str()) {
            return true;
        }
    }

    for win in tokens.windows(2) {
        let pair = format!("{}{}", win[0], win[1]);
        if matches!(
            pair.as_str(),
            "privatekey"
                | "apikey"
                | "accesskey"
                | "clientsecret"
                | "clonecode"
                | "sessiontoken"
                | "datakey"
                | "pincode"
                | "signingkey"
                | "secretkey"
                | "masterkey"
                | "appkey"
                | "clientkey"
                | "transmissionkey"
                | "sshkey"
                | "encryptionkey"
                | "hmackey"
                | "treekey"
                | "recordkey"
                | "authheader"
                | "httpbody"
                | "setcookie"
        ) {
            return true;
        }
    }
    for win in tokens.windows(3) {
        let tri = format!("{}{}{}", win[0], win[1], win[2]);
        if matches!(tri.as_str(), "onetimecode" | "privatepemkey" | "serviceaccountkey") {
            return true;
        }
    }
    false
}

fn is_secret_typed_field(obj: &Map<String, Value>) -> bool {
    let ft = obj
        .get("type")
        .and_then(Value::as_str)
        .map(compact_alnum_lower)
        .unwrap_or_default();
    if matches!(ft.as_str(), "fileref") {
        // fileRef holds non-secret record/file UIDs unless labelled as secret
        if let Some(lbl) = obj
            .get("label")
            .or_else(|| obj.get("key"))
            .and_then(Value::as_str)
        {
            return is_secret_key_name(lbl);
        }
        return false;
    }
    if SECRET_FIELD_TYPES.contains(&ft.as_str()) {
        return true;
    }
    if let Some(lbl) = obj
        .get("label")
        .or_else(|| obj.get("key"))
        .and_then(Value::as_str)
    {
        if is_secret_key_name(lbl) {
            return true;
        }
    }
    false
}

fn redact_leaf_secret(v: &Value) -> Value {
    match v {
        Value::Null | Value::Bool(_) | Value::Number(_) => v.clone(),
        Value::String(s) if s.is_empty() => Value::String(String::new()),
        Value::String(_) => Value::String(REDACTED_SENTINEL.to_string()),
        Value::Array(arr) => {
            if arr.is_empty() {
                Value::Array(vec![])
            } else {
                Value::Array(arr.iter().map(redact_leaf_secret).collect())
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                Value::Object(Map::new())
            } else {
                let mut out = Map::new();
                for (k, val) in map {
                    out.insert(k.clone(), redact_leaf_secret(val));
                }
                Value::Object(out)
            }
        }
    }
}

pub fn redact_str(input: &str) -> String {
    static INLINE_RE: OnceLock<Regex> = OnceLock::new();
    static AUTH_RE: OnceLock<Regex> = OnceLock::new();
    static USERINFO_RE: OnceLock<Regex> = OnceLock::new();
    static PEM_RE: OnceLock<Regex> = OnceLock::new();
    static TOKEN_RE: OnceLock<Regex> = OnceLock::new();

    let inline_re = INLINE_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(["']?\b(?:password|passwd|secret|token|api[_-]?key|client[_-]?secret|private[_-]?key|clone[_-]?code|totp[_-]?secret)\b["']?\s*[=:]\s*)(?:"[^"]*"|'[^']*'|[^\s,;'"]+)"#,
        )
        .unwrap()
    });
    let auth_re = AUTH_RE.get_or_init(|| {
        Regex::new(r"(?i)(\bAuthorization\s*:\s*(?:Bearer|Basic)\s+)[^\s,;]+").unwrap()
    });
    let userinfo_re = USERINFO_RE.get_or_init(|| {
        Regex::new(r"(https?://)[^/@\s]+@").unwrap()
    });
    let pem_re = PEM_RE.get_or_init(|| {
        Regex::new(r"-----BEGIN (?:[A-Z0-9 ]* )?(?:PRIVATE|ENCRYPTED) KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]* )?(?:PRIVATE|ENCRYPTED) KEY-----|$)")
            .unwrap()
    });
    let token_re = TOKEN_RE.get_or_init(|| {
        Regex::new(r"\b(?:(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[0-9A-Za-z\-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|(?:US|EU|AU|JP|CA|GOV):[A-Za-z0-9_-]{20,})\b")
            .unwrap()
    });
    let ots_re = OTS_RE.get_or_init(|| {
        Regex::new(r"(https?://[^/\s]*keepersecurity[^/\s]*/[^#\s]*#)[A-Za-z0-9_\-=]{16,}")
            .unwrap()
    });

    static OTS_RE: OnceLock<Regex> = OnceLock::new();
    let step1 = pem_re.replace_all(input, REDACTED_SENTINEL);
    let step2 = userinfo_re.replace_all(&step1, "$1<redacted>@");
    let step3 = auth_re.replace_all(&step2, format!("$1{REDACTED_SENTINEL}"));
    let step4 = inline_re.replace_all(&step3, format!("$1{REDACTED_SENTINEL}"));
    let step5 = ots_re.replace_all(&step4, format!("$1{REDACTED_SENTINEL}"));
    token_re.replace_all(&step5, REDACTED_SENTINEL).into_owned()
}

pub fn redact_value(val: &Value) -> Value {
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
        Value::String(s) => Value::String(redact_str(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(redact_value).collect()),
        Value::Object(map) => {
            // TypedField shape: {"type": "...", "value": [...]}
            if map.contains_key("type") && map.contains_key("value") {
                let secret = is_secret_typed_field(map);
                let mut out = Map::new();
                for (k, v) in map {
                    #[allow(clippy::if_same_then_else)]
                    if k == "value" && secret {
                        out.insert(k.clone(), redact_leaf_secret(v));
                    } else if is_secret_key_name(k) {
                        out.insert(k.clone(), redact_leaf_secret(v));
                    } else {
                        out.insert(k.clone(), redact_value(v));
                    }
                }
                return Value::Object(out);
            }

            let mut out = Map::new();
            for (k, v) in map {
                if k == MARKER_FIELD_LABEL {
                    out.insert(k.clone(), v.clone());
                } else if is_secret_key_name(k) {
                    out.insert(k.clone(), redact_leaf_secret(v));
                } else {
                    out.insert(k.clone(), redact_value(v));
                }
            }
            Value::Object(out)
        }
    }
}

// ============================================================================
// Dependency DAG & Lexicographical Topological Sort (`graph.py`, `vault_graph.py`, `ksm_graph.py`)
// ============================================================================

const VAULT_FOLDER_NODE_PREFIX: &str = "_vault_folder:";
const KSM_SHARE_NODE_PREFIX: &str = "_ksm_share:";
const KSM_CONFIG_OUTPUT_NODE_PREFIX: &str = "_ksm_config_output:";
const KSM_RECORD_NODE_PREFIX: &str = "_ksm_record:";

/// Directed dependency graph matching Python `execution_order` (`nx.topological_sort(graph.reverse())`).
/// Preserves node insertion order for initial zero-indegree roots and edge insertion order across
/// topological generations (`nx.topological_generations`).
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

    let mut in_degree: HashMap<String, usize> = HashMap::with_capacity(unique_nodes.len());
    let mut dependents: HashMap<String, Vec<String>> = HashMap::with_capacity(unique_nodes.len());
    let mut seen_edges: HashSet<(String, String)> = HashSet::new();

    for n in &unique_nodes {
        in_degree.insert(n.clone(), 0);
    }

    // In `graph.reverse()`, edge is `(prereq -> dependent)`.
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
        let this_generation = std::mem::take(&mut zero_indegree);
        for node in this_generation {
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

pub fn vault_record_apply_order(manifest: &VaultManifestV1) -> Result<Vec<String>, KmError> {
    let mut nodes = Vec::new();
    let mut seen = HashSet::new();
    let mut dups = BTreeSet::new();

    for (uid_ref, _) in manifest.iter_uid_refs() {
        if !seen.insert(uid_ref.clone()) {
            dups.insert(uid_ref.clone());
        } else {
            nodes.push(uid_ref);
        }
    }
    if !dups.is_empty() {
        let list: Vec<_> = dups.into_iter().collect();
        return Err(KmError::Ref {
            reason: format!("duplicate uid_ref values: {list:?}"),
            uid_ref: None,
            next_action: Some("rename duplicates so every uid_ref is unique".to_string()),
        });
    }

    let mut edges: Vec<(String, String)> = Vec::new();
    for rec in &manifest.records {
        if let Some(fr) = rec.folder_ref.as_deref() {
            let trimmed = fr.trim();
            if !trimmed.is_empty() {
                if !trimmed.starts_with("keeper-vault-sharing:folders:")
                    || trimmed == "keeper-vault-sharing:folders:"
                {
                    return Err(KmError::Ref {
                        reason: format!(
                            "folder_ref must match keeper-vault-sharing:folders:... (L1); got {trimmed:?}"
                        ),
                        uid_ref: Some(rec.uid_ref.clone()),
                        next_action: Some(
                            "fix folder_ref or omit it until sharing scope lands".to_string(),
                        ),
                    });
                }
                let fid = format!("{VAULT_FOLDER_NODE_PREFIX}{trimmed}");
                if seen.insert(fid.clone()) {
                    nodes.push(fid.clone());
                }
                edges.push((rec.uid_ref.clone(), fid));
            }
        }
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
                    if seen.insert(uref.clone()) {
                        nodes.push(uref.clone());
                    }
                    edges.push((uref, rec.uid_ref.clone()));
                }
            }
        }
    }
    for att_val in &manifest.attachments {
        if let Some(obj) = att_val.as_object() {
            let Some(att_uref) = obj
                .get("uid_ref")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if let Some(rec_ref) = obj
                .get("record_uid_ref")
                .or_else(|| obj.get("record_uid"))
                .and_then(Value::as_str)
            {
                let leaf = rec_ref
                    .strip_prefix("keeper-vault:records:")
                    .unwrap_or(rec_ref)
                    .trim();
                if !leaf.is_empty() && seen.contains(leaf) {
                    edges.push((att_uref.to_string(), leaf.to_string()));
                }
            }
        }
    }

    let full = insertion_order_execution_order(&nodes, &edges)?;
    Ok(full
        .into_iter()
        .filter(|n| !n.starts_with(VAULT_FOLDER_NODE_PREFIX))
        .collect())
}

pub fn ksm_apply_order(manifest: &KsmManifestV1) -> Result<Vec<String>, KmError> {
    static APP_RE: OnceLock<Regex> = OnceLock::new();
    static REC_RE: OnceLock<Regex> = OnceLock::new();
    static SF_RE: OnceLock<Regex> = OnceLock::new();
    let app_re = APP_RE.get_or_init(|| {
        Regex::new(r"^keeper-ksm:apps:([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$").unwrap()
    });
    let rec_re = REC_RE.get_or_init(|| {
        Regex::new(r"^keeper-vault:records:([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$").unwrap()
    });
    let sf_re = SF_RE.get_or_init(|| {
        Regex::new(r"^(keeper-vault-sharing:shared_folders|keeper-vault:shared[-_]folders):([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$")
            .unwrap()
    });

    let mut nodes = Vec::new();
    let mut seen_nodes = HashSet::new();
    let mut owners: HashMap<String, &'static str> = HashMap::new();
    let mut dups = BTreeSet::new();

    for (uid_ref, kind) in manifest.iter_uid_refs() {
        if owners.contains_key(&uid_ref) {
            dups.insert(uid_ref.clone());
        }
        owners.insert(uid_ref.clone(), kind);
        if seen_nodes.insert(uid_ref.clone()) {
            nodes.push(uid_ref);
        }
    }
    if !dups.is_empty() {
        let list: Vec<_> = dups.into_iter().collect();
        return Err(KmError::Ref {
            reason: format!("duplicate uid_ref values: {list:?}"),
            uid_ref: None,
            next_action: Some("rename duplicates so every uid_ref is unique".to_string()),
        });
    }

    let resolve_app = |ref_str: &str, owner: &str| -> Result<String, KmError> {
        let Some(caps) = app_re.captures(ref_str) else {
            return Err(KmError::Ref {
                reason: format!("malformed keeper-ksm app reference {ref_str:?}"),
                uid_ref: Some(owner.to_string()),
                next_action: Some("use keeper-ksm:apps:<uid_ref> for KSM app references".to_string()),
            });
        };
        let app_uid_ref = caps[1].to_string();
        if owners.get(&app_uid_ref).copied() != Some("ksm_app") {
            return Err(KmError::Ref {
                reason: format!(
                    "reference to unknown KSM app uid_ref '{app_uid_ref}' from '{owner}'"
                ),
                uid_ref: Some(owner.to_string()),
                next_action: Some("add the target app or fix app_uid_ref".to_string()),
            });
        }
        Ok(app_uid_ref)
    };

    let mut edges: Vec<(String, String)> = Vec::new();

    for tok in &manifest.tokens {
        let app = resolve_app(&tok.app_uid_ref, &tok.uid_ref)?;
        edges.push((tok.uid_ref.clone(), app));
    }
    for cli in &manifest.clients {
        let app = resolve_app(&cli.app_uid_ref, &cli.uid_ref)?;
        edges.push((cli.uid_ref.clone(), app));
    }
    for share in &manifest.record_shares {
        let node_id = format!("{KSM_SHARE_NODE_PREFIX}{}", share.share_key());
        if seen_nodes.insert(node_id.clone()) {
            nodes.push(node_id.clone());
        }
        let app = resolve_app(&share.app_uid_ref, &node_id)?;
        edges.push((node_id.clone(), app));

        let sec_ref = share.share_secret_ref();
        if !rec_re.is_match(sec_ref) && !sf_re.is_match(sec_ref) {
            return Err(KmError::Ref {
                reason: format!("malformed keeper-vault secret reference {sec_ref:?}"),
                uid_ref: Some(node_id),
                next_action: Some(
                    "use keeper-vault:records:<uid_ref> or keeper-vault-sharing:shared_folders:<uid_ref>"
                        .to_string(),
                ),
            });
        }
        let rec_node = format!("{KSM_RECORD_NODE_PREFIX}{sec_ref}");
        if seen_nodes.insert(rec_node.clone()) {
            nodes.push(rec_node.clone());
        }
        edges.push((node_id, rec_node));
    }
    for out in &manifest.config_outputs {
        let node_id = format!("{KSM_CONFIG_OUTPUT_NODE_PREFIX}{}", out.config_output_key());
        if seen_nodes.insert(node_id.clone()) {
            nodes.push(node_id.clone());
        }
        let app = resolve_app(&out.app_uid_ref, &node_id)?;
        edges.push((node_id, app));
    }

    let full = insertion_order_execution_order(&nodes, &edges)?;
    Ok(full
        .into_iter()
        .filter(|n| !n.starts_with(KSM_RECORD_NODE_PREFIX))
        .collect())
}

// ============================================================================
// Vault Diff Engine (`compute_vault_diff`)
// ============================================================================

/// Resource type of a custom record type definition in plans.
pub const RECORD_TYPE_RESOURCE: &str = "record_type";

type RecordTypeShape = (String, Vec<String>, Vec<(String, String, bool)>);

fn record_type_name(def: &Value) -> Option<String> {
    let content = def.get("content");
    [
        def.get("$id"),
        content.and_then(|c| c.get("$id")),
        def.get("name"),
        content.and_then(|c| c.get("name")),
    ]
    .into_iter()
    .flatten()
    .filter_map(Value::as_str)
    .map(str::trim)
    .find(|s| !s.is_empty())
    .map(ToOwned::to_owned)
}

/// The parts of a record type that both a manifest and Keeper hold, in one form.
fn record_type_shape(def: &Value) -> RecordTypeShape {
    let get = |k: &str| def.get("content").and_then(|c| c.get(k)).or_else(|| def.get(k));
    let text = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("").trim().to_string();
    let rows = |k: &str| get(k).and_then(Value::as_array).cloned().unwrap_or_default();
    let fields = rows("fields")
        .iter()
        .map(|f| match f.as_str() {
            Some(name) => (name.trim().to_string(), String::new(), false),
            None => (
                text(f.get("$ref").or_else(|| f.get("ref")).or_else(|| f.get("type"))),
                text(f.get("label")),
                f.get("required").and_then(Value::as_bool).unwrap_or(false),
            ),
        })
        .collect();
    let categories = rows("categories")
        .iter()
        .filter_map(Value::as_str)
        .map(|s| s.trim().to_string())
        .collect();
    (text(get("description")), categories, fields)
}

/// Plan the custom record types of a vault manifest.
///
/// Keeper has nowhere to keep an ownership marker on a record type, so a type
/// is matched by name, and a difference shows as an update for the operator to
/// read before apply. Types the manifest does not name are never listed.
fn compute_vault_record_type_changes(
    manifest: &VaultManifestV1,
    live: &[&LiveRecord],
    manifest_name: &str,
) -> Result<Vec<Change>, KmError> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut changes = Vec::new();
    for def in &manifest.record_types {
        let name = record_type_name(def).ok_or_else(|| {
            KmError::manifest("keeper-vault.v1 record_types[] entry requires content.$id or name")
        })?;
        if !seen.insert(name.to_lowercase()) {
            return Err(KmError::schema(format!("duplicate manifest record type key: {name}")));
        }
        let uid_ref = def
            .get("uid_ref")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&name)
            .to_string();
        let mut after = def.as_object().cloned().unwrap_or_default();
        let found = live.iter().find(|r| r.title.eq_ignore_ascii_case(&name));
        let kind = match found {
            None => ChangeKind::Create,
            Some(r) if record_type_shape(&Value::Object(r.payload.clone())) == record_type_shape(def) => {
                ChangeKind::Noop
            }
            Some(_) => ChangeKind::Update,
        };
        after.insert(
            "marker".to_string(),
            Value::Object(encode_marker(&uid_ref, manifest_name, RECORD_TYPE_RESOURCE, None)),
        );
        let mut ch = Change::new(kind, Some(uid_ref), RECORD_TYPE_RESOURCE, name);
        if let Some(r) = found {
            ch.keeper_uid = Some(r.keeper_uid.clone());
            ch.before = r.payload.clone();
        }
        if kind == ChangeKind::Noop {
            ch.reason = Some("no drift".to_string());
        }
        ch.after = after;
        changes.push(ch);
    }
    Ok(changes)
}

pub fn compute_vault_diff(
    manifest: &VaultManifestV1,
    raw_live_records: &[LiveRecord],
    manifest_name: &str,
    allow_delete: bool,
    adopt: bool,
) -> Result<Vec<Change>, KmError> {
    let live_types: Vec<&LiveRecord> = raw_live_records
        .iter()
        .filter(|r| r.resource_type == RECORD_TYPE_RESOURCE)
        .collect();
    // Adoption only marks records as managed; it never writes a record type.
    let type_changes = if adopt {
        Vec::new()
    } else {
        compute_vault_record_type_changes(manifest, &live_types, manifest_name)?
    };
    let live_records: Vec<LiveRecord> = raw_live_records
        .iter()
        .filter(|r| r.resource_type != RECORD_TYPE_RESOURCE)
        .map(|lr| {
            let mut copy = lr.clone();
            copy.resource_type = normalize_vault_record_type(&copy.resource_type);
            if let Some(t) = copy.payload.get("type").and_then(Value::as_str).map(normalize_vault_record_type) {
                copy.payload.insert("type".to_string(), Value::String(t));
            }
            copy
        })
        .collect();

    check_live_collisions(&live_records)?;

    let desired_rows: Vec<(String, String, String, Map<String, Value>)> = manifest
        .records
        .iter()
        .map(|rec| {
            let mut payload = serde_json::to_value(rec)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            let rtype = normalize_vault_record_type(&rec.record_type);
            payload.insert("type".to_string(), Value::String(rtype.clone()));
            (rec.uid_ref.clone(), rtype, rec.title.clone(), payload)
        })
        .collect();

    let mut by_uid_ref: HashMap<String, usize> = HashMap::new();
    let mut by_keeper_uid: HashMap<String, usize> = HashMap::new();
    let mut by_title: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (idx, live) in live_records.iter().enumerate() {
        if !live.keeper_uid.is_empty() {
            by_keeper_uid.insert(live.keeper_uid.clone(), idx);
        }
        if let Some(m_uid) = live
            .marker
            .as_ref()
            .and_then(|m| m.get("uid_ref"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            by_uid_ref.insert(m_uid.to_string(), idx);
        }
        by_title
            .entry((live.resource_type.clone(), live.title.clone()))
            .or_default()
            .push(idx);
    }

    let desired_refs: HashSet<&str> = desired_rows.iter().map(|r| r.0.as_str()).collect();
    let mut matches: Vec<Option<usize>> = Vec::with_capacity(desired_rows.len());
    let mut row_conflicts: HashMap<usize, String> = HashMap::new();
    let mut protected_uids: HashSet<String> = HashSet::new();
    let mut claims: HashMap<String, Vec<usize>> = HashMap::new();

    for (idx, (uid_ref, rtype, title, payload)) in desired_rows.iter().enumerate() {
        let mut matched_idx = by_uid_ref.get(uid_ref).copied();
        if matched_idx.is_none() {
            if let Some(exp_uid) = payload
                .get("keeper_uid")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                matched_idx = by_keeper_uid.get(exp_uid).copied();
            }
        }
        if matched_idx.is_none() {
            let candidates: Vec<usize> = by_title
                .get(&(rtype.clone(), title.clone()))
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|&c_idx| {
                    let c_ref = live_records[c_idx]
                        .marker
                        .as_ref()
                        .and_then(|m| m.get("uid_ref"))
                        .and_then(Value::as_str);
                    !matches!(
                        c_ref,
                        Some(cr) if !cr.is_empty() && cr != uid_ref && desired_refs.contains(cr)
                    )
                })
                .collect();
            if candidates.len() > 1 {
                let mut uids: Vec<String> = candidates
                    .iter()
                    .map(|&ci| live_records[ci].keeper_uid.clone())
                    .collect();
                uids.sort();
                for u in &uids {
                    protected_uids.insert(u.clone());
                }
                row_conflicts.insert(
                    idx,
                    format!("ambiguous title match for '{title}': {}", uids.join(", ")),
                );
            } else if let Some(&single) = candidates.first() {
                matched_idx = Some(single);
            }
        }
        matches.push(matched_idx);
        if let Some(mi) = matched_idx {
            claims
                .entry(live_records[mi].keeper_uid.clone())
                .or_default()
                .push(idx);
        }
    }

    for (k_uid, indices) in &claims {
        if indices.len() > 1 {
            let mut refs: Vec<&str> = indices.iter().map(|&i| desired_rows[i].0.as_str()).collect();
            refs.sort_unstable();
            let reason = format!(
                "live record {k_uid} matches multiple desired uid_refs: {}",
                refs.join(", ")
            );
            for &i in indices {
                row_conflicts.insert(i, reason.clone());
            }
            protected_uids.insert(k_uid.clone());
        }
    }

    let mut changes = type_changes;
    for (idx, (uid_ref, rtype, title, payload)) in desired_rows.iter().enumerate() {
        let live_opt = matches[idx].map(|mi| &live_records[mi]);
        if let Some(live) = live_opt {
            protected_uids.insert(live.keeper_uid.clone());
        }
        if let Some(reason) = row_conflicts.get(&idx) {
            let mut ch = Change::new(ChangeKind::Conflict, Some(uid_ref.clone()), rtype, title);
            ch.keeper_uid = live_opt.map(|l| l.keeper_uid.clone());
            ch.reason = Some(reason.clone());
            changes.push(ch);
            continue;
        }

        let Some(live) = live_opt else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref.clone()), rtype, title);
            ch.after = payload.clone();
            changes.push(ch);
            continue;
        };

        let marker = live.marker.clone().unwrap_or_default();
        if let Some(mgr) = marker.get("manager").and_then(Value::as_str) {
            if !mgr.is_empty() && !is_supported_marker_manager_name(mgr) {
                let mut ch = Change::new(ChangeKind::Conflict, Some(uid_ref.clone()), rtype, title);
                ch.keeper_uid = Some(live.keeper_uid.clone());
                ch.reason = Some(format!("record managed by '{mgr}', refusing to touch"));
                changes.push(ch);
                continue;
            }
        }
        check_marker_version(&marker, uid_ref)?;

        if let Some(owner_manifest) = marker.get("manifest").and_then(Value::as_str) {
            if !owner_manifest.is_empty()
                && !manifest_name.is_empty()
                && owner_manifest != manifest_name
            {
                let mut ch = Change::new(ChangeKind::Conflict, Some(uid_ref.clone()), rtype, title);
                ch.keeper_uid = Some(live.keeper_uid.clone());
                ch.reason = Some(format!(
                    "record owned by manifest '{owner_manifest}', refusing to claim it for '{manifest_name}'"
                ));
                changes.push(ch);
                continue;
            }
        }

        if marker.is_empty() {
            let explicit_uid_pin = payload
                .get("keeper_uid")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|u| !u.is_empty() && u == live.keeper_uid);
            if !adopt && !explicit_uid_pin {
                let mut ch = Change::new(ChangeKind::Conflict, Some(uid_ref.clone()), rtype, title);
                ch.keeper_uid = Some(live.keeper_uid.clone());
                ch.reason = Some(
                    "unmanaged record with matching title; pass --adopt or use an import workflow to claim it"
                        .to_string(),
                );
                changes.push(ch);
                continue;
            } else {
                let mut ch = Change::new(ChangeKind::Update, Some(uid_ref.clone()), rtype, title);
                ch.keeper_uid = Some(live.keeper_uid.clone());
                ch.before = live.payload.clone();
                ch.after = payload.clone();
                ch.reason = Some("adoption: write ownership marker".to_string());
                changes.push(ch);
                continue;
            }
        }

        let diff_fields = diff_vault_login_fields(&live.payload, payload);

        if diff_fields.is_empty() {
            let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref.clone()), rtype, title);
            ch.keeper_uid = Some(live.keeper_uid.clone());
            changes.push(ch);
        } else {
            let mut before = Map::new();
            let mut after = Map::new();
            for k in diff_fields {
                before.insert(
                    k.clone(),
                    live.payload
                        .get(&k)
                        .cloned()
                        .unwrap_or_else(|| if k == "custom" { Value::Array(vec![]) } else { Value::Null }),
                );
                after.insert(
                    k.clone(),
                    payload
                        .get(&k)
                        .cloned()
                        .unwrap_or_else(|| if k == "custom" { Value::Array(vec![]) } else { Value::Null }),
                );
            }
            let mut ch = Change::new(ChangeKind::Update, Some(uid_ref.clone()), rtype, title);
            ch.keeper_uid = Some(live.keeper_uid.clone());
            ch.before = before;
            ch.after = after;
            changes.push(ch);
        }
    }

    // Orphans: only records owned by THIS manager and THIS manifest.
    for live in &live_records {
        if protected_uids.contains(&live.keeper_uid) {
            continue;
        }
        let Some(marker) = &live.marker else {
            continue;
        };
        if !marker_owned_by_manifest(marker, manifest_name) {
            continue;
        }
        let m_uid = marker
            .get("uid_ref")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        if !live.owned {
            let mut ch = Change::new(ChangeKind::Conflict, m_uid, &live.resource_type, &live.title);
            ch.keeper_uid = Some(live.keeper_uid.clone());
            ch.reason = Some(
                "refusing delete: live record is not owned (owned=false) despite matching marker"
                    .to_string(),
            );
            changes.push(ch);
            continue;
        }
        check_marker_version(marker, m_uid.as_deref().unwrap_or(""))?;

        if allow_delete {
            let mut ch = Change::new(ChangeKind::Delete, m_uid, &live.resource_type, &live.title);
            ch.keeper_uid = Some(live.keeper_uid.clone());
            ch.before = live.payload.clone();
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Conflict, m_uid, &live.resource_type, &live.title);
            ch.keeper_uid = Some(live.keeper_uid.clone());
            ch.reason = Some(
                "managed record missing from manifest; pass --allow-delete to remove".to_string(),
            );
            changes.push(ch);
        }
    }

    Ok(changes)
}

fn resolve_vault_attachment_path(raw_path: &str, workdir: Option<&Path>) -> Option<PathBuf> {
    let p = Path::new(raw_path.trim());
    if p.is_absolute() {
        return p.is_file().then(|| p.to_path_buf());
    }
    if let Some(wd) = workdir {
        let joined = wd.join(p);
        if joined.is_file() {
            return Some(joined);
        }
    }
    p.is_file().then(|| p.to_path_buf())
}

/// Compute declarative [`Change`] items for `keeper-vault.v1` `attachments[]`
/// (and record-level `extra["attachments"]`) against `LiveRecord.payload["attachments"]`.
pub fn compute_vault_attachment_changes(
    manifest: &VaultManifestV1,
    raw_live_records: &[LiveRecord],
    manifest_name: &str,
    workdir: Option<&Path>,
    allow_delete: bool,
) -> Vec<Change> {
    use base64::Engine as _;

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

    let mut by_uid_ref: HashMap<String, usize> = HashMap::new();
    let mut by_keeper_uid: HashMap<String, usize> = HashMap::new();
    let mut by_title: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (idx, live) in raw_live_records.iter().enumerate() {
        if !live.keeper_uid.is_empty() {
            by_keeper_uid.insert(live.keeper_uid.clone(), idx);
        }
        if let Some(m_uid) = live
            .marker
            .as_ref()
            .and_then(|m| m.get("uid_ref"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            by_uid_ref.insert(m_uid.to_string(), idx);
        }
        let norm_rtype = normalize_vault_record_type(&live.resource_type);
        by_title
            .entry((norm_rtype, live.title.clone()))
            .or_default()
            .push(idx);
    }

    let desired_rec_by_ref: HashMap<&str, &km_schema::VaultRecord> = manifest
        .records
        .iter()
        .map(|r| (r.uid_ref.as_str(), r))
        .collect();

    let is_managed_for_manifest = |live: &LiveRecord| -> bool {
        live.marker
            .as_ref()
            .is_some_and(|marker| marker_owned_by_manifest(marker, manifest_name))
    };

    let mut changes = Vec::new();
    let mut matched_att_keys: HashSet<(String, String)> = HashSet::new();

    for (uid_ref, raw_rec_ref, obj) in desired_entries {
        let leaf_ref = raw_rec_ref
            .strip_prefix("keeper-vault:records:")
            .unwrap_or(&raw_rec_ref)
            .trim()
            .to_string();

        let matched_live_idx = by_uid_ref
            .get(&leaf_ref)
            .copied()
            .or_else(|| by_keeper_uid.get(&leaf_ref).copied())
            .or_else(|| {
                let d_rec = desired_rec_by_ref.get(leaf_ref.as_str())?;
                if let Some(kuid) = d_rec
                    .extra
                    .get("keeper_uid")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if let Some(&idx) = by_keeper_uid.get(kuid) {
                        return Some(idx);
                    }
                }
                let norm_t = normalize_vault_record_type(&d_rec.record_type);
                let cands = by_title.get(&(norm_t, d_rec.title.clone()))?;
                (cands.len() == 1).then_some(cands[0])
            });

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

        let (expected_size, fallback_name) = if let Some(b64) = inline_b64 {
            let sz = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .ok()
                .map(|b| b.len() as u64);
            (sz, uid_ref.clone())
        } else if let Some(txt) = inline_text {
            (Some(txt.len() as u64), uid_ref.clone())
        } else if let Some(sp) = raw_path {
            let fname = Path::new(sp)
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&uid_ref)
                .to_string();
            let sz = resolve_vault_attachment_path(sp, workdir)
                .and_then(|p| std::fs::metadata(p).ok())
                .map(|m| m.len());
            (sz, fname)
        } else {
            (None, uid_ref.clone())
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
        let display_title = title.clone().unwrap_or_else(|| name.clone());

        let mut after = Map::new();
        after.insert("record_uid_ref".to_string(), Value::String(leaf_ref.clone()));
        after.insert("name".to_string(), Value::String(name.clone()));
        if let Some(ref t) = title {
            after.insert("title".to_string(), Value::String(t.clone()));
        }
        if let Some(ref mt) = mime_type {
            after.insert("mime_type".to_string(), Value::String(mt.clone()));
        }
        if let Some(sz) = expected_size {
            after.insert("size".to_string(), json!(sz));
        }

        let Some(live_idx) = matched_live_idx else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "attachment", &display_title);
            ch.after = after;
            changes.push(ch);
            continue;
        };
        let parent_live = &raw_live_records[live_idx];
        after.insert(
            "record_uid".to_string(),
            Value::String(parent_live.keeper_uid.clone()),
        );

        let existing_hit = parent_live
            .payload
            .get("attachments")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|f| {
                    f.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|n| n == name)
                })
            });

        let Some(hit) = existing_hit else {
            let mut ch = Change::new(ChangeKind::Create, Some(uid_ref), "attachment", &display_title);
            ch.after = after;
            changes.push(ch);
            continue;
        };

        let f_uid = hit
            .get("uid")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let match_token = if !f_uid.is_empty() {
            f_uid.clone()
        } else {
            format!("name:{name}")
        };
        matched_att_keys.insert((parent_live.keeper_uid.clone(), match_token));

        let size_ok = match (expected_size, hit.get("size").and_then(Value::as_u64)) {
            (Some(exp), Some(live_sz)) => exp == live_sz,
            _ => true,
        };
        let title_ok = match title.as_deref() {
            Some(exp_t) => hit.get("title").and_then(Value::as_str) == Some(exp_t),
            None => true,
        };

        if size_ok && title_ok {
            let mut ch = Change::new(ChangeKind::Noop, Some(uid_ref), "attachment", &display_title);
            if !f_uid.is_empty() {
                ch.keeper_uid = Some(f_uid);
            }
            changes.push(ch);
        } else {
            let mut ch = Change::new(ChangeKind::Update, Some(uid_ref), "attachment", &display_title);
            if !f_uid.is_empty() {
                ch.keeper_uid = Some(f_uid);
            }
            ch.before = hit.as_object().cloned().unwrap_or_default();
            ch.after = after;
            changes.push(ch);
        }
    }

    for live in raw_live_records {
        if !is_managed_for_manifest(live) {
            continue;
        }
        let Some(atts) = live.payload.get("attachments").and_then(Value::as_array) else {
            continue;
        };
        for f in atts {
            let f_uid = f
                .get("uid")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let f_name = f
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(f_uid);
            let match_token = if !f_uid.is_empty() {
                f_uid.to_string()
            } else {
                format!("name:{f_name}")
            };
            if matched_att_keys.contains(&(live.keeper_uid.clone(), match_token)) {
                continue;
            }
            let orphan_uref = if !f_uid.is_empty() {
                format!("attachment:{f_uid}")
            } else {
                format!("attachment:{}:{f_name}", live.keeper_uid)
            };
            let mut before = f.as_object().cloned().unwrap_or_default();
            before.insert(
                "record_uid".to_string(),
                Value::String(live.keeper_uid.clone()),
            );

            if allow_delete {
                let mut ch = Change::new(ChangeKind::Delete, Some(orphan_uref), "attachment", f_name);
                if !f_uid.is_empty() {
                    ch.keeper_uid = Some(f_uid.to_string());
                }
                ch.before = before;
                changes.push(ch);
            } else {
                let mut ch = Change::new(
                    ChangeKind::Conflict,
                    Some(orphan_uref),
                    "attachment",
                    f_name,
                );
                if !f_uid.is_empty() {
                    ch.keeper_uid = Some(f_uid.to_string());
                }
                ch.before = before;
                ch.reason = Some(
                    "managed attachment missing from manifest; pass --allow-delete to remove"
                        .to_string(),
                );
                changes.push(ch);
            }
        }
    }

    changes
}

fn check_marker_version(marker: &Map<String, Value>, uid_ref: &str) -> Result<(), KmError> {
    if let Some(ver) = marker.get("version").and_then(Value::as_str) {
        if ver != MARKER_VERSION {
            return Err(KmError::Ownership {
                reason: format!("marker version {ver} not supported by core v{MARKER_VERSION}"),
                uid_ref: Some(uid_ref.to_string()),
                next_action: Some("upgrade the declarative core or rewrite the marker".to_string()),
            });
        }
    } else if let Some(other) = marker.get("version") {
        if !other.is_null() {
            return Err(KmError::Ownership {
                reason: format!("marker version {other} not supported by core v{MARKER_VERSION}"),
                uid_ref: Some(uid_ref.to_string()),
                next_action: Some("upgrade the declarative core or rewrite the marker".to_string()),
            });
        }
    }
    Ok(())
}

fn check_live_collisions(live_records: &[LiveRecord]) -> Result<(), KmError> {
    let mut marker_matches: HashMap<String, Vec<&LiveRecord>> = HashMap::new();
    let mut title_matches: HashMap<(String, String), Vec<&LiveRecord>> = HashMap::new();
    for live in live_records {
        if let Some(u) = live
            .marker
            .as_ref()
            .and_then(|m| m.get("uid_ref"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            marker_matches.entry(u.to_string()).or_default().push(live);
        }
        title_matches
            .entry((live.resource_type.clone(), live.title.clone()))
            .or_default()
            .push(live);
    }

    for (u, rows) in marker_matches {
        if rows.len() >= 2 {
            return Err(KmError::Collision {
                reason: format!("live tenant has {} records claiming uid_ref='{u}'", rows.len()),
                uid_ref: Some(u),
                next_action: Some(
                    "reconcile the duplicate ownership markers manually before re-running apply"
                        .to_string(),
                ),
            });
        }
    }

    for ((rtype, title), rows) in title_matches {
        if rows.len() < 2 {
            continue;
        }
        let marker_uids: Vec<Option<&str>> = rows
            .iter()
            .map(|r| {
                r.marker
                    .as_ref()
                    .and_then(|m| m.get("uid_ref"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .collect();
        let unique: HashSet<&str> = marker_uids.iter().filter_map(|x| *x).collect();
        if marker_uids.iter().all(Option::is_some) && unique.len() == marker_uids.len() {
            continue;
        }
        let mut reason =
            format!("duplicate titles found for '{title}' - cannot safely resolve; rename one");
        if marker_uids.iter().all(Option::is_none) {
            reason = format!(
                "{reason}; live tenant has {} {rtype} records titled '{title}' with no ownership markers",
                rows.len()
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

fn norm_field_label(entry: &Map<String, Value>) -> String {
    entry
        .get("label")
        .or_else(|| entry.get("key"))
        .or_else(|| entry.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn compact_field_type(raw: &str) -> String {
    raw.replace('_', "").to_ascii_lowercase()
}

/// Live values that a manifest is not expected to repeat. An update must not drop them just
/// because the manifest leaves them out or names them without a value.
pub fn is_preserved_field_type(raw: &str) -> bool {
    matches!(
        compact_field_type(raw).as_str(),
        "password" | "onetimecode" | "passkey" | "keypair" | "pincode" | "secret" | "fileref"
    )
}

fn is_plain_custom_type(raw: &str) -> bool {
    matches!(
        compact_field_type(raw).as_str(),
        "login" | "url" | "email" | "phone" | "text" | "name" | "host"
    )
}

/// Whether a manifest can express this field type. Keeper has more, such as one-time codes.
pub fn is_manifest_field_type(raw: &str) -> bool {
    is_plain_custom_type(raw)
        || matches!(
            compact_field_type(raw).as_str(),
            "fileref" | "password" | "address" | "secretquestion" | "securityquestion"
                | "multiline" | "secret" | "pincode" | "paymentcard" | "bankaccount" | "keypair"
        )
}

/// Fill each secret custom field that the manifest names without a value.
///
/// Such a row means "this secret exists and is not kept in Git", so the live value stands.
/// A plain field without a value still means an empty field.
pub fn keep_live_custom_secrets(desired: &[Value], live: &[Value]) -> Vec<Value> {
    let key = |row: &Map<String, Value>| {
        let kind = row.get("type").and_then(Value::as_str).unwrap_or("");
        (compact_field_type(kind), norm_field_label(row))
    };
    desired
        .iter()
        .map(|entry| {
            let Some(row) = entry.as_object() else { return entry.clone() };
            let Some(kind) = row.get("type").and_then(Value::as_str) else { return entry.clone() };
            let blank = match row.get("value") {
                None | Some(Value::Null) => true,
                Some(Value::Array(v)) => v.iter().all(|x| x.is_null() || x.as_str() == Some("")),
                Some(Value::String(s)) => s.is_empty(),
                Some(_) => false,
            };
            let referenced = ["value_ksm_ref", "value_env_ref"]
                .iter()
                .any(|k| row.get(*k).is_some_and(|v| !v.is_null()));
            let current = live.iter().find(|l| l.as_object().is_some_and(|l| key(l) == key(row)));
            // A share link or a URL with a password is as secret as a password field.
            let secret = !is_plain_custom_type(kind)
                || is_secret_key_name(&norm_field_label(row))
                || current.is_some_and(|l| redact_value(l) != *l);
            match current {
                Some(current) if blank && !referenced && secret => current.clone(),
                _ => entry.clone(),
            }
        })
        .collect()
}

fn canonical_typed_fields(entries: &[Value]) -> Vec<Value> {
    let mut norm: Vec<(String, String, Value)> = entries
        .iter()
        .filter_map(|v| v.as_object())
        .map(|obj| {
            let ftype = obj
                .get("type")
                .and_then(Value::as_str)
                .map(normalize_vault_field_type)
                .unwrap_or_default();
            let label = norm_field_label(obj);
            let vals = obj
                .get("value")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            (ftype.clone(), label.clone(), json!({"type": ftype, "label": label, "value": vals}))
        })
        .collect();
    norm.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    norm.into_iter().map(|(_, _, v)| v).collect()
}

fn diff_vault_login_fields(live: &Map<String, Value>, desired: &Map<String, Value>) -> Vec<String> {
    let mut changed = Vec::new();
    for k in ["title", "notes"] {
        if let Some(want) = desired.get(k) {
            let want_str = want.as_str().unwrap_or("");
            let live_str = live.get(k).and_then(Value::as_str).unwrap_or("");
            if live_str != want_str {
                changed.push(k.to_string());
            }
        }
    }

    let is_generated = desired.get("generate") == Some(&Value::Bool(true));

    if let Some(desired_fields) = desired.get("fields").and_then(Value::as_array) {
        if !desired_fields.is_empty() {
            let live_fields = live
                .get("fields")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if live_fields.is_empty() {
                changed.push("fields".to_string());
            } else {
                const WRITE_ONLY_TYPES: &[&str] = &["password", "secret", "pinCode"];
                let is_blank_vals = |vals: Option<&Vec<Value>>| -> bool {
                    let Some(arr) = vals else {
                        return true;
                    };
                    arr.is_empty()
                        || arr.iter().all(|v| {
                            v.is_null() || v.as_str().is_some_and(|s| s.is_empty())
                        })
                };

                // Normalise write-only fields (create-time `generate: true` or masked readback)
                let mut promoted_live = Vec::with_capacity(live_fields.len());
                let mut normalized_desired = desired_fields.clone();

                for d in &mut normalized_desired {
                    if let Some(d_obj) = d.as_object_mut() {
                        let ft = d_obj
                            .get("type")
                            .and_then(Value::as_str)
                            .map(normalize_vault_field_type)
                            .unwrap_or_default();
                        if is_preserved_field_type(&ft)
                            && is_blank_vals(d_obj.get("value").and_then(Value::as_array))
                        {
                            d_obj.insert("value".to_string(), Value::Array(vec![]));
                        }
                    }
                }

                let desired_keys: HashSet<(String, String)> = normalized_desired
                    .iter()
                    .filter_map(Value::as_object)
                    .map(|e| {
                        (
                            norm_field_label(e),
                            e.get("type")
                                .and_then(Value::as_str)
                                .map(normalize_vault_field_type)
                                .unwrap_or_default(),
                        )
                    })
                    .collect();

                for l in &live_fields {
                    let Some(l_obj) = l.as_object() else {
                        continue;
                    };
                    let ft = l_obj
                        .get("type")
                        .and_then(Value::as_str)
                        .map(normalize_vault_field_type)
                        .unwrap_or_default();
                    let lbl = norm_field_label(l_obj);

                    // A live credential that the manifest does not declare is kept, so it is not drift.
                    if is_preserved_field_type(&ft)
                        && !desired_keys.iter().any(|(_, declared)| *declared == ft)
                    {
                        continue;
                    }

                    // Filter auto-injected empty fields, `generate: true` password, or attachment `fileRef` not declared in desired
                    if !desired_keys.contains(&(lbl.clone(), ft.clone()))
                        && (is_blank_vals(l_obj.get("value").and_then(Value::as_array))
                            || (is_generated && ft == "password" && lbl.is_empty())
                            || (ft == "fileRef" && lbl.is_empty()))
                    {
                        continue;
                    }

                    let mut next_obj = l_obj.clone();
                    if is_preserved_field_type(&ft) {
                        for d in &normalized_desired {
                            if let Some(d_obj) = d.as_object() {
                                let d_ft = d_obj
                                    .get("type")
                                    .and_then(Value::as_str)
                                    .map(normalize_vault_field_type)
                                    .unwrap_or_default();
                                if d_ft == ft && norm_field_label(d_obj) == lbl {
                                    let d_blank = is_blank_vals(d_obj.get("value").and_then(Value::as_array));
                                    let l_blank = is_blank_vals(l_obj.get("value").and_then(Value::as_array));
                                    if d_blank {
                                        // Desired has empty password (`generate: true`) -> suppress drift!
                                        next_obj.insert("value".to_string(), Value::Array(vec![]));
                                    } else if l_blank && WRITE_ONLY_TYPES.contains(&ft.as_str()) {
                                        // Live write-only field masked -> promote to desired
                                        if let Some(dv) = d_obj.get("value") {
                                            next_obj.insert("value".to_string(), dv.clone());
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    promoted_live.push(Value::Object(next_obj));
                }

                if canonical_typed_fields(&promoted_live)
                    != canonical_typed_fields(&normalized_desired)
                {
                    changed.push("fields".to_string());
                }
            }
        }
    }

    let filter_custom = |raw: Option<&Value>| -> Vec<Value> {
        let Some(arr) = raw.and_then(Value::as_array) else {
            return vec![];
        };
        let filtered: Vec<Value> = arr
            .iter()
            .filter(|e| {
                let Some(obj) = e.as_object() else {
                    return false;
                };
                !norm_field_label(obj).eq_ignore_ascii_case(MARKER_FIELD_LABEL)
            })
            .cloned()
            .collect();
        canonical_typed_fields(&filtered)
    };

    let live_custom: Vec<Value> = live
        .get("custom")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        // A type that no manifest can express is kept by updates, so it is not drift.
        .filter(|e| e.get("type").and_then(Value::as_str).is_none_or(is_manifest_field_type))
        .cloned()
        .collect();
    let empty = Vec::new();
    let wanted = keep_live_custom_secrets(
        desired.get("custom").and_then(Value::as_array).unwrap_or(&empty),
        &live_custom,
    );
    if filter_custom(Some(&Value::Array(live_custom))) != filter_custom(Some(&Value::Array(wanted))) {
        changed.push("custom".to_string());
    }

    changed.sort();
    changed
}

// ============================================================================
// KSM Diff Engine (`compute_ksm_diff` — `ksm_diff.py` parity)
// ============================================================================

const KSM_BLOCKS: &[(&str, &str)] = &[
    ("apps", "ksm_app"),
    ("tokens", "ksm_token"),
    ("clients", "ksm_client"),
    ("record_shares", "ksm_record_share"),
    ("config_outputs", "ksm_config_output"),
];

const KSM_DELETE_SKIP_REASON: &str =
    "unmanaged KSM object (skipped; no matching manifest ownership marker)";
const KSM_MANAGED_DELETE_SKIP_REASON: &str =
    "managed KSM object absent from manifest; pass --allow-delete to remove";

#[derive(Debug, Clone)]
struct IndexedKsmObj {
    block: &'static str,
    resource_type: &'static str,
    key: String,
    uid_ref: String,
    title: String,
    keeper_uid: Option<String>,
    payload: Map<String, Value>,
    owned_by_manifest: bool,
}

fn canonicalize_ksm_val(v: &Value) -> Value {
    const LEGACY_SF: &str = "keeper-vault:shared-folders:";
    const CANON_SF: &str = "keeper-vault:shared_folders:";
    match v {
        Value::String(s) if s.starts_with(LEGACY_SF) => {
            Value::String(format!("{CANON_SF}{}", &s[LEGACY_SF.len()..]))
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_ksm_val).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map {
                if !val.is_null() {
                    out.insert(k.clone(), canonicalize_ksm_val(val));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn build_ksm_indexed_obj(
    block: &'static str,
    resource_type: &'static str,
    raw: &Map<String, Value>,
    manifest_name: &str,
) -> Option<IndexedKsmObj> {
    let owned_by_manifest = row_owned_by_manifest(raw, manifest_name);
    let keeper_uid = raw
        .get("keeper_uid")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let mut payload = match canonicalize_ksm_val(&Value::Object(raw.clone())) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    payload.remove("keeper_uid");
    payload.remove("marker");
    payload.remove("_marker");
    payload.remove("_ownership");
    payload.remove("manager");

    let share_secret = |p: &Map<String, Value>| -> Option<String> {
        for k in ["record_uid_ref", "secret_uid_ref", "shared_folder_uid_ref"] {
            if let Some(s) = p.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                return Some(s.to_string());
            }
        }
        None
    };

    let (key, uid_ref, title) = match block {
        "apps" | "tokens" => {
            let u = payload.get("uid_ref")?.as_str()?.to_string();
            let t = payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&u)
                .to_string();
            (format!("{block}:{u}"), u, t)
        }
        "clients" => {
            let u = payload.get("uid_ref")?.as_str()?.to_string();
            let app_ref = payload
                .get("app_uid_ref")
                .and_then(Value::as_str)
                .unwrap_or("");
            let t = payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&u)
                .to_string();
            (format!("{block}:{app_ref}:{u}"), u, t)
        }
        "record_shares" => {
            let app_ref = payload.get("app_uid_ref")?.as_str()?.to_string();
            let sec = share_secret(&payload)?;
            (
                format!("{block}:{app_ref}|{sec}"),
                format!("share:{app_ref}:{sec}"),
                format!("{app_ref} -> {sec}"),
            )
        }
        "config_outputs" => {
            let app_ref = payload.get("app_uid_ref")?.as_str()?.to_string();
            let out_path = payload.get("output_path")?.as_str()?.to_string();
            (
                format!("{block}:{app_ref}|{out_path}"),
                format!("config:{app_ref}:{out_path}"),
                out_path,
            )
        }
        _ => return None,
    };

    Some(IndexedKsmObj {
        block,
        resource_type,
        key,
        uid_ref,
        title,
        keeper_uid,
        payload,
        owned_by_manifest,
    })
}

fn ksm_field_delta(
    live: &Map<String, Value>,
    desired: &Map<String, Value>,
    block: &str,
) -> (Map<String, Value>, Map<String, Value>) {
    let ignored: &[&str] = match block {
        "apps" => &["allowed_ips", "owner_user_uid_ref", "scopes"],
        "clients" => &[
            "count",
            "first_access_expires_in_min",
            "access_expires_in_min",
            "client_type",
            "client_id",
            "short_id",
        ],
        _ => &[],
    };

    let mut keys: BTreeSet<&String> = live.keys().chain(desired.keys()).collect();
    let mut before = Map::new();
    let mut after = Map::new();
    for k in std::mem::take(&mut keys) {
        if matches!(
            k.as_str(),
            "uid_ref" | "marker" | "_marker" | "_ownership" | "manager"
        ) || ignored.contains(&k.as_str())
        {
            continue;
        }
        let lv = live.get(k);
        let dv = desired.get(k);
        if lv == dv {
            continue;
        }
        let is_empty_arr = |v: Option<&Value>| v.and_then(Value::as_array).is_some_and(Vec::is_empty);
        if (is_empty_arr(dv) && lv.is_none_or(Value::is_null))
            || (is_empty_arr(lv) && dv.is_none_or(Value::is_null))
        {
            continue;
        }
        before.insert(k.clone(), lv.cloned().unwrap_or(Value::Null));
        after.insert(k.clone(), dv.cloned().unwrap_or(Value::Null));
    }
    (before, after)
}

pub fn compute_ksm_diff(
    manifest: &KsmManifestV1,
    live_state: &Value,
    manifest_name: &str,
    allow_delete: bool,
) -> Vec<Change> {
    let desired_val = manifest.to_normalized_value();
    let mut desired_order = Vec::new();
    let mut desired_map: HashMap<String, IndexedKsmObj> = HashMap::new();
    for &(block, rtype) in KSM_BLOCKS {
        if let Some(rows) = desired_val.get(block).and_then(Value::as_array) {
            for row in rows {
                if let Some(obj) = row.as_object() {
                    if let Some(indexed) = build_ksm_indexed_obj(block, rtype, obj, manifest_name) {
                        desired_order.push(indexed.key.clone());
                        desired_map.insert(indexed.key.clone(), indexed);
                    }
                }
            }
        }
    }

    let mut live_grouped: HashMap<String, Vec<IndexedKsmObj>> = HashMap::new();
    let mut live_keys_in_order = Vec::new();
    for &(block, rtype) in KSM_BLOCKS {
        if let Some(rows) = live_state.get(block).and_then(Value::as_array) {
            for row in rows {
                if let Some(obj) = row.as_object() {
                    if let Some(indexed) = build_ksm_indexed_obj(block, rtype, obj, manifest_name) {
                        if !live_grouped.contains_key(&indexed.key) {
                            live_keys_in_order.push(indexed.key.clone());
                        }
                        live_grouped
                            .entry(indexed.key.clone())
                            .or_default()
                            .push(indexed);
                    }
                }
            }
        }
    }

    let mut live_single: HashMap<String, IndexedKsmObj> = HashMap::new();
    let mut duplicate_live: HashMap<String, Vec<IndexedKsmObj>> = HashMap::new();
    for k in &live_keys_in_order {
        if let Some(rows) = live_grouped.remove(k) {
            if rows.len() > 1 {
                duplicate_live.insert(k.clone(), rows);
            } else if let Some(single) = rows.into_iter().next() {
                live_single.insert(k.clone(), single);
            }
        }
    }

    let m_name = if manifest_name.is_empty() {
        "keeper-ksm"
    } else {
        manifest_name
    };
    let mut changes = Vec::new();

    for key in &desired_order {
        if duplicate_live.contains_key(key) {
            continue;
        }
        let d_obj = &desired_map[key];
        let Some(l_obj) = live_single.get(key) else {
            let mut ch = Change::new(
                ChangeKind::Create,
                Some(d_obj.uid_ref.clone()),
                d_obj.resource_type,
                &d_obj.title,
            );
            ch.after = d_obj.payload.clone();
            ch.manifest_name = Some(m_name.to_string());
            changes.push(ch);
            continue;
        };

        let (before, after) = ksm_field_delta(&l_obj.payload, &d_obj.payload, d_obj.block);
        if !before.is_empty() || !after.is_empty() {
            let mut ch = Change::new(
                ChangeKind::Update,
                Some(d_obj.uid_ref.clone()),
                d_obj.resource_type,
                &d_obj.title,
            );
            ch.keeper_uid = l_obj.keeper_uid.clone();
            ch.before = before;
            ch.after = after;
            ch.manifest_name = Some(m_name.to_string());
            changes.push(ch);
        } else {
            let mut ch = Change::new(
                ChangeKind::Noop,
                Some(d_obj.uid_ref.clone()),
                d_obj.resource_type,
                &d_obj.title,
            );
            ch.keeper_uid = l_obj.keeper_uid.clone();
            ch.before = l_obj.payload.clone();
            ch.after = d_obj.payload.clone();
            ch.reason = Some("no drift".to_string());
            ch.manifest_name = Some(m_name.to_string());
            changes.push(ch);
        }
    }

    for key in &live_keys_in_order {
        if desired_map.contains_key(key) || duplicate_live.contains_key(key) {
            continue;
        }
        if let Some(l_obj) = live_single.get(key) {
            let (kind, reason) = if !l_obj.owned_by_manifest {
                (ChangeKind::Skip, Some(KSM_DELETE_SKIP_REASON.to_string()))
            } else if allow_delete {
                (ChangeKind::Delete, None)
            } else {
                (
                    ChangeKind::Skip,
                    Some(KSM_MANAGED_DELETE_SKIP_REASON.to_string()),
                )
            };
            let mut ch = Change::new(
                kind,
                Some(l_obj.uid_ref.clone()),
                l_obj.resource_type,
                &l_obj.title,
            );
            ch.keeper_uid = l_obj.keeper_uid.clone();
            ch.before = l_obj.payload.clone();
            ch.reason = reason;
            ch.manifest_name = Some(m_name.to_string());
            changes.push(ch);
        }
    }

    for (key, rows) in &duplicate_live {
        if !desired_map.contains_key(key) {
            continue;
        }
        let first = &rows[0];
        let mut ch = Change::new(
            ChangeKind::Conflict,
            Some(first.uid_ref.clone()),
            first.resource_type,
            &first.title,
        );
        let mut before = Map::new();
        before.insert("uid_ref".to_string(), Value::String(first.uid_ref.clone()));
        before.insert("count".to_string(), Value::from(rows.len()));
        ch.before = before;
        ch.reason = Some(format!("duplicate live KSM key: {}", first.key));
        ch.manifest_name = Some(m_name.to_string());
        changes.push(ch);
    }

    changes.sort_by_key(|c| {
        let kind_rank = match c.kind {
            ChangeKind::Create => 0,
            ChangeKind::Update => 1,
            ChangeKind::Noop => 2,
            ChangeKind::Delete | ChangeKind::Skip => 3,
            ChangeKind::Conflict => 4,
        };
        let block_rank = KSM_BLOCKS
            .iter()
            .position(|&(_, rt)| rt == c.resource_type)
            .unwrap_or(KSM_BLOCKS.len());
        let id = c.uid_ref.clone().unwrap_or_else(|| c.title.clone());
        (kind_rank, block_rank, id)
    });
    changes
}

// ============================================================================
// Lock Enforcement Gate (`locks.py` parity)
// ============================================================================

fn resolve_lock_intent<'a>(
    uid_ref: Option<&str>,
    intents: &'a LockIntentMap,
) -> Option<&'a LockIntent> {
    if let Some(u) = uid_ref {
        if let Some(item_intent) = intents.get(&Some(u.to_string())) {
            return Some(item_intent);
        }
    }
    intents.get(&None)
}

fn env_flag_grants_bypass(manifest_path: &Path) -> bool {
    let Ok(raw) = std::env::var("KEEPER_MANIFEST_UNLOCK") else {
        return false;
    };
    let canon_target = std::fs::canonicalize(manifest_path)
        .unwrap_or_else(|_| manifest_path.to_path_buf());
    raw.split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .any(|entry| {
            let entry_path = PathBuf::from(entry);
            if entry_path == manifest_path {
                return true;
            }
            std::fs::canonicalize(&entry_path).is_ok_and(|c| c == canon_target)
        })
}

/// Evaluate a computed `Plan` against `LockIntentMap`. Returns warnings (if `warn` mode)
/// or `Err(KmError::Locked)` / `Err(KmError::Capability)` (exit 5).
pub fn check_plan_against_locks(
    plan: &Plan,
    intents: &LockIntentMap,
    manifest_path: &Path,
    is_plan_or_diff_cmd: bool,
) -> Result<Vec<String>, KmError> {
    if intents.is_empty() {
        return Ok(vec![]);
    }
    let warn_override = is_plan_or_diff_cmd
        && std::env::var("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY").as_deref() == Ok("1");

    let mut warnings = Vec::new();
    for change in &plan.changes {
        if !matches!(change.kind, ChangeKind::Update | ChangeKind::Delete) {
            continue;
        }
        let Some(intent) = resolve_lock_intent(change.uid_ref.as_deref(), intents) else {
            continue;
        };
        let effective_mode = if warn_override && intent.mode == LockMode::Enforce {
            LockMode::Warn
        } else {
            intent.mode
        };

        if effective_mode == LockMode::Off {
            continue;
        }

        if intent.unlock == LockUnlock::WorkflowApproval {
            return Err(KmError::Capability {
                reason: "lock.unlock='workflow_approval' is not yet implemented".to_string(),
                uid_ref: change.uid_ref.clone(),
                resource_type: Some(change.resource_type.clone()),
                next_action: Some("use unlock: gitops or unlock: env_flag".to_string()),
            });
        }

        if intent.unlock == LockUnlock::EnvFlag && env_flag_grants_bypass(manifest_path) {
            continue;
        }

        let target_label = change.uid_ref.as_deref().unwrap_or(&change.title);
        let note_suffix = intent
            .reason
            .as_deref()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        let msg = format!(
            "resource '{target_label}' is locked (mode={:?}, action={}){note_suffix}",
            effective_mode,
            change.kind.as_str()
        );

        match effective_mode {
            LockMode::Warn => warnings.push(msg),
            LockMode::Enforce => {
                let next_action = match intent.unlock {
                    LockUnlock::EnvFlag => format!(
                        "export KEEPER_MANIFEST_UNLOCK={} or change lock.mode in git",
                        manifest_path.display()
                    ),
                    _ => "update or remove the lock block in git before applying mutations"
                        .to_string(),
                };
                return Err(KmError::Locked {
                    reason: msg,
                    uid_ref: change.uid_ref.clone(),
                    next_action: Some(next_action),
                });
            }
            LockMode::Off => {}
        }
    }
    Ok(warnings)
}

// ============================================================================
// Credential Tiers (`sealed.py`, `credential_refs.py`, `generate: true`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct CredentialFinding {
    pub path: String,
    pub field_type: String,
}

const SAFE_VAULT_FIELD_TYPES: &[&str] = &[
    "login", "url", "name", "text", "email", "phone", "host", "port", "date", "label",
];

const PAM_CREDENTIAL_KEYS: &[&str] = &[
    "password",
    "private_pem_key",
    "otp",
    "aws_secret_access_key",
    "az_client_secret",
    "gcp_service_account_key",
    "personal_access_token",
    "oci_admin_private_key",
];

pub fn find_plaintext_credentials(raw_doc: &Value) -> Vec<CredentialFinding> {
    let mut findings = Vec::new();
    walk_credentials(raw_doc, "", &mut findings);
    findings
}

fn is_empty_cred_val(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(arr) => arr.is_empty() || arr.iter().all(is_empty_cred_val),
        _ => false,
    }
}

fn walk_credentials(node: &Value, path: &str, out: &mut Vec<CredentialFinding>) {
    match node {
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                walk_credentials(item, &format!("{path}[{i}]"), out);
            }
        }
        Value::Object(map) => {
            if map.get("generate") == Some(&Value::Bool(true)) {
                return;
            }
            if map.contains_key("type") && map.contains_key("value") {
                let ft = map
                    .get("type")
                    .and_then(Value::as_str)
                    .map(|s| s.to_ascii_lowercase().replace(['_', '-'], ""))
                    .unwrap_or_default();
                let lbl = map
                    .get("label")
                    .or_else(|| map.get("key"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let sensitive = !SAFE_VAULT_FIELD_TYPES.contains(&ft.as_str())
                    || is_secret_key_name(lbl);
                if sensitive {
                    if let Some(v) = map.get("value") {
                        if !is_empty_cred_val(v) {
                            out.push(CredentialFinding {
                                path: format!("{path}.value"),
                                field_type: ft,
                            });
                        }
                    }
                }
                return;
            }

            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "password_ksm_ref"
                        | "password_env_ref"
                        | "otp_ksm_ref"
                        | "otp_env_ref"
                        | "value_ksm_ref"
                        | "value_env_ref"
                        | "private_key_ksm_ref"
                        | "private_key_env_ref"
                        | "passphrase_ksm_ref"
                        | "passphrase_env_ref"
                ) {
                    continue;
                }
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if PAM_CREDENTIAL_KEYS.contains(&k.as_str()) {
                    if !is_empty_cred_val(v) {
                        out.push(CredentialFinding {
                            path: child_path,
                            field_type: k.clone(),
                        });
                    }
                } else {
                    walk_credentials(v, &child_path, out);
                }
            }
        }
        _ => {}
    }
}

/// Enforce Tier 0/1/2 credential policy on `apply` (including `apply --dry-run` for unsealed!).
pub fn enforce_apply_credential_policy(
    raw_doc: &Value,
    is_sealed: bool,
    allow_plaintext_credentials: bool,
    ack_sealed: bool,
    dry_run: bool,
) -> Result<Vec<CredentialFinding>, KmError> {
    let findings = find_plaintext_credentials(raw_doc);
    if !findings.is_empty() && !is_sealed && !allow_plaintext_credentials {
        return Err(KmError::Capability {
            reason: "Manifest contains plaintext credentials. Seal the manifest with `keeper-manifest seal` or pass --allow-plaintext-credentials to override".to_string(),
            uid_ref: None,
            resource_type: None,
            next_action: Some(
                "use generate, KSM/env refs, sealed seed flow, or rerun with --allow-plaintext-credentials after explicit review"
                    .to_string(),
            ),
        });
    }
    if is_sealed && !ack_sealed && !dry_run {
        return Err(KmError::Manifest {
            reason: "sealed manifest requires --ack-sealed before live/mock apply".to_string(),
            next_action: Some("pass --ack-sealed and delete or encrypt the seed file after apply".to_string()),
        });
    }
    Ok(findings)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialRef {
    Env(String),
    Ksm {
        uid: String,
        field_type: String,
        label: Option<String>,
    },
}

pub fn parse_credential_ref(notation: &str) -> Result<CredentialRef, KmError> {
    let s = notation.trim();
    if s.is_empty() {
        return Err(KmError::manifest("credential ref notation must not be empty"));
    }
    if s.as_bytes().get(..4).is_some_and(|b| b.eq_ignore_ascii_case(b"env:")) {
        let var = s[4..].trim();
        if var.is_empty() {
            return Err(KmError::manifest(format!(
                "env: ref missing variable name: {s:?}"
            )));
        }
        return Ok(CredentialRef::Env(var.to_string()));
    }
    static ENV_RE: OnceLock<Regex> = OnceLock::new();
    let env_re = ENV_RE.get_or_init(|| Regex::new(r"^[A-Z][A-Z0-9_]*$").unwrap());
    if !s.contains(':') && env_re.is_match(s) {
        return Ok(CredentialRef::Env(s.to_string()));
    }
    let mut parts = s.splitn(3, ':');
    let uid = parts.next().unwrap_or("").trim();
    if uid.is_empty() {
        return Err(KmError::manifest(format!(
            "KSM ref notation has empty UID: {s:?}"
        )));
    }
    let ft = parts
        .next()
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .unwrap_or("password");
    let lbl = parts
        .next()
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(ToOwned::to_owned);
    Ok(CredentialRef::Ksm {
        uid: uid.to_string(),
        field_type: ft.to_string(),
        label: lbl,
    })
}

pub fn has_credential_refs(doc: &Value) -> bool {
    match doc {
        Value::Array(arr) => arr.iter().any(has_credential_refs),
        Value::Object(map) => map.iter().any(|(k, v)| {
            matches!(
                k.as_str(),
                "password_ksm_ref"
                    | "password_env_ref"
                    | "otp_ksm_ref"
                    | "otp_env_ref"
                    | "value_ksm_ref"
                    | "value_env_ref"
                    | "private_key_ksm_ref"
                    | "private_key_env_ref"
                    | "passphrase_ksm_ref"
                    | "passphrase_env_ref"
            ) || has_credential_refs(v)
        }),
        _ => false,
    }
}

pub fn resolve_document_credential_refs<F>(doc: &Value, resolve_ksm: &mut F) -> Result<Value, KmError>
where
    F: FnMut(&str, &str, Option<&str>) -> Result<String, KmError>,
{
    match doc {
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(resolve_document_credential_refs(item, resolve_ksm)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let target_and_is_list = match k.as_str() {
                    "password_env_ref" | "password_ksm_ref" => Some(("password", false)),
                    "otp_env_ref" | "otp_ksm_ref" => Some(("otp", false)),
                    "value_env_ref" | "value_ksm_ref" => Some(("value", true)),
                    "private_key_env_ref" | "private_key_ksm_ref" => Some(("private_pem_key", false)),
                    "passphrase_env_ref" | "passphrase_ksm_ref" => Some(("passphrase", false)),
                    _ => None,
                };
                if let Some((target_key, wrap_list)) = target_and_is_list {
                    let notation = v.as_str().ok_or_else(|| {
                        KmError::manifest(format!("credential ref '{k}' must be a string"))
                    })?;
                    let secret = if k.ends_with("_env_ref") {
                        let var_name = notation
                            .trim()
                            .strip_prefix("env:")
                            .or_else(|| notation.trim().strip_prefix("ENV:"))
                            .unwrap_or(notation.trim());
                        std::env::var(var_name).map_err(|_| {
                            KmError::manifest(format!(
                                "environment variable '{var_name}' referenced by '{k}' is not set"
                            ))
                        })?
                    } else {
                        match parse_credential_ref(notation)? {
                            CredentialRef::Env(var_name) => {
                                std::env::var(&var_name).map_err(|_| {
                                    KmError::manifest(format!(
                                        "environment variable '{var_name}' referenced by '{k}' is not set"
                                    ))
                                })?
                            }
                            CredentialRef::Ksm {
                                uid,
                                field_type,
                                label,
                            } => resolve_ksm(&uid, &field_type, label.as_deref())?,
                        }
                    };
                    let val = if wrap_list {
                        Value::Array(vec![Value::String(secret)])
                    } else {
                        Value::String(secret)
                    };
                    out.insert(target_key.to_string(), val);
                } else {
                    out.insert(
                        k.clone(),
                        resolve_document_credential_refs(v, resolve_ksm)?,
                    );
                }
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// Generate a strong 24-character random password for Tier-0 `generate: true` records.
pub fn generate_random_password() -> String {
    const CHARSET: &[u8] =
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";
    let mut rng = rand::thread_rng();
    (0..24)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

// ============================================================================
// Apply Checkpoint Sidecar (`<manifest>.keeper-manifest-checkpoint`)
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplyCheckpointData {
    pub manifest_name: String,
    pub applied_uid_refs: BTreeSet<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct ApplyCheckpoint {
    path: PathBuf,
    data: ApplyCheckpointData,
}

impl ApplyCheckpoint {
    pub fn sidecar_path(manifest_path: &Path) -> PathBuf {
        let mut os = manifest_path.as_os_str().to_owned();
        os.push(".keeper-manifest-checkpoint");
        PathBuf::from(os)
    }

    pub fn load_or_new(manifest_path: &Path, manifest_name: &str) -> Self {
        let path = Self::sidecar_path(manifest_path);
        let data = km_schema::read_file_nofollow_bounded(&path, 4 * 1024 * 1024, "checkpoint")
            .ok()
            .and_then(|s| serde_json::from_str::<ApplyCheckpointData>(&s).ok())
            .filter(|d| d.manifest_name == manifest_name)
            .unwrap_or_else(|| ApplyCheckpointData {
                manifest_name: manifest_name.to_string(),
                applied_uid_refs: BTreeSet::new(),
                updated_at: utc_timestamp(),
            });
        Self { path, data }
    }

    pub fn is_applied(&self, uid_ref: &str) -> bool {
        self.data.applied_uid_refs.contains(uid_ref)
    }

    pub fn record_applied(&mut self, uid_ref: &str) {
        self.data.applied_uid_refs.insert(uid_ref.to_string());
        self.data.updated_at = utc_timestamp();
        if let Ok(json_str) = serde_json::to_string_pretty(&self.data) {
            use std::io::Write;
            if let Ok(mut f) = km_schema::open_file_nofollow_write_0600(&self.path, "checkpoint") {
                let _ = f.write_all(json_str.as_bytes());
            }
        }
    }

    pub fn clear(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ============================================================================
// Unified 58-Family Dispatcher (`compute_any_family_plan`)
// ============================================================================

fn resolve_stem_or_doc_name(doc: &Value, file_stem: &str, fallback: &str) -> String {
    if let Some(name) = doc
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return name.to_string();
    }
    let trimmed = file_stem.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    if let Some(meta_name) = doc
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return meta_name.to_string();
    }
    fallback.to_string()
}

fn parse_vault_live_state(live_state: &Value) -> Result<Vec<LiveRecord>, KmError> {
    match live_state {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => {
            if items.is_empty() {
                return Ok(Vec::new());
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if let Some(obj) = item.as_object() {
                    let rtype = obj.get("resource_type").and_then(Value::as_str);
                    if rtype == Some("shared_folder")
                        || (rtype.is_none()
                            && !obj.contains_key("keeper_uid")
                            && (obj.contains_key("shared_folder_uid")
                                || obj.contains_key("members")
                                || obj.contains_key("permissions")))
                    {
                        continue;
                    }
                }
                let rec: LiveRecord = serde_json::from_value(item.clone()).map_err(|e| {
                    KmError::manifest(format!("invalid keeper-vault.v1 live record entry: {e}"))
                })?;
                out.push(rec);
            }
            Ok(out)
        }
        Value::Object(map) => {
            if map.is_empty() {
                return Ok(Vec::new());
            }
            if let Some(records_val) = map.get("records") {
                return parse_vault_live_state(records_val);
            }
            if map.contains_key("shared_folders") {
                return Ok(Vec::new());
            }
            Err(KmError::manifest(
                "keeper-vault.v1 live_state must be a JSON array of LiveRecord or an object with 'records'",
            ))
        }
        _ => Err(KmError::manifest(
            "keeper-vault.v1 live_state must be null, an array of LiveRecord, or an object",
        )),
    }
}

fn normalize_ksm_live_state(live_state: &Value) -> Result<Value, KmError> {
    match live_state {
        Value::Null => Ok(Value::Object(Map::new())),
        Value::Array(arr) if arr.is_empty() => Ok(Value::Object(Map::new())),
        Value::Object(map) => {
            let mut typed: BTreeMap<String, Vec<Map<String, Value>>> = BTreeMap::new();
            for (k, v) in map {
                if v.is_null() {
                    typed.insert(k.clone(), Vec::new());
                } else {
                    let rows: Vec<Map<String, Value>> =
                        serde_json::from_value(v.clone()).map_err(|e| {
                            KmError::manifest(format!(
                                "invalid keeper-ksm.v1 live_state section '{k}': {e}"
                            ))
                        })?;
                    typed.insert(k.clone(), rows);
                }
            }
            serde_json::to_value(typed)
                .map_err(|e| KmError::manifest(format!("failed serializing KSM live_state: {e}")))
        }
        _ => Err(KmError::manifest(
            "keeper-ksm.v1 live_state must be null or a mapping of section -> object list",
        )),
    }
}

/// Compute a declarative [`Plan`] for any of the 58 canonical manifest families.
pub fn compute_any_family_plan(
    family: &str,
    doc: &Value,
    live_state: &Value,
    file_stem: &str,
    allow_delete: bool,
    is_live_provider: bool,
) -> Result<Plan, KmError> {
    if is_live_provider {
        km_schema::check_live_family_supported(family)?;
    }

    match family {
        km_schema::VAULT_FAMILY => {
            let vm = VaultManifestV1::from_document(doc)?;
            let order = vault_record_apply_order(&vm)?;
            let manifest_name = resolve_stem_or_doc_name(doc, file_stem, km_schema::VAULT_FAMILY);
            let live_records = parse_vault_live_state(live_state)?;
            let mut changes =
                compute_vault_diff(&vm, &live_records, &manifest_name, allow_delete, false)?;
            changes.extend(compute_vault_attachment_changes(
                &vm,
                &live_records,
                &manifest_name,
                None,
                allow_delete,
            ));
            for ch in &mut changes {
                if ch.manifest_name.is_none() {
                    ch.manifest_name = Some(manifest_name.clone());
                }
            }
            if !is_live_provider && !vm.shared_folders.is_empty() {
                changes.extend(
                    domains_vault_sharing_drive::compute_vault_shared_folders_changes(
                        doc,
                        live_state,
                        &manifest_name,
                        allow_delete,
                    ),
                );
            }
            let mut plan = Plan::new(manifest_name, changes, order);
            plan.allow_delete = allow_delete;
            Ok(plan)
        }
        km_schema::KSM_FAMILY => {
            let km = KsmManifestV1::from_document(doc)?;
            let order = ksm_apply_order(&km)?;
            let manifest_name = resolve_stem_or_doc_name(doc, file_stem, "keeper-ksm");
            let ksm_live = normalize_ksm_live_state(live_state)?;
            let changes = compute_ksm_diff(&km, &ksm_live, &manifest_name, allow_delete);
            let mut plan = Plan::new(manifest_name, changes, order);
            plan.allow_delete = allow_delete;
            Ok(plan)
        }
        _ => {
            if let Some(plan) = domains_vault_sharing_drive::compute_slice1_family_plan(
                family,
                doc,
                live_state,
                file_stem,
                allow_delete,
                is_live_provider,
            )? {
                return Ok(plan);
            }
            if let Some(plan) = domains_enterprise_msp::compute_slice2_family_plan(
                family,
                doc,
                live_state,
                file_stem,
                allow_delete,
                is_live_provider,
            )? {
                return Ok(plan);
            }
            if let Some(plan) = domains_pam_workflow::compute_slice3_family_plan(
                family,
                doc,
                live_state,
                file_stem,
                allow_delete,
                is_live_provider,
            )? {
                return Ok(plan);
            }
            if let Some(plan) = domains_remaining::compute_slice4_family_plan(
                family,
                doc,
                live_state,
                file_stem,
                allow_delete,
                is_live_provider,
            )? {
                return Ok(plan);
            }
            Err(KmError::Schema {
                reason: format!("Unknown manifest family {family:?}"),
                next_action: Some("set schema: to a known packaged family".to_string()),
            })
        }
    }
}
