//! Embedded canonical JSON Schemas (all 58 families), capability registry,
//! safe YAML/JSON manifest loading, lock extraction, and typed Vault/KSM models.

pub mod families_generated;

pub use families_generated::{FamilyDescriptor, FAMILY_DESCRIPTORS, LOCK_FRAGMENT_SCHEMA_JSON};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const PAM_FAMILY: &str = "pam-environment.v1";
pub const VAULT_FAMILY: &str = "keeper-vault.v1";
pub const KSM_FAMILY: &str = "keeper-ksm.v1";
pub const JIT_ACCESS_FAMILY: &str = "jit-access.v1";

pub const DEFAULT_MAX_MANIFEST_BYTES: usize = 20 * 1024 * 1024;
pub const DEFAULT_MAX_YAML_ALIASES: usize = 64;
pub const DEFAULT_MAX_PARSE_DEPTH: usize = 64;

/// Canonical exit-code-aligned error categories matching Python `keeper-manifest`.
#[derive(Debug, Clone, thiserror::Error)]
pub enum KmError {
    #[error("{reason}")]
    Manifest {
        reason: String,
        next_action: Option<String>,
    },
    #[error("{reason}")]
    Schema {
        reason: String,
        next_action: Option<String>,
    },
    #[error("{reason}")]
    Ref {
        reason: String,
        uid_ref: Option<String>,
        next_action: Option<String>,
    },
    #[error("{reason}")]
    Collision {
        reason: String,
        uid_ref: Option<String>,
        next_action: Option<String>,
    },
    #[error("{reason}")]
    Ownership {
        reason: String,
        uid_ref: Option<String>,
        next_action: Option<String>,
    },
    #[error("{reason}")]
    Locked {
        reason: String,
        uid_ref: Option<String>,
        next_action: Option<String>,
    },
    #[error("{reason}")]
    Capability {
        reason: String,
        uid_ref: Option<String>,
        resource_type: Option<String>,
        next_action: Option<String>,
    },
}

impl KmError {
    pub fn manifest(reason: impl Into<String>) -> Self {
        Self::Manifest {
            reason: reason.into(),
            next_action: None,
        }
    }

    pub fn schema(reason: impl Into<String>) -> Self {
        Self::Schema {
            reason: reason.into(),
            next_action: None,
        }
    }

    pub fn reference(reason: impl Into<String>, uid_ref: Option<String>) -> Self {
        Self::Ref {
            reason: reason.into(),
            uid_ref,
            next_action: None,
        }
    }

    pub fn capability(reason: impl Into<String>, next_action: Option<String>) -> Self {
        Self::Capability {
            reason: reason.into(),
            uid_ref: None,
            resource_type: None,
            next_action,
        }
    }

    pub fn format_with_hint(&self) -> String {
        match self {
            Self::Manifest {
                reason,
                next_action: Some(na),
            }
            | Self::Schema {
                reason,
                next_action: Some(na),
            }
            | Self::Ref {
                reason,
                next_action: Some(na),
                ..
            }
            | Self::Collision {
                reason,
                next_action: Some(na),
                ..
            }
            | Self::Ownership {
                reason,
                next_action: Some(na),
                ..
            }
            | Self::Locked {
                reason,
                next_action: Some(na),
                ..
            }
            | Self::Capability {
                reason,
                next_action: Some(na),
                ..
            } => format!("{reason} (next_action: {na})"),
            _ => self.to_string(),
        }
    }

    /// Exit code on `validate` / `plan` / `diff` / `apply`.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Manifest { .. } | Self::Collision { .. } => 1,
            Self::Schema { .. } => 2,
            Self::Ref { .. } => 3,
            Self::Ownership { .. } | Self::Locked { .. } | Self::Capability { .. } => 5,
        }
    }
}

/// Look up a canonical family descriptor by `schema` identifier.
pub fn find_family_descriptor(family_id: &str) -> Option<&'static FamilyDescriptor> {
    FAMILY_DESCRIPTORS
        .binary_search_by_key(&family_id, |d| d.family_id)
        .ok()
        .map(|idx| &FAMILY_DESCRIPTORS[idx])
}

/// Return all 58 canonical family identifiers in sorted order.
pub fn packaged_schema_families() -> Vec<&'static str> {
    FAMILY_DESCRIPTORS.iter().map(|d| d.family_id).collect()
}

/// Enforce static live refusal for `upstream_gap` (6) and `_COMMANDER_STATIC_REFUSAL_FAMILIES`
/// (`jit-access.v1`, `pipeline-ephemeral-environment.v1`, `spiffe-binding.v1`) when running
/// `plan` / `diff` / `apply` on a live provider (`kpr` or `commander`).
pub fn check_live_family_supported(family_id: &str) -> Result<(), KmError> {
    let Some(desc) = find_family_descriptor(family_id) else {
        return Err(KmError::Schema {
            reason: format!("Unknown manifest family {family_id:?}"),
            next_action: Some("set schema: to a known packaged family".to_string()),
        });
    };
    if !desc.live_plan_apply_supported {
        return Err(KmError::Capability {
            reason: desc
                .refusal_reason
                .unwrap_or("live lifecycle/readback is unsupported for this family")
                .to_string(),
            uid_ref: None,
            resource_type: None,
            next_action: desc.refusal_next_action.map(ToOwned::to_owned),
        });
    }
    Ok(())
}

// ============================================================================
// Lock Intent Model (`lock.v1.schema.json` parity)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LockMode {
    Enforce,
    Warn,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockUnlock {
    Gitops,
    EnvFlag,
    WorkflowApproval,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockIntent {
    pub mode: LockMode,
    pub unlock: LockUnlock,
    pub reason: Option<String>,
    pub sealed_at: Option<String>,
    pub is_manifest_default: bool,
}

/// Keys: `None` for top-level manifest lock, `Some(uid_ref)` for resource-level override.
pub type LockIntentMap = HashMap<Option<String>, LockIntent>;

fn validate_lock_block(raw: &Value, is_manifest_default: bool) -> Result<LockIntent, KmError> {
    let Some(obj) = raw.as_object() else {
        return Err(KmError::Schema {
            reason: "lock block must be a mapping".to_string(),
            next_action: Some("set lock.mode to enforce, warn, or off".to_string()),
        });
    };

    static LOCK_SCHEMA_VAL: OnceLock<Value> = OnceLock::new();
    let schema_val = LOCK_SCHEMA_VAL
        .get_or_init(|| serde_json::from_str(LOCK_FRAGMENT_SCHEMA_JSON).expect("valid lock schema"));
    let validator = jsonschema::validator_for(schema_val)
        .map_err(|e| KmError::schema(format!("failed compiling lock.v1 schema: {e}")))?;

    if let Err(err) = validator.validate(raw) {
        return Err(KmError::Schema {
            reason: format!("lock invalid: {err}"),
            next_action: Some("set lock.mode and lock.unlock to documented values".to_string()),
        });
    }

    let mode = match obj.get("mode").and_then(Value::as_str) {
        Some("enforce") => LockMode::Enforce,
        Some("warn") => LockMode::Warn,
        Some("off") => LockMode::Off,
        other => {
            return Err(KmError::Schema {
                reason: format!("lock.mode must be enforce|warn|off (got {other:?})"),
                next_action: Some("set lock.mode to enforce, warn, or off".to_string()),
            })
        }
    };

    let unlock = match obj.get("unlock").and_then(Value::as_str).unwrap_or("gitops") {
        "gitops" => LockUnlock::Gitops,
        "env_flag" => LockUnlock::EnvFlag,
        "workflow_approval" => LockUnlock::WorkflowApproval,
        other => {
            return Err(KmError::Schema {
                reason: format!(
                    "lock.unlock must be gitops|env_flag|workflow_approval (got {other:?})"
                ),
                next_action: Some("set lock.unlock to one of the allowed values".to_string()),
            })
        }
    };

    Ok(LockIntent {
        mode,
        unlock,
        reason: obj.get("reason").and_then(Value::as_str).map(ToOwned::to_owned),
        sealed_at: obj
            .get("sealed_at")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        is_manifest_default,
    })
}

/// Strip top-level and resource-item `lock` blocks and return `(cleaned_doc, intents)`.
pub fn extract_lock_intents(doc: &Value) -> Result<(Value, LockIntentMap), KmError> {
    let Some(root) = doc.as_object() else {
        return Err(KmError::schema(
            "manifest must be a JSON object / YAML mapping",
        ));
    };
    let mut cleaned = root.clone();
    let mut intents: LockIntentMap = HashMap::new();

    if let Some(raw_lock) = cleaned.remove("lock") {
        if !raw_lock.is_null() {
            intents.insert(None, validate_lock_block(&raw_lock, true)?);
        }
    }
    if cleaned.get("sealed").is_some_and(Value::is_boolean) {
        cleaned.remove("sealed");
    }

    for val in cleaned.values_mut() {
        let Some(arr) = val.as_array_mut() else {
            continue;
        };
        let is_resource_list = arr
            .first()
            .and_then(Value::as_object)
            .is_some_and(|first| first.contains_key("uid_ref"));
        if !is_resource_list {
            continue;
        }
        for item in arr.iter_mut() {
            let Some(item_obj) = item.as_object_mut() else {
                continue;
            };
            if let Some(raw_item_lock) = item_obj.remove("lock") {
                if !raw_item_lock.is_null() {
                    let intent = validate_lock_block(&raw_item_lock, false)?;
                    if let Some(uid) = item_obj
                        .get("uid_ref")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        intents.insert(Some(uid.to_string()), intent);
                    }
                }
            }
        }
    }

    Ok((Value::Object(cleaned), intents))
}

// ============================================================================
// Safe Manifest File Reading, Merging, Alias Canonicalization & Schema Validation
// ============================================================================

#[derive(Debug, Clone)]
pub struct LoadedDocument {
    pub raw_unstripped: Value,
    pub document: Value,
    pub family: String,
    pub lock_intents: LockIntentMap,
    pub is_sealed: bool,
}

fn max_manifest_bytes() -> Result<usize, KmError> {
    match std::env::var("KEEPER_MANIFEST_MAX_MANIFEST_BYTES") {
        Err(_) => Ok(DEFAULT_MAX_MANIFEST_BYTES),
        Ok(raw) => {
            let parsed = raw.parse::<isize>().map_err(|_| {
                KmError::manifest("KEEPER_MANIFEST_MAX_MANIFEST_BYTES must be an integer")
            })?;
            if parsed <= 0 {
                return Err(KmError::manifest(
                    "KEEPER_MANIFEST_MAX_MANIFEST_BYTES must be greater than 0",
                ));
            }
            Ok(parsed as usize)
        }
    }
}

/// Read a regular file safely without following symlinks (`O_NOFOLLOW` on Unix) and enforce `max_bytes`.
pub fn read_file_nofollow_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<String, KmError> {
    let symlink_meta = std::fs::symlink_metadata(path).map_err(|e| {
        KmError::manifest(format!("failed inspecting {label} '{}': {e}", path.display()))
    })?;
    if symlink_meta.file_type().is_symlink() {
        return Err(KmError::manifest(format!(
            "refusing symlinked {label}: {}",
            path.display()
        )));
    }
    if !symlink_meta.is_file() {
        return Err(KmError::manifest(format!(
            "{label} is not a regular file: {}",
            path.display()
        )));
    }
    if symlink_meta.len() > max_bytes as u64 {
        return Err(KmError::manifest(format!(
            "{label} exceeds byte limit ({} > {max_bytes} bytes)",
            symlink_meta.len()
        )));
    }
    #[cfg(unix)]
    let bytes = {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).custom_flags(libc::O_NOFOLLOW);
        let file = opts.open(path).map_err(|e| {
            KmError::manifest(format!("failed opening {label} '{}': {e}", path.display()))
        })?;
        let file_meta = file.metadata().map_err(|e| {
            KmError::manifest(format!("failed inspecting {label} '{}': {e}", path.display()))
        })?;
        if !file_meta.is_file() {
            return Err(KmError::manifest(format!(
                "{label} is not a regular file: {}",
                path.display()
            )));
        }
        let mut buf = Vec::new();
        file.take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| KmError::manifest(format!("failed reading {label}: {e}")))?;
        buf
    };
    #[cfg(not(unix))]
    let bytes = {
        use std::io::Read;
        let file = std::fs::File::open(path).map_err(|e| {
            KmError::manifest(format!("failed opening {label} '{}': {e}", path.display()))
        })?;
        let mut buf = Vec::new();
        file.take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| KmError::manifest(format!("failed reading {label}: {e}")))?;
        buf
    };
    if bytes.len() > max_bytes {
        return Err(KmError::manifest(format!(
            "{label} exceeds byte limit (> {max_bytes} bytes)"
        )));
    }
    String::from_utf8(bytes)
        .map_err(|e| KmError::manifest(format!("{label} is not valid UTF-8: {e}")))
}

/// Open a regular file for write/truncate without following symlinks (`O_NOFOLLOW` on Unix),
/// enforcing mode `0o600` on the file descriptor before returning (closing the pre-existing file window).
pub fn open_file_nofollow_write_0600(path: &Path, label: &str) -> Result<std::fs::File, KmError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(KmError::manifest(format!(
                "refusing symlinked {label}: {}",
                path.display()
            )));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| {
                KmError::manifest(format!("failed opening {label} '{}': {e}", path.display()))
            })?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                KmError::manifest(format!("failed setting 0600 on {label} '{}': {e}", path.display()))
            })?;
        Ok(f)
    }
    #[cfg(not(unix))]
    {
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|e| {
                KmError::manifest(format!("failed opening {label} '{}': {e}", path.display()))
            })
    }
}

/// Open a regular file for append without following symlinks (`O_NOFOLLOW` on Unix), mode `0o600`.
pub fn open_file_nofollow_append_0600(path: &Path, label: &str) -> Result<std::fs::File, KmError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(KmError::manifest(format!(
                "refusing symlinked {label}: {}",
                path.display()
            )));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| {
                KmError::manifest(format!("failed opening {label} '{}': {e}", path.display()))
            })
    }
    #[cfg(not(unix))]
    {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| {
                KmError::manifest(format!("failed opening {label} '{}': {e}", path.display()))
            })
    }
}

/// Read a manifest file safely: reject symlinks (`O_NOFOLLOW`), directories, and oversize inputs.
pub fn read_manifest_text_safe(path: &Path) -> Result<String, KmError> {
    let max_bytes = max_manifest_bytes()?;
    let symlink_meta = std::fs::symlink_metadata(path).map_err(|_| KmError::Manifest {
        reason: format!("manifest not found: {}", path.display()),
        next_action: Some("check the path".to_string()),
    })?;
    if symlink_meta.file_type().is_symlink() {
        return Err(KmError::Manifest {
            reason: format!("refusing symlinked manifest path: {}", path.display()),
            next_action: Some("pass the canonical regular file path".to_string()),
        });
    }
    if !symlink_meta.is_file() {
        return Err(KmError::Manifest {
            reason: format!("manifest is not a regular file: {}", path.display()),
            next_action: Some("check the path".to_string()),
        });
    }
    if symlink_meta.len() > max_bytes as u64 {
        return Err(KmError::Manifest {
            reason: format!(
                "manifest exceeds byte limit ({} > {max_bytes} bytes)",
                symlink_meta.len()
            ),
            next_action: Some("increase KEEPER_MANIFEST_MAX_MANIFEST_BYTES if trusted".to_string()),
        });
    }

    #[cfg(unix)]
    let bytes = {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).custom_flags(libc::O_NOFOLLOW);
        let file = opts.open(path).map_err(|e| KmError::Manifest {
            reason: format!("failed opening manifest {}: {e}", path.display()),
            next_action: Some("check permissions and symlinks".to_string()),
        })?;
        let file_meta = file
            .metadata()
            .map_err(|e| KmError::manifest(format!("failed inspecting manifest: {e}")))?;
        if !file_meta.is_file() {
            return Err(KmError::Manifest {
                reason: format!("manifest is not a regular file: {}", path.display()),
                next_action: Some("check the path".to_string()),
            });
        }
        let mut buf = Vec::new();
        file.take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| KmError::manifest(format!("failed reading manifest: {e}")))?;
        buf
    };
    #[cfg(not(unix))]
    let bytes = {
        use std::io::Read;
        let non_unix_meta = std::fs::symlink_metadata(path).map_err(|_| KmError::Manifest {
            reason: format!("manifest not found: {}", path.display()),
            next_action: Some("check the path".to_string()),
        })?;
        if non_unix_meta.file_type().is_symlink() {
            return Err(KmError::Manifest {
                reason: format!("refusing symlinked manifest path: {}", path.display()),
                next_action: Some("pass the canonical regular file path".to_string()),
            });
        }
        if !non_unix_meta.is_file() {
            return Err(KmError::Manifest {
                reason: format!("manifest is not a regular file: {}", path.display()),
                next_action: Some("check the path".to_string()),
            });
        }
        let file = std::fs::File::open(path).map_err(|e| KmError::Manifest {
            reason: format!("failed opening manifest {}: {e}", path.display()),
            next_action: Some("check permissions and symlinks".to_string()),
        })?;
        let file_meta = file
            .metadata()
            .map_err(|e| KmError::manifest(format!("failed inspecting manifest: {e}")))?;
        if file_meta.file_type().is_symlink() || !file_meta.is_file() {
            return Err(KmError::Manifest {
                reason: format!("manifest is not a regular file: {}", path.display()),
                next_action: Some("check the path".to_string()),
            });
        }
        let mut buf = Vec::new();
        file.take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| KmError::manifest(format!("failed reading manifest: {e}")))?;
        buf
    };

    if bytes.len() > max_bytes {
        return Err(KmError::manifest(format!(
            "manifest exceeds byte limit ({max_bytes} bytes)"
        )));
    }
    String::from_utf8(bytes)
        .map_err(|e| KmError::manifest(format!("manifest is not valid UTF-8: {e}")))
}

fn check_yaml_alias_budget(text: &str) -> Result<(), KmError> {
    static ALIAS_RE: OnceLock<Regex> = OnceLock::new();
    let re = ALIAS_RE.get_or_init(|| Regex::new(r"(^|[\s,:\[\{])\*[A-Za-z0-9_-]+").unwrap());
    let count = re.find_iter(text).count();
    if count > DEFAULT_MAX_YAML_ALIASES {
        return Err(KmError::manifest(format!(
            "YAML alias count ({count}) exceeds maximum allowed ({DEFAULT_MAX_YAML_ALIASES})"
        )));
    }
    Ok(())
}

fn check_nesting_depth(val: &Value, depth: usize) -> Result<(), KmError> {
    if depth > DEFAULT_MAX_PARSE_DEPTH {
        return Err(KmError::manifest(format!(
            "manifest nesting depth exceeds limit ({DEFAULT_MAX_PARSE_DEPTH})"
        )));
    }
    match val {
        Value::Array(items) => {
            for item in items {
                check_nesting_depth(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                check_nesting_depth(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn parse_raw_manifest_text(text: &str, is_json_ext: bool) -> Result<Value, KmError> {
    check_yaml_alias_budget(text)?;
    let val: Value = if is_json_ext {
        serde_json::from_str(text)
            .map_err(|e| KmError::manifest(format!("invalid JSON manifest: {e}")))?
    } else {
        serde_yaml::from_str(text)
            .map_err(|e| KmError::manifest(format!("invalid YAML manifest: {e}")))?
    };
    if val.is_null() {
        return Err(KmError::schema(
            "manifest must be a JSON object / YAML mapping",
        ));
    }
    if !val.is_object() {
        return Err(KmError::schema(
            "manifest must be a JSON object / YAML mapping",
        ));
    }
    check_nesting_depth(&val, 0)?;
    Ok(val)
}

pub fn dict_merge(base: &Value, over: &Value) -> Value {
    match (base, over) {
        (Value::Object(a), Value::Object(b)) => {
            let mut out = a.clone();
            for (k, v) in b {
                let merged = match out.get(k) {
                    Some(prior) => dict_merge(prior, v),
                    None => v.clone(),
                };
                out.insert(k.clone(), merged);
            }
            Value::Object(out)
        }
        (Value::Array(a), Value::Array(b)) => {
            let mut out = a.clone();
            out.extend(b.iter().cloned());
            Value::Array(out)
        }
        (_, v) => v.clone(),
    }
}

pub fn is_sealed_manifest(raw_doc: &Value, path: Option<&Path>) -> bool {
    if raw_doc.get("sealed") == Some(&Value::Bool(true)) {
        return true;
    }
    static SEALED_RE: OnceLock<Regex> = OnceLock::new();
    let re = SEALED_RE.get_or_init(|| {
        Regex::new(r"(?i)[-_](?:seed|sealed|secrets|credentials|creds)\.ya?ml$").unwrap()
    });
    if let Some(p) = path {
        if re.is_match(&p.to_string_lossy()) {
            return true;
        }
    }
    false
}

pub fn strip_sealed_key(mut doc: Value) -> Value {
    if let Some(obj) = doc.as_object_mut() {
        if obj.get("sealed").is_some_and(Value::is_boolean) {
            obj.remove("sealed");
        }
    }
    doc
}

fn field_alias(key: &str) -> &str {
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

pub fn canonicalize_document(doc: &Value) -> Result<Value, KmError> {
    if doc.get("schema").and_then(Value::as_str) == Some("pam-connection-profile.v1") {
        if let Some(profiles) = doc.get("profiles").and_then(Value::as_array) {
            for (idx, profile) in profiles.iter().enumerate() {
                if let Some(obj) = profile.as_object() {
                    let mut seen = HashSet::new();
                    for field in obj.keys() {
                        let canon = field_alias(field);
                        if matches!(
                            canon,
                            "pam_configuration_uid_ref" | "launch_credentials_uid_ref"
                        ) && !seen.insert(canon)
                        {
                            return Err(KmError::schema(format!(
                                "profile reference alias collision at profiles/{idx}: {canon}"
                            )));
                        }
                    }
                }
            }
        }
    }
    Ok(rename_aliases(doc))
}

fn rename_aliases(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(field_alias(k).to_string(), rename_aliases(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(rename_aliases).collect()),
        other => other.clone(),
    }
}

pub fn resolve_manifest_family(doc: &Value) -> Result<String, KmError> {
    if let Some(raw) = doc.get("schema").and_then(Value::as_str) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if find_family_descriptor(trimmed).is_none() {
                let known = packaged_schema_families().join(", ");
                return Err(KmError::Schema {
                    reason: format!("Unknown manifest family {trimmed:?}. Known families: {known}"),
                    next_action: Some(
                        "set schema: to one of the packaged family keys listed in the message"
                            .to_string(),
                    ),
                });
            }
            return Ok(trimmed.to_string());
        }
    }
    if doc.get("version").and_then(Value::as_str) == Some("1")
        && doc
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    {
        return Ok(PAM_FAMILY.to_string());
    }
    Err(KmError::Schema {
        reason: "manifest must declare schema: <family>.v1 or legacy PAM fields version+name"
            .to_string(),
        next_action: Some(
            "for PAM examples use version: '1' and name: ...; for other families set schema: keeper-vault.v1 (etc.)"
                .to_string(),
        ),
    })
}

fn strip_pam_model_only_extensions(val: &Value) -> Value {
    const EXT: &[&str] = &[
        "aal_binding",
        "mtls_binding",
        "dpop_binding",
        "nist_identity",
        "rotation_when",
        "secret_class",
        "must_not_exist",
        "drift_policy",
    ];
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if !EXT.contains(&k.as_str()) {
                    out.insert(k.clone(), strip_pam_model_only_extensions(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(strip_pam_model_only_extensions).collect()),
        other => other.clone(),
    }
}

/// Strip Tier-2 credential reference keys (`value_ksm_ref`, `value_env_ref`, etc.) when
/// building the JSON-schema validation view, matching Python `_validation_document_for_load`.
fn strip_credential_refs_for_schema(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            let has_val_ref =
                map.contains_key("value_ksm_ref") || map.contains_key("value_env_ref");
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "password_ksm_ref"
                        | "password_env_ref"
                        | "otp_ksm_ref"
                        | "otp_env_ref"
                        | "value_ksm_ref"
                        | "value_env_ref"
                ) {
                    continue;
                }
                out.insert(k.clone(), strip_credential_refs_for_schema(v));
            }
            if has_val_ref && out.contains_key("type") && !out.contains_key("value") {
                out.insert("value".to_string(), Value::Array(vec![]));
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            Value::Array(arr.iter().map(strip_credential_refs_for_schema).collect())
        }
        other => other.clone(),
    }
}

/// Validate a canonicalized manifest document against its packaged JSON Schema + semantic rules.
pub fn validate_manifest_document(doc: &Value) -> Result<String, KmError> {
    let family = resolve_manifest_family(doc)?;
    let desc = find_family_descriptor(&family).expect("resolved family exists");

    let schema_val: Value = serde_json::from_str(desc.schema_json)
        .map_err(|e| KmError::schema(format!("invalid embedded schema for {family}: {e}")))?;

    if schema_val
        .get("x-keeper-live-proof")
        .and_then(|b| b.get("status"))
        .and_then(Value::as_str)
        == Some("dropped-design")
    {
        return Err(KmError::Schema {
            reason: format!(
                "manifest family {family} is dropped-design - it cannot be used as a declarative manifest"
            ),
            next_action: Some(
                "remove the schema pin or use supported report verbs".to_string(),
            ),
        });
    }

    if family == PAM_FAMILY {
        if let Some(arr) = doc.get("projects").and_then(Value::as_array) {
            if !arr.is_empty() {
                return Err(KmError::Schema {
                    reason: "manifest declares preview keys the current SDK does not implement: top-level projects[]".to_string(),
                    next_action: Some(
                        "remove top-level projects[] or move resources to top-level pam_configurations[] / machines[] / databases[] / users[]".to_string(),
                    ),
                });
            }
        }
    }

    let mut check_doc = if family == PAM_FAMILY {
        strip_pam_model_only_extensions(doc)
    } else {
        doc.clone()
    };
    check_doc = strip_sealed_key(check_doc);
    check_doc = strip_credential_refs_for_schema(&check_doc);

    let validator = jsonschema::validator_for(&schema_val)
        .map_err(|e| KmError::schema(format!("failed compiling JSON schema for {family}: {e}")))?;

    let mut errs: Vec<_> = validator.iter_errors(&check_doc).collect();
    errs.sort_by_key(|e| e.instance_path.to_string());
    if let Some(first) = errs.first() {
        let loc = {
            let p = first.instance_path.to_string();
            let trimmed = p.trim_start_matches('/');
            if trimmed.is_empty() {
                "<root>".to_string()
            } else {
                trimmed.to_string()
            }
        };
        return Err(KmError::Schema {
            reason: format!("manifest failed schema at {loc}: {first}"),
            next_action: Some(
                "fix the reported fields then re-run `keeper-manifest validate`".to_string(),
            ),
        });
    }

    apply_semantic_rules(doc)?;
    Ok(family)
}

pub fn apply_semantic_rules(doc: &Value) -> Result<(), KmError> {
    if doc.get("schema").and_then(Value::as_str) == Some(VAULT_FAMILY) {
        if let Some(records) = doc.get("records").and_then(Value::as_array) {
            for rec in records {
                let Some(fields) = rec.get("fields").and_then(Value::as_array) else {
                    continue;
                };
                let mut seen = HashSet::new();
                let mut dups = Vec::new();
                for f in fields {
                    if let Some(lbl) = f.get("label").and_then(Value::as_str) {
                        if !seen.insert(lbl) && !dups.contains(&lbl) {
                            dups.push(lbl);
                        }
                    }
                }
                if !dups.is_empty() {
                    let uid_ref = rec.get("uid_ref").and_then(Value::as_str).unwrap_or("");
                    return Err(KmError::Schema {
                        reason: format!(
                            "vault record '{uid_ref}' has duplicate field label(s): {}",
                            dups.join(", ")
                        ),
                        next_action: Some(
                            "give each field a distinct label within the record".to_string(),
                        ),
                    });
                }
            }
        }
    }

    if let Some(gateways) = doc.get("gateways").and_then(Value::as_array) {
        for gw in gateways {
            if gw.get("mode").and_then(Value::as_str) == Some("create")
                && gw
                    .get("ksm_application_name")
                    .and_then(Value::as_str)
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err(KmError::Capability {
                    reason: "gateway mode='create' requires ksm_application_name".to_string(),
                    uid_ref: gw
                        .get("uid_ref")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    resource_type: Some("gateway".to_string()),
                    next_action: Some(
                        "set ksm_application_name on the gateway, or change mode to 'reference_existing'"
                            .to_string(),
                    ),
                });
            }
        }
    }

    if doc.get("schema").and_then(Value::as_str) == Some("keeper-manifest-apply-envelope.v1") {
        validate_apply_envelope_semantics(doc)?;
    }

    Ok(())
}

fn validate_apply_envelope_semantics(doc: &Value) -> Result<(), KmError> {
    let Some(contexts) = doc.get("contexts").and_then(Value::as_array) else {
        return Err(KmError::schema(
            "apply envelope requires a non-empty 'contexts' list",
        ));
    };
    if contexts.is_empty() {
        return Err(KmError::schema(
            "apply envelope requires a non-empty 'contexts' list",
        ));
    }

    let mut names = Vec::with_capacity(contexts.len());
    let mut name_set = HashSet::with_capacity(contexts.len());
    let mut deps_map: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (idx, item) in contexts.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(KmError::schema(format!(
                "contexts[{idx}] must be an object"
            )));
        };
        let Some(name) = obj.get("name").and_then(Value::as_str) else {
            return Err(KmError::schema(format!(
                "contexts[{idx}].name must be a non-empty string"
            )));
        };
        if !name_set.insert(name.to_string()) {
            return Err(KmError::schema(format!(
                "duplicate context name {name:?} in apply envelope"
            )));
        }
        names.push(name.to_string());

        let mut deps = Vec::new();
        if let Some(dep_arr) = obj.get("depends_on").and_then(Value::as_array) {
            for d in dep_arr {
                if let Some(ds) = d.as_str() {
                    if ds == name {
                        return Err(KmError::schema(format!(
                            "context {name:?} cannot depend on itself"
                        )));
                    }
                    deps.push(ds.to_string());
                }
            }
        }
        deps_map.insert(name.to_string(), deps);

        let Some(manifest_val) = obj.get("manifest") else {
            return Err(KmError::schema(format!(
                "contexts[{idx}] ({name}) requires 'manifest'"
            )));
        };
        let (without_locks, _) = extract_lock_intents(manifest_val)?;
        let stripped = strip_sealed_key(without_locks);
        let canon = canonicalize_document(&stripped)?;
        let inner_family = validate_manifest_document(&canon)?;

        if inner_family == "keeper-manifest-apply-envelope.v1" {
            return Err(KmError::schema(format!(
                "context {name} cannot nest keeper-manifest-apply-envelope.v1 inside itself"
            )));
        }
        let is_msp_family = matches!(
            inner_family.as_str(),
            "msp-environment.v1" | "msp-target-admin-bootstrap.v1"
        );
        if name == "msp" && !is_msp_family {
            return Err(KmError::schema(format!(
                "context msp must use msp-environment.v1 or msp-target-admin-bootstrap.v1, got {inner_family}"
            )));
        }
        if name == "vault" && is_msp_family {
            return Err(KmError::schema(format!(
                "context vault cannot embed MSP-only family {inner_family}; put it under context msp"
            )));
        }
    }

    for (ctx_name, deps) in &deps_map {
        for dep in deps {
            if !name_set.contains(dep) {
                return Err(KmError::Ref {
                    reason: format!(
                        "context {ctx_name:?} depends_on unknown context {dep:?}"
                    ),
                    uid_ref: Some(ctx_name.clone()),
                    next_action: Some(
                        "ensure depends_on entries match declared contexts[].name values"
                            .to_string(),
                    ),
                });
            }
        }
    }

    // Cycle check via Kahn's algorithm
    let mut in_deg: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for n in &names {
        in_deg.insert(n.clone(), 0);
    }
    for (n, deps) in &deps_map {
        for d in deps {
            *in_deg.entry(n.clone()).or_insert(0) += 1;
            dependents.entry(d.clone()).or_default().push(n.clone());
        }
    }
    let mut ready: Vec<String> = names
        .iter()
        .filter(|n| in_deg.get(*n).copied().unwrap_or(0) == 0)
        .cloned()
        .collect();
    let mut visited = 0usize;
    while let Some(cur) = ready.pop() {
        visited += 1;
        if let Some(nexts) = dependents.get(&cur) {
            for nx in nexts {
                if let Some(cnt) = in_deg.get_mut(nx) {
                    *cnt -= 1;
                    if *cnt == 0 {
                        ready.push(nx.clone());
                    }
                }
            }
        }
    }
    if visited != names.len() {
        return Err(KmError::schema(
            "cyclic depends_on graph detected in keeper-manifest-apply-envelope.v1",
        ));
    }

    Ok(())
}

/// Read, merge (if multiple paths), extract `lock` + `sealed`, canonicalize, and schema-validate.
pub fn load_and_validate_manifest_paths(paths: &[&Path]) -> Result<LoadedDocument, KmError> {
    if paths.is_empty() {
        return Err(KmError::manifest("at least one manifest path is required"));
    }
    let mut merged = Value::Object(Map::new());
    let mut any_sealed = false;
    for p in paths {
        let text = read_manifest_text_safe(p)?;
        let is_json = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let raw = parse_raw_manifest_text(&text, is_json)?;
        if is_sealed_manifest(&raw, Some(p)) {
            any_sealed = true;
        }
        merged = dict_merge(&merged, &raw);
    }
    if is_sealed_manifest(&merged, paths.first().copied()) {
        any_sealed = true;
    }

    let (without_locks, lock_intents) = extract_lock_intents(&merged)?;
    let stripped = strip_sealed_key(without_locks);
    let document = canonicalize_document(&stripped)?;
    let family = validate_manifest_document(&document)?;

    Ok(LoadedDocument {
        raw_unstripped: merged,
        document,
        family,
        lock_intents,
        is_sealed: any_sealed,
    })
}

// ============================================================================
// Typed `keeper-vault.v1` Model
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultTypedField {
    #[serde(rename = "type")]
    pub field_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generate: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_ksm_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_env_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRecord {
    pub uid_ref: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generate: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<VaultTypedField>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom: Option<Vec<Value>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultManifestV1 {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager: Option<String>,
    #[serde(default)]
    pub records: Vec<VaultRecord>,
    #[serde(default)]
    pub record_types: Vec<Value>,
    #[serde(default)]
    pub attachments: Vec<Value>,
    #[serde(default)]
    pub shared_folders: Vec<Value>,
    #[serde(default)]
    pub keeper_fill: Option<Value>,
}

pub fn normalize_vault_record_type(raw: &str) -> String {
    match raw.trim() {
        "bankCard" => "paymentCard".to_string(),
        "encryptedNotes" => "generalNote".to_string(),
        other => other.to_string(),
    }
}

pub fn commander_vault_record_type(raw: &str) -> String {
    match normalize_vault_record_type(raw).as_str() {
        "paymentCard" => "bankCard".to_string(),
        "generalNote" => "encryptedNotes".to_string(),
        other => other.to_string(),
    }
}

pub fn normalize_vault_field_type(raw: &str) -> String {
    match raw.trim() {
        "file_ref" => "fileRef".to_string(),
        "secret_question" => "securityQuestion".to_string(),
        other => other.to_string(),
    }
}

impl VaultManifestV1 {
    pub fn from_document(doc: &Value) -> Result<Self, KmError> {
        let mut vm: Self = serde_json::from_value(doc.clone())
            .map_err(|e| KmError::schema(format!("keeper-vault.v1 typed load failed: {e}")))?;
        if vm.schema != VAULT_FAMILY {
            return Err(KmError::schema(format!(
                "expected {VAULT_FAMILY:?}, got {:?}",
                vm.schema
            )));
        }
        const BLOCKED_PAM_TYPES: &[&str] = &[
            "pamuser",
            "pammachine",
            "pamdatabase",
            "pamdirectory",
            "pamremotebrowser",
            "pamnetworkconfiguration",
            "pamgithubconfiguration",
            "pamhashicorpconfiguration",
        ];
        for rec in &mut vm.records {
            let norm_type = normalize_vault_record_type(&rec.record_type);
            if BLOCKED_PAM_TYPES.contains(&norm_type.to_ascii_lowercase().as_str()) {
                return Err(KmError::schema(format!(
                    "PAM record type '{}' is not allowed in keeper-vault.v1",
                    rec.record_type
                )));
            }
            rec.record_type = norm_type;
            if let Some(fields) = &mut rec.fields {
                for f in fields {
                    f.field_type = normalize_vault_field_type(&f.field_type);
                }
            }
        }
        Ok(vm)
    }

    pub fn iter_uid_refs(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for sf in &self.shared_folders {
            if let Some(u) = sf.get("uid_ref").and_then(Value::as_str) {
                out.push((u.to_string(), "shared_folder".to_string()));
            }
        }
        for rt in &self.record_types {
            if let Some(u) = rt.get("uid_ref").and_then(Value::as_str) {
                out.push((u.to_string(), "record_type".to_string()));
            }
        }
        for rec in &self.records {
            out.push((rec.uid_ref.clone(), rec.record_type.clone()));
        }
        for att in &self.attachments {
            if let Some(u) = att.get("uid_ref").and_then(Value::as_str) {
                out.push((u.to_string(), "attachment".to_string()));
            }
        }
        out
    }
}

// ============================================================================
// Typed `keeper-ksm.v1` Model
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KsmApp {
    pub uid_ref: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_user_uid_ref: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KsmToken {
    pub uid_ref: String,
    pub name: String,
    pub app_uid_ref: String,
    #[serde(default = "default_true")]
    pub one_time: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_one() -> i64 {
    1
}
fn default_sixty() -> i64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KsmClient {
    pub uid_ref: String,
    pub app_uid_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default = "default_one")]
    pub count: i64,
    #[serde(default)]
    pub unlock_ip: bool,
    #[serde(default = "default_sixty")]
    pub first_access_expires_in_min: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_expires_in_min: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_init: Option<String>,
    #[serde(default = "default_one")]
    pub client_type: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KsmRecordShare {
    pub app_uid_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_uid_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_uid_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_folder_uid_ref: Option<String>,
    #[serde(default)]
    pub editable: bool,
}

impl KsmRecordShare {
    pub fn share_secret_ref(&self) -> &str {
        self.record_uid_ref
            .as_deref()
            .or(self.secret_uid_ref.as_deref())
            .or(self.shared_folder_uid_ref.as_deref())
            .unwrap_or("")
    }

    pub fn share_key(&self) -> String {
        format!("{}|{}", self.app_uid_ref, self.share_secret_ref())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KsmConfigOutput {
    pub app_uid_ref: String,
    pub format: String,
    pub output_path: String,
}

impl KsmConfigOutput {
    pub fn config_output_key(&self) -> String {
        format!("{}|{}", self.app_uid_ref, self.output_path)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KsmManifestV1 {
    pub schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_mc: Option<Value>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
    #[serde(default)]
    pub apps: Vec<KsmApp>,
    #[serde(default)]
    pub tokens: Vec<KsmToken>,
    #[serde(default)]
    pub clients: Vec<KsmClient>,
    #[serde(default)]
    pub record_shares: Vec<KsmRecordShare>,
    #[serde(default)]
    pub config_outputs: Vec<KsmConfigOutput>,
}

impl KsmManifestV1 {
    pub fn from_document(doc: &Value) -> Result<Self, KmError> {
        let km: Self = serde_json::from_value(doc.clone())
            .map_err(|e| KmError::schema(format!("keeper-ksm.v1 typed load failed: {e}")))?;
        if km.schema != KSM_FAMILY {
            return Err(KmError::schema(format!(
                "expected {KSM_FAMILY:?}, got {:?}",
                km.schema
            )));
        }

        for share in &km.record_shares {
            let count = usize::from(share.record_uid_ref.is_some())
                + usize::from(share.secret_uid_ref.is_some())
                + usize::from(share.shared_folder_uid_ref.is_some());
            if count != 1 {
                return Err(KmError::schema(
                    "record_shares[] must set exactly one of record_uid_ref, secret_uid_ref, or shared_folder_uid_ref",
                ));
            }
        }

        let mut seen = BTreeSet::new();
        let mut dups = BTreeSet::new();
        for (u, _) in km.iter_uid_refs() {
            if !seen.insert(u.clone()) {
                dups.insert(u);
            }
        }
        if !dups.is_empty() {
            return Err(KmError::schema(format!(
                "duplicate uid_ref values: {dups:?}"
            )));
        }

        let mut seen_shares = BTreeSet::new();
        for s in &km.record_shares {
            let k = s.share_key();
            if !seen_shares.insert(k.clone()) {
                return Err(KmError::schema(format!(
                    "duplicate record_shares bindings: {k}"
                )));
            }
        }

        let mut seen_outputs = BTreeSet::new();
        for o in &km.config_outputs {
            let k = o.config_output_key();
            if !seen_outputs.insert(k.clone()) {
                return Err(KmError::schema(format!(
                    "duplicate config_outputs targets: {k}"
                )));
            }
        }

        Ok(km)
    }

    pub fn iter_uid_refs(&self) -> Vec<(String, &'static str)> {
        let mut out = Vec::new();
        for a in &self.apps {
            out.push((a.uid_ref.clone(), "ksm_app"));
        }
        for t in &self.tokens {
            out.push((t.uid_ref.clone(), "ksm_token"));
        }
        for c in &self.clients {
            out.push((c.uid_ref.clone(), "ksm_client"));
        }
        out
    }

    pub fn to_normalized_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Object(Map::new()))
    }
}
