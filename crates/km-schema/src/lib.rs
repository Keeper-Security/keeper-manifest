//! Embedded canonical JSON Schemas (all 58 families), capability registry,
//! safe YAML/JSON manifest loading, lock extraction, and typed Vault/KSM models.

pub mod families_generated;
pub mod field_names;
pub mod unicode_casefold;

pub use families_generated::{FamilyDescriptor, FAMILY_DESCRIPTORS, LOCK_FRAGMENT_SCHEMA_JSON};
pub use field_names::{
    OWNERSHIP_MARKER_LABELS, PRIMARY_MARKER_LABEL, RESERVED_SYSTEM_MARKER_LABELS,
    canonical_collision_key, extract_field_label, extract_field_label_from_map,
    extract_field_label_strict, field_label_eq, fold_alnum_unicode,
    has_disallowed_control_char, is_ownership_marker_label, is_primary_marker_label,
    is_reserved_marker_label, normalize_field_label, strip_typed_prefix, validate_field_label,
};
pub use unicode_casefold::{
    UNICODE_POLICY_VERSION, UNICODE_VERSION, is_alnum_label_char, is_disallowed_label_category,
    nfc_17,
};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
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

pub fn max_manifest_bytes() -> Result<usize, KmError> {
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

/// Return true if `raw` contains ASCII control characters or invisible Unicode format chars.
pub fn has_invisible_or_control_char(raw: &str) -> bool {
    raw.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202F}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            )
    })
}

/// Return true if a path segment stem matches a reserved Windows DOS/device name.
pub fn is_windows_reserved_device_name(raw: &str) -> bool {
    let trimmed = raw
        .trim()
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_ascii_lowercase();
    matches!(
        stem.as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "conin$"
            | "conout$"
            | "clock$"
            | "com0"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt0"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Read a regular file safely without following symlinks at any parent or leaf component
/// (`openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` + leaf `O_NOFOLLOW | O_NONBLOCK` on Unix),
/// and enforce `max_bytes`.
#[allow(clippy::disallowed_methods)] // ALLOWED_IO_CRATE: km-schema confined reader primitive
fn read_bytes_parent_nofollow_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
    is_manifest: bool,
) -> Result<Vec<u8>, KmError> {
    use std::io::Read;
    use std::path::Component;

    let raw_str = path.to_string_lossy();
    if path.as_os_str().is_empty() || raw_str.contains('\0') {
        return Err(KmError::manifest(format!(
            "invalid empty or NUL-containing {label} path"
        )));
    }
    if raw_str.len() > 1 && (raw_str.ends_with('/') || raw_str.ends_with('\\')) {
        return Err(KmError::manifest(format!(
            "{label} is not a regular file: {}",
            path.display()
        )));
    }

    #[cfg(unix)]
    let bytes = {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        // Collect components preserving absolute/relative anchor.
        let is_abs = path.is_absolute();
        let mut parent_comps: Vec<Component<'_>> = Vec::new();
        let mut leaf: Option<&std::ffi::OsStr> = None;
        for comp in path.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    if let Some(prev) = leaf.take() {
                        parent_comps.push(Component::Normal(prev));
                    }
                    parent_comps.push(Component::ParentDir);
                }
                Component::Normal(seg) => {
                    if let Some(prev) = leaf.replace(seg) {
                        parent_comps.push(Component::Normal(prev));
                    }
                }
                Component::Prefix(_) => {
                    return Err(KmError::manifest(format!(
                        "invalid path prefix for {label}: {}",
                        path.display()
                    )));
                }
            }
        }
        let leaf = leaf.ok_or_else(|| {
            KmError::manifest(format!("{label} is not a regular file: {}", path.display()))
        })?;

        let start_c = CString::new(if is_abs { "/" } else { "." }).expect("static start dir");
        let start_fd = unsafe {
            libc::open(
                start_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if start_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(KmError::manifest(format!(
                "failed opening base directory for {label} '{}': {err}",
                path.display()
            )));
        }
        let mut cur_dir = unsafe { std::fs::File::from_raw_fd(start_fd) };
        let mut cur_path = PathBuf::from(if is_abs { "/" } else { "." });

        for comp in parent_comps {
            match comp {
                Component::ParentDir => {
                    let c_dotdot = CString::new("..").expect("static dotdot");
                    let fd = unsafe {
                        libc::openat(
                            cur_dir.as_raw_fd(),
                            c_dotdot.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        let err = std::io::Error::last_os_error();
                        return Err(KmError::manifest(format!(
                            "failed traversing parent directory for {label} '{}': {err}",
                            path.display()
                        )));
                    }
                    cur_dir = unsafe { std::fs::File::from_raw_fd(fd) };
                    cur_path.push("..");
                }
                Component::Normal(seg) => {
                    let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
                        KmError::manifest(format!("{label} path contains forbidden NUL byte"))
                    })?;
                    let mut next_path = cur_path.clone();
                    next_path.push(seg);
                    let fd = unsafe {
                        libc::openat(
                            cur_dir.as_raw_fd(),
                            c_seg.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        let err = std::io::Error::last_os_error();
                        if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR))
                            && is_abs
                            && cur_path == Path::new("/")
                        {
                            #[cfg(target_os = "macos")]
                            if let Some(parts) = try_resolve_macos_system_root_alias(&cur_dir, seg)
                            {
                                let mut alias_dir = cur_dir;
                                let mut alias_path = PathBuf::from("/");
                                for part in parts {
                                    let c_part = CString::new(*part).expect("static alias part");
                                    alias_path.push(part);
                                    let afd = unsafe {
                                        libc::openat(
                                            alias_dir.as_raw_fd(),
                                            c_part.as_ptr(),
                                            libc::O_RDONLY
                                                | libc::O_DIRECTORY
                                                | libc::O_NOFOLLOW
                                                | libc::O_CLOEXEC,
                                        )
                                    };
                                    if afd < 0 {
                                        let aerr = std::io::Error::last_os_error();
                                        return Err(KmError::manifest(format!(
                                            "failed opening OS alias parent '{}' for {label}: {aerr}",
                                            alias_path.display()
                                        )));
                                    }
                                    alias_dir = unsafe { std::fs::File::from_raw_fd(afd) };
                                }
                                cur_dir = alias_dir;
                                cur_path = alias_path;
                                continue;
                            }
                        }
                        return match err.raw_os_error() {
                            Some(libc::ELOOP) => Err(KmError::Manifest {
                                reason: format!(
                                    "refusing symlinked parent directory for {label}: {}",
                                    next_path.display()
                                ),
                                next_action: is_manifest
                                    .then(|| "pass the canonical regular file path".to_string()),
                            }),
                            Some(libc::ENOENT) => Err(KmError::Manifest {
                                reason: format!("{label} not found: {}", path.display()),
                                next_action: is_manifest.then(|| "check the path".to_string()),
                            }),
                            Some(libc::ENOTDIR) => Err(KmError::Manifest {
                                reason: format!(
                                    "refusing non-directory or symlinked parent component for {label}: {}",
                                    next_path.display()
                                ),
                                next_action: is_manifest.then(|| "check the path".to_string()),
                            }),
                            _ => Err(KmError::manifest(format!(
                                "failed opening {label} parent dir '{}': {err}",
                                next_path.display()
                            ))),
                        };
                    }
                    cur_dir = unsafe { std::fs::File::from_raw_fd(fd) };
                    cur_path = next_path;
                }
                _ => {}
            }
        }

        let c_leaf = CString::new(leaf.as_bytes())
            .map_err(|_| KmError::manifest(format!("{label} path contains forbidden NUL byte")))?;
        let leaf_fd = unsafe {
            libc::openat(
                cur_dir.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if leaf_fd < 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ELOOP) => Err(KmError::Manifest {
                    reason: format!("refusing symlinked {label} path: {}", path.display()),
                    next_action: is_manifest
                        .then(|| "pass the canonical regular file path".to_string()),
                }),
                Some(libc::ENOENT) => Err(KmError::Manifest {
                    reason: format!("{label} not found: {}", path.display()),
                    next_action: is_manifest.then(|| "check the path".to_string()),
                }),
                Some(libc::EISDIR) => Err(KmError::Manifest {
                    reason: format!("{label} is not a regular file: {}", path.display()),
                    next_action: is_manifest.then(|| "check the path".to_string()),
                }),
                _ => Err(KmError::Manifest {
                    reason: format!("failed opening {label} '{}': {err}", path.display()),
                    next_action: is_manifest
                        .then(|| "check permissions and symlinks".to_string()),
                }),
            };
        }
        let file = unsafe { std::fs::File::from_raw_fd(leaf_fd) };
        let file_meta = file.metadata().map_err(|e| {
            KmError::manifest(format!("failed inspecting {label} '{}': {e}", path.display()))
        })?;
        if !file_meta.is_file() {
            return Err(KmError::Manifest {
                reason: format!("{label} is not a regular file: {}", path.display()),
                next_action: is_manifest.then(|| "check the path".to_string()),
            });
        }
        if file_meta.len() > max_bytes as u64 {
            return Err(KmError::Manifest {
                reason: format!(
                    "{label} exceeds byte limit ({} > {max_bytes} bytes)",
                    file_meta.len()
                ),
                next_action: is_manifest.then(|| {
                    "increase KEEPER_MANIFEST_MAX_MANIFEST_BYTES if trusted".to_string()
                }),
            });
        }
        let mut buf = Vec::new();
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| KmError::manifest(format!("failed reading {label}: {e}")))?;
        buf
    };

    #[cfg(not(unix))]
    let bytes = {
        let mut cur = PathBuf::new();
        for comp in path.components() {
            cur.push(comp);
            if matches!(comp, Component::Normal(_)) {
                let meta = std::fs::symlink_metadata(&cur).map_err(|e| KmError::Manifest {
                    reason: format!("failed inspecting {label} '{}': {e}", cur.display()),
                    next_action: is_manifest.then(|| "check the path".to_string()),
                })?;
                if is_symlink_or_reparse_non_unix(&meta) {
                    return Err(KmError::Manifest {
                        reason: format!("refusing symlinked {label} path: {}", cur.display()),
                        next_action: is_manifest
                            .then(|| "pass the canonical regular file path".to_string()),
                    });
                }
            }
        }
        let meta = std::fs::symlink_metadata(path).map_err(|e| KmError::Manifest {
            reason: format!("failed inspecting {label} '{}': {e}", path.display()),
            next_action: is_manifest.then(|| "check the path".to_string()),
        })?;
        if is_symlink_or_reparse_non_unix(&meta) {
            return Err(KmError::Manifest {
                reason: format!("refusing symlinked {label} path: {}", path.display()),
                next_action: is_manifest
                    .then(|| "pass the canonical regular file path".to_string()),
            });
        }
        if !meta.is_file() {
            return Err(KmError::Manifest {
                reason: format!("{label} is not a regular file: {}", path.display()),
                next_action: is_manifest.then(|| "check the path".to_string()),
            });
        }
        if meta.len() > max_bytes as u64 {
            return Err(KmError::Manifest {
                reason: format!("{label} exceeds byte limit ({} > {max_bytes} bytes)", meta.len()),
                next_action: is_manifest.then(|| {
                    "increase KEEPER_MANIFEST_MAX_MANIFEST_BYTES if trusted".to_string()
                }),
            });
        }
        let file = std::fs::File::open(path).map_err(|e| KmError::Manifest {
            reason: format!("failed opening {label} '{}': {e}", path.display()),
            next_action: is_manifest.then(|| "check permissions and symlinks".to_string()),
        })?;
        let file_meta = file
            .metadata()
            .map_err(|e| KmError::manifest(format!("failed inspecting {label}: {e}")))?;
        if is_symlink_or_reparse_non_unix(&file_meta) || !file_meta.is_file() {
            return Err(KmError::Manifest {
                reason: format!("{label} is not a regular file: {}", path.display()),
                next_action: is_manifest.then(|| "check the path".to_string()),
            });
        }
        let mut buf = Vec::new();
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| KmError::manifest(format!("failed reading {label}: {e}")))?;
        buf
    };

    if bytes.len() > max_bytes {
        return Err(KmError::manifest(format!(
            "{label} exceeds byte limit (> {max_bytes} bytes)"
        )));
    }
    Ok(bytes)
}

#[cfg(not(unix))]
fn is_symlink_or_reparse_non_unix(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Read a binary file safely without following symlinks at any parent or leaf component
/// (`openat` + `O_NOFOLLOW | O_NONBLOCK` on Unix) and enforce `max_bytes`.
pub fn read_bytes_nofollow_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, KmError> {
    read_bytes_parent_nofollow_bounded(path, max_bytes, label, false)
}

/// Read a regular file safely without following symlinks at any parent or leaf component
/// (`openat` + `O_NOFOLLOW | O_NONBLOCK` on Unix) and enforce `max_bytes`.
pub fn read_file_nofollow_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<String, KmError> {
    let bytes = read_bytes_parent_nofollow_bounded(path, max_bytes, label, false)?;
    String::from_utf8(bytes)
        .map_err(|e| KmError::manifest(format!("{label} is not valid UTF-8: {e}")))
}

/// Open a regular file for write/truncate without following symlinks at any ancestor or leaf
/// component (`O_NOFOLLOW | O_NONBLOCK` on Unix, walking every parent component from `/` with
/// `O_DIRECTORY | O_NOFOLLOW` and enforcing trusted parent ownership/mode), verifying the opened
/// descriptor is a regular file and enforcing mode `0o600` on it.
pub fn open_file_nofollow_write_0600(path: &Path, label: &str) -> Result<std::fs::File, KmError> {
    #[cfg(unix)]
    {
        open_file_nofollow_pinned_inner(
            path,
            label,
            false,
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
            0o600,
            "opening",
            false,
        )
        .map(|(_, _, f)| f)
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(KmError::manifest(format!(
                    "refusing symlinked {label}: {}",
                    path.display()
                )));
            }
        }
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

/// Atomically create a new regular file without overwriting or following symlinks at any ancestor
/// or leaf component (`O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK` on Unix, walking every parent
/// component from `/` with `O_DIRECTORY | O_NOFOLLOW` and enforcing trusted parent ownership/mode),
/// verifying the opened descriptor is a regular file and enforcing mode `0o700` on it.
pub fn open_file_nofollow_create_excl_0700(
    path: &Path,
    label: &str,
) -> Result<std::fs::File, KmError> {
    #[cfg(unix)]
    {
        open_file_nofollow_pinned_inner(
            path,
            label,
            false,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o700,
            "creating",
            true,
        )
        .map(|(_, _, f)| f)
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(KmError::manifest(format!(
                    "refusing symlinked {label}: {}",
                    path.display()
                )));
            }
            return Err(KmError::manifest(format!(
                "refusing to overwrite existing {label}: {}",
                path.display()
            )));
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| {
                KmError::manifest(format!("failed creating {label} '{}': {e}", path.display()))
            })
    }
}

/// Open a regular file for append without following symlinks at any ancestor or leaf component
/// (`O_NOFOLLOW | O_NONBLOCK` on Unix, walking every parent component from `/` with
/// `O_DIRECTORY | O_NOFOLLOW` and enforcing trusted parent ownership/mode), verifying the opened
/// descriptor is a regular file and enforcing mode `0o600` on it.
pub fn open_file_nofollow_append_0600(path: &Path, label: &str) -> Result<std::fs::File, KmError> {
    #[cfg(unix)]
    {
        open_file_nofollow_pinned_inner(
            path,
            label,
            false,
            libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
            0o600,
            "opening",
            false,
        )
        .map(|(_, _, f)| f)
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(KmError::manifest(format!(
                    "refusing symlinked {label}: {}",
                    path.display()
                )));
            }
        }
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| {
                KmError::manifest(format!("failed opening {label} '{}': {e}", path.display()))
            })
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryStat {
    pub is_symlink: bool,
    pub is_file: bool,
    pub dev: u64,
    pub ino: u64,
}

#[cfg(unix)]
fn validate_trusted_parent_dir_fd(
    dir_file: &std::fs::File,
    display_path: &Path,
    label: &str,
) -> Result<(), KmError> {
    use std::os::unix::fs::MetadataExt;
    let meta = dir_file.metadata().map_err(|e| {
        KmError::manifest(format!(
            "failed inspecting {label} parent '{}': {e}",
            display_path.display()
        ))
    })?;
    let euid = unsafe { libc::geteuid() };
    let uid = meta.uid();
    if uid != 0 && uid != euid {
        return Err(KmError::manifest(format!(
            "refusing {label} under untrusted-owner parent directory '{}' (uid {uid})",
            display_path.display()
        )));
    }
    let mode = meta.mode();
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(KmError::manifest(format!(
            "refusing {label} under non-sticky writable parent directory '{}' (mode {:o})",
            display_path.display(),
            mode & 0o7777
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn try_resolve_macos_system_root_alias(
    root_fd: &impl std::os::unix::io::AsRawFd,
    seg: &std::ffi::OsStr,
) -> Option<&'static [&'static str]> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let expected: (&[u8], &[&str]) = match seg.as_bytes() {
        b"var" => (b"private/var", &["private", "var"]),
        b"tmp" => (b"private/tmp", &["private", "tmp"]),
        b"etc" => (b"private/etc", &["private", "etc"]),
        _ => return None,
    };
    let c_seg = CString::new(seg.as_bytes()).ok()?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            root_fd.as_raw_fd(),
            c_seg.as_ptr(),
            &mut st as *mut libc::stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFLNK || st.st_uid != 0 {
        return None;
    }
    let mut buf = [0u8; 128];
    let n = unsafe {
        libc::readlinkat(
            root_fd.as_raw_fd(),
            c_seg.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    if n <= 0 || n as usize == buf.len() {
        return None;
    }
    if &buf[..n as usize] == expected.0 {
        Some(expected.1)
    } else {
        None
    }
}

#[cfg(unix)]
fn open_parent_dir_nofollow(
    abs_parent: &Path,
    label: &str,
    create_missing: bool,
) -> Result<std::fs::File, KmError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::path::Component;

    let slash = CString::new("/").expect("static root slash");
    let root_fd = unsafe {
        libc::open(
            slash.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(KmError::manifest(format!(
            "failed opening root directory for {label}: {err}"
        )));
    }
    let mut cur_dir = unsafe { std::fs::File::from_raw_fd(root_fd) };
    let mut cur_path = PathBuf::from("/");
    validate_trusted_parent_dir_fd(&cur_dir, &cur_path, label)?;

    let comps: Vec<Component<'_>> = abs_parent.components().collect();
    for comp in comps {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                let c_dotdot = CString::new("..").expect("static dotdot");
                let fd = unsafe {
                    libc::openat(
                        cur_dir.as_raw_fd(),
                        c_dotdot.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(KmError::manifest(format!(
                        "failed traversing parent directory for {label} '{}': {err}",
                        abs_parent.display()
                    )));
                }
                cur_dir = unsafe { std::fs::File::from_raw_fd(fd) };
                cur_path.pop();
                if cur_path.as_os_str().is_empty() {
                    cur_path.push("/");
                }
                validate_trusted_parent_dir_fd(&cur_dir, &cur_path, label)?;
            }
            Component::Normal(seg) => {
                let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
                    KmError::manifest(format!("{label} path contains forbidden NUL byte"))
                })?;
                let mut next_path = cur_path.clone();
                next_path.push(seg);
                let mut fd = unsafe {
                    libc::openat(
                        cur_dir.as_raw_fd(),
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    let mut err = std::io::Error::last_os_error();
                    if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR))
                        && cur_path == Path::new("/")
                    {
                        #[cfg(target_os = "macos")]
                        if let Some(parts) = try_resolve_macos_system_root_alias(&cur_dir, seg) {
                            let mut alias_dir = cur_dir;
                            let mut alias_path = PathBuf::from("/");
                            for part in parts {
                                let c_part = CString::new(*part).expect("static alias part");
                                alias_path.push(part);
                                let afd = unsafe {
                                    libc::openat(
                                        alias_dir.as_raw_fd(),
                                        c_part.as_ptr(),
                                        libc::O_RDONLY
                                            | libc::O_DIRECTORY
                                            | libc::O_NOFOLLOW
                                            | libc::O_CLOEXEC,
                                    )
                                };
                                if afd < 0 {
                                    let aerr = std::io::Error::last_os_error();
                                    return Err(KmError::manifest(format!(
                                        "failed opening OS alias parent '{}' for {label}: {aerr}",
                                        alias_path.display()
                                    )));
                                }
                                alias_dir = unsafe { std::fs::File::from_raw_fd(afd) };
                                validate_trusted_parent_dir_fd(&alias_dir, &alias_path, label)?;
                            }
                            cur_dir = alias_dir;
                            cur_path = alias_path;
                            continue;
                        }
                    }
                    if err.raw_os_error() == Some(libc::ENOENT) && create_missing {
                        let mk_rc = unsafe {
                            libc::mkdirat(cur_dir.as_raw_fd(), c_seg.as_ptr(), 0o700)
                        };
                        if mk_rc != 0 {
                            let mk_err = std::io::Error::last_os_error();
                            if mk_err.raw_os_error() != Some(libc::EEXIST) {
                                return Err(KmError::manifest(format!(
                                    "failed creating {label} parent dir '{}': {mk_err}",
                                    next_path.display()
                                )));
                            }
                        }
                        fd = unsafe {
                            libc::openat(
                                cur_dir.as_raw_fd(),
                                c_seg.as_ptr(),
                                libc::O_RDONLY
                                    | libc::O_DIRECTORY
                                    | libc::O_NOFOLLOW
                                    | libc::O_CLOEXEC,
                            )
                        };
                        if fd < 0 {
                            err = std::io::Error::last_os_error();
                        }
                    }
                    if fd < 0 {
                        return match err.raw_os_error() {
                            Some(libc::ELOOP) => Err(KmError::manifest(format!(
                                "refusing symlinked parent directory for {label}: {}",
                                next_path.display()
                            ))),
                            Some(libc::ENOTDIR) => Err(KmError::manifest(format!(
                                "refusing non-directory or symlinked parent component for {label}: {}",
                                next_path.display()
                            ))),
                            _ => Err(KmError::manifest(format!(
                                "failed opening {label} parent dir '{}': {err}",
                                next_path.display()
                            ))),
                        };
                    }
                }
                cur_dir = unsafe { std::fs::File::from_raw_fd(fd) };
                cur_path = next_path;
                validate_trusted_parent_dir_fd(&cur_dir, &cur_path, label)?;
            }
            Component::Prefix(_) => {
                return Err(KmError::manifest(format!(
                    "invalid path component for {label}: {}",
                    abs_parent.display()
                )));
            }
        }
    }
    Ok(cur_dir)
}

#[cfg(unix)]
pub fn stat_entry_nofollow_in_dir(
    parent_dir: &std::fs::File,
    leaf: &std::ffi::OsStr,
) -> std::io::Result<Option<EntryStat>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
    })?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            parent_dir.as_raw_fd(),
            c_leaf.as_ptr(),
            &mut st as *mut libc::stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(err);
    }
    let kind = st.st_mode & libc::S_IFMT;
    #[allow(clippy::unnecessary_cast)]
    Ok(Some(EntryStat {
        is_symlink: kind == libc::S_IFLNK,
        is_file: kind == libc::S_IFREG,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    }))
}

#[cfg(unix)]
fn open_file_nofollow_pinned_inner(
    path: &Path,
    label: &str,
    create_parents: bool,
    open_flags: libc::c_int,
    mode: u32,
    verb: &str,
    reject_existing: bool,
) -> Result<(std::fs::File, std::ffi::OsString, std::fs::File), KmError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let leaf = path
        .file_name()
        .ok_or_else(|| {
            KmError::manifest(format!("{label} path has no file name: {}", path.display()))
        })?
        .to_os_string();
    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|e| {
            KmError::manifest(format!("failed determining working directory for {label}: {e}"))
        })?;
        cwd.join(path)
    };
    let abs_parent = abs_path.parent().unwrap_or_else(|| Path::new("/"));
    let parent_dir = open_parent_dir_nofollow(abs_parent, label, create_parents)?;

    if let Some(st) = stat_entry_nofollow_in_dir(&parent_dir, &leaf).map_err(|e| {
        KmError::manifest(format!("failed inspecting {label} '{}': {e}", path.display()))
    })? {
        if st.is_symlink {
            return Err(KmError::manifest(format!(
                "refusing symlinked {label}: {}",
                path.display()
            )));
        }
        if reject_existing {
            return Err(KmError::manifest(format!(
                "refusing to overwrite existing {label}: {}",
                path.display()
            )));
        }
        if !st.is_file {
            return Err(KmError::manifest(format!(
                "{label} is not a regular file: {}",
                path.display()
            )));
        }
    }

    let c_leaf = CString::new(leaf.as_bytes())
        .map_err(|_| KmError::manifest(format!("{label} path contains forbidden NUL byte")))?;
    let fd = unsafe {
        libc::openat(
            parent_dir.as_raw_fd(),
            c_leaf.as_ptr(),
            open_flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ELOOP) => Err(KmError::manifest(format!(
                "refusing symlinked {label}: {}",
                path.display()
            ))),
            Some(libc::EEXIST) if reject_existing => Err(KmError::manifest(format!(
                "refusing to overwrite existing {label}: {}",
                path.display()
            ))),
            Some(libc::EISDIR) => Err(KmError::manifest(format!(
                "{label} is not a regular file: {}",
                path.display()
            ))),
            _ => Err(KmError::manifest(format!(
                "failed {verb} {label} '{}': {err}",
                path.display()
            ))),
        };
    }
    let f = unsafe { std::fs::File::from_raw_fd(fd) };
    let file_meta = f.metadata().map_err(|e| {
        KmError::manifest(format!("failed inspecting {label} '{}': {e}", path.display()))
    })?;
    if !file_meta.is_file() {
        return Err(KmError::manifest(format!(
            "{label} is not a regular file: {}",
            path.display()
        )));
    }
    f.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|e| {
            KmError::manifest(format!(
                "failed setting {mode:04o} on {label} '{}': {e}",
                path.display()
            ))
        })?;
    Ok((parent_dir, leaf, f))
}

#[cfg(unix)]
fn open_file_nofollow_rw_append_0600_inner(
    path: &Path,
    label: &str,
    create_parents: bool,
) -> Result<(std::fs::File, std::ffi::OsString, std::fs::File), KmError> {
    open_file_nofollow_pinned_inner(
        path,
        label,
        create_parents,
        libc::O_RDWR | libc::O_CREAT | libc::O_APPEND,
        0o600,
        "opening",
        false,
    )
}

/// Open a regular file for read+write+append without following symlinks at any ancestor or leaf
/// component, verifying the opened descriptor is a regular file and enforcing mode `0o600`.
/// Returns `(pinned_parent_dir, leaf_name, file)` on Unix so callers can verify path/inode
/// identity relative to the pinned parent descriptor via `stat_entry_nofollow_in_dir`.
#[cfg(unix)]
pub fn open_file_nofollow_rw_append_0600_pinned(
    path: &Path,
    label: &str,
    create_parents: bool,
) -> Result<(std::fs::File, std::ffi::OsString, std::fs::File), KmError> {
    open_file_nofollow_rw_append_0600_inner(path, label, create_parents)
}

/// Open a regular file for read+write+append without following symlinks (`O_NOFOLLOW | O_NONBLOCK`
/// on Unix, walking every parent component from `/` with `O_DIRECTORY | O_NOFOLLOW` and enforcing
/// trusted non-sticky parent ownership/mode), verifying the opened descriptor is a regular file
/// and enforcing mode `0o600` on it.
pub fn open_file_nofollow_rw_append_0600(path: &Path, label: &str) -> Result<std::fs::File, KmError> {
    #[cfg(unix)]
    {
        open_file_nofollow_rw_append_0600_inner(path, label, false).map(|(_, _, f)| f)
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(KmError::manifest(format!(
                    "refusing symlinked {label}: {}",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(KmError::manifest(format!(
                    "{label} is not a regular file: {}",
                    path.display()
                )));
            }
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| {
                KmError::manifest(format!("failed opening {label} '{}': {e}", path.display()))
            })?;
        let file_meta = f.metadata().map_err(|e| {
            KmError::manifest(format!("failed inspecting {label} '{}': {e}", path.display()))
        })?;
        if !file_meta.is_file() {
            return Err(KmError::manifest(format!(
                "{label} is not a regular file: {}",
                path.display()
            )));
        }
        Ok(f)
    }
}

/// Read a manifest file safely: reject symlinks at any parent or leaf component
/// (`openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` + leaf `O_NOFOLLOW | O_NONBLOCK` on Unix),
/// directories, and oversize inputs.
pub fn read_manifest_text_safe(path: &Path) -> Result<String, KmError> {
    let max_bytes = max_manifest_bytes()?;
    let bytes = read_bytes_parent_nofollow_bounded(path, max_bytes, "manifest", true)?;
    String::from_utf8(bytes)
        .map_err(|e| KmError::manifest(format!("manifest is not valid UTF-8: {e}")))
}

/// Result of a workspace-confined `dirfd`/`openat` read that refuses symlinks at every
/// component below `workspace_root`.
#[derive(Debug, Clone)]
pub enum ConfinedReadOutcome {
    File { path: PathBuf, content: String },
    Dir { path: PathBuf, files: Vec<(PathBuf, String)> },
}

fn extract_confined_segments(
    workspace_root: &Path,
    raw_path: &str,
) -> Result<(PathBuf, PathBuf, Vec<std::ffi::OsString>), KmError> {
    use std::path::Component;
    if raw_path.contains('\0') {
        return Err(KmError::manifest("path contains forbidden NUL byte"));
    }
    let canon_root = std::fs::canonicalize(workspace_root)
        .map_err(|e| KmError::manifest(format!("workspace_root is inaccessible: {e}")))?;
    let candidate = Path::new(raw_path);
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(KmError::manifest(format!(
                "path traversal ('..') is forbidden: {raw_path}"
            )));
        }
    }

    let rel_path = if candidate.is_absolute() {
        if let Ok(stripped) = candidate.strip_prefix(&canon_root) {
            stripped
        } else if let Ok(stripped) = candidate.strip_prefix(workspace_root) {
            stripped
        } else {
            return Err(KmError::manifest(format!(
                "path escapes configured workspace_root: {raw_path}"
            )));
        }
    } else {
        candidate
    };

    let mut segments = Vec::new();
    let mut joined_rel = PathBuf::new();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                joined_rel.push(seg);
                segments.push(seg.to_os_string());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(KmError::manifest(format!(
                    "path escapes configured workspace_root: {raw_path}"
                )));
            }
        }
    }
    Ok((canon_root, joined_rel, segments))
}

#[cfg(unix)]
fn read_bounded_utf8_from_open_file(
    file: std::fs::File,
    max_bytes: usize,
    display_path: &Path,
) -> Result<String, KmError> {
    use std::io::Read;
    let meta = file
        .metadata()
        .map_err(|e| KmError::manifest(format!("failed inspecting manifest: {e}")))?;
    if !meta.is_file() {
        return Err(KmError::Manifest {
            reason: format!("manifest is not a regular file: {}", display_path.display()),
            next_action: Some("check the path".to_string()),
        });
    }
    if meta.len() > max_bytes as u64 {
        return Err(KmError::Manifest {
            reason: format!(
                "manifest exceeds byte limit ({} > {max_bytes} bytes)",
                meta.len()
            ),
            next_action: Some("increase KEEPER_MANIFEST_MAX_MANIFEST_BYTES if trusted".to_string()),
        });
    }
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| KmError::manifest(format!("failed reading manifest: {e}")))?;
    if buf.len() > max_bytes {
        return Err(KmError::manifest(format!(
            "manifest exceeds byte limit ({max_bytes} bytes)"
        )));
    }
    String::from_utf8(buf)
        .map_err(|e| KmError::manifest(format!("manifest is not valid UTF-8: {e}")))
}

#[cfg(all(unix, test))]
#[allow(clippy::disallowed_methods)]
fn stat_root_identity(canon_root: &Path) -> Result<(u64, u64), KmError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(canon_root)
        .map_err(|e| KmError::manifest(format!("workspace_root is inaccessible: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(KmError::manifest(format!(
            "workspace_root must be a real directory: {}",
            canon_root.display()
        )));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(unix)]
type ConfinedSegmentsWithId = (PathBuf, (u64, u64), PathBuf, Vec<std::ffi::OsString>);

#[cfg(unix)]
fn extract_confined_segments_with_id(
    workspace_root: &Path,
    raw_path: &str,
) -> Result<ConfinedSegmentsWithId, KmError> {
    use std::os::unix::fs::MetadataExt;
    let pre_meta = std::fs::metadata(workspace_root)
        .map_err(|e| KmError::manifest(format!("workspace_root is inaccessible: {e}")))?;
    if !pre_meta.is_dir() {
        return Err(KmError::manifest(format!(
            "workspace_root is not a directory: {}",
            workspace_root.display()
        )));
    }
    let expected_id = (pre_meta.dev(), pre_meta.ino());
    let (canon_root, joined_rel, segments) = extract_confined_segments(workspace_root, raw_path)?;
    Ok((canon_root, expected_id, joined_rel, segments))
}

#[cfg(unix)]
fn open_confined_root_dir_expected<F>(
    canon_root: &Path,
    expected_id: (u64, u64),
    before_walk: F,
) -> Result<std::fs::File, KmError>
where
    F: FnOnce(),
{
    use std::ffi::CString;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::FromRawFd;
    use std::path::Component;

    if !canon_root.is_absolute() {
        return Err(KmError::manifest(format!(
            "workspace_root must be absolute: {}",
            canon_root.display()
        )));
    }

    before_walk();

    let slash = CString::new("/").expect("static root slash");
    let root_fd = unsafe {
        libc::open(
            slash.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(KmError::manifest(format!(
            "workspace_root is inaccessible: {err}"
        )));
    }
    let mut cur_dir = unsafe { std::fs::File::from_raw_fd(root_fd) };
    let mut cur_path = PathBuf::from("/");
    validate_trusted_parent_dir_fd(&cur_dir, &cur_path, "workspace_root")?;

    let root_display = canon_root.to_string_lossy();
    let mut normal_segs = Vec::new();
    for comp in canon_root.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => normal_segs.push(seg),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(KmError::manifest(format!(
                    "workspace_root contains invalid component: {}",
                    canon_root.display()
                )));
            }
        }
    }
    let total = normal_segs.len();
    for (idx, seg) in normal_segs.into_iter().enumerate() {
        cur_dir = openat_dir_nofollow(&cur_dir, seg, &root_display)?;
        cur_path.push(seg);
        if idx + 1 < total {
            validate_trusted_parent_dir_fd(&cur_dir, &cur_path, "workspace_root")?;
        }
    }

    let opened_meta = cur_dir
        .metadata()
        .map_err(|e| KmError::manifest(format!("workspace_root is inaccessible: {e}")))?;
    if !opened_meta.is_dir() {
        return Err(KmError::manifest(format!(
            "workspace_root is not a directory: {}",
            canon_root.display()
        )));
    }
    if (opened_meta.dev(), opened_meta.ino()) != expected_id {
        return Err(KmError::manifest(format!(
            "workspace_root identity changed while opening '{}'",
            canon_root.display()
        )));
    }
    Ok(cur_dir)
}

#[cfg(all(unix, test))]
fn open_confined_root_dir_with_hook<F>(
    canon_root: &Path,
    before_walk: F,
) -> Result<std::fs::File, KmError>
where
    F: FnOnce(),
{
    if !canon_root.is_absolute() {
        return Err(KmError::manifest(format!(
            "workspace_root must be absolute: {}",
            canon_root.display()
        )));
    }
    let expected_id = stat_root_identity(canon_root)?;
    open_confined_root_dir_expected(canon_root, expected_id, before_walk)
}

#[cfg(unix)]
fn openat_dir_nofollow(
    parent: &std::fs::File,
    seg: &std::ffi::OsStr,
    raw_path: &str,
) -> Result<std::fs::File, KmError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let c_seg = CString::new(seg.as_bytes())
        .map_err(|_| KmError::manifest("path contains forbidden NUL byte"))?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c_seg.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ELOOP) => Err(KmError::manifest(format!(
                "refusing symlinked path component in '{raw_path}'"
            ))),
            Some(libc::ENOENT) => Err(KmError::manifest(format!(
                "path does not exist: {raw_path}"
            ))),
            Some(libc::ENOTDIR) => Err(KmError::manifest(format!(
                "refusing non-directory or symlinked path component in '{raw_path}'"
            ))),
            _ => Err(KmError::manifest(format!(
                "failed opening directory in '{raw_path}': {err}"
            ))),
        };
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn openat_entry_nofollow(
    parent: &std::fs::File,
    seg: &std::ffi::OsStr,
    raw_path: &str,
) -> Result<std::fs::File, std::io::Error> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("NUL in {raw_path}"))
    })?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c_seg.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
struct DirFdGuard(*mut libc::DIR);

#[cfg(unix)]
impl Drop for DirFdGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

#[cfg(unix)]
fn collect_confined_dir_manifests(
    dir_file: std::fs::File,
    dir_path: &Path,
    depth: usize,
    max_bytes: usize,
    out: &mut Vec<(PathBuf, String)>,
) -> Result<(), KmError> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{FromRawFd, IntoRawFd};

    if depth > 32 {
        return Ok(());
    }
    let raw_fd = dir_file.into_raw_fd();
    let dirp = unsafe { libc::fdopendir(raw_fd) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        let _ = unsafe { std::fs::File::from_raw_fd(raw_fd) };
        return Err(KmError::manifest(format!(
            "failed reading manifest directory: {err}"
        )));
    }
    let guard = DirFdGuard(dirp);
    let fd_borrowed = unsafe { libc::dirfd(guard.0) };

    let mut entry_names: Vec<std::ffi::OsString> = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(guard.0) };
        if ent.is_null() {
            break;
        }
        let name_c = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name_c.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        entry_names.push(std::ffi::OsStr::from_bytes(bytes).to_os_string());
    }
    entry_names.sort();

    for name in entry_names {
        if matches!(
            name.to_str(),
            Some(".git" | "target" | "node_modules" | "__pycache__")
        ) {
            continue;
        }
        let c_name = match std::ffi::CString::new(name.as_bytes()) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let child_fd = unsafe {
            libc::openat(
                fd_borrowed,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if child_fd < 0 {
            continue;
        }
        let child_file = unsafe { std::fs::File::from_raw_fd(child_fd) };
        let Ok(meta) = child_file.metadata() else {
            continue;
        };
        let child_path = dir_path.join(&name);
        if meta.is_dir() {
            let _ = collect_confined_dir_manifests(child_file, &child_path, depth + 1, max_bytes, out);
        } else if meta.is_file() {
            let ext = child_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "yaml" | "yml" | "json") {
                continue;
            }
            if let Ok(text) = read_bounded_utf8_from_open_file(child_file, max_bytes, &child_path) {
                out.push((child_path, text));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_manifest_text_confined_with_hook<F>(
    workspace_root: &Path,
    raw_path: &str,
    before_root_walk: F,
) -> Result<(PathBuf, String), KmError>
where
    F: FnOnce(),
{
    let max_bytes = max_manifest_bytes()?;
    let (canon_root, expected_id, joined_rel, segments) =
        extract_confined_segments_with_id(workspace_root, raw_path)?;
    if segments.is_empty() {
        return Err(KmError::manifest(format!(
            "manifest path is a directory: {raw_path}"
        )));
    }
    let display_path = canon_root.join(&joined_rel);

    let mut cur_dir = open_confined_root_dir_expected(&canon_root, expected_id, before_root_walk)?;
    for seg in &segments[..segments.len() - 1] {
        cur_dir = openat_dir_nofollow(&cur_dir, seg, raw_path)?;
    }
    let leaf = &segments[segments.len() - 1];
    let leaf_file = openat_entry_nofollow(&cur_dir, leaf, raw_path).map_err(|err| {
        match err.raw_os_error() {
            Some(libc::ELOOP) => {
                KmError::manifest(format!("refusing symlinked path: {raw_path}"))
            }
            Some(libc::ENOENT) => {
                KmError::manifest(format!("path does not exist: {raw_path}"))
            }
            _ => KmError::manifest(format!("failed opening manifest '{raw_path}': {err}")),
        }
    })?;
    let text = read_bounded_utf8_from_open_file(leaf_file, max_bytes, &display_path)?;
    Ok((display_path, text))
}

/// Safely open and read a single manifest file strictly confined under `workspace_root`.
/// On Unix, traverses every path component from `/` via `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
/// and validates `is_file()` + byte limit via `fstat` on the opened file descriptor (eliminating
/// workspace-root and intermediate-directory symlink-swap TOCTOU races).
pub fn read_manifest_text_confined(
    workspace_root: &Path,
    raw_path: &str,
) -> Result<(PathBuf, String), KmError> {
    #[cfg(unix)]
    {
        read_manifest_text_confined_with_hook(workspace_root, raw_path, || {})
    }

    #[cfg(not(unix))]
    {
        let max_bytes = max_manifest_bytes()?;
        let (canon_root, joined_rel, segments) = extract_confined_segments(workspace_root, raw_path)?;
        if segments.is_empty() {
            return Err(KmError::manifest(format!(
                "manifest path is a directory: {raw_path}"
            )));
        }
        let _ = joined_rel;
        let _ = max_bytes;
        let mut cur = canon_root.clone();
        for seg in &segments {
            cur.push(seg);
            let meta = std::fs::symlink_metadata(&cur)
                .map_err(|_| KmError::manifest(format!("path does not exist: {raw_path}")))?;
            if meta.file_type().is_symlink() {
                return Err(KmError::manifest(format!(
                    "refusing symlinked path: {raw_path}"
                )));
            }
        }
        let canon_target = std::fs::canonicalize(&cur)
            .map_err(|e| KmError::manifest(format!("failed resolving path: {e}")))?;
        if !canon_target.starts_with(&canon_root) {
            return Err(KmError::manifest(format!(
                "path escapes configured workspace_root: {raw_path}"
            )));
        }
        let text = read_manifest_text_safe(&canon_target)?;
        Ok((canon_target, text))
    }
}

#[cfg(unix)]
fn read_manifest_or_dir_confined_with_hook<F>(
    workspace_root: &Path,
    raw_path: &str,
    before_root_walk: F,
) -> Result<ConfinedReadOutcome, KmError>
where
    F: FnOnce(),
{
    let max_bytes = max_manifest_bytes()?;
    let (canon_root, expected_id, joined_rel, segments) =
        extract_confined_segments_with_id(workspace_root, raw_path)?;
    let display_path = if joined_rel.as_os_str().is_empty() {
        canon_root.clone()
    } else {
        canon_root.join(&joined_rel)
    };

    let mut cur_dir = open_confined_root_dir_expected(&canon_root, expected_id, before_root_walk)?;
    if segments.is_empty() {
        let mut files = Vec::new();
        collect_confined_dir_manifests(cur_dir, &display_path, 0, max_bytes, &mut files)?;
        return Ok(ConfinedReadOutcome::Dir {
            path: display_path,
            files,
        });
    }
    for seg in &segments[..segments.len() - 1] {
        cur_dir = openat_dir_nofollow(&cur_dir, seg, raw_path)?;
    }
    let leaf = &segments[segments.len() - 1];
    let leaf_file = openat_entry_nofollow(&cur_dir, leaf, raw_path).map_err(|err| {
        match err.raw_os_error() {
            Some(libc::ELOOP) => {
                KmError::manifest(format!("refusing symlinked path: {raw_path}"))
            }
            Some(libc::ENOENT) => {
                KmError::manifest(format!("path does not exist: {raw_path}"))
            }
            _ => KmError::manifest(format!("failed opening path '{raw_path}': {err}")),
        }
    })?;
    let meta = leaf_file
        .metadata()
        .map_err(|e| KmError::manifest(format!("failed inspecting path: {e}")))?;
    if meta.is_dir() {
        let mut files = Vec::new();
        collect_confined_dir_manifests(leaf_file, &display_path, 0, max_bytes, &mut files)?;
        Ok(ConfinedReadOutcome::Dir {
            path: display_path,
            files,
        })
    } else if meta.is_file() {
        let content = read_bounded_utf8_from_open_file(leaf_file, max_bytes, &display_path)?;
        Ok(ConfinedReadOutcome::File {
            path: display_path,
            content,
        })
    } else {
        Err(KmError::manifest(format!(
            "path is not a regular file or directory: {raw_path}"
        )))
    }
}

/// Safely open and read a manifest file or recursively enumerate a manifest directory strictly
/// confined under `workspace_root` using component-wise `dirfd`/`openat` + `O_NOFOLLOW` on Unix.
pub fn read_manifest_or_dir_confined(
    workspace_root: &Path,
    raw_path: &str,
) -> Result<ConfinedReadOutcome, KmError> {
    #[cfg(unix)]
    {
        read_manifest_or_dir_confined_with_hook(workspace_root, raw_path, || {})
    }

    #[cfg(not(unix))]
    {
        let (canon_root, _joined_rel, segments) =
            extract_confined_segments(workspace_root, raw_path)?;
        let mut cur = canon_root.clone();
        for seg in &segments {
            cur.push(seg);
            let meta = std::fs::symlink_metadata(&cur)
                .map_err(|_| KmError::manifest(format!("path does not exist: {raw_path}")))?;
            if is_symlink_or_reparse_non_unix(&meta) {
                return Err(KmError::manifest(format!(
                    "refusing symlinked path: {raw_path}"
                )));
            }
        }
        let meta = std::fs::symlink_metadata(&cur)
            .map_err(|_| KmError::manifest(format!("path does not exist: {raw_path}")))?;
        if meta.is_dir() {
            let mut files = Vec::new();
            fn walk_non_unix(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
                let Ok(rd) = std::fs::read_dir(dir) else {
                    return;
                };
                let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
                entries.sort_by_key(|e| e.file_name());
                for entry in entries {
                    let p = entry.path();
                    let Ok(m) = std::fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if is_symlink_or_reparse_non_unix(&m) {
                        continue;
                    }
                    if m.is_dir() {
                        if matches!(
                            entry.file_name().to_str(),
                            Some(".git" | "target" | "node_modules" | "__pycache__")
                        ) {
                            continue;
                        }
                        walk_non_unix(&p, out);
                    } else if m.is_file() {
                        let ext = p
                            .extension()
                            .and_then(|e| e.to_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if matches!(ext.as_str(), "yaml" | "yml" | "json") {
                            if let Ok(t) = read_manifest_text_safe(&p) {
                                out.push((p, t));
                            }
                        }
                    }
                }
            }
            walk_non_unix(&cur, &mut files);
            Ok(ConfinedReadOutcome::Dir { path: cur, files })
        } else {
            let content = read_manifest_text_safe(&cur)?;
            Ok(ConfinedReadOutcome::File { path: cur, content })
        }
    }
}

/// Returns `true` for YAML line-break characters.
fn is_yaml_line_break(ch: char) -> bool {
    matches!(ch, '\n' | '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}')
}

/// Returns `true` for YAML inline whitespace (space or horizontal tab).
fn is_yaml_inline_ws(ch: char) -> bool {
    matches!(ch, ' ' | '\t')
}

/// Returns `true` for characters permitted inside a YAML 1.2 anchor/alias name
/// (`ns-anchor-char ::= ns-char - c-flow-indicator`).
fn is_yaml_anchor_char(ch: char) -> bool {
    !is_yaml_inline_ws(ch)
        && !is_yaml_line_break(ch)
        && !matches!(ch, ',' | '[' | ']' | '{' | '}')
}

/// Parse an optional YAML block scalar indicator (`|`, `>`, `|-`, `|+`, `>2-`, etc.)
/// starting at `bytes[idx]`. Returns `Some(explicit_indent_offset_opt)` when the
/// remainder of the line contains only whitespace and an optional `#` comment.
fn match_block_scalar_header(rest: &str) -> Option<Option<usize>> {
    let mut chars = rest.chars();
    let style = chars.next()?;
    if style != '|' && style != '>' {
        return None;
    }
    let mut explicit_indent: Option<usize> = None;
    let mut saw_chomp = false;
    while let Some(ch) = chars.next() {
        if ('1'..='9').contains(&ch) && explicit_indent.is_none() {
            explicit_indent = Some((ch as u8 - b'0') as usize);
        } else if (ch == '+' || ch == '-') && !saw_chomp {
            saw_chomp = true;
        } else if is_yaml_inline_ws(ch) {
            let tail = chars.as_str().trim_start_matches(is_yaml_inline_ws);
            if tail.is_empty() || tail.starts_with('#') {
                return Some(explicit_indent);
            }
            return None;
        } else if is_yaml_line_break(ch) {
            return Some(explicit_indent);
        } else {
            return None;
        }
    }
    Some(explicit_indent)
}

#[derive(Debug)]
struct ActiveYamlAnchor {
    name: String,
    flow_depth: usize,
    block_indent: usize,
    is_seq_item: bool,
    start_byte: usize,
}

#[derive(Default)]
struct YamlDocAnchorState {
    anchors_seen: HashSet<String>,
    anchor_edges: HashMap<String, Vec<String>>,
    anchor_spans: HashMap<String, usize>,
    alias_counts: HashMap<String, usize>,
    active_anchors: Vec<ActiveYamlAnchor>,
    total_aliases: usize,
}

impl YamlDocAnchorState {
    fn pop_anchor(&mut self, end_byte: usize) {
        if let Some(a) = self.active_anchors.pop() {
            let span = end_byte.saturating_sub(a.start_byte);
            let entry = self.anchor_spans.entry(a.name).or_insert(0);
            *entry = (*entry).max(span);
        }
    }

    fn flush_all(&mut self, end_byte: usize) {
        while !self.active_anchors.is_empty() {
            self.pop_anchor(end_byte);
        }
    }

    fn pop_block_anchors_for_line(&mut self, line_indent: usize, is_seq_dash: bool, byte_pos: usize) {
        while let Some(top) = self.active_anchors.last() {
            if top.flow_depth > 0 {
                break;
            }
            let closes = if line_indent < top.block_indent {
                true
            } else if line_indent == top.block_indent {
                // Sibling mapping key or sibling sequence item closes the prior anchor;
                // a sequence `-` nested directly under a mapping key stays inside the anchor.
                top.is_seq_item || !is_seq_dash
            } else {
                false
            };
            if closes {
                self.pop_anchor(byte_pos);
            } else {
                break;
            }
        }
    }

    fn pop_flow_anchors_at(&mut self, flow_depth: usize, byte_pos: usize) {
        while let Some(top) = self.active_anchors.last() {
            if top.flow_depth >= flow_depth {
                self.pop_anchor(byte_pos);
            } else {
                break;
            }
        }
    }

    fn validate_doc(&mut self, end_byte: usize) -> Result<(), KmError> {
        self.flush_all(end_byte);

        // Reject cycles and chained anchor-alias expansion (anchor A contains *B
        // where B is itself an anchor referencing another anchor, or any cycle).
        // This blocks exponential binary-tree ("billion laughs") YAML bombs before
        // serde_yaml materializes any Value.
        fn dfs(
            node: &str,
            edges: &HashMap<String, Vec<String>>,
            visiting: &mut HashSet<String>,
            memo_has_alias: &mut HashMap<String, bool>,
        ) -> Result<bool, KmError> {
            if visiting.contains(node) {
                return Err(KmError::manifest(format!(
                    "YAML cyclic alias detected involving anchor '{node}'"
                )));
            }
            if let Some(&cached) = memo_has_alias.get(node) {
                return Ok(cached);
            }
            let Some(targets) = edges.get(node) else {
                memo_has_alias.insert(node.to_string(), false);
                return Ok(false);
            };
            if targets.is_empty() {
                memo_has_alias.insert(node.to_string(), false);
                return Ok(false);
            }
            visiting.insert(node.to_string());
            for target in targets {
                let target_has_alias = dfs(target, edges, visiting, memo_has_alias)?;
                if target_has_alias {
                    return Err(KmError::manifest(format!(
                        "YAML nested/chained alias expansion rejected ('{node}' -> '{target}')"
                    )));
                }
            }
            visiting.remove(node);
            memo_has_alias.insert(node.to_string(), true);
            Ok(true)
        }

        let mut visiting = HashSet::new();
        let mut memo = HashMap::new();
        let names: Vec<String> = self.anchor_edges.keys().cloned().collect();
        for name in &names {
            let _ = dfs(name, &self.anchor_edges, &mut visiting, &mut memo)?;
        }

        // Also reject non-chained anchors that expand total estimated bytes past
        // the manifest size budget (e.g., 10 MiB anchor referenced 64 times).
        let mut expanded_bytes: usize = 0;
        for (alias_name, &count) in &self.alias_counts {
            let span = self.anchor_spans.get(alias_name).copied().unwrap_or(0);
            expanded_bytes = expanded_bytes.saturating_add(span.saturating_mul(count));
            if expanded_bytes > DEFAULT_MAX_MANIFEST_BYTES {
                return Err(KmError::manifest(format!(
                    "YAML estimated alias expansion ({expanded_bytes} bytes) exceeds maximum allowed ({DEFAULT_MAX_MANIFEST_BYTES} bytes)"
                )));
            }
        }
        Ok(())
    }
}

/// Pre-parse Unicode-complete YAML anchor/alias scanner.
///
/// Enforces before `serde_yaml` materialization:
/// - Total alias count `<= DEFAULT_MAX_YAML_ALIASES` (64), counting Unicode/dotted anchor names
///   (`ns-anchor-char ::= ns-char - c-flow-indicator`)
/// - Zero duplicate/redefined anchor names within a document
/// - Zero cyclic or chained/nested anchor-alias expansion (blocks 30-level binary-tree bombs)
/// - Bounded estimated byte expansion (`<= DEFAULT_MAX_MANIFEST_BYTES`)
/// - Flow-container nesting depth `<= DEFAULT_MAX_PARSE_DEPTH`
pub fn check_yaml_alias_budget(text: &str) -> Result<(), KmError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let len = text.len();
    let mut i = 0usize;
    let mut flow_depth = 0usize;
    let mut at_line_start = true;
    let mut line_indent = 0usize;
    let mut line_is_seq_dash = false;
    let mut can_start_node = true;
    let mut block_scalar_min_indent: Option<usize> = None;
    let mut doc = YamlDocAnchorState::default();

    let next_char = |pos: usize| -> Option<(char, usize)> {
        let ch = text[pos..].chars().next()?;
        Some((ch, pos + ch.len_utf8()))
    };

    while i < len {
        // Handle block scalar line skipping until indentation drops back to/below enclosing level.
        if let Some(min_indent) = block_scalar_min_indent {
            let line_start = i;
            let mut indent = 0usize;
            while let Some((ch, next)) = next_char(i) {
                if is_yaml_inline_ws(ch) {
                    indent += 1;
                    i = next;
                } else {
                    break;
                }
            }
            if i >= len {
                break;
            }
            if let Some((ch, next)) = next_char(i) {
                if is_yaml_line_break(ch) {
                    i = next;
                    if ch == '\r' {
                        if let Some((b_ch, b_next)) = next_char(i) {
                            if b_ch == '\n' {
                                i = b_next;
                            }
                        }
                    }
                    continue;
                }
            }
            if indent >= min_indent {
                // Still inside block scalar content: skip to end of line.
                while let Some((ch, next)) = next_char(i) {
                    i = next;
                    if is_yaml_line_break(ch) {
                        if ch == '\r' {
                            if let Some((b_ch, b_next)) = next_char(i) {
                                if b_ch == '\n' {
                                    i = b_next;
                                }
                            }
                        }
                        break;
                    }
                }
                continue;
            } else {
                // Block scalar ended; rewind to line_start and parse normally.
                block_scalar_min_indent = None;
                i = line_start;
                at_line_start = true;
            }
        }

        if at_line_start {
            let line_start = i;
            let mut indent = 0usize;
            while let Some((ch, next)) = next_char(i) {
                if is_yaml_inline_ws(ch) {
                    indent += 1;
                    i = next;
                } else {
                    break;
                }
            }
            if i >= len {
                break;
            }
            let (ch, next) = next_char(i).unwrap();
            if is_yaml_line_break(ch) {
                i = next;
                if ch == '\r' {
                    if let Some((b_ch, b_next)) = next_char(i) {
                        if b_ch == '\n' {
                            i = b_next;
                        }
                    }
                }
                continue;
            }
            if ch == '#' {
                while let Some((c, n)) = next_char(i) {
                    i = n;
                    if is_yaml_line_break(c) {
                        break;
                    }
                }
                continue;
            }
            // Document boundary markers (`---` / `...`) at column 0 outside flow reset anchor state.
            if flow_depth == 0 && indent == 0 {
                let tail = &text[i..];
                let is_doc_start = tail.starts_with("---")
                    && tail[3..]
                        .chars()
                        .next()
                        .is_none_or(|c| is_yaml_inline_ws(c) || is_yaml_line_break(c));
                let is_doc_end = tail.starts_with("...")
                    && tail[3..]
                        .chars()
                        .next()
                        .is_none_or(|c| is_yaml_inline_ws(c) || is_yaml_line_break(c));
                if is_doc_start || is_doc_end {
                    doc.validate_doc(line_start)?;
                    doc = YamlDocAnchorState::default();
                    i += 3;
                    at_line_start = false;
                    can_start_node = true;
                    line_indent = 0;
                    line_is_seq_dash = false;
                    continue;
                }
            }
            let is_seq_dash = ch == '-'
                && next_char(next).is_none_or(|(c, _)| {
                    is_yaml_inline_ws(c) || is_yaml_line_break(c)
                });
            if flow_depth == 0 {
                doc.pop_block_anchors_for_line(indent, is_seq_dash, line_start);
            }
            line_indent = indent;
            line_is_seq_dash = is_seq_dash;
            at_line_start = false;
            can_start_node = true;
        }

        let Some((ch, next)) = next_char(i) else {
            break;
        };

        if is_yaml_line_break(ch) {
            i = next;
            if ch == '\r' {
                if let Some((b_ch, b_next)) = next_char(i) {
                    if b_ch == '\n' {
                        i = b_next;
                    }
                }
            }
            at_line_start = true;
            can_start_node = true;
            continue;
        }

        if is_yaml_inline_ws(ch) {
            i = next;
            can_start_node = true;
            continue;
        }

        match ch {
            '#' => {
                // In YAML, `#` starts a comment when preceded by whitespace or at node start.
                if can_start_node {
                    while let Some((c, n)) = next_char(i) {
                        if is_yaml_line_break(c) {
                            break;
                        }
                        i = n;
                    }
                    continue;
                }
                i = next;
            }
            '\'' => {
                // Single-quoted scalar (`''` escapes a literal quote).
                i = next;
                while let Some((c, n)) = next_char(i) {
                    i = n;
                    if c == '\'' {
                        if let Some(('\'', n2)) = next_char(i) {
                            i = n2;
                        } else {
                            break;
                        }
                    }
                }
                can_start_node = false;
            }
            '"' => {
                // Double-quoted scalar (`\` escapes next char).
                i = next;
                while let Some((c, n)) = next_char(i) {
                    i = n;
                    if c == '\\' {
                        if let Some((_, n2)) = next_char(i) {
                            i = n2;
                        }
                    } else if c == '"' {
                        break;
                    }
                }
                can_start_node = false;
            }
            '[' | '{' => {
                flow_depth += 1;
                if flow_depth > DEFAULT_MAX_PARSE_DEPTH {
                    return Err(KmError::manifest(format!(
                        "YAML nesting depth exceeds limit ({DEFAULT_MAX_PARSE_DEPTH})"
                    )));
                }
                i = next;
                can_start_node = true;
            }
            ']' | '}' => {
                if flow_depth > 0 {
                    doc.pop_flow_anchors_at(flow_depth, i);
                    flow_depth -= 1;
                }
                i = next;
                can_start_node = false;
            }
            ',' => {
                if flow_depth > 0 {
                    doc.pop_flow_anchors_at(flow_depth, i);
                }
                i = next;
                can_start_node = true;
            }
            ':' => {
                i = next;
                can_start_node = true;
            }
            '?' => {
                if can_start_node
                    && next_char(next).is_none_or(|(c, _)| {
                        is_yaml_inline_ws(c) || is_yaml_line_break(c)
                    })
                {
                    i = next;
                    can_start_node = true;
                } else {
                    i = next;
                    can_start_node = false;
                }
            }
            '-' => {
                if can_start_node
                    && next_char(next).is_none_or(|(c, _)| {
                        is_yaml_inline_ws(c) || is_yaml_line_break(c)
                    })
                {
                    i = next;
                    can_start_node = true;
                } else {
                    i = next;
                    can_start_node = false;
                }
            }
            '|' | '>' if can_start_node && flow_depth == 0 => {
                if let Some(explicit_indent) = match_block_scalar_header(&text[i..]) {
                    let min_indent = match explicit_indent {
                        Some(offset) => line_indent.saturating_add(offset),
                        None => line_indent.saturating_add(1),
                    };
                    block_scalar_min_indent = Some(min_indent);
                    while let Some((c, n)) = next_char(i) {
                        i = n;
                        if is_yaml_line_break(c) {
                            if c == '\r' {
                                if let Some((b_ch, b_next)) = next_char(i) {
                                    if b_ch == '\n' {
                                        i = b_next;
                                    }
                                }
                            }
                            break;
                        }
                    }
                    at_line_start = true;
                    can_start_node = true;
                } else {
                    i = next;
                    can_start_node = false;
                }
            }
            '!' if can_start_node => {
                // Skip YAML tag (`!str`, `!!map`, `!<tag:...>`) so a following `&anchor` or `*alias` is still scanned.
                i = next;
                while let Some((c, n)) = next_char(i) {
                    if is_yaml_inline_ws(c)
                        || is_yaml_line_break(c)
                        || matches!(c, ',' | '[' | ']' | '{' | '}')
                    {
                        break;
                    }
                    i = n;
                }
                can_start_node = true;
            }
            '&' if can_start_node => {
                let name_start = next;
                let mut name_end = name_start;
                while let Some((c, n)) = next_char(name_end) {
                    if is_yaml_anchor_char(c) {
                        name_end = n;
                    } else {
                        break;
                    }
                }
                if name_end > name_start {
                    let anchor_name = text[name_start..name_end].to_string();
                    if !doc.anchors_seen.insert(anchor_name.clone()) {
                        return Err(KmError::manifest(format!(
                            "YAML duplicate/redefined anchor '{anchor_name}' rejected"
                        )));
                    }
                    doc.anchor_edges.entry(anchor_name.clone()).or_default();
                    doc.active_anchors.push(ActiveYamlAnchor {
                        name: anchor_name,
                        flow_depth,
                        block_indent: line_indent,
                        is_seq_item: line_is_seq_dash,
                        start_byte: i,
                    });
                    i = name_end;
                    can_start_node = true;
                } else {
                    i = next;
                    can_start_node = false;
                }
            }
            '*' if can_start_node => {
                let name_start = next;
                let mut name_end = name_start;
                while let Some((c, n)) = next_char(name_end) {
                    if is_yaml_anchor_char(c) {
                        name_end = n;
                    } else {
                        break;
                    }
                }
                if name_end > name_start {
                    let alias_name = text[name_start..name_end].to_string();
                    doc.total_aliases += 1;
                    if doc.total_aliases > DEFAULT_MAX_YAML_ALIASES {
                        return Err(KmError::manifest(format!(
                            "YAML alias count ({}) exceeds maximum allowed ({DEFAULT_MAX_YAML_ALIASES})",
                            doc.total_aliases
                        )));
                    }
                    *doc.alias_counts.entry(alias_name.clone()).or_insert(0) += 1;
                    // Reject direct self-reference immediately and record graph edges
                    // for every active enclosing anchor (catches nested & chained bombs).
                    for active in &doc.active_anchors {
                        if active.name == alias_name {
                            return Err(KmError::manifest(format!(
                                "YAML self-referential alias '*{alias_name}' rejected"
                            )));
                        }
                        doc.anchor_edges
                            .entry(active.name.clone())
                            .or_default()
                            .push(alias_name.clone());
                    }
                    i = name_end;
                    can_start_node = false;
                } else {
                    i = next;
                    can_start_node = false;
                }
            }
            _ => {
                i = next;
                can_start_node = false;
            }
        }
    }

    doc.validate_doc(len)?;
    Ok(())
}

/// Pre-check raw JSON bracket/brace nesting depth (ignoring string contents and escapes)
/// before calling `serde_json::from_str`, failing closed when depth exceeds `max_depth`.
pub fn check_json_nesting_depth(text: &str, max_depth: usize) -> Result<(), KmError> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for b in text.bytes() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(KmError::manifest(format!(
                        "JSON nesting depth exceeds limit ({max_depth})"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Check nesting depth of an already-parsed JSON/YAML `Value`.
pub fn check_value_nesting_depth(val: &Value, max_depth: usize) -> Result<(), KmError> {
    fn walk(v: &Value, depth: usize, max_depth: usize) -> Result<(), KmError> {
        if depth > max_depth {
            return Err(KmError::manifest(format!(
                "manifest nesting depth exceeds limit ({max_depth})"
            )));
        }
        match v {
            Value::Array(items) => {
                for item in items {
                    walk(item, depth + 1, max_depth)?;
                }
            }
            Value::Object(map) => {
                for item in map.values() {
                    walk(item, depth + 1, max_depth)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    walk(val, 0, max_depth)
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
        check_json_nesting_depth(text, DEFAULT_MAX_PARSE_DEPTH)?;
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
        Regex::new(r"(?i)^[^/\\]+[-_](?:seed|sealed)\.ya?ml$").unwrap()
    });
    if let Some(p) = path {
        if let Some(file_name) = p.file_name().and_then(|n| n.to_str()) {
            if re.is_match(file_name) {
                return true;
            }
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

fn resolve_json_pointer<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    let rest = pointer.strip_prefix("#/")?;
    let mut cur = root;
    for seg in rest.split('/') {
        let decoded = seg.replace("~1", "/").replace("~0", "~");
        cur = cur.get(&decoded)?;
    }
    Some(cur)
}

fn collect_allowed_object_properties(
    root: &Value,
    node: &Value,
    props_out: &mut HashMap<String, Value>,
    deny_unknown: &mut bool,
    depth: usize,
) {
    if depth > DEFAULT_MAX_PARSE_DEPTH {
        return;
    }
    let Some(obj) = node.as_object() else {
        return;
    };
    if let Some(r) = obj.get("$ref").and_then(Value::as_str) {
        if let Some(target) = resolve_json_pointer(root, r) {
            collect_allowed_object_properties(root, target, props_out, deny_unknown, depth + 1);
        }
    }
    if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            collect_allowed_object_properties(root, sub, props_out, deny_unknown, depth + 1);
        }
    }
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for (k, v) in props {
            props_out.insert(k.clone(), v.clone());
        }
    }
    if obj.get("additionalProperties").and_then(Value::as_bool) == Some(false) {
        *deny_unknown = true;
    }
}

fn matches_json_type_name(type_name: &str, val: &Value) -> bool {
    match type_name {
        "null" => matches!(val, Value::Null),
        "boolean" => matches!(val, Value::Bool(_)),
        "object" => matches!(val, Value::Object(_)),
        "array" => matches!(val, Value::Array(_)),
        "string" => matches!(val, Value::String(_)),
        "number" => matches!(val, Value::Number(_)),
        "integer" => {
            val.as_i64().is_some()
                || val.as_u64().is_some()
                || val.as_f64().is_some_and(|f| f.is_finite() && f.fract() == 0.0)
        }
        _ => true,
    }
}

fn schema_type_compatible(root: &Value, schema: &Value, val: &Value, depth: usize) -> bool {
    if depth > DEFAULT_MAX_PARSE_DEPTH {
        return true;
    }
    if let Some(b) = schema.as_bool() {
        return b;
    }
    let Some(obj) = schema.as_object() else {
        return true;
    };
    if let Some(ty) = obj.get("type") {
        let matched = match ty {
            Value::String(name) => matches_json_type_name(name, val),
            Value::Array(names) => names
                .iter()
                .filter_map(Value::as_str)
                .any(|name| matches_json_type_name(name, val)),
            _ => true,
        };
        if !matched {
            return false;
        }
    }
    if let Some(r) = obj.get("$ref").and_then(Value::as_str) {
        if let Some(target) = resolve_json_pointer(root, r) {
            if !schema_type_compatible(root, target, val, depth + 1) {
                return false;
            }
        }
    }
    if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
        if !all_of
            .iter()
            .all(|sub| schema_type_compatible(root, sub, val, depth + 1))
        {
            return false;
        }
    }
    if let Some(branches) = obj
        .get("oneOf")
        .or_else(|| obj.get("anyOf"))
        .and_then(Value::as_array)
    {
        if !branches.is_empty()
            && !branches
                .iter()
                .any(|sub| schema_type_compatible(root, sub, val, depth + 1))
        {
            return false;
        }
    }
    true
}

fn check_unknown_fields_node(
    family: &str,
    root: &Value,
    schema: &Value,
    val: &Value,
    path: &str,
    depth: usize,
) -> Result<(), KmError> {
    if depth > DEFAULT_MAX_PARSE_DEPTH {
        return Err(KmError::manifest(format!(
            "schema recursion depth exceeded limit ({DEFAULT_MAX_PARSE_DEPTH}) at '{path}'"
        )));
    }
    let Some(s_obj) = schema.as_object() else {
        return Ok(());
    };
    if let Some(r) = s_obj.get("$ref").and_then(Value::as_str) {
        if let Some(target) = resolve_json_pointer(root, r) {
            check_unknown_fields_node(family, root, target, val, path, depth + 1)?;
            if !s_obj.contains_key("properties")
                && !s_obj.contains_key("items")
                && !s_obj.contains_key("allOf")
                && !s_obj.contains_key("oneOf")
                && !s_obj.contains_key("anyOf")
                && !s_obj.contains_key("additionalProperties")
            {
                return Ok(());
            }
        }
    }

    if let Some(branches) = s_obj
        .get("oneOf")
        .or_else(|| s_obj.get("anyOf"))
        .and_then(Value::as_array)
    {
        if !branches.is_empty() {
            let mut first_err: Option<KmError> = None;
            let mut any_ok = false;
            let mut any_type_compatible = false;
            for b in branches {
                if !schema_type_compatible(root, b, val, depth + 1) {
                    continue;
                }
                any_type_compatible = true;
                match check_unknown_fields_node(family, root, b, val, path, depth + 1) {
                    Ok(()) => {
                        any_ok = true;
                        break;
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
            if any_type_compatible && !any_ok {
                if let Some(e) = first_err {
                    return Err(e);
                }
            }
        }
    }

    match val {
        Value::Object(map) => {
            let mut allowed_props: HashMap<String, Value> = HashMap::new();
            let mut deny_unknown = false;
            collect_allowed_object_properties(root, schema, &mut allowed_props, &mut deny_unknown, depth);
            let addl_schema = s_obj
                .get("additionalProperties")
                .filter(|v| v.is_object());

            for (k, v) in map {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if let Some(prop_schema) = allowed_props.get(k) {
                    check_unknown_fields_node(family, root, prop_schema, v, &child_path, depth + 1)?;
                } else if deny_unknown {
                    return Err(KmError::Schema {
                        reason: format!(
                            "unsupported field '{child_path}' is not allowed in {family}"
                        ),
                        next_action: Some(format!(
                            "remove unsupported field '{child_path}' from the {family} manifest"
                        )),
                    });
                } else if let Some(extra_schema) = addl_schema {
                    check_unknown_fields_node(family, root, extra_schema, v, &child_path, depth + 1)?;
                }
            }
        }
        Value::Array(items) => {
            if let Some(item_schema) = s_obj.get("items") {
                if item_schema.is_object() {
                    for (idx, item) in items.iter().enumerate() {
                        let child_path = format!("{path}[{idx}]");
                        check_unknown_fields_node(
                            family,
                            root,
                            item_schema,
                            item,
                            &child_path,
                            depth + 1,
                        )?;
                    }
                }
            }
        }
        _ => {}
    }

    Ok(())
}

/// Recursively reject unsupported top-level and nested object keys against the
/// family's packaged JSON Schema wherever `additionalProperties: false` is set.
/// Unlike full [`validate_manifest_document`], this skips `required`-field checks so
/// minimal programmatic planning calls remain compatible while nested unknown keys
/// fail closed at plan time instead of silently dropping or failing at apply.
pub fn reject_unknown_fields_recursive(family: &str, doc: &Value) -> Result<(), KmError> {
    let Some(desc) = find_family_descriptor(family) else {
        return Ok(());
    };
    static SCHEMA_CACHE: OnceLock<std::sync::Mutex<HashMap<&'static str, Value>>> = OnceLock::new();
    let cache = SCHEMA_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let root_schema = {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.get(desc.family_id) {
            cached.clone()
        } else {
            let parsed: Value = serde_json::from_str(desc.schema_json).map_err(|e| {
                KmError::schema(format!("invalid embedded schema for {family}: {e}"))
            })?;
            guard.insert(desc.family_id, parsed.clone());
            parsed
        }
    };

    let mut check_doc = if family == PAM_FAMILY {
        strip_pam_model_only_extensions(doc)
    } else {
        doc.clone()
    };
    check_doc = strip_sealed_key(check_doc);
    check_doc = strip_credential_refs_for_schema(&check_doc);

    check_unknown_fields_node(family, &root_schema, &root_schema, &check_doc, "", 0)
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
        for (idx, rec) in vm.records.iter_mut().enumerate() {
            for extra_key in rec.extra.keys() {
                if !matches!(extra_key.as_str(), "attachments" | "keeper_uid") {
                    return Err(KmError::Schema {
                        reason: format!(
                            "unsupported field 'records[{idx}].{extra_key}' is not allowed in keeper-vault.v1"
                        ),
                        next_action: Some(format!(
                            "remove unsupported field 'records[{idx}].{extra_key}' from the keeper-vault.v1 manifest"
                        )),
                    });
                }
            }
            let norm_type = normalize_vault_record_type(&rec.record_type);
            if BLOCKED_PAM_TYPES.contains(&norm_type.to_ascii_lowercase().as_str()) {
                return Err(KmError::schema(format!(
                    "PAM record type '{}' is not allowed in keeper-vault.v1",
                    rec.record_type
                )));
            }
            rec.record_type = norm_type;
            if let Some(fields) = &mut rec.fields {
                let mut seen_field_keys = HashSet::new();
                for (fidx, f) in fields.iter_mut().enumerate() {
                    f.field_type = normalize_vault_field_type(&f.field_type);
                    if is_reserved_marker_label(&f.field_type) {
                        return Err(KmError::schema(format!(
                            "records[{idx}].fields[{fidx}].type '{}' is a reserved system marker label",
                            f.field_type
                        )));
                    }
                    if let Some(raw_lbl) = f.label.as_deref() {
                        let key = validate_field_label(
                            raw_lbl,
                            &format!("records[{idx}].fields[{fidx}].label"),
                        )?;
                        if !seen_field_keys.insert(key.clone()) {
                            return Err(KmError::schema(format!(
                                "duplicate field label '{}' in records[{idx}].fields (normalized collision key '{key}')",
                                raw_lbl.trim()
                            )));
                        }
                    }
                }
            }
            if let Some(custom) = &rec.custom {
                let mut seen_custom_keys = HashSet::new();
                for (cidx, entry) in custom.iter().enumerate() {
                    let ctx = format!("records[{idx}].custom[{cidx}]");
                    let Some(obj) = entry.as_object() else {
                        return Err(KmError::schema(format!(
                            "{ctx} must be an object"
                        )));
                    };
                    if let Some(ft) = obj.get("type").and_then(Value::as_str) {
                        if is_reserved_marker_label(ft) {
                            return Err(KmError::schema(format!(
                                "{ctx}.type '{}' is a reserved system marker label",
                                ft.trim()
                            )));
                        }
                    }
                    let Some(raw_lbl) = extract_field_label_strict(obj, &ctx)? else {
                        return Err(KmError::schema(format!(
                            "{ctx} must declare a non-empty 'label', 'name', or 'key'"
                        )));
                    };
                    let key = validate_field_label(&raw_lbl, &format!("{ctx}.label"))?;
                    if !seen_custom_keys.insert(key.clone()) {
                        return Err(KmError::schema(format!(
                            "duplicate custom field label '{}' in records[{idx}].custom (normalized collision key '{key}')",
                            raw_lbl.trim()
                        )));
                    }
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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

#[cfg(all(test, unix))]
#[allow(clippy::disallowed_methods)]
mod c150_root_swap_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let p = std::env::temp_dir().join(format!("km_c150_{label}_{pid}_{nanos}_{seq}"));
            std::fs::create_dir_all(&p).expect("create temp test dir");
            Self(p)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn confined_root_walk_allows_in_root_and_symlink_alias() {
        let tmp = TempDirGuard::new("pos");
        let real_ws = tmp.0.join("real_ws");
        std::fs::create_dir_all(&real_ws).expect("mkdir real_ws");
        std::fs::write(real_ws.join("manifest.yaml"), "INSIDE_OK").expect("write inside");
        let alias = tmp.0.join("ws_alias");
        std::os::unix::fs::symlink(&real_ws, &alias).expect("symlink alias");

        let (_, body) =
            read_manifest_text_confined(&alias, "manifest.yaml").expect("read via alias");
        assert_eq!(body, "INSIDE_OK");

        match read_manifest_or_dir_confined(&alias, ".").expect("dir via alias") {
            ConfinedReadOutcome::Dir { files, .. } => {
                assert_eq!(files.len(), 1);
                assert_eq!(files[0].1, "INSIDE_OK");
            }
            ConfinedReadOutcome::File { .. } => panic!("expected dir"),
        }
    }

    #[test]
    fn confined_root_walk_refuses_root_swap_race_and_ancestor_swap_race() {
        // 1. Direct root-directory swap between canonicalize() and open_confined_root_dir()
        let tmp = TempDirGuard::new("root_swap");
        let root = tmp.0.join("root");
        let former = tmp.0.join("former");
        let outside = tmp.0.join("outside");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        std::fs::write(root.join("manifest.yaml"), "INSIDE").expect("write inside");
        std::fs::write(outside.join("manifest.yaml"), "OUTSIDE_CANARY").expect("write outside");

        let err = read_manifest_text_confined_with_hook(&root, "manifest.yaml", || {
            std::fs::rename(&root, &former).expect("rename root");
            std::os::unix::fs::symlink(&outside, &root).expect("symlink root -> outside");
        })
        .expect_err("root swap must fail closed");
        let msg = err.to_string();
        assert!(msg.contains("symlink"), "unexpected error: {msg}");
        assert!(!msg.contains("OUTSIDE_CANARY"));

        // Restore root for dir-read hook check, then swap again
        std::fs::remove_file(&root).expect("rm symlink");
        std::fs::rename(&former, &root).expect("restore root");
        let err_dir = read_manifest_or_dir_confined_with_hook(&root, ".", || {
            std::fs::rename(&root, &former).expect("rename root");
            std::os::unix::fs::symlink(&outside, &root).expect("symlink root -> outside");
        })
        .expect_err("dir read root swap must fail closed");
        assert!(
            err_dir.to_string().contains("symlink"),
            "unexpected dir error: {err_dir}"
        );

        // 2. Ancestor-directory swap between canonicalize() and open_confined_root_dir()
        let tmp2 = TempDirGuard::new("ancestor_swap");
        let parent = tmp2.0.join("parent");
        let former_parent = tmp2.0.join("former_parent");
        let nested_root = parent.join("ws");
        let outside_parent = tmp2.0.join("outside_parent");
        let outside_ws = outside_parent.join("ws");
        std::fs::create_dir_all(&nested_root).expect("mkdir nested_root");
        std::fs::create_dir_all(&outside_ws).expect("mkdir outside_ws");
        std::fs::write(nested_root.join("manifest.yaml"), "INSIDE").expect("write inside");
        std::fs::write(outside_ws.join("manifest.yaml"), "OUTSIDE_CANARY")
            .expect("write outside");

        let err_anc =
            read_manifest_text_confined_with_hook(&nested_root, "manifest.yaml", || {
                std::fs::rename(&parent, &former_parent).expect("rename parent");
                std::os::unix::fs::symlink(&outside_parent, &parent)
                    .expect("symlink parent -> outside_parent");
            })
            .expect_err("ancestor swap must fail closed");
        assert!(
            err_anc.to_string().contains("symlink"),
            "unexpected ancestor error: {err_anc}"
        );

        // 3. Direct call to open_confined_root_dir_with_hook on a symlinked path or relative path fails closed
        let sym = tmp2.0.join("sym_root");
        std::os::unix::fs::symlink(&outside_ws, &sym).expect("symlink sym_root");
        assert!(open_confined_root_dir_with_hook(&sym, || {}).is_err());
        assert!(open_confined_root_dir_with_hook(Path::new("relative/root"), || {}).is_err());
    }

    #[test]
    fn confined_root_walk_refuses_real_directory_swap_and_writable_parent() {
        use std::os::unix::fs::PermissionsExt;

        // 1. Real-directory swap on root (no symlink involved) must fail identity comparison.
        let tmp = TempDirGuard::new("real_dir_swap");
        let reviewed = tmp.0.join("reviewed_root");
        let former = tmp.0.join("former_root");
        let replacement = tmp.0.join("replacement_root");
        std::fs::create_dir_all(&reviewed).expect("mkdir reviewed");
        std::fs::create_dir_all(&replacement).expect("mkdir replacement");
        std::fs::write(reviewed.join("manifest.yaml"), "REVIEWED_CANARY").expect("write reviewed");
        std::fs::write(replacement.join("manifest.yaml"), "REPLACED_CANARY")
            .expect("write replacement");

        let err_file = read_manifest_text_confined_with_hook(&reviewed, "manifest.yaml", || {
            std::fs::rename(&reviewed, &former).expect("move reviewed");
            std::fs::rename(&replacement, &reviewed).expect("swap in replacement");
        })
        .expect_err("real-dir root swap must fail closed");
        let msg = err_file.to_string();
        assert!(msg.contains("identity changed"), "unexpected error: {msg}");
        assert!(!msg.contains("REPLACED_CANARY"));

        // Restore directories and verify directory-read path also fails closed.
        std::fs::rename(&reviewed, &replacement).expect("restore replacement");
        std::fs::rename(&former, &reviewed).expect("restore reviewed");
        let err_dir = read_manifest_or_dir_confined_with_hook(&reviewed, ".", || {
            std::fs::rename(&reviewed, &former).expect("move reviewed");
            std::fs::rename(&replacement, &reviewed).expect("swap in replacement");
        })
        .expect_err("dir read real-dir root swap must fail closed");
        let dir_msg = err_dir.to_string();
        assert!(
            dir_msg.contains("identity changed"),
            "unexpected dir error: {dir_msg}"
        );
        assert!(!dir_msg.contains("REPLACED_CANARY"));

        // 2. Real-directory swap on an ancestor directory must also fail identity comparison.
        let tmp_anc = TempDirGuard::new("real_dir_anc_swap");
        let parent = tmp_anc.0.join("parent");
        let former_parent = tmp_anc.0.join("former_parent");
        let repl_parent = tmp_anc.0.join("repl_parent");
        std::fs::create_dir_all(parent.join("ws")).expect("mkdir parent/ws");
        std::fs::create_dir_all(repl_parent.join("ws")).expect("mkdir repl_parent/ws");
        std::fs::write(parent.join("ws/manifest.yaml"), "REVIEWED_CANARY").expect("write orig");
        std::fs::write(repl_parent.join("ws/manifest.yaml"), "REPLACED_CANARY")
            .expect("write repl");
        let err_anc =
            read_manifest_text_confined_with_hook(&parent.join("ws"), "manifest.yaml", || {
                std::fs::rename(&parent, &former_parent).expect("move parent");
                std::fs::rename(&repl_parent, &parent).expect("swap in repl_parent");
            })
            .expect_err("real-dir ancestor swap must fail closed");
        assert!(
            err_anc.to_string().contains("identity changed"),
            "unexpected ancestor error: {err_anc}"
        );

        // 3. Non-sticky group/world-writable parent directory must fail closed.
        let tmp_perm = TempDirGuard::new("writable_parent");
        let open_parent = tmp_perm.0.join("open_parent");
        let ws = open_parent.join("ws");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        std::fs::write(ws.join("manifest.yaml"), "DATA").expect("write manifest");
        std::fs::set_permissions(&open_parent, std::fs::Permissions::from_mode(0o777))
            .expect("chmod 0777");
        let err_perm = read_manifest_text_confined(&ws, "manifest.yaml")
            .expect_err("non-sticky world-writable parent must fail closed");
        assert!(
            err_perm.to_string().contains("non-sticky writable parent"),
            "unexpected perm error: {err_perm}"
        );

        // 4. Sticky writable parent (e.g. /tmp semantics, mode 0o1777) must remain allowed.
        std::fs::set_permissions(&open_parent, std::fs::Permissions::from_mode(0o1777))
            .expect("chmod 1777");
        let (_, ok_body) = read_manifest_text_confined(&ws, "manifest.yaml")
            .expect("sticky writable parent should be allowed");
        assert_eq!(ok_body, "DATA");
        // Reset mode so cleanup never trips over sticky bits.
        std::fs::set_permissions(&open_parent, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }

    #[test]
    fn open_file_nofollow_rw_append_0600_refuses_symlinked_and_writable_ancestors() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDirGuard::new("append_anc");
        let outside = tmp.0.join("outside");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        let alias = tmp.0.join("alias");
        std::os::unix::fs::symlink(&outside, &alias).expect("symlink alias");

        let err_sym = open_file_nofollow_rw_append_0600(&alias.join("audit.jsonl"), "audit log")
            .expect_err("symlinked parent must fail closed");
        assert!(
            err_sym.to_string().contains("symlink"),
            "unexpected error: {err_sym}"
        );
        assert!(!outside.join("audit.jsonl").exists());

        // Non-sticky writable parent must fail closed.
        let open_parent = tmp.0.join("open_parent");
        std::fs::create_dir_all(&open_parent).expect("mkdir open_parent");
        std::fs::set_permissions(&open_parent, std::fs::Permissions::from_mode(0o777))
            .expect("chmod 0777");
        let err_perm =
            open_file_nofollow_rw_append_0600(&open_parent.join("audit.jsonl"), "audit log")
                .expect_err("non-sticky writable parent must fail closed");
        assert!(
            err_perm.to_string().contains("non-sticky writable parent"),
            "unexpected perm error: {err_perm}"
        );
        assert!(!open_parent.join("audit.jsonl").exists());
        std::fs::set_permissions(&open_parent, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");

        // Regular private directory succeeds and creates mode 0600 file.
        let ok_dir = tmp.0.join("priv");
        std::fs::create_dir_all(&ok_dir).expect("mkdir priv");
        std::fs::set_permissions(&ok_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
        let ok_file = ok_dir.join("audit.jsonl");
        let fh = open_file_nofollow_rw_append_0600(&ok_file, "audit log").expect("private open ok");
        let mode = fh.metadata().expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn open_file_nofollow_write_append_create_excl_enforce_ancestor_trust() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDirGuard::new("writer_fam_anc");
        let outside = tmp.0.join("outside");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        let alias = tmp.0.join("alias");
        std::os::unix::fs::symlink(&outside, &alias).expect("symlink alias");

        let open_parent = tmp.0.join("open_parent");
        std::fs::create_dir_all(&open_parent).expect("mkdir open_parent");
        let priv_dir = tmp.0.join("priv");
        std::fs::create_dir_all(&priv_dir).expect("mkdir priv");
        std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod priv 0700");

        type OpenCase = (
            &'static str,
            fn(&Path, &str) -> Result<std::fs::File, KmError>,
            &'static str,
            u32,
        );
        let cases: &[OpenCase] = &[
            ("write.txt", open_file_nofollow_write_0600, "secret output", 0o600),
            ("append.log", open_file_nofollow_append_0600, "append output", 0o600),
            ("hook.sh", open_file_nofollow_create_excl_0700, "hook script", 0o700),
        ];

        for (fname, opener, label, expected_mode) in cases {
            // 1. Symlinked ancestor must fail closed without creating outside file.
            let err_sym = opener(&alias.join(fname), label)
                .expect_err("symlinked parent must fail closed");
            assert!(
                err_sym.to_string().contains("symlink"),
                "{label}: unexpected symlink error: {err_sym}"
            );
            assert!(!outside.join(fname).exists(), "{label}: created file via symlinked parent");

            // 2. Non-sticky writable ancestor must fail closed.
            std::fs::set_permissions(&open_parent, std::fs::Permissions::from_mode(0o777))
                .expect("chmod 0777");
            let err_perm = opener(&open_parent.join(fname), label)
                .expect_err("non-sticky writable parent must fail closed");
            assert!(
                err_perm.to_string().contains("non-sticky writable parent"),
                "{label}: unexpected perm error: {err_perm}"
            );
            assert!(!open_parent.join(fname).exists(), "{label}: created file in 0777 parent");

            // 3. Sticky writable ancestor (mode 0o1777) must be allowed.
            std::fs::set_permissions(&open_parent, std::fs::Permissions::from_mode(0o1777))
                .expect("chmod 1777");
            let sticky_file = open_parent.join(fname);
            let mut fh = opener(&sticky_file, label).expect("sticky parent should be allowed");
            let mode = fh.metadata().expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, *expected_mode, "{label}: sticky mode mismatch");
            fh.write_all(b"ok").expect("write sticky");
            drop(fh);
            std::fs::set_permissions(&open_parent, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");

            // 4. Private ancestor succeeds and enforces expected mode.
            let priv_file = priv_dir.join(fname);
            let mut fh = opener(&priv_file, label).expect("private parent should be allowed");
            let mode = fh.metadata().expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, *expected_mode, "{label}: private mode mismatch");
            fh.write_all(b"ok").expect("write private");
            drop(fh);
        }

        // create_excl must still refuse to overwrite an existing file.
        let excl_err = open_file_nofollow_create_excl_0700(&priv_dir.join("hook.sh"), "hook script")
            .expect_err("create_excl must refuse existing file");
        assert!(
            excl_err.to_string().contains("refusing to overwrite existing"),
            "unexpected create_excl overwrite error: {excl_err}"
        );
    }

    #[test]
    fn yaml_alias_guard_blocks_nested_binary_tree_and_unicode_dotted_bombs() {
        // 1. Classic 30-level binary-tree anchor-alias chain (60 aliases < 64)
        let mut tree = String::from("l0: &l0 [a, a]\n");
        for i in 1..30 {
            tree.push_str(&format!("l{i}: &l{i} [*l{}, *l{}]\n", i - 1, i - 1));
        }
        let err = parse_raw_manifest_text(&tree, false)
            .expect_err("30-level binary-tree YAML alias bomb must be rejected before parse");
        assert!(
            err.to_string().contains("nested/chained"),
            "unexpected error for binary-tree bomb: {err}"
        );

        // 2. Flow-style 30-level binary-tree chain
        let mut flow_tree = String::from("{l0: &l0 [a, a]");
        for i in 1..30 {
            flow_tree.push_str(&format!(", l{i}: &l{i} [*l{}, *l{}]", i - 1, i - 1));
        }
        flow_tree.push('}');
        assert!(
            parse_raw_manifest_text(&flow_tree, false).is_err(),
            "flow-style binary-tree YAML alias bomb must be rejected"
        );

        // 3. Non-ASCII and dotted alias names (>64) bypass old ASCII regex
        let mut unicode_bomb = String::from("seed: &α.β 1\n");
        for i in 0..65 {
            unicode_bomb.push_str(&format!("k{i}: *α.β\n"));
        }
        let u_err = parse_raw_manifest_text(&unicode_bomb, false)
            .expect_err("Unicode/dotted alias count >64 must be rejected");
        assert!(
            u_err.to_string().contains("exceeds maximum allowed"),
            "unexpected unicode alias count error: {u_err}"
        );

        let mut dotted_bomb = String::from("seed: &a.b 1\n");
        for i in 0..65 {
            dotted_bomb.push_str(&format!("k{i}: *a.b\n"));
        }
        assert!(
            parse_raw_manifest_text(&dotted_bomb, false).is_err(),
            "dotted alias count >64 must be rejected"
        );

        // 4. Non-ASCII chained alias bomb
        let unicode_chain = "α: &α [x, x]\nβ: &β [*α, *α]\nγ: &γ [*β, *β]\n";
        assert!(
            parse_raw_manifest_text(unicode_chain, false).is_err(),
            "Unicode chained alias bomb must be rejected"
        );

        // 5. Self-referential and duplicate/redefined anchors
        assert!(parse_raw_manifest_text("a: &a [*a]\n", false).is_err());
        assert!(parse_raw_manifest_text("a: &dup 1\nb: &dup 2\n", false).is_err());

        // 6. Block-sequence 30-level chain
        let mut seq_tree = String::from("- &l0\n  - a\n  - b\n");
        for i in 1..30 {
            seq_tree.push_str(&format!("- &l{i}\n  - *l{}\n  - *l{}\n", i - 1, i - 1));
        }
        assert!(
            parse_raw_manifest_text(&seq_tree, false).is_err(),
            "block-sequence binary-tree alias bomb must be rejected"
        );

        // 7. Flat anchor reuse, quoted strings, and block scalars remain accepted
        let valid_flat = "schema: keeper-vault.v1\ndefaults: &def\n  type: login\na: *def\nb: *def\n";
        assert!(parse_raw_manifest_text(valid_flat, false).is_ok());

        let valid_quoted = "schema: keeper-vault.v1\nnote: \"*not_an_alias &also_not\"\n";
        assert!(parse_raw_manifest_text(valid_quoted, false).is_ok());

        let valid_block = concat!(
            "schema: keeper-vault.v1\n",
            "note: |\n",
            "  *l0 *l1 *l2 *α.β\n",
            "  &dup &dup\n",
            "name: ok\n",
        );
        assert!(parse_raw_manifest_text(valid_block, false).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn non_mcp_readers_reject_symlinked_parent_directories() {
        let tmp = TempDirGuard::new("non_mcp_parent_sym");
        let outside = tmp.0.join("outside");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        let secret_file = outside.join("manifest.yaml");
        std::fs::write(&secret_file, "schema: keeper-vault.v1\nname: outside\n")
            .expect("write outside manifest");

        let link_parent = tmp.0.join("link_parent");
        std::os::unix::fs::symlink(&outside, &link_parent).expect("symlink parent");
        let via_symlink_parent = link_parent.join("manifest.yaml");

        let m_err = read_manifest_text_safe(&via_symlink_parent)
            .expect_err("read_manifest_text_safe must reject symlinked parent dir");
        assert!(
            m_err.to_string().contains("symlink"),
            "unexpected read_manifest_text_safe error: {m_err}"
        );
        let b_err = read_bytes_nofollow_bounded(&via_symlink_parent, 4096, "attachment")
            .expect_err("read_bytes_nofollow_bounded must reject symlinked parent dir");
        assert!(
            b_err.to_string().contains("symlink"),
            "unexpected read_bytes_nofollow_bounded error: {b_err}"
        );
        let f_err = read_file_nofollow_bounded(&via_symlink_parent, 4096, "plan")
            .expect_err("read_file_nofollow_bounded must reject symlinked parent dir");
        assert!(
            f_err.to_string().contains("symlink"),
            "unexpected read_file_nofollow_bounded error: {f_err}"
        );

        // Regular file under real parent directory succeeds (including via macOS /var alias).
        let ok = read_manifest_text_safe(&secret_file)
            .expect("real parent directory must succeed");
        assert!(ok.contains("keeper-vault.v1"));
    }
}
