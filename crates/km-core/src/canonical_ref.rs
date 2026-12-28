//! Typed canonical resource references preventing collision and unresolved-ref confusion.
//!
//! Separates symbolic pending references ([`PendingCreateRef`]) from verified native
//! provider identities ([`ResolvedNativeRef`]) and enforces known-prefix parsing
//! without lossy `rsplit(':')` truncation. Matches Python `canonical_ref.py` (`a8094b83`)
//! and the shared `tests/conformance/canonical_ref_vectors.json` corpus.

use std::collections::{HashMap, HashSet};
use std::fmt;

use thiserror::Error;

/// Exact set of known canonical reference prefixes (matches Python `KNOWN_REF_PREFIXES`).
pub const KNOWN_REF_PREFIXES: &[&str] = &[
    "keeper-vault-sharing:folders:",
    "keeper-vault-sharing:shared_folders:",
    "keeper-vault-sharing:share_folders:",
    "keeper-vault-sharing:record_shares:",
    "keeper-msp:",
    "msp:",
    "keeper-vault:records:",
    "keeper-vault:folders:",
    "keeper-vault:shared_folders:",
    "keeper-ksm:apps:",
    "keeper-ksm:clients:",
    "keeper-sharing:shared_folders:",
    "keeper-enterprise:nodes:",
    "keeper-enterprise:roles:",
    "keeper-enterprise:teams:",
    "keeper-enterprise:users:",
    "keeper-workflow:workflows:",
    "keeper-pam:resources:",
    "keeper-pam:configs:",
    "keeper-pam:gateways:",
    "keeper-drive:folders:",
    "keeper-drive:files:",
    "keeper-drive:shares:",
];

/// Additional cross-manifest prefixes used by domain planners outside the
/// 16-vector core `KNOWN_REF_PREFIXES` conformance corpus.
pub const DOMAIN_EXTRA_REF_PREFIXES: &[&str] = &[
    "keeper-privileged-access:users:",
    "keeper-privileged-access:groups:",
    "keeper-saas-rotation:rotations:",
    "keeper-vault:shared-folders:",
    "keeper-workflow:approvers:",
    "pam-environment:gateways:",
    "pam-environment:pam_configurations:",
    "pam-environment:resources:",
    "pam-environment:users:",
];

/// Machine-readable error categories matching `canonical_ref_vectors.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalRefErrorKind {
    InvalidRef,
    UnknownPrefix,
    AmbiguousRef,
    UnresolvedRef,
    InvalidType,
    InvalidNativeUid,
    InvalidSource,
}

impl CanonicalRefErrorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRef => "invalid_ref",
            Self::UnknownPrefix => "unknown_prefix",
            Self::AmbiguousRef => "ambiguous_ref",
            Self::UnresolvedRef => "unresolved_ref",
            Self::InvalidType => "invalid_type",
            Self::InvalidNativeUid => "invalid_native_uid",
            Self::InvalidSource => "invalid_source",
        }
    }
}

/// Fail-closed error raised on invalid, ambiguous, or unresolved references.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct CanonicalRefError {
    pub kind: CanonicalRefErrorKind,
    pub message: String,
}

impl CanonicalRefError {
    pub fn new(kind: CanonicalRefErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// Provenance of a verified native provider UID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefSource {
    Discovered,
    VerifiedCreate,
}

impl RefSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discovered => "discovered",
            Self::VerifiedCreate => "verified_create",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CanonicalRefError> {
        match raw {
            "discovered" => Ok(Self::Discovered),
            "verified_create" => Ok(Self::VerifiedCreate),
            other => Err(CanonicalRefError::new(
                CanonicalRefErrorKind::InvalidSource,
                format!(
                    "invalid native ref source: {other:?}; expected one of [\"discovered\", \"verified_create\"]"
                ),
            )),
        }
    }
}

fn has_whitespace_or_control(value: &str) -> bool {
    value
        .chars()
        .any(|ch| ch.is_whitespace() || (ch as u32) < 0x20 || (ch as u32) == 0x7F)
}

fn validate_token<'a>(
    value: &'a str,
    label: &str,
    kind: CanonicalRefErrorKind,
    allow_empty: bool,
) -> Result<&'a str, CanonicalRefError> {
    if value.is_empty() {
        if allow_empty {
            return Ok(value);
        }
        return Err(CanonicalRefError::new(
            kind,
            format!("{label} must be non-empty"),
        ));
    }
    if has_whitespace_or_control(value) {
        return Err(CanonicalRefError::new(
            kind,
            format!("{label} must not contain whitespace or control chars"),
        ));
    }
    Ok(value)
}

/// Return `(prefix, remainder)` for the longest matching known prefix, or `("", raw)`.
///
/// Never truncates embedded colons via `rsplit(':')`.
pub fn split_known_prefix<'a>(raw: &'a str, known_prefixes: &[&str]) -> (&'a str, &'a str) {
    let mut best_len = 0usize;
    for &prefix in known_prefixes {
        if !prefix.is_empty() && raw.starts_with(prefix) && prefix.len() > best_len {
            best_len = prefix.len();
        }
    }
    if best_len > 0 {
        (&raw[..best_len], &raw[best_len..])
    } else {
        ("", raw)
    }
}

/// Namespace- and block-qualified symbolic reference with full key preserved.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalRef {
    pub ns: String,
    pub block: String,
    pub key: String,
}

impl CanonicalRef {
    pub fn new(
        ns: impl Into<String>,
        block: impl Into<String>,
        key: impl Into<String>,
    ) -> Result<Self, CanonicalRefError> {
        let ns = ns.into();
        let block = block.into();
        let key = key.into();
        validate_token(&ns, "canonical ref namespace", CanonicalRefErrorKind::InvalidRef, false)?;
        validate_token(&block, "canonical ref block", CanonicalRefErrorKind::InvalidRef, true)?;
        validate_token(&key, "canonical ref key", CanonicalRefErrorKind::InvalidRef, false)?;
        Ok(Self { ns, block, key })
    }

    pub fn prefix(&self) -> String {
        if self.block.is_empty() {
            format!("{}:", self.ns)
        } else {
            format!("{}:{}:", self.ns, self.block)
        }
    }

    pub fn formatted(&self) -> String {
        format!("{}{}", self.prefix(), self.key)
    }

    pub fn as_tuple(&self) -> (&str, &str, &str) {
        (&self.ns, &self.block, &self.key)
    }
}

impl fmt::Display for CanonicalRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.formatted())
    }
}

/// Parse `raw` using [`KNOWN_REF_PREFIXES`], preserving embedded colons in `key`.
pub fn parse_canonical_ref(raw: &str) -> Result<CanonicalRef, CanonicalRefError> {
    parse_canonical_ref_with_prefixes(raw, KNOWN_REF_PREFIXES)
}

/// Parse `raw` using [`KNOWN_REF_PREFIXES`] plus [`DOMAIN_EXTRA_REF_PREFIXES`],
/// preserving embedded colons in `key`.
///
/// Picks the longest matching prefix across both lists and fails closed with
/// [`CanonicalRefErrorKind::UnknownPrefix`] when no known prefix matches.
pub fn parse_domain_canonical_ref(raw: &str) -> Result<CanonicalRef, CanonicalRefError> {
    validate_token(raw, "canonical ref", CanonicalRefErrorKind::InvalidRef, false)?;
    let (p1, r1) = split_known_prefix(raw, KNOWN_REF_PREFIXES);
    let (p2, r2) = split_known_prefix(raw, DOMAIN_EXTRA_REF_PREFIXES);
    let (prefix, remainder) = if p2.len() > p1.len() { (p2, r2) } else { (p1, r1) };
    if prefix.is_empty() {
        return Err(CanonicalRefError::new(
            CanonicalRefErrorKind::UnknownPrefix,
            format!("unknown or missing canonical ref prefix: {raw:?}"),
        ));
    }
    if remainder.is_empty() {
        return Err(CanonicalRefError::new(
            CanonicalRefErrorKind::InvalidRef,
            format!("canonical ref key is empty: {raw:?}"),
        ));
    }
    let trimmed = prefix.trim_end_matches(':');
    let (ns, block) = match trimmed.split_once(':') {
        Some((ns, rest)) => (ns, rest),
        None => (trimmed, ""),
    };
    CanonicalRef::new(ns, block, remainder)
}

/// Return the key portion of `raw` if it matches a known canonical prefix,
/// preserving embedded colons. Bare identifiers without `:` are returned trimmed.
///
/// Fails closed with [`CanonicalRefErrorKind::UnknownPrefix`] when `raw`
/// contains `:` without a known prefix (never truncates via `rsplit(':')`).
pub fn canonical_ref_key_if_known(raw: &str) -> Result<&str, CanonicalRefError> {
    let trimmed = raw.trim();
    validate_token(trimmed, "canonical ref", CanonicalRefErrorKind::InvalidRef, false)?;
    let (p1, r1) = split_known_prefix(trimmed, KNOWN_REF_PREFIXES);
    let (p2, r2) = split_known_prefix(trimmed, DOMAIN_EXTRA_REF_PREFIXES);
    let (prefix, remainder) = if p2.len() > p1.len() { (p2, r2) } else { (p1, r1) };
    if !prefix.is_empty() {
        if remainder.is_empty() {
            return Err(CanonicalRefError::new(
                CanonicalRefErrorKind::InvalidRef,
                format!("canonical ref key is empty: {raw:?}"),
            ));
        }
        return Ok(remainder);
    }
    if trimmed.contains(':') {
        return Err(CanonicalRefError::new(
            CanonicalRefErrorKind::UnknownPrefix,
            format!("unknown or missing canonical ref prefix: {raw:?}"),
        ));
    }
    Ok(trimmed)
}

/// Parse `raw` using only `known_prefixes`, preserving embedded colons in `key`.
pub fn parse_canonical_ref_with_prefixes(
    raw: &str,
    known_prefixes: &[&str],
) -> Result<CanonicalRef, CanonicalRefError> {
    validate_token(raw, "canonical ref", CanonicalRefErrorKind::InvalidRef, false)?;
    let (prefix, remainder) = split_known_prefix(raw, known_prefixes);
    if prefix.is_empty() {
        return Err(CanonicalRefError::new(
            CanonicalRefErrorKind::UnknownPrefix,
            format!("unknown or missing canonical ref prefix: {raw:?}"),
        ));
    }
    if remainder.is_empty() {
        return Err(CanonicalRefError::new(
            CanonicalRefErrorKind::InvalidRef,
            format!("canonical ref key is empty: {raw:?}"),
        ));
    }
    let trimmed = prefix.trim_end_matches(':');
    let (ns, block) = match trimmed.split_once(':') {
        Some((ns, rest)) => (ns, rest),
        None => (trimmed, ""),
    };
    CanonicalRef::new(ns, block, remainder)
}

/// Symbolic reference awaiting a verified create/readback; rejected at native sinks.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PendingCreateRef {
    pub canonical: CanonicalRef,
}

impl PendingCreateRef {
    pub fn new(canonical: CanonicalRef) -> Self {
        Self { canonical }
    }
}

/// Verified native provider UID paired with its canonical reference and provenance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedNativeRef {
    pub native_uid: String,
    pub canonical: CanonicalRef,
    pub source: RefSource,
}

impl ResolvedNativeRef {
    pub fn new(
        native_uid: impl Into<String>,
        canonical: CanonicalRef,
        source: RefSource,
    ) -> Result<Self, CanonicalRefError> {
        let native_uid = native_uid.into();
        validate_token(
            &native_uid,
            "native_uid",
            CanonicalRefErrorKind::InvalidNativeUid,
            false,
        )?;
        Ok(Self {
            native_uid,
            canonical,
            source,
        })
    }
}

/// Tagged reference input accepted by [`require_resolved_native_ref`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeRef {
    Pending(PendingCreateRef),
    Resolved(ResolvedNativeRef),
    RawString(String),
}

impl From<PendingCreateRef> for NativeRef {
    fn from(value: PendingCreateRef) -> Self {
        Self::Pending(value)
    }
}

impl From<ResolvedNativeRef> for NativeRef {
    fn from(value: ResolvedNativeRef) -> Self {
        Self::Resolved(value)
    }
}

/// Return `native_uid` iff `ref_val` is a valid [`ResolvedNativeRef`]; else fail closed.
pub fn require_resolved_native_ref(ref_val: &NativeRef) -> Result<&str, CanonicalRefError> {
    match ref_val {
        NativeRef::Pending(pending) => Err(CanonicalRefError::new(
            CanonicalRefErrorKind::UnresolvedRef,
            format!(
                "pending reference cannot enter native sink: {:?}",
                pending.canonical.formatted()
            ),
        )),
        NativeRef::RawString(_) => Err(CanonicalRefError::new(
            CanonicalRefErrorKind::InvalidType,
            "expected ResolvedNativeRef, got raw string",
        )),
        NativeRef::Resolved(resolved) => {
            validate_token(
                &resolved.native_uid,
                "native_uid",
                CanonicalRefErrorKind::InvalidNativeUid,
                false,
            )?;
            Ok(&resolved.native_uid)
        }
    }
}

/// Ambiguity-safe index from [`CanonicalRef`] and optional aliases to [`ResolvedNativeRef`].
///
/// Refuses duplicate [`CanonicalRef`] registrations (tombstoned so subsequent lookups
/// still fail closed) and refuses colliding bare-leaf or alias lookups with zero
/// first-match or last-write-wins behavior.
#[derive(Debug, Clone)]
pub struct CanonicalRefIndex {
    known_prefixes: Vec<String>,
    by_canonical: HashMap<CanonicalRef, ResolvedNativeRef>,
    ambiguous_canonical: HashSet<CanonicalRef>,
    by_leaf: HashMap<String, Vec<CanonicalRef>>,
    by_alias: HashMap<String, Vec<CanonicalRef>>,
}

impl Default for CanonicalRefIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl CanonicalRefIndex {
    pub fn new() -> Self {
        Self::with_prefixes(KNOWN_REF_PREFIXES)
    }

    pub fn with_prefixes(known_prefixes: &[&str]) -> Self {
        Self {
            known_prefixes: known_prefixes.iter().map(|s| (*s).to_string()).collect(),
            by_canonical: HashMap::new(),
            ambiguous_canonical: HashSet::new(),
            by_leaf: HashMap::new(),
            by_alias: HashMap::new(),
        }
    }

    fn record_index_key(
        primary: &mut HashMap<String, Vec<CanonicalRef>>,
        secondary: &mut HashMap<String, Vec<CanonicalRef>>,
        key: &str,
        canonical: &CanonicalRef,
    ) {
        let primary_bucket = primary.entry(key.to_string()).or_default();
        if !primary_bucket.contains(canonical) {
            primary_bucket.push(canonical.clone());
        }
        // Aliases and bare leaves share one ambiguity space: if the same key
        // already points to any distinct canonical ref in the other table,
        // tombstone the collision in both tables regardless of insertion order.
        let collided = secondary
            .get(key)
            .is_some_and(|bucket| bucket.iter().any(|existing| existing != canonical));
        if collided {
            if let Some(secondary_bucket) = secondary.get_mut(key) {
                if !secondary_bucket.contains(canonical) {
                    secondary_bucket.push(canonical.clone());
                }
                for existing in secondary_bucket.iter() {
                    if !primary_bucket.contains(existing) {
                        primary_bucket.push(existing.clone());
                    }
                }
            }
        }
    }

    /// Register a verified [`ResolvedNativeRef`] atomically.
    ///
    /// Validates `native_uid` and all `aliases` (rejecting empty, whitespace/control,
    /// and colon-containing aliases so aliases cannot masquerade as canonical refs)
    /// before mutating any internal map so a late invalid alias never leaves partial
    /// state or tombstones. Duplicate [`CanonicalRef`] registrations are tombstoned
    /// and return [`CanonicalRefErrorKind::AmbiguousRef`]; colliding aliases and bare
    /// leaves across distinct canonical refs are tombstoned across both tables so
    /// subsequent lookups fail closed as ambiguous regardless of insertion order.
    pub fn register(
        &mut self,
        resolved: ResolvedNativeRef,
        aliases: &[&str],
    ) -> Result<(), CanonicalRefError> {
        validate_token(
            &resolved.native_uid,
            "native_uid",
            CanonicalRefErrorKind::InvalidNativeUid,
            false,
        )?;
        let mut validated_aliases: Vec<&str> = Vec::with_capacity(aliases.len());
        let mut seen_aliases: HashSet<&str> = HashSet::with_capacity(aliases.len());
        for &alias in aliases {
            let valid = validate_token(alias, "alias", CanonicalRefErrorKind::InvalidRef, false)?;
            if valid.contains(':') {
                return Err(CanonicalRefError::new(
                    CanonicalRefErrorKind::InvalidRef,
                    format!("alias must not contain ':': {valid:?}"),
                ));
            }
            if seen_aliases.insert(valid) {
                validated_aliases.push(valid);
            }
        }
        let canonical = resolved.canonical.clone();
        if self.by_canonical.contains_key(&canonical)
            || self.ambiguous_canonical.contains(&canonical)
        {
            self.ambiguous_canonical.insert(canonical.clone());
            self.by_canonical.remove(&canonical);
            return Err(CanonicalRefError::new(
                CanonicalRefErrorKind::AmbiguousRef,
                format!(
                    "duplicate canonical ref registration: {:?}",
                    canonical.formatted()
                ),
            ));
        }
        self.by_canonical.insert(canonical.clone(), resolved);
        Self::record_index_key(&mut self.by_leaf, &mut self.by_alias, &canonical.key, &canonical);
        for validated_alias in validated_aliases {
            Self::record_index_key(&mut self.by_alias, &mut self.by_leaf, validated_alias, &canonical);
        }
        Ok(())
    }

    pub fn lookup_canonical(
        &self,
        canonical: &CanonicalRef,
    ) -> Result<&ResolvedNativeRef, CanonicalRefError> {
        if self.ambiguous_canonical.contains(canonical) {
            return Err(CanonicalRefError::new(
                CanonicalRefErrorKind::AmbiguousRef,
                format!("ambiguous canonical ref: {:?}", canonical.formatted()),
            ));
        }
        self.by_canonical.get(canonical).ok_or_else(|| {
            CanonicalRefError::new(
                CanonicalRefErrorKind::UnresolvedRef,
                format!("unresolved canonical ref: {:?}", canonical.formatted()),
            )
        })
    }

    /// Resolve `target` uniquely or fail closed with [`CanonicalRefError`].
    pub fn lookup(
        &self,
        target: &str,
        allow_bare_leaf: bool,
    ) -> Result<&ResolvedNativeRef, CanonicalRefError> {
        validate_token(target, "lookup ref", CanonicalRefErrorKind::InvalidRef, false)?;
        let prefix_refs: Vec<&str> = self.known_prefixes.iter().map(String::as_str).collect();
        let (prefix, _) = split_known_prefix(target, &prefix_refs);
        if !prefix.is_empty() {
            let parsed = parse_canonical_ref_with_prefixes(target, &prefix_refs)?;
            return self.lookup_canonical(&parsed);
        }
        let leaf_hits = self.by_leaf.get(target);
        if let Some(alias_hits) = self.by_alias.get(target) {
            if alias_hits.len() > 1 {
                return Err(CanonicalRefError::new(
                    CanonicalRefErrorKind::AmbiguousRef,
                    format!("ambiguous alias ref: {target:?}"),
                ));
            }
            if alias_hits.len() == 1 {
                if let Some(hits) = leaf_hits {
                    if hits.iter().any(|c| c != &alias_hits[0]) {
                        return Err(CanonicalRefError::new(
                            CanonicalRefErrorKind::AmbiguousRef,
                            format!("ambiguous ref across alias and bare leaf: {target:?}"),
                        ));
                    }
                }
                return self.lookup_canonical(&alias_hits[0]);
            }
        }
        if let Some(hits) = leaf_hits {
            if hits.len() > 1 {
                return Err(CanonicalRefError::new(
                    CanonicalRefErrorKind::AmbiguousRef,
                    format!("ambiguous bare-leaf ref: {target:?}"),
                ));
            }
        }
        if target.contains(':') {
            return Err(CanonicalRefError::new(
                CanonicalRefErrorKind::UnknownPrefix,
                format!("unknown or missing canonical ref prefix: {target:?}"),
            ));
        }
        if let Some(hits) = leaf_hits {
            if hits.len() == 1 {
                if !allow_bare_leaf {
                    return Err(CanonicalRefError::new(
                        CanonicalRefErrorKind::UnknownPrefix,
                        format!("unscoped bare-leaf ref rejected: {target:?}"),
                    ));
                }
                return self.lookup_canonical(&hits[0]);
            }
        }
        Err(CanonicalRefError::new(
            CanonicalRefErrorKind::UnresolvedRef,
            format!("unresolved ref: {target:?}"),
        ))
    }

    /// Return the verified native UID for `target` or fail closed with [`CanonicalRefError`].
    pub fn resolve_native_uid(
        &self,
        target: &str,
        allow_bare_leaf: bool,
    ) -> Result<&str, CanonicalRefError> {
        let resolved = self.lookup(target, allow_bare_leaf)?;
        validate_token(
            &resolved.native_uid,
            "native_uid",
            CanonicalRefErrorKind::InvalidNativeUid,
            false,
        )
    }
}
