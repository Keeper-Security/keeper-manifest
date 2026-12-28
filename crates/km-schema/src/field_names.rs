//! Canonical field identity, Unicode-safe collision keys, and reserved system
//! marker label checks shared across all Rust crates.
//!
//! Uses pinned Unicode 17.0.0 NFC normalization, full Unicode case folding
//! (`CaseFolding.txt` status `C` + `F`), category checks (`Cc|Cf|Co|Cn`), and
//! alphanumeric classification (`Lu|Ll|Lt|Lm|Lo|Nd|Nl|No`) for cross-runtime parity.

use serde_json::{Map, Value};

use crate::unicode_casefold::{
    is_alnum_label_char, is_disallowed_label_category, nfc_17, unicode_casefold,
};
use crate::KmError;

/// Primary ownership marker custom field label written on managed records.
pub const PRIMARY_MARKER_LABEL: &str = "keeper_declarative_manager";

/// Cross-engine reserved system marker labels forbidden in user `fields`/`custom`.
pub const RESERVED_SYSTEM_MARKER_LABELS: &[&str] = &[
    "keeper_declarative_manager",
    "_keeper_manifest",
    "__keeper_manifest",
    "keeper_manifest",
    "_keeper_manifest_owner",
    "keeper_declarative_payload",
    "keeper_manifest_policy",
    "keeper_manifest_email",
    "__email_config__",
    "km_policy_payload",
    "__km_mcp_agent_uid",
    "keeper_manifest_sha256",
];

/// Ownership marker subset decoded as declarative ownership metadata.
pub const OWNERSHIP_MARKER_LABELS: &[&str] = &[
    "keeper_declarative_manager",
    "_keeper_manifest",
    "__keeper_manifest",
    "keeper_manifest",
];

const RESERVED_FOLDED_KEYS: &[&str] = &[
    "keeperdeclarativemanager",
    "keepermanifest",
    "keepermanifestowner",
    "keeperdeclarativepayload",
    "keepermanifestpolicy",
    "keepermanifestemail",
    "emailconfig",
    "kmpolicypayload",
    "kmmcpagentuid",
    "keepermanifestsha256",
];

const OWNERSHIP_FOLDED_KEYS: &[&str] = &["keeperdeclarativemanager", "keepermanifest"];

const PRIMARY_FOLDED_KEY: &str = "keeperdeclarativemanager";

/// Returns `true` if `s` contains any Unicode 17.0.0 General Category `Cc`
/// (control), `Cf` (format/invisible/bidi), `Co` (private-use), or `Cn`
/// (unassigned) character disallowed in field labels.
///
/// Note: Rust `char` cannot represent UTF-16 surrogates (`Cs`, `U+D800..=U+DFFF`).
pub fn has_disallowed_control_char(s: &str) -> bool {
    s.chars().any(is_disallowed_label_category)
}

/// Strip a leading `$<type>:` prefix from a field label when present.
///
/// Used when checking system marker reservations so lookalikes such as
/// `$text:keeper_declarative_manager` cannot bypass the reserved list.
pub fn strip_typed_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('$') {
        if let Some(colon_idx) = rest.find(':') {
            let prefix = &rest[..colon_idx];
            if !prefix.is_empty()
                && prefix
                    .chars()
                    .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '-')
            {
                return rest[colon_idx + 1..].trim();
            }
        }
    }
    trimmed
}

/// Normalize a field label via pinned Unicode 17.0.0 NFC, outer whitespace
/// trim, and full Unicode case folding (`CaseFolding.txt` status `C` + `F`).
pub fn normalize_field_label(raw: &str) -> String {
    let nfc = nfc_17(raw);
    unicode_casefold(nfc.trim())
}

/// Fold a string for alphanumeric equivalence: Unicode 17.0.0 NFC -> trim ->
/// full Unicode case folding (`C` + `F`) -> retain `is_alnum_label_char`
/// (`Lu|Ll|Lt|Lm|Lo|Nd|Nl|No`) only.
///
/// Unlike [`canonical_collision_key`], this does not reject invisible/control
/// characters, so reserved-marker checks still catch spoofed labels such as
/// `keeper\u{200b}_declarative_manager`.
pub fn fold_alnum_unicode(raw: &str) -> String {
    normalize_field_label(raw)
        .chars()
        .filter(|&ch| is_alnum_label_char(ch))
        .collect()
}

/// Extract candidate strings for reserved-marker equivalence checks.
///
/// 1. Apply Unicode 17.0.0 NFC and trim outer whitespace; if empty, return no candidates.
/// 2. Always include `normalized`.
/// 3. If `normalized` starts with `$`, append `body = &normalized[1..]`; if `:`
///    appears in `body`, split once into `(field_type, label)` and append both
///    `label.trim()` and `field_type.trim()` when non-empty.
fn marker_candidates(raw: &str) -> (String, Vec<String>) {
    let nfc = nfc_17(raw);
    let normalized = nfc.trim().to_string();
    if normalized.is_empty() {
        return (normalized, Vec::new());
    }
    let mut candidates = vec![normalized.clone()];
    if let Some(body) = normalized.strip_prefix('$') {
        if !body.is_empty() {
            candidates.push(body.to_string());
        }
        if let Some((field_type, label)) = body.split_once(':') {
            let label_trimmed = label.trim();
            if !label_trimmed.is_empty() {
                candidates.push(label_trimmed.to_string());
            }
            let type_trimmed = field_type.trim();
            if !type_trimmed.is_empty() {
                candidates.push(type_trimmed.to_string());
            }
        }
    }
    (normalized, candidates)
}

/// Compute the Unicode-aware alphanumeric collision key for duplicate detection.
///
/// Returns `None` if `raw` is empty/whitespace-only, contains disallowed
/// control/format/private-use characters, or has no alphanumeric characters
/// (e.g. `"---"`).
pub fn canonical_collision_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_disallowed_control_char(trimmed) {
        return None;
    }
    let key = fold_alnum_unicode(trimmed);
    if key.is_empty() {
        None
    } else {
        Some(key)
    }
}

/// Map common UTS #39 Latin homoglyphs (Cyrillic, Greek, Armenian, and Latin
/// compatibility/lookalike letters) to their ASCII Latin skeleton character for
/// reserved-marker spoofing detection. Non-Latin user field labels keep NFC
/// identity via [`canonical_collision_key`].
fn confusable_latin_skeleton_char(ch: char) -> char {
    match ch {
        // Cyrillic lookalikes (lowercase after full Unicode casefold)
        'а' => 'a',
        'в' => 'b',
        'с' => 'c',
        'ԁ' => 'd',
        'е' | 'ё' | 'є' => 'e',
        'ғ' => 'f',
        'ɡ' => 'g',
        'һ' | 'н' => 'h',
        'і' | 'ї' | 'ӏ' => 'i',
        'ј' => 'j',
        'к' | 'қ' => 'k',
        'м' => 'm',
        'о' | 'ө' => 'o',
        'р' => 'p',
        'ԛ' => 'q',
        'г' => 'r',
        'ѕ' => 's',
        'т' => 't',
        'у' => 'y',
        'ѵ' => 'v',
        'ԝ' => 'w',
        'х' => 'x',
        // Greek lookalikes (lowercase after full Unicode casefold)
        'α' => 'a',
        'β' => 'b',
        'ε' => 'e',
        'ζ' => 'z',
        'η' => 'n',
        'ι' => 'i',
        'κ' => 'k',
        'μ' => 'm',
        'ν' => 'v',
        'ο' => 'o',
        'ρ' => 'p',
        'τ' => 't',
        'υ' => 'u',
        'χ' => 'x',
        // Armenian lookalikes
        'ա' => 'u',
        'գ' => 'q',
        'հ' => 'h',
        'ո' => 'n',
        'ս' => 'u',
        'օ' => 'o',
        'ք' => 'p',
        // Latin special/lookalike forms
        'ı' | 'ɩ' => 'i',
        'ȷ' => 'j',
        'ſ' => 's',
        'ℓ' => 'l',
        'ĸ' => 'k',
        'ƿ' => 'p',
        'ɑ' => 'a',
        'ꞵ' => 'b',
        'ϲ' => 'c',
        'ꞓ' => 'e',
        'ꞡ' => 'g',
        'ɪ' => 'i',
        'ɴ' => 'n',
        'ᴏ' => 'o',
        'ʀ' => 'r',
        'ᴛ' => 't',
        'ᴜ' => 'u',
        'ᴠ' => 'v',
        'ᴡ' => 'w',
        'ʏ' => 'y',
        'ᴢ' => 'z',
        other => other,
    }
}

/// NFKC + full Unicode casefold + UTS #39 Latin-confusable skeleton folding for
/// reserved-marker spoofing checks ONLY. Preserves NFC for user field collision keys.
pub fn fold_alnum_confusable(raw: &str) -> String {
    use unicode_normalization::UnicodeNormalization;

    let nfkc: String = raw.trim().nfkc().collect();
    let mut out = String::new();
    for ch in unicode_casefold(&nfkc).chars() {
        let skel = confusable_latin_skeleton_char(ch);
        if is_alnum_label_char(skel) {
            out.push(skel);
        }
    }
    out
}

/// Returns `true` if `raw` (including punctuation, case, invisible-character,
/// NFKC/confusable homoglyph, and `$type:label` / `$label:type` variants) folds
/// into the reserved system marker keys.
pub fn is_reserved_marker_label(raw: &str) -> bool {
    let (_, candidates) = marker_candidates(raw);
    candidates.iter().any(|cand| {
        let folded = fold_alnum_unicode(cand);
        if !folded.is_empty() && RESERVED_FOLDED_KEYS.contains(&folded.as_str()) {
            return true;
        }
        let conf = fold_alnum_confusable(cand);
        !conf.is_empty() && RESERVED_FOLDED_KEYS.contains(&conf.as_str())
    })
}

/// Returns `true` if `raw` (including punctuation, case, invisible-character,
/// and `$type:label` / `$label:type` variants) folds into the declarative
/// ownership marker keys (`keeperdeclarativemanager`, `keepermanifest`).
pub fn is_ownership_marker_label(raw: &str) -> bool {
    let (_, candidates) = marker_candidates(raw);
    candidates.iter().any(|cand| {
        let folded = fold_alnum_unicode(cand);
        !folded.is_empty() && OWNERSHIP_FOLDED_KEYS.contains(&folded.as_str())
    })
}

/// Returns `true` if `raw` (including punctuation, case, invisible-character,
/// and `$type:label` / `$label:type` variants) folds into the primary
/// `keeperdeclarativemanager` marker key rewritten canonically on update.
pub fn is_primary_marker_label(raw: &str) -> bool {
    let (_, candidates) = marker_candidates(raw);
    candidates
        .iter()
        .any(|cand| fold_alnum_unicode(cand) == PRIMARY_FOLDED_KEY)
}

/// Unicode-safe NFC trimmed full-casefold equality for field labels.
pub fn field_label_eq(a: &str, b: &str) -> bool {
    normalize_field_label(a) == normalize_field_label(b)
}

/// Extract a non-empty field label from a JSON object in `label` -> `name` -> `key` order.
pub fn extract_field_label_from_map(obj: &Map<String, Value>) -> Option<&str> {
    for k in ["label", "name", "key"] {
        if let Some(s) = obj.get(k).and_then(Value::as_str) {
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

/// Extract a non-empty field label from a JSON value in `label` -> `name` -> `key` order.
pub fn extract_field_label(entry: &Value) -> Option<&str> {
    entry.as_object().and_then(extract_field_label_from_map)
}

/// Extract a field label strictly for validation: rejects explicit string
/// `label`/`name`/`key` values that are empty or whitespace-only instead of
/// silently falling through to a later alias.
pub fn extract_field_label_strict(
    obj: &Map<String, Value>,
    context: &str,
) -> Result<Option<String>, KmError> {
    for k in ["label", "name", "key"] {
        if let Some(v) = obj.get(k) {
            if v.is_null() {
                continue;
            }
            let Some(s) = v.as_str() else {
                return Err(KmError::schema(format!(
                    "{context}.{k} must be a string"
                )));
            };
            if s.trim().is_empty() {
                return Err(KmError::schema(format!(
                    "{context}.{k} must not be empty or whitespace-only"
                )));
            }
            return Ok(Some(s.to_string()));
        }
    }
    Ok(None)
}

/// Validate a user-declared field/custom label and return its canonical
/// collision key on success.
pub fn validate_field_label(raw: &str, context: &str) -> Result<String, KmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(KmError::schema(format!(
            "{context} must not be empty or whitespace-only"
        )));
    }
    if has_disallowed_control_char(raw) {
        return Err(KmError::schema(format!(
            "{context} contains disallowed control, format, private-use, or unassigned Unicode character"
        )));
    }
    if is_reserved_marker_label(trimmed) {
        return Err(KmError::schema(format!(
            "{context} '{trimmed}' is a reserved system marker label and cannot be set by user manifests"
        )));
    }
    canonical_collision_key(trimmed).ok_or_else(|| {
        KmError::schema(format!(
            "{context} '{trimmed}' must contain at least one Unicode letter or digit"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unicode_casefold::UNICODE_VERSION;

    #[test]
    fn unicode_disallowed_categories_cover_cf_cn_co_cc() {
        assert_eq!(UNICODE_VERSION, "17.0.0");
        let disallowed = [
            "API\u{00AD}Key", // Cf: SOFT HYPHEN
            "API\u{061C}Key", // Cf: ARABIC LETTER MARK
            "API\u{180E}Key", // Cf: MONGOLIAN VOWEL SEPARATOR
            "API\u{200B}Key", // Cf: ZERO WIDTH SPACE
            "API\u{0378}Key", // Cn: unassigned
            "API\u{E000}Key", // Co: private use
            "API\u{0007}Key", // Cc: control (BEL)
        ];
        for label in disallowed {
            assert!(
                has_disallowed_control_char(label),
                "expected disallowed category for {:?}",
                label
            );
            assert_eq!(
                canonical_collision_key(label),
                None,
                "expected None collision key for {:?}",
                label
            );
            assert!(
                validate_field_label(label, "custom[0].label").is_err(),
                "expected validate_field_label error for {:?}",
                label
            );
        }
        assert!(is_disallowed_label_category('\u{00AD}'));
        assert!(is_disallowed_label_category('\u{061C}'));
        assert!(is_disallowed_label_category('\u{180E}'));
        assert!(is_disallowed_label_category('\u{200B}'));
        assert!(is_disallowed_label_category('\u{0378}'));
        assert!(is_disallowed_label_category('\u{E000}'));
        assert!(is_disallowed_label_category('\u{0007}'));
        assert!(is_disallowed_label_category('\u{F0000}'));
        assert!(is_disallowed_label_category('\u{10FFFD}'));
        assert!(!is_disallowed_label_category('é'));
        assert!(!is_disallowed_label_category('秘'));
        assert!(!is_disallowed_label_category('ß'));
        assert_eq!(canonical_collision_key("Maße"), canonical_collision_key("Masse"));
        assert_eq!(canonical_collision_key("é"), canonical_collision_key("e\u{0301}"));
    }

    #[test]
    fn reserved_marker_blocks_owner_and_nfkc_confusable_spoofs_while_preserving_non_latin() {
        // Explicit `_keeper_manifest_owner` must be rejected.
        assert!(is_reserved_marker_label("_keeper_manifest_owner"));
        assert!(validate_field_label("_keeper_manifest_owner", "custom[0].label").is_err());

        // NFKC fullwidth & compatibility variants must be rejected.
        assert!(is_reserved_marker_label("ｋｅｅｐｅｒ_ｍａｎｉｆｅｓｔ"));
        assert!(is_reserved_marker_label("＿ｋｅｅｐｅｒ＿ｍａｎｉｆｅｓｔ＿ｏｗｎｅｒ"));
        assert!(is_reserved_marker_label("𝐤𝐞𝐞𝐩𝐞𝐫_𝐝𝐞𝐜𝐥𝐚𝐫𝐚𝐭𝐢𝐯𝐞_𝐦𝐚𝐧𝐚𝐠𝐞𝐫"));

        // Cyrillic & Greek homoglyphs must be rejected by reserved-marker checks.
        // Cyrillic `е`, `о`, `а`, `с`, `р`, `і`.
        assert!(is_reserved_marker_label("_kееpеr_mаnifеst_оwnеr"));
        assert!(is_reserved_marker_label("kееpеr_dесlаrаtіvе_mаnаgеr"));
        // Greek `ο`, `α`, `ε`, `ρ`, `ι`.
        assert!(is_reserved_marker_label("_kεεpεr_mαnιfεst"));

        // Confusable spoof MUST NOT be trusted as an ownership marker on live records.
        assert!(!is_ownership_marker_label("kееpеr_dесlаrаtіvе_mаnаgеr"));
        assert!(is_ownership_marker_label("keeper_declarative_manager"));

        // Non-Latin user labels preserve exact NFC identity.
        assert!(validate_field_label("Пароль", "custom[0].label").is_ok());
        assert!(validate_field_label("秘密", "custom[1].label").is_ok());
        assert_eq!(canonical_collision_key("Пароль").as_deref(), Some("пароль"));
        assert_eq!(canonical_collision_key("秘密").as_deref(), Some("秘密"));
    }
}
