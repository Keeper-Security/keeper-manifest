//! Signed manifest bundles (Ed25519 + Minisign), credential migration converters,
//! and deployment/CI artifact generators for `km-core`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use base64::{
    engine::general_purpose::{STANDARD as BASE64, STANDARD_NO_PAD},
    Engine as _,
};
use km_schema::{validate_manifest_document, KmError, VAULT_FAMILY};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use url::Url;

use crate::{parse_credential_ref, redact_value, utc_timestamp, MANAGER_NAME};

pub const BUNDLE_SCHEMA: &str = "keeper-manifest-bundle.v1";
pub const CYBERARK_DELEGATED_COMMAND: &str =
    "keepercommander.commands.pam_import.cyberark_import.CyberArkPAMImportCommand";

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn cap_err(reason: impl Into<String>, next_action: &str) -> KmError {
    KmError::Capability {
        reason: reason.into(),
        uid_ref: None,
        resource_type: None,
        next_action: Some(next_action.to_string()),
    }
}

fn map_pointer<'a>(map: &'a Map<String, Value>, ptr: &str) -> Option<&'a Value> {
    let mut parts = ptr.trim_start_matches('/').split('/');
    let first = parts.next()?;
    let mut cur = map.get(first)?;
    for seg in parts {
        cur = match cur {
            Value::Object(m) => m.get(seg)?,
            Value::Array(a) => a.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn decode_b64_flexible(raw: &str) -> Result<Vec<u8>, KmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(cap_err(
            "empty base64 payload",
            "provide a non-empty base64-encoded key or signature",
        ));
    }
    BASE64
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .map_err(|_| {
            cap_err(
                "invalid base64 encoding",
                "verify the base64 key or signature string",
            )
        })
}

/// Generate a fresh Ed25519 keypair, returning `(pkcs8_private_key_b64, raw_public_key_32_b64)`.
pub fn generate_ed25519_keypair_pkcs8_b64() -> Result<(String, String), KmError> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| {
        cap_err(
            "failed to generate Ed25519 PKCS#8 keypair",
            "verify system entropy source availability",
        )
    })?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| {
        cap_err(
            "generated PKCS#8 document failed round-trip parse",
            "retry keypair generation",
        )
    })?;
    Ok((
        BASE64.encode(pkcs8.as_ref()),
        BASE64.encode(kp.public_key().as_ref()),
    ))
}

/// Format a 32-byte base64 Ed25519 public key into a Minisign `RW...` public key block.
pub fn encode_minisign_pubkey(
    raw_pubkey_b64: &str,
    key_id: Option<[u8; 8]>,
) -> Result<String, KmError> {
    let (pub_bytes, existing_kid) = extract_ed25519_pubkey_bytes(raw_pubkey_b64)?;
    let kid = key_id.or(existing_kid).unwrap_or_else(|| {
        let digest = Sha256::digest(&pub_bytes);
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        out
    });
    let mut buf = Vec::with_capacity(42);
    buf.extend_from_slice(b"Ed");
    buf.extend_from_slice(&kid);
    buf.extend_from_slice(&pub_bytes);
    Ok(format!(
        "untrusted comment: keeper-manifest ed25519 public key\n{}",
        BASE64.encode(&buf)
    ))
}

/// Extract `(raw_32_byte_pubkey, optional_minisign_key_id)` from:
/// - raw 32-byte base64 public key
/// - Minisign `RW...` public key (single line or preceded by `untrusted comment:`)
/// - 44-byte SPKI DER base64 or PEM public key
pub fn extract_ed25519_pubkey_bytes(pubkey: &str) -> Result<(Vec<u8>, Option<[u8; 8]>), KmError> {
    let lines: Vec<&str> = pubkey
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Err(cap_err(
            "empty Ed25519 public key",
            "provide a base64 32-byte Ed25519 public key or minisign RW... public key",
        ));
    }

    let candidate_b64 = if lines[0].starts_with("-----BEGIN") {
        lines
            .iter()
            .copied()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("")
    } else if lines[0].starts_with("untrusted comment:") {
        if lines.len() < 2 {
            return Err(cap_err(
                "minisign public key missing payload line",
                "include the RW... base64 line after untrusted comment",
            ));
        }
        lines[1].to_string()
    } else {
        lines[0].to_string()
    };

    let raw = decode_b64_flexible(&candidate_b64)?;
    if raw.len() == 32 {
        return Ok((raw, None));
    }
    if raw.len() == 42 && &raw[..2] == b"Ed" {
        let mut kid = [0u8; 8];
        kid.copy_from_slice(&raw[2..10]);
        return Ok((raw[10..42].to_vec(), Some(kid)));
    }
    if raw.len() == 44 && raw[..12] == ED25519_SPKI_PREFIX {
        return Ok((raw[12..44].to_vec(), None));
    }
    Err(cap_err(
        format!(
            "unsupported Ed25519 public key payload ({} bytes)",
            raw.len()
        ),
        "use a 32-byte base64 Ed25519 public key or 42-byte minisign RW... public key",
    ))
}

/// Sign `message` with a base64-encoded PKCS#8 Ed25519 private key, returning base64 signature.
pub fn sign_bytes_ed25519(pkcs8_b64: &str, message: &[u8]) -> Result<String, KmError> {
    let pkcs8 = zeroize::Zeroizing::new(decode_b64_flexible(pkcs8_b64)?);
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| {
        cap_err(
            "invalid PKCS#8 Ed25519 private key",
            "generate a valid key with generate_ed25519_keypair_pkcs8_b64",
        )
    })?;
    let sig = kp.sign(message);
    Ok(BASE64.encode(sig.as_ref()))
}

/// Verify `message` against `signature` (raw 64-byte base64 OR multi-line Minisign `.minisig`)
/// using `pubkey` (raw 32-byte base64, SPKI DER, OR Minisign `RW...` public key).
pub fn verify_bytes_ed25519(pubkey: &str, message: &[u8], signature: &str) -> Result<(), KmError> {
    let (pub_bytes, expected_kid) = extract_ed25519_pubkey_bytes(pubkey)?;
    let verifier = UnparsedPublicKey::new(&ED25519, &pub_bytes);

    let raw_lines: Vec<&str> = signature
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .collect();
    if raw_lines.is_empty() {
        return Err(cap_err(
            "empty Ed25519 signature",
            "provide a 64-byte base64 signature or minisign sidecar",
        ));
    }

    if raw_lines[0].trim_start().starts_with("untrusted comment:") {
        if raw_lines.len() < 4 {
            return Err(cap_err(
                "malformed minisign signature (expected 4 lines)",
                "re-sign bundle with pure Ed25519 minisign or keeper-manifest",
            ));
        }
        let sig_struct = decode_b64_flexible(raw_lines[1])?;
        if sig_struct.len() != 74 {
            return Err(cap_err(
                "invalid minisign signature payload length",
                "provide a standard 74-byte minisign Ed25519 signature line",
            ));
        }
        if &sig_struct[..2] == b"ED" {
            return Err(cap_err(
                "prehashed minisign (ED / Blake2b-512) is unsupported; pure Ed25519 (Ed) required",
                "sign without prehash mode",
            ));
        }
        if &sig_struct[..2] != b"Ed" {
            return Err(cap_err(
                "unrecognised minisign signature algorithm prefix",
                "use pure Ed25519 minisign (Ed)",
            ));
        }
        if let Some(kid) = expected_kid {
            if sig_struct[2..10] != kid {
                return Err(cap_err(
                    "minisign key ID mismatch between public key and signature",
                    "verify bundle with the matching minisign public key",
                ));
            }
        }
        let primary_sig = &sig_struct[10..74];
        verifier.verify(message, primary_sig).map_err(|_| {
            cap_err(
                "Ed25519 signature verification failed",
                "bundle contents or signature did not match public key",
            )
        })?;

        let trusted_line = raw_lines[2];
        let trusted_suffix = trusted_line
            .strip_prefix("trusted comment: ")
            .or_else(|| trusted_line.strip_prefix("trusted comment:"))
            .ok_or_else(|| {
                cap_err(
                    "minisign missing trusted comment line",
                    "preserve all 4 lines of the .minisig signature",
                )
            })?;
        let global_sig = decode_b64_flexible(raw_lines[3])?;
        let mut global_msg = Vec::with_capacity(64 + trusted_suffix.len());
        global_msg.extend_from_slice(primary_sig);
        global_msg.extend_from_slice(trusted_suffix.as_bytes());
        verifier.verify(&global_msg, &global_sig).map_err(|_| {
            cap_err(
                "minisign trusted comment global signature verification failed",
                "do not modify the trusted comment line in .minisig",
            )
        })?;
        return Ok(());
    }

    let sig_bytes = decode_b64_flexible(raw_lines[0])?;
    if sig_bytes.len() == 74 && &sig_bytes[..2] == b"Ed" {
        if let Some(kid) = expected_kid {
            if sig_bytes[2..10] != kid {
                return Err(cap_err(
                    "minisign key ID mismatch",
                    "verify with matching minisign public key",
                ));
            }
        }
        return verifier
            .verify(message, &sig_bytes[10..74])
            .map_err(|_| {
                cap_err(
                    "Ed25519 signature verification failed",
                    "verify message and public key",
                )
            });
    }
    if sig_bytes.len() != 64 {
        return Err(cap_err(
            format!("invalid Ed25519 signature length ({} bytes)", sig_bytes.len()),
            "provide a 64-byte base64 Ed25519 signature",
        ));
    }
    verifier.verify(message, &sig_bytes).map_err(|_| {
        cap_err(
            "Ed25519 signature verification failed",
            "bundle contents or signature did not match public key",
        )
    })
}

fn validate_bundle_rel_path(path: &str) -> Result<String, KmError> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.starts_with('/')
        || km_schema::has_invisible_or_control_char(trimmed)
    {
        return Err(KmError::manifest(format!(
            "invalid bundle file path {path:?}: must be a clean relative POSIX path without ':', control, or invisible characters"
        )));
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.iter().any(|seg| seg.is_empty() || *seg == "." || *seg == "..") {
        return Err(KmError::manifest(format!(
            "unsafe bundle file path {path:?}: path traversal segments are forbidden"
        )));
    }
    if let Some(bad_seg) = parts
        .iter()
        .find(|seg| km_schema::is_windows_reserved_device_name(seg))
    {
        return Err(KmError::manifest(format!(
            "unsafe bundle file path {path:?}: reserved Windows device name {bad_seg:?}"
        )));
    }
    Ok(parts.join("/"))
}

/// Normalize a single path segment using full Unicode NFKC equivalence and full Unicode
/// casefolding (CaseFolding.txt C+F semantics).
///
/// Matches Python's exact full-string order:
/// `NFKC(NFKC(segment).casefold())`.
///
/// Running `NFKC` first (rather than `NFKD`) is required for multi-scalar combining-mark
/// sequences such as Greek `U+03AC U+0345 U+0301` (`ᾴ́`) vs `U+03AC U+03AF` (`άί`),
/// where precomposed compatibility scalars must be formed before full C+F expansion
/// changes combining classes (for example `U+1FB4` -> `U+03AC U+03B9`).
pub fn unicode_casefold_nfkc(segment: &str) -> String {
    let mut folded = String::with_capacity(segment.len());
    for ch in segment.nfkc() {
        match ch {
            // Full Unicode CaseFolding.txt (C+F) deltas for NFKC-fixed scalars where
            // Rust's char::to_lowercase() differs from full casefold().
            '\u{00DF}' | '\u{1E9E}' => folded.push_str("ss"),
            '\u{01F0}' => folded.push_str("\u{006A}\u{030C}"),
            '\u{0345}' => folded.push('\u{03B9}'),
            '\u{0390}' => folded.push_str("\u{03B9}\u{0308}\u{0301}"),
            '\u{03B0}' => folded.push_str("\u{03C5}\u{0308}\u{0301}"),
            '\u{03C2}' => folded.push('\u{03C3}'),
            // Cherokee CaseFolding.txt C mappings (lowercase folds to uppercase)
            '\u{13F8}'..='\u{13FD}' => {
                folded.push(char::from_u32(ch as u32 - 8).unwrap_or(ch));
            }
            '\u{AB70}'..='\u{ABBF}' => {
                folded.push(char::from_u32(ch as u32 - (0xAB70 - 0x13A0)).unwrap_or(ch));
            }
            '\u{13A0}'..='\u{13F5}' => folded.push(ch),
            // Historic Cyrillic small letters (CaseFolding.txt C mappings)
            '\u{1C80}' => folded.push('\u{0432}'),
            '\u{1C81}' => folded.push('\u{0434}'),
            '\u{1C82}' => folded.push('\u{043E}'),
            '\u{1C83}' => folded.push('\u{0441}'),
            '\u{1C84}' | '\u{1C85}' => folded.push('\u{0442}'),
            '\u{1C86}' => folded.push('\u{044A}'),
            '\u{1C87}' => folded.push('\u{0463}'),
            '\u{1C88}' => folded.push('\u{A64B}'),
            // Latin & Greek Extended F mappings on NFKC-fixed scalars
            '\u{1E96}' => folded.push_str("\u{0068}\u{0331}"),
            '\u{1E97}' => folded.push_str("\u{0074}\u{0308}"),
            '\u{1E98}' => folded.push_str("\u{0077}\u{030A}"),
            '\u{1E99}' => folded.push_str("\u{0079}\u{030A}"),
            '\u{1F50}' => folded.push_str("\u{03C5}\u{0313}"),
            '\u{1F52}' => folded.push_str("\u{03C5}\u{0313}\u{0300}"),
            '\u{1F54}' => folded.push_str("\u{03C5}\u{0313}\u{0301}"),
            '\u{1F56}' => folded.push_str("\u{03C5}\u{0313}\u{0342}"),
            '\u{1F80}'..='\u{1F87}' => {
                let base = char::from_u32(0x1F00 + (ch as u32 - 0x1F80)).unwrap_or(ch);
                folded.push(base);
                folded.push('\u{03B9}');
            }
            '\u{1F88}'..='\u{1F8F}' => {
                let base = char::from_u32(0x1F00 + (ch as u32 - 0x1F88)).unwrap_or(ch);
                folded.push(base);
                folded.push('\u{03B9}');
            }
            '\u{1F90}'..='\u{1F97}' => {
                let base = char::from_u32(0x1F20 + (ch as u32 - 0x1F90)).unwrap_or(ch);
                folded.push(base);
                folded.push('\u{03B9}');
            }
            '\u{1F98}'..='\u{1F9F}' => {
                let base = char::from_u32(0x1F20 + (ch as u32 - 0x1F98)).unwrap_or(ch);
                folded.push(base);
                folded.push('\u{03B9}');
            }
            '\u{1FA0}'..='\u{1FA7}' => {
                let base = char::from_u32(0x1F60 + (ch as u32 - 0x1FA0)).unwrap_or(ch);
                folded.push(base);
                folded.push('\u{03B9}');
            }
            '\u{1FA8}'..='\u{1FAF}' => {
                let base = char::from_u32(0x1F60 + (ch as u32 - 0x1FA8)).unwrap_or(ch);
                folded.push(base);
                folded.push('\u{03B9}');
            }
            '\u{1FB2}' => folded.push_str("\u{1F70}\u{03B9}"),
            '\u{1FB3}' | '\u{1FBC}' => folded.push_str("\u{03B1}\u{03B9}"),
            '\u{1FB4}' => folded.push_str("\u{03AC}\u{03B9}"),
            '\u{1FB6}' => folded.push_str("\u{03B1}\u{0342}"),
            '\u{1FB7}' => folded.push_str("\u{03B1}\u{0342}\u{03B9}"),
            '\u{1FC2}' => folded.push_str("\u{1F74}\u{03B9}"),
            '\u{1FC3}' | '\u{1FCC}' => folded.push_str("\u{03B7}\u{03B9}"),
            '\u{1FC4}' => folded.push_str("\u{03AE}\u{03B9}"),
            '\u{1FC6}' => folded.push_str("\u{03B7}\u{0342}"),
            '\u{1FC7}' => folded.push_str("\u{03B7}\u{0342}\u{03B9}"),
            '\u{1FD2}' => folded.push_str("\u{03B9}\u{0308}\u{0300}"),
            '\u{1FD6}' => folded.push_str("\u{03B9}\u{0342}"),
            '\u{1FD7}' => folded.push_str("\u{03B9}\u{0308}\u{0342}"),
            '\u{1FE2}' => folded.push_str("\u{03C5}\u{0308}\u{0300}"),
            '\u{1FE4}' => folded.push_str("\u{03C1}\u{0313}"),
            '\u{1FE6}' => folded.push_str("\u{03C5}\u{0342}"),
            '\u{1FE7}' => folded.push_str("\u{03C5}\u{0308}\u{0342}"),
            '\u{1FF2}' => folded.push_str("\u{1F7C}\u{03B9}"),
            '\u{1FF3}' | '\u{1FFC}' => folded.push_str("\u{03C9}\u{03B9}"),
            '\u{1FF4}' => folded.push_str("\u{03CE}\u{03B9}"),
            '\u{1FF6}' => folded.push_str("\u{03C9}\u{0342}"),
            '\u{1FF7}' => folded.push_str("\u{03C9}\u{0342}\u{03B9}"),
            _ => {
                for lc in ch.to_lowercase() {
                    folded.push(lc);
                }
            }
        }
    }
    folded.nfkc().collect()
}

fn bundle_path_collision_key(path: &str) -> String {
    path.split('/')
        .map(unicode_casefold_nfkc)
        .collect::<Vec<_>>()
        .join("/")
}

fn track_bundle_path_unique(
    norm_path: &str,
    fold_files: &mut BTreeSet<String>,
    fold_dirs: &mut BTreeSet<String>,
    label: &str,
) -> Result<(), KmError> {
    if is_reserved_bundle_metadata_path(norm_path) {
        return Err(KmError::manifest(format!(
            "reserved bundle metadata path in {label}: {norm_path}"
        )));
    }
    let fold_key = bundle_path_collision_key(norm_path);
    if fold_dirs.contains(&fold_key) {
        return Err(KmError::manifest(format!(
            "case-colliding file/directory path conflict in {label}: {norm_path}"
        )));
    }
    if !fold_files.insert(fold_key.clone()) {
        return Err(KmError::manifest(format!(
            "case-colliding duplicate entry in {label}: {norm_path}"
        )));
    }
    let mut prefix = String::new();
    let segs: Vec<&str> = fold_key.split('/').collect();
    for seg in &segs[..segs.len().saturating_sub(1)] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if fold_files.contains(&prefix) {
            return Err(KmError::manifest(format!(
                "case-colliding file/directory path conflict in {label}: {norm_path}"
            )));
        }
        fold_dirs.insert(prefix.clone());
    }
    Ok(())
}

/// Create a deterministic `keeper-manifest-bundle.v1` JSON bundle over `files`,
/// computing `SHA256SUMS.txt` and optionally signing with an Ed25519 PKCS#8 key.
pub fn create_manifest_bundle(
    bundle_name: &str,
    files: &[(String, Vec<u8>)],
    signing_key_pkcs8_b64: Option<&str>,
) -> Result<Value, KmError> {
    let clean_name = bundle_name.trim();
    if clean_name.is_empty() {
        return Err(KmError::manifest("bundle_name must be non-empty"));
    }
    if files.is_empty() {
        return Err(KmError::manifest("bundle must include at least one file"));
    }

    let mut ordered: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut fold_files: BTreeSet<String> = BTreeSet::new();
    let mut fold_dirs: BTreeSet<String> = BTreeSet::new();
    for (raw_path, content) in files {
        let norm_path = validate_bundle_rel_path(raw_path)?;
        if ordered.contains_key(&norm_path) {
            return Err(KmError::manifest(format!(
                "duplicate bundle file path: {norm_path}"
            )));
        }
        track_bundle_path_unique(&norm_path, &mut fold_files, &mut fold_dirs, "bundle")?;
        ordered.insert(norm_path, content.clone());
    }

    let mut sums_text = String::new();
    let mut file_entries = Vec::with_capacity(ordered.len());
    for (path, content) in &ordered {
        let digest = sha256_hex(content);
        sums_text.push_str(&format!("{digest}  {path}\n"));
        file_entries.push(json!({
            "path": path,
            "sha256": digest,
            "size": content.len(),
            "content_b64": BASE64.encode(content),
        }));
    }
    let bundle_sha256 = sha256_hex(sums_text.as_bytes());

    let (signed, signature_b64, public_key_b64, minisign_pubkey) =
        if let Some(sk_b64) = signing_key_pkcs8_b64 {
            let kp = parse_ed25519_keypair(sk_b64)?;
            let pub_b64 = BASE64.encode(kp.public_key().as_ref());
            let mini_pub = encode_minisign_pubkey(&pub_b64, None)?;
            let sig = kp.sign(sums_text.as_bytes());
            (
                true,
                Value::String(BASE64.encode(sig.as_ref())),
                Value::String(pub_b64),
                Value::String(mini_pub),
            )
        } else {
            (false, Value::Null, Value::Null, Value::Null)
        };

    Ok(json!({
        "schema": BUNDLE_SCHEMA,
        "bundle_name": clean_name,
        "generated_at": utc_timestamp(),
        "bundle_sha256": bundle_sha256,
        "sha256sums": sums_text,
        "files": file_entries,
        "signed": signed,
        "signature_b64": signature_b64,
        "public_key_b64": public_key_b64,
        "minisign_pubkey": minisign_pubkey,
    }))
}

fn parse_ed25519_keypair(raw_key: &str) -> Result<Ed25519KeyPair, KmError> {
    let trimmed = raw_key.trim();
    let stripped = zeroize::Zeroizing::new(if trimmed.starts_with("-----BEGIN") {
        trimmed
            .lines()
            .filter(|l| !l.trim_start().starts_with("-----"))
            .collect::<String>()
    } else {
        trimmed.to_string()
    });
    let bytes = zeroize::Zeroizing::new(decode_b64_flexible(&stripped).or_else(|_| {
        hex::decode(stripped.trim()).map_err(|_| {
            cap_err(
                "invalid Ed25519 signing key encoding",
                "provide base64, PEM, or hex Ed25519 private key",
            )
        })
    })?);

    if let Ok(kp) = Ed25519KeyPair::from_pkcs8(&bytes) {
        return Ok(kp);
    }
    if let Ok(kp) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&bytes) {
        return Ok(kp);
    }
    // Standard OpenSSL / Python `cryptography` 48-byte PKCS#8 v1 Ed25519 DER:
    // 30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20 <32-byte seed>
    const PKCS8_V1_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    if bytes.len() == 48 && bytes[..16] == PKCS8_V1_PREFIX {
        if let Ok(kp) = Ed25519KeyPair::from_seed_unchecked(&bytes[16..48]) {
            return Ok(kp);
        }
    }
    // Raw 32-byte Ed25519 seed (or 64-byte seed||pubkey)
    if bytes.len() == 32 || bytes.len() == 64 {
        if let Ok(kp) = Ed25519KeyPair::from_seed_unchecked(&bytes[..32]) {
            return Ok(kp);
        }
    }
    // Fallback scan for OID 1.3.101.112 (`06 03 2b 65 70 04 22 04 20`) inside PKCS#8 DER
    const ED25519_OID_OCTET: [u8; 9] = [0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    if let Some(pos) = bytes
        .windows(ED25519_OID_OCTET.len())
        .position(|w| w == ED25519_OID_OCTET)
    {
        let seed_start = pos + ED25519_OID_OCTET.len();
        if bytes.len() >= seed_start + 32 {
            if let Ok(kp) = Ed25519KeyPair::from_seed_unchecked(&bytes[seed_start..seed_start + 32])
            {
                return Ok(kp);
            }
        }
    }

    Err(cap_err(
        "invalid PKCS#8 Ed25519 signing key",
        "provide a valid Ed25519 PKCS#8 (v1 or v2), PEM, or 32-byte seed signing key",
    ))
}

/// Generate a fresh Ed25519 keypair returning `(pkcs8_v2_base64, public_key_base64, minisign_pubkey)`.
pub fn generate_bundle_signing_keypair() -> Result<(String, String, String), KmError> {
    let (pkcs8_b64, pub_b64) = generate_ed25519_keypair_pkcs8_b64()?;
    let mini_pub = encode_minisign_pubkey(&pub_b64, None)?;
    Ok((pkcs8_b64, pub_b64, mini_pub))
}

/// Verify a `keeper-manifest-bundle.v1` JSON object (checksums, `SHA256SUMS.txt` coverage,
/// `bundle_sha256`, and optional/required Ed25519 or Minisign signature).
pub fn verify_manifest_bundle(
    bundle: &Value,
    pubkey: Option<&str>,
    require_signature: bool,
) -> Result<Value, KmError> {
    let obj = bundle
        .as_object()
        .ok_or_else(|| KmError::schema("bundle must be a JSON object"))?;
    let schema = obj.get("schema").and_then(Value::as_str).unwrap_or("");
    if schema != BUNDLE_SCHEMA {
        return Err(KmError::schema(format!(
            "unsupported bundle schema {schema:?}; expected {BUNDLE_SCHEMA:?}"
        )));
    }
    let bundle_name = obj
        .get("bundle_name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| KmError::manifest("bundle missing non-empty bundle_name"))?;
    let sha256sums = obj
        .get("sha256sums")
        .and_then(Value::as_str)
        .ok_or_else(|| KmError::manifest("bundle missing sha256sums"))?;
    let declared_bundle_sha = obj
        .get("bundle_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| KmError::manifest("bundle missing bundle_sha256"))?;
    let actual_bundle_sha = sha256_hex(sha256sums.as_bytes());
    if actual_bundle_sha != declared_bundle_sha {
        return Err(KmError::manifest(format!(
            "bundle_sha256 mismatch: expected {declared_bundle_sha}, computed {actual_bundle_sha}"
        )));
    }

    let mut expected_sums: BTreeMap<String, String> = BTreeMap::new();
    let mut sums_fold_files: BTreeSet<String> = BTreeSet::new();
    let mut sums_fold_dirs: BTreeSet<String> = BTreeSet::new();
    for line in sha256sums.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (digest, rel_path) = line
            .split_once("  ")
            .ok_or_else(|| KmError::manifest(format!("malformed SHA256SUMS entry: {line:?}")))?;
        let norm_path = validate_bundle_rel_path(rel_path)?;
        if expected_sums.contains_key(&norm_path) {
            return Err(KmError::manifest("duplicate entry in sha256sums"));
        }
        track_bundle_path_unique(
            &norm_path,
            &mut sums_fold_files,
            &mut sums_fold_dirs,
            "sha256sums",
        )?;
        expected_sums.insert(norm_path, digest.trim().to_lowercase());
    }

    let files = obj
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| KmError::manifest("bundle missing files array"))?;
    if files.is_empty() || files.len() != expected_sums.len() {
        return Err(KmError::manifest(
            "bundle files count does not match SHA256SUMS.txt entries",
        ));
    }

    let mut seen_paths = BTreeSet::new();
    let mut files_fold_files = BTreeSet::new();
    let mut files_fold_dirs = BTreeSet::new();
    for item in files {
        let fobj = item
            .as_object()
            .ok_or_else(|| KmError::manifest("bundle file entry must be an object"))?;
        let raw_path = fobj
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| KmError::manifest("bundle file entry missing path"))?;
        let path = validate_bundle_rel_path(raw_path)?;
        if !seen_paths.insert(path.clone()) {
            return Err(KmError::manifest(format!("duplicate file in bundle: {path}")));
        }
        track_bundle_path_unique(
            &path,
            &mut files_fold_files,
            &mut files_fold_dirs,
            "bundle",
        )?;
        let declared_sha = fobj
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| KmError::manifest(format!("bundle file {path} missing sha256")))?
            .to_lowercase();
        let content_b64 = fobj
            .get("content_b64")
            .and_then(Value::as_str)
            .ok_or_else(|| KmError::manifest(format!("bundle file {path} missing content_b64")))?;
        let bytes = decode_b64_flexible(content_b64)?;
        if let Some(sz) = fobj.get("size").and_then(Value::as_u64) {
            if sz as usize != bytes.len() {
                return Err(KmError::manifest(format!(
                    "bundle file {path} size mismatch: declared {sz}, actual {}",
                    bytes.len()
                )));
            }
        }
        let computed = sha256_hex(&bytes);
        if computed != declared_sha {
            return Err(KmError::manifest(format!(
                "SHA-256 mismatch for {path}: declared {declared_sha}, computed {computed}"
            )));
        }
        match expected_sums.get(&path) {
            Some(sum_sha) if *sum_sha == computed => {}
            Some(sum_sha) => {
                return Err(KmError::manifest(format!(
                    "SHA256SUMS mismatch for {path}: sums has {sum_sha}, file has {computed}"
                )));
            }
            None => {
                return Err(KmError::manifest(format!(
                    "bundle file {path} is not listed in SHA256SUMS.txt"
                )));
            }
        }
    }

    let sig_opt = obj
        .get("signature_b64")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let trusted_pk = pubkey.map(str::trim).filter(|s| !s.is_empty());

    if require_signature && (sig_opt.is_none() || trusted_pk.is_none()) {
        return Err(cap_err(
            "signature verification required: bundle must be signed and a trusted public key provided",
            "provide a trusted Ed25519 or minisign RW... public key and signed bundle",
        ));
    }

    let signature_verified = if let Some(pk) = trusted_pk {
        let sig = sig_opt.ok_or_else(|| {
            cap_err(
                "public key provided but bundle is unsigned",
                "sign the bundle with an Ed25519 private key before verification",
            )
        })?;
        verify_bytes_ed25519(pk, sha256sums.as_bytes(), sig)?;
        true
    } else if let (Some(sig), Some(embedded_pk)) = (
        sig_opt,
        obj.get("public_key_b64")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty()),
    ) {
        verify_bytes_ed25519(embedded_pk, sha256sums.as_bytes(), sig)?;
        false
    } else {
        false
    };

    Ok(json!({
        "valid": true,
        "bundle_name": bundle_name,
        "verified_files": files.len(),
        "bundle_sha256": actual_bundle_sha,
        "signature_verified": signature_verified,
    }))
}

fn trim_trailing_slashes_core(path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        if bytes.len() > 1 && bytes.ends_with(b"/") {
            let mut end = bytes.len();
            while end > 1 && bytes[end - 1] == b'/' {
                end -= 1;
            }
            return PathBuf::from(OsStr::from_bytes(&bytes[..end]));
        }
    }
    #[cfg(not(unix))]
    {
        let lossy = path.as_os_str().to_string_lossy();
        if lossy.len() > 1 && (lossy.ends_with('/') || lossy.ends_with('\\')) {
            let trimmed = lossy.trim_end_matches(['/', '\\']);
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    path.to_path_buf()
}

fn read_bundle_child_bytes_nofollow(
    root: &crate::boundaries::fs::DirHandle,
    rel: &str,
    max_bytes: usize,
    label: &str,
) -> Result<Option<Vec<u8>>, KmError> {
    use crate::boundaries::fs::{DirHandle, EntryFileType};

    let clean_rel = validate_bundle_rel_path(rel)?;
    let rel_path = Path::new(&clean_rel);
    let mut comps: Vec<&str> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    KmError::manifest(format!("unsafe bundle file path {rel:?}: non-UTF-8 segment"))
                })?;
                comps.push(s);
            }
            _ => {
                return Err(KmError::manifest(format!(
                    "unsafe bundle file path {rel:?}: non-normal path component"
                )));
            }
        }
    }
    if comps.is_empty() {
        return Err(KmError::manifest("empty bundle relative path"));
    }

    let (leaf, parents) = comps.split_last().expect("non-empty checked");
    let mut cur: Option<DirHandle> = None;
    for seg in parents {
        let dir_ref = cur.as_ref().unwrap_or(root);
        let st = match dir_ref.stat_entry_nofollow(seg, label) {
            Ok(st) => st,
            Err(_) => return Ok(None),
        };
        if st.is_symlink_or_reparse() {
            return Err(KmError::manifest(format!(
                "refusing symlink inside bundle directory: {clean_rel}"
            )));
        }
        if st.file_type != EntryFileType::Dir {
            return Ok(None);
        }
        let next = dir_ref.open_subdir_nofollow(seg, label)?;
        cur = Some(next);
    }

    let parent_ref = cur.as_ref().unwrap_or(root);
    let st = match parent_ref.stat_entry_nofollow(leaf, label) {
        Ok(st) => st,
        Err(_) => return Ok(None),
    };
    if st.is_symlink_or_reparse() {
        return Err(KmError::manifest(format!(
            "refusing symlink inside bundle directory: {clean_rel}"
        )));
    }
    if !st.is_file() {
        return Err(KmError::manifest(format!(
            "bundle entry is not a regular file: {clean_rel}"
        )));
    }
    let bytes = parent_ref.read_regular_nofollow_bounded(leaf, max_bytes, label)?;
    Ok(Some(bytes))
}

fn is_reserved_bundle_metadata_path(rel: &str) -> bool {
    let folded = bundle_path_collision_key(rel);
    matches!(
        folded.as_str(),
        "bundle.json" | "sha256sums.txt" | "sha256sums.txt.sig" | "sha256sums.txt.minisig"
    )
}

fn enumerate_bundle_entries_nofollow(
    root: &crate::boundaries::fs::DirHandle,
) -> Result<(BTreeSet<String>, BTreeSet<String>), KmError> {
    use crate::boundaries::fs::{DirHandle, EntryFileType};

    fn walk(
        dir: &DirHandle,
        prefix: &str,
        files: &mut BTreeSet<String>,
        dirs: &mut BTreeSet<String>,
    ) -> Result<(), KmError> {
        let mut entries = dir.read_dir_nofollow("bundle")?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, _) in entries {
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let st = dir.stat_entry_nofollow(&name, "bundle")?;
            if st.is_symlink_or_reparse() {
                return Err(KmError::manifest(format!(
                    "refusing symlink inside bundle directory: {rel}"
                )));
            }
            match st.file_type {
                EntryFileType::Dir => {
                    dirs.insert(rel.clone());
                    let sub = dir.open_subdir_nofollow(&name, "bundle")?;
                    walk(&sub, &rel, files, dirs)?;
                }
                EntryFileType::File => {
                    files.insert(rel);
                }
                _ => {
                    return Err(KmError::manifest(format!(
                        "refusing non-regular entry inside bundle directory: {rel}"
                    )));
                }
            }
        }
        Ok(())
    }

    let mut files = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    walk(root, "", &mut files, &mut dirs)?;
    Ok((files, dirs))
}

/// Verify an extracted bundle directory on disk (`bundle.json` or `SHA256SUMS.txt` + optional sidecars),
/// rejecting any unlisted files, unexpected subdirectories, symlinks, non-regular entries, or
/// duplicate/path-alias checksum entries.
pub fn verify_bundle_directory(
    bundle_dir: &Path,
    pubkey: Option<&str>,
    strict: bool,
    require_signature: bool,
) -> Result<Value, KmError> {
    verify_bundle_directory_files(bundle_dir, pubkey, strict, require_signature).map(|(v, _)| v)
}

/// Verify an extracted bundle directory on disk and return `(summary, verified_entries)`.
///
/// When `bundle.json` or `SHA256SUMS.txt` is present, `verified_entries` is `Some(entries)`
/// Verified `(relative_path, bytes)` payload list returned by [`verify_bundle_directory_files`].
pub type VerifiedBundleFiles = Vec<(String, Vec<u8>)>;

/// containing the exact verified `(relative_path, bytes)` payload list so callers such as
/// `adopt` never re-scan or re-read unverified files from disk.
pub fn verify_bundle_directory_files(
    bundle_dir: &Path,
    pubkey: Option<&str>,
    strict: bool,
    require_signature: bool,
) -> Result<(Value, Option<VerifiedBundleFiles>), KmError> {
    let clean_bundle_dir = trim_trailing_slashes_core(bundle_dir);
    let root_handle =
        crate::boundaries::fs::DirHandle::open_dir_nofollow(&clean_bundle_dir, "bundle directory")
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("symlink") || msg.contains("ELOOP") {
                    KmError::manifest(format!(
                        "refusing symlinked bundle directory: {}",
                        bundle_dir.display()
                    ))
                } else {
                    KmError::manifest(format!(
                        "bundle directory does not exist: {}",
                        bundle_dir.display()
                    ))
                }
            })?;
    let max_manifest = km_schema::max_manifest_bytes()?;

    if let Some(bundle_json_bytes) =
        read_bundle_child_bytes_nofollow(&root_handle, "bundle.json", max_manifest, "bundle.json")?
    {
        let text = String::from_utf8(bundle_json_bytes)
            .map_err(|e| KmError::manifest(format!("bundle.json is not valid UTF-8: {e}")))?;
        km_schema::check_json_nesting_depth(&text, km_schema::DEFAULT_MAX_PARSE_DEPTH)?;
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| KmError::manifest(format!("invalid bundle.json: {e}")))?;
        let need_sig = strict || require_signature;
        if need_sig {
            if val
                .get("signature_b64")
                .and_then(Value::as_str)
                .is_none_or(|s| s.trim().is_empty())
            {
                return Err(cap_err(
                    "strict verification failed: bundle.json is unsigned",
                    "sign the bundle with an Ed25519 private key before running `verify --strict`",
                ));
            }
            if pubkey.map(str::trim).filter(|s| !s.is_empty()).is_none() {
                return Err(cap_err(
                    "strict verification failed: trusted public key is required",
                    "provide an out-of-band Ed25519 or minisign RW... public key via --signature-pubkey",
                ));
            }
        }
        let summary = verify_manifest_bundle(&val, pubkey, need_sig)?;
        let (actual_files, actual_dirs) = enumerate_bundle_entries_nofollow(&root_handle)?;
        if let Some(extra_dir) = actual_dirs.iter().next() {
            return Err(KmError::manifest(format!(
                "unexpected extra directory in bundle directory: {extra_dir}"
            )));
        }
        for rel in &actual_files {
            if rel != "bundle.json" {
                return Err(KmError::manifest(format!(
                    "unexpected extra file in bundle directory: {rel}"
                )));
            }
        }
        let mut verified_files = Vec::new();
        if let Some(files) = val.get("files").and_then(Value::as_array) {
            for item in files {
                let raw_path = item
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| KmError::manifest("bundle file entry missing path"))?;
                let clean_rel = validate_bundle_rel_path(raw_path)?;
                let content_b64 = item
                    .get("content_b64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        KmError::manifest(format!("bundle file {clean_rel} missing content_b64"))
                    })?;
                let bytes = decode_b64_flexible(content_b64)?;
                verified_files.push((clean_rel, bytes));
            }
        }
        verified_files.sort_by(|a, b| a.0.cmp(&b.0));
        return Ok((summary, Some(verified_files)));
    }

    let Some(sums_bytes) = read_bundle_child_bytes_nofollow(
        &root_handle,
        "SHA256SUMS.txt",
        max_manifest,
        "SHA256SUMS.txt",
    )?
    else {
        if strict || require_signature {
            return Err(KmError::manifest(
                "bundle directory missing SHA256SUMS.txt or bundle.json",
            ));
        }
        return Ok((
            json!({
                "valid": true,
                "verified_files": 0,
                "signature_verified": false,
            }),
            None,
        ));
    };

    let sums_text = String::from_utf8(sums_bytes.clone())
        .map_err(|e| KmError::manifest(format!("SHA256SUMS.txt is not valid UTF-8: {e}")))?;

    let mut listed_files: BTreeSet<String> = BTreeSet::new();
    let mut seen_fold_files: BTreeSet<String> = BTreeSet::new();
    let mut seen_fold_dirs: BTreeSet<String> = BTreeSet::new();
    let mut verified_files: Vec<(String, Vec<u8>)> = Vec::new();
    for line in sums_text.lines().filter(|l| !l.trim().is_empty()) {
        let (expected_hex, rel) = line
            .split_once("  ")
            .ok_or_else(|| KmError::manifest(format!("malformed SHA256SUMS line: {line:?}")))?;
        let clean_rel = validate_bundle_rel_path(rel)?;
        if rel != clean_rel {
            return Err(KmError::manifest(format!(
                "non-canonical bundle file path in SHA256SUMS.txt: {rel:?}"
            )));
        }
        if !listed_files.insert(clean_rel.clone()) {
            return Err(KmError::manifest(format!(
                "duplicate entry in SHA256SUMS.txt: {clean_rel}"
            )));
        }
        track_bundle_path_unique(
            &clean_rel,
            &mut seen_fold_files,
            &mut seen_fold_dirs,
            "SHA256SUMS.txt",
        )?;
        let data =
            read_bundle_child_bytes_nofollow(&root_handle, &clean_rel, 64 * 1024 * 1024, "bundle file")
                .map_err(|_| KmError::manifest(format!("missing or unsafe bundle file: {clean_rel}")))?
                .ok_or_else(|| KmError::manifest(format!("missing bundle file: {clean_rel}")))?;
        let actual_hex = sha256_hex(&data);
        if actual_hex != expected_hex.trim().to_lowercase() {
            return Err(KmError::manifest(format!(
                "SHA-256 mismatch for {clean_rel}: expected {expected_hex}, got {actual_hex}"
            )));
        }
        verified_files.push((clean_rel, data));
    }
    let verified_count = verified_files.len();

    let mut found_sig: Option<(&'static str, Vec<u8>)> = None;
    for sig_rel in ["SHA256SUMS.txt.minisig", "SHA256SUMS.txt.sig"] {
        if let Some(sig_bytes) =
            read_bundle_child_bytes_nofollow(&root_handle, sig_rel, max_manifest, sig_rel)?
        {
            if found_sig.is_some() {
                return Err(KmError::manifest(
                    "bundle directory contains multiple signature sidecars (SHA256SUMS.txt.minisig and SHA256SUMS.txt.sig)",
                ));
            }
            found_sig = Some((sig_rel, sig_bytes));
        }
    }

    let (actual_files, actual_dirs) = enumerate_bundle_entries_nofollow(&root_handle)?;
    let mut allowed_files: BTreeSet<String> = listed_files.clone();
    allowed_files.insert("SHA256SUMS.txt".to_string());
    if let Some((sig_rel, _)) = &found_sig {
        allowed_files.insert((*sig_rel).to_string());
    }
    let mut allowed_dirs: BTreeSet<String> = BTreeSet::new();
    for rel in &listed_files {
        let mut cur = Path::new(rel).parent();
        while let Some(parent) = cur {
            let s = parent.to_string_lossy();
            if s.is_empty() {
                break;
            }
            allowed_dirs.insert(s.into_owned());
            cur = parent.parent();
        }
    }
    for rel in &actual_dirs {
        if !allowed_dirs.contains(rel) {
            return Err(KmError::manifest(format!(
                "unexpected extra directory in bundle directory: {rel}"
            )));
        }
    }
    for rel in &actual_files {
        if !allowed_files.contains(rel) {
            return Err(KmError::manifest(format!(
                "unexpected extra file in bundle directory: {rel}"
            )));
        }
    }

    let trusted_pk = pubkey.map(str::trim).filter(|s| !s.is_empty());

    if (strict || require_signature) && (found_sig.is_none() || trusted_pk.is_none()) {
        if found_sig.is_none() {
            return Err(cap_err(
                "strict verification failed: SHA256SUMS.txt has no signature sidecar",
                "sign the bundle or provide SHA256SUMS.txt.minisig/.sig before running `verify --strict`",
            ));
        }
        return Err(cap_err(
            "signature verification required: missing signature sidecar or trusted public key",
            "provide SHA256SUMS.txt.minisig/.sig and a trusted Ed25519/minisign public key",
        ));
    }

    let signature_verified = if let Some(pk) = trusted_pk {
        let (_, sig_bytes) = found_sig.ok_or_else(|| {
            cap_err(
                "public key provided but SHA256SUMS signature sidecar is missing",
                "sign SHA256SUMS.txt before running verification",
            )
        })?;
        let sig_text = String::from_utf8(sig_bytes)
            .map_err(|e| KmError::manifest(format!("bundle signature is not valid UTF-8: {e}")))?;
        verify_bytes_ed25519(pk, &sums_bytes, &sig_text)?;
        true
    } else {
        false
    };

    verified_files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((
        json!({
            "valid": true,
            "verified_files": verified_count,
            "bundle_sha256": sha256_hex(&sums_bytes),
            "signature_verified": signature_verified,
        }),
        Some(verified_files),
    ))
}

// ---------------------------------------------------------------------------
// Shared Migration Helpers
// ---------------------------------------------------------------------------

fn slugify_uid_part(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "secret".to_string()
    } else {
        trimmed.to_string()
    }
}

fn disambiguate_uid_ref(prefix: &str, slug: &str, raw_id: &str, seen: &mut BTreeSet<String>) -> String {
    let candidate = format!("{prefix}.{slug}");
    if candidate.len() <= 128 && seen.insert(candidate.clone()) {
        return candidate;
    }
    let suffix = &sha256_hex(raw_id.as_bytes())[..12];
    let max_slug_len = 128usize.saturating_sub(prefix.len() + 14).max(1);
    let short_slug: String = slug.chars().take(max_slug_len).collect();
    let mut disambiguated = format!("{prefix}.{}.{suffix}", short_slug.trim_matches('_'));
    let mut counter = 2u32;
    while !seen.insert(disambiguated.clone()) {
        disambiguated = format!("{prefix}.{suffix}.{counter}");
        counter += 1;
    }
    disambiguated
}

fn dedup_field_labels(fields: &mut [Value]) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for item in fields.iter_mut() {
        let Some(obj) = item.as_object_mut() else {
            continue;
        };
        let Some(lbl) = obj.get("label").and_then(Value::as_str).map(str::to_string) else {
            continue;
        };
        if lbl.is_empty() {
            continue;
        }
        let entry = counts.entry(lbl.clone()).or_insert(0);
        *entry += 1;
        if *entry > 1 {
            obj.insert("label".to_string(), Value::String(format!("{lbl}_{entry}")));
        }
    }
}

fn infer_kv_field_type(key: &str, val: &str) -> &'static str {
    let lower = key.to_ascii_lowercase();
    if lower.contains("user") || lower == "login" || lower.ends_with("_login") {
        "login"
    } else if lower.contains("pass") || lower.contains("pwd") {
        "password"
    } else if lower.contains("url")
        || lower.contains("uri")
        || lower.contains("endpoint")
        || val.starts_with("http://")
        || val.starts_with("https://")
    {
        "url"
    } else if lower.contains("email") {
        "email"
    } else if lower.contains("secret")
        || lower.contains("token")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("private_key")
        || lower.ends_with("_key")
    {
        "secret"
    } else {
        "text"
    }
}

fn normalize_folder_ref(folder_ref: Option<&str>) -> Result<Option<String>, KmError> {
    let Some(raw) = folder_ref.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Some(rest) = raw.strip_prefix("keeper-vault-sharing:folders:") {
        if rest.trim().is_empty() {
            return Err(KmError::reference(
                "folder_ref slug after keeper-vault-sharing:folders: must be non-empty",
                Some(raw.to_string()),
            ));
        }
        return Ok(Some(raw.to_string()));
    }
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('-');
    if trimmed.is_empty() {
        return Err(KmError::reference(
            "invalid empty folder_ref",
            Some(raw.to_string()),
        ));
    }
    Ok(Some(format!("keeper-vault-sharing:folders:{trimmed}")))
}

fn emit_validated_vault_manifest(
    records: Vec<Value>,
    source: &str,
    mut extra: Map<String, Value>,
) -> Result<(String, Value), KmError> {
    let doc = json!({
        "schema": VAULT_FAMILY,
        "records": records,
    });
    validate_manifest_document(&doc)?;
    let yaml = serde_yaml::to_string(&doc)
        .map_err(|e| KmError::manifest(format!("failed serializing manifest YAML: {e}")))?;

    let mut uid_map = Map::new();
    if let Some(arr) = doc.get("records").and_then(Value::as_array) {
        for rec in arr {
            if let Some(uid_ref) = rec.get("uid_ref").and_then(Value::as_str) {
                uid_map.insert(uid_ref.to_string(), Value::String("PASTE_UID_HERE".into()));
            }
        }
    }

    let mut summary = Map::new();
    summary.insert("schema".into(), Value::String(VAULT_FAMILY.into()));
    summary.insert("source".into(), Value::String(source.into()));
    summary.insert("record_count".into(), json!(uid_map.len()));
    summary.insert("uid_map".into(), Value::Object(uid_map));
    summary.append(&mut extra);
    Ok((yaml, Value::Object(summary)))
}

// ---------------------------------------------------------------------------
// Migrate Converters
// ---------------------------------------------------------------------------

fn parse_dotenv_rhs(rhs: &str, line_no: usize) -> Result<String, KmError> {
    let trimmed = rhs.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => {
                        return Err(KmError::manifest(format!(
                            "unterminated escape sequence in .env at line {line_no}"
                        )));
                    }
                }
            } else if ch == '"' {
                let tail = chars.as_str().trim();
                if !tail.is_empty() && !tail.starts_with('#') {
                    return Err(KmError::manifest(format!(
                        "unexpected trailing characters after quoted value at line {line_no}"
                    )));
                }
                closed = true;
                break;
            } else {
                out.push(ch);
            }
        }
        if !closed {
            return Err(KmError::manifest(format!(
                "unterminated double-quoted value in .env at line {line_no}"
            )));
        }
        return Ok(out);
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let Some((body, tail)) = rest.split_once('\'') else {
            return Err(KmError::manifest(format!(
                "unterminated single-quoted value in .env at line {line_no}"
            )));
        };
        let tail_trim = tail.trim();
        if !tail_trim.is_empty() && !tail_trim.starts_with('#') {
            return Err(KmError::manifest(format!(
                "unexpected trailing characters after single-quoted value at line {line_no}"
            )));
        }
        return Ok(body.to_string());
    }
    let without_comment = match trimmed.find(" #") {
        Some(idx) => trimmed[..idx].trim_end(),
        None => trimmed,
    };
    Ok(without_comment.to_string())
}

fn is_env_placeholder(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return true;
    }
    if (t.starts_with("${") && t.ends_with('}')) || (t.starts_with('<') && t.ends_with('>')) {
        return true;
    }
    matches!(
        t.to_ascii_lowercase().as_str(),
        "change_me" | "changeme" | "todo" | "fixme" | "replace_me" | "your_secret_here"
    )
}

/// Convert dotenv text into a Tier-2 `keeper-vault.v1` manifest referencing `value_env_ref`
/// (`env:KEY`), ensuring zero raw secret values ever enter the YAML or summary JSON.
pub fn migrate_from_env(text: &str, folder_ref: Option<&str>) -> Result<(String, Value), KmError> {
    let norm_folder = normalize_folder_ref(folder_ref)?;

    let mut ordered_keys: Vec<String> = Vec::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    let mut skipped_placeholders = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((raw_key, raw_rhs)) = body.split_once('=') else {
            return Err(KmError::manifest(format!(
                "malformed .env assignment at line {line_no} (missing '=')"
            )));
        };
        let key = raw_key.trim();
        crate::validate_export_env_name(key, &format!("migrate from-env line {line_no}"))?;
        let parsed_rhs = parse_dotenv_rhs(raw_rhs, line_no)?;
        let placeholder = is_env_placeholder(&parsed_rhs);
        drop(parsed_rhs);
        if placeholder {
            skipped_placeholders += 1;
            continue;
        }
        if seen_keys.insert(key.to_string()) {
            ordered_keys.push(key.to_string());
        }
    }

    let mut seen_uids = BTreeSet::new();
    let mut records = Vec::with_capacity(ordered_keys.len());
    for key in &ordered_keys {
        let slug = slugify_uid_part(key);
        let uid_ref = disambiguate_uid_ref("ksm.env", &slug, key, &mut seen_uids);
        let mut rec = Map::new();
        rec.insert("uid_ref".into(), Value::String(uid_ref));
        rec.insert("title".into(), Value::String(key.clone()));
        rec.insert("type".into(), Value::String("login".into()));
        if let Some(ref fref) = norm_folder {
            rec.insert("folder_ref".into(), Value::String(fref.clone()));
        }
        rec.insert(
            "fields".into(),
            json!([
                { "type": "login", "value": [key] },
                { "type": "password", "value_env_ref": format!("env:{key}") }
            ]),
        );
        rec.insert(
            "custom".into(),
            json!([
                { "type": "text", "label": "original_key", "value": [key] }
            ]),
        );
        records.push(Value::Object(rec));
    }

    let mut extra = Map::new();
    extra.insert("tier".into(), Value::String("tier2_env_ref".into()));
    extra.insert("keys".into(), json!(ordered_keys));
    extra.insert("skipped_placeholders".into(), json!(skipped_placeholders));
    emit_validated_vault_manifest(records, "env", extra)
}

/// Convert a 1Password JSON / `.1pux` `export.data` payload into a `keeper-vault.v1` manifest.
pub fn migrate_from_1password(json_text: &str) -> Result<(String, Value), KmError> {
    if json_text.len() > km_schema::DEFAULT_MAX_MANIFEST_BYTES {
        return Err(KmError::manifest(format!(
            "1Password export exceeds byte limit ({} bytes)",
            km_schema::DEFAULT_MAX_MANIFEST_BYTES
        )));
    }
    km_schema::check_json_nesting_depth(json_text, km_schema::DEFAULT_MAX_PARSE_DEPTH)?;
    let root: Value = serde_json::from_str(json_text)
        .map_err(|e| KmError::manifest(format!("invalid 1Password JSON: {e}")))?;

    let mut vault_items: Vec<(String, &Map<String, Value>)> = Vec::new();
    if let Some(arr) = root.as_array() {
        for v in arr {
            let obj = v
                .as_object()
                .ok_or_else(|| KmError::manifest("1Password item entry must be a JSON object"))?;
            vault_items.push(("default".into(), obj));
        }
    } else if let Some(obj) = root.as_object() {
        if let Some(accounts) = obj.get("accounts").and_then(Value::as_array) {
            for acc in accounts {
                if let Some(vaults) = acc.get("vaults").and_then(Value::as_array) {
                    for vlt in vaults {
                        let vname = vlt
                            .pointer("/attrs/name")
                            .or_else(|| vlt.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("default")
                            .to_string();
                        if let Some(items) = vlt.get("items").and_then(Value::as_array) {
                            for it in items {
                                if let Some(iobj) = it.as_object() {
                                    vault_items.push((vname.clone(), iobj));
                                }
                            }
                        }
                    }
                }
            }
        } else if let Some(vaults) = obj.get("vaults").and_then(Value::as_array) {
            for vlt in vaults {
                let vname = vlt
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("default")
                    .to_string();
                if let Some(items) = vlt.get("items").and_then(Value::as_array) {
                    for it in items {
                        if let Some(iobj) = it.as_object() {
                            vault_items.push((vname.clone(), iobj));
                        }
                    }
                }
            }
        } else if let Some(items) = obj.get("items").and_then(Value::as_array) {
            for it in items {
                let iobj = it
                    .as_object()
                    .ok_or_else(|| KmError::manifest("1Password item must be an object"))?;
                vault_items.push(("default".into(), iobj));
            }
        } else {
            vault_items.push(("default".into(), obj));
        }
    } else {
        return Err(KmError::manifest("1Password export must be a JSON object or array"));
    }

    let mut seen_uids = BTreeSet::new();
    let mut vault_names = BTreeSet::new();
    let mut records = Vec::with_capacity(vault_items.len());

    for (vname, item) in vault_items {
        vault_names.insert(vname.clone());
        let cat_raw = item
            .get("categoryUuid")
            .or_else(|| item.get("category"))
            .and_then(Value::as_str)
            .unwrap_or("login")
            .to_ascii_lowercase();
        if cat_raw == "006"
            || cat_raw == "document"
            || map_pointer(item, "/details/documentAttributes")
                .is_some_and(|v| !v.is_null())
            || ["files", "file", "attachments"].iter().any(|k| {
                item.get(*k)
                    .or_else(|| map_pointer(item, &format!("/details/{k}")))
                    .is_some_and(|v| match v {
                        Value::Null => false,
                        Value::Array(a) => !a.is_empty(),
                        Value::Object(m) => !m.is_empty(),
                        _ => true,
                    })
            })
        {
            return Err(KmError::manifest(
                "1Password document items and file attachments require a separate file migration",
            ));
        }

        let record_type = match cat_raw.as_str() {
            "003" | "secure_note" | "securenote" | "secure note" => "encryptedNotes",
            "002" | "credit_card" | "creditcard" | "credit card" => "bankCard",
            _ => "login",
        };
        let title = map_pointer(item, "/overview/title")
            .or_else(|| item.get("title"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("1Password Item")
            .to_string();
        let item_id = item
            .get("uuid")
            .or_else(|| item.get("id"))
            .and_then(Value::as_str)
            .unwrap_or(&title);
        let slug = format!("{}.{}", slugify_uid_part(&vname), slugify_uid_part(&title));
        let uid_ref = disambiguate_uid_ref("onepassword", &slug, item_id, &mut seen_uids);

        let mut fields: Vec<Value> = Vec::new();
        let mut custom: Vec<Value> = Vec::new();

        if let Some(lfields) = map_pointer(item, "/details/loginFields").and_then(Value::as_array) {
            for lf in lfields {
                let Some(val) = lf.get("value").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                    continue;
                };
                let desig = lf
                    .get("designation")
                    .or_else(|| lf.get("fieldType"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let ftype = if desig.contains("user") {
                    "login"
                } else if desig.contains("pass") || desig == "p" {
                    "password"
                } else {
                    infer_kv_field_type(
                        lf.get("name").and_then(Value::as_str).unwrap_or("secret"),
                        val,
                    )
                };
                if ftype == "text" {
                    let lbl = lf.get("name").and_then(Value::as_str).unwrap_or("field");
                    custom.push(json!({ "type": "text", "label": lbl, "value": [val] }));
                } else {
                    fields.push(json!({ "type": ftype, "value": [val] }));
                }
            }
        }

        let mut raw_field_lists: Vec<&Vec<Value>> = Vec::new();
        if let Some(top_f) = item.get("fields").and_then(Value::as_array) {
            raw_field_lists.push(top_f);
        }
        if let Some(sections) = map_pointer(item, "/details/sections").and_then(Value::as_array) {
            for sec in sections {
                if let Some(sf) = sec.get("fields").and_then(Value::as_array) {
                    raw_field_lists.push(sf);
                }
            }
        }
        for flist in raw_field_lists {
            for f in flist {
                let lbl = f
                    .get("label")
                    .or_else(|| f.get("title"))
                    .or_else(|| f.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("field");
                let val_str = f
                    .get("value")
                    .and_then(|v| match v {
                        Value::String(s) => Some(s.clone()),
                        Value::Object(m) => m
                            .values()
                            .find_map(Value::as_str)
                            .map(str::to_string),
                        _ => None,
                    })
                    .unwrap_or_default();
                if val_str.is_empty() {
                    continue;
                }
                let purpose = f
                    .get("purpose")
                    .or_else(|| f.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let ftype = if purpose == "username" {
                    "login"
                } else if purpose == "password" || purpose == "concealed" {
                    "password"
                } else if purpose == "notes" {
                    "multiline"
                } else {
                    infer_kv_field_type(lbl, &val_str)
                };
                if ftype == "text" {
                    custom.push(json!({ "type": "text", "label": lbl, "value": [val_str] }));
                } else {
                    fields.push(json!({ "type": ftype, "label": lbl, "value": [val_str] }));
                }
            }
        }

        if let Some(url_str) = map_pointer(item, "/overview/url")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            fields.push(json!({ "type": "url", "value": [url_str] }));
        } else if let Some(urls) = item
            .get("urls")
            .or_else(|| map_pointer(item, "/overview/URLs"))
            .and_then(Value::as_array)
        {
            if let Some(u) = urls
                .iter()
                .find_map(|u| u.get("href").or_else(|| u.get("url")).and_then(Value::as_str))
                .filter(|s| !s.is_empty())
            {
                fields.push(json!({ "type": "url", "value": [u] }));
            }
        }

        if let Some(notes) = map_pointer(item, "/details/notesPlain")
            .or_else(|| item.get("notesPlain"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if record_type == "encryptedNotes" {
                fields.push(json!({ "type": "note", "value": [notes] }));
            } else {
                custom.push(json!({ "type": "multiline", "label": "notes", "value": [notes] }));
            }
        }

        if fields.is_empty() {
            fields.push(json!({ "type": "password", "generate": true }));
        }
        dedup_field_labels(&mut fields);
        dedup_field_labels(&mut custom);

        let mut rec = Map::new();
        rec.insert("uid_ref".into(), Value::String(uid_ref));
        rec.insert("title".into(), Value::String(title));
        rec.insert("type".into(), Value::String(record_type.into()));
        rec.insert("fields".into(), Value::Array(fields));
        if !custom.is_empty() {
            rec.insert("custom".into(), Value::Array(custom));
        }
        records.push(Value::Object(rec));
    }

    let mut extra = Map::new();
    extra.insert("vaults".into(), json!(vault_names));
    emit_validated_vault_manifest(records, "1password", extra)
}

/// Convert a HashiCorp Vault KV export JSON payload into a `keeper-vault.v1` manifest.
pub fn migrate_from_hashicorp_vault(json_text: &str) -> Result<(String, Value), KmError> {
    if json_text.len() > km_schema::DEFAULT_MAX_MANIFEST_BYTES {
        return Err(KmError::manifest(format!(
            "HashiCorp Vault export exceeds byte limit ({} bytes)",
            km_schema::DEFAULT_MAX_MANIFEST_BYTES
        )));
    }
    km_schema::check_json_nesting_depth(json_text, km_schema::DEFAULT_MAX_PARSE_DEPTH)?;
    let root: Value = serde_json::from_str(json_text)
        .map_err(|e| KmError::manifest(format!("invalid HashiCorp Vault JSON: {e}")))?;

    let mut entries: Vec<(String, Map<String, Value>)> = Vec::new();
    if let Some(arr) = root.as_array() {
        for item in arr {
            let obj = item
                .as_object()
                .ok_or_else(|| KmError::manifest("Vault export list entry must be an object"))?;
            let path = obj
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| KmError::manifest("Vault export entry missing path"))?
                .to_string();
            let kv = obj
                .get("values")
                .or_else(|| map_pointer(obj, "/data/data"))
                .or_else(|| obj.get("data"))
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            entries.push((path, kv));
        }
    } else if let Some(obj) = root.as_object() {
        if let Some(arr) = obj.get("secrets").and_then(Value::as_array) {
            for item in arr {
                let iobj = item
                    .as_object()
                    .ok_or_else(|| KmError::manifest("Vault secret entry must be an object"))?;
                let path = iobj
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("secret/default")
                    .to_string();
                let kv = iobj
                    .get("values")
                    .or_else(|| map_pointer(iobj, "/data/data"))
                    .or_else(|| iobj.get("data"))
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                entries.push((path, kv));
            }
        } else if let Some(kv) = map_pointer(obj, "/data/data").and_then(Value::as_object) {
            let path = obj
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("secret/item")
                .to_string();
            entries.push((path, kv.clone()));
        } else {
            for (path, val) in obj {
                let kv = val.as_object().ok_or_else(|| {
                    KmError::manifest(format!(
                        "Vault path {path:?} must map to a JSON key-value object"
                    ))
                })?;
                entries.push((path.clone(), kv.clone()));
            }
        }
    } else {
        return Err(KmError::manifest("Vault export must be a JSON object or array"));
    }

    let mut seen_uids = BTreeSet::new();
    let mut paths_out = Vec::with_capacity(entries.len());
    let mut records = Vec::with_capacity(entries.len());

    for (path, kv) in entries {
        let clean_path = path.trim_matches('/');
        paths_out.push(clean_path.to_string());
        let slug = clean_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(slugify_uid_part)
            .collect::<Vec<_>>()
            .join(".");
        let uid_ref = disambiguate_uid_ref(
            "vault",
            if slug.is_empty() { "secret" } else { &slug },
            clean_path,
            &mut seen_uids,
        );

        let mut fields = Vec::new();
        let mut custom = vec![json!({
            "type": "text",
            "label": "vault_path",
            "value": [clean_path],
        })];

        for (k, v) in &kv {
            let rendered = match v {
                Value::Null => continue,
                Value::String(s) => s.clone(),
                other => serde_json::to_string(other).unwrap_or_default(),
            };
            let ftype = infer_kv_field_type(k, &rendered);
            if ftype == "text" {
                custom.push(json!({ "type": "text", "label": k, "value": [rendered] }));
            } else {
                fields.push(json!({ "type": ftype, "label": k, "value": [rendered] }));
            }
        }
        if fields.is_empty() {
            fields.push(json!({ "type": "password", "generate": true }));
        }
        dedup_field_labels(&mut fields);
        dedup_field_labels(&mut custom);

        records.push(json!({
            "uid_ref": uid_ref,
            "title": format!("Vault {clean_path}"),
            "type": "login",
            "fields": fields,
            "custom": custom,
        }));
    }

    let mut extra = Map::new();
    extra.insert("paths".into(), json!(paths_out));
    emit_validated_vault_manifest(records, "hashicorp_vault", extra)
}

/// Convert Kubernetes `Secret` (or `List`/`SecretList`) YAML/JSON (including multi-doc `---`)
/// into a `keeper-vault.v1` manifest.
pub fn migrate_from_k8s_secret(yaml_or_json: &str) -> Result<(String, Value), KmError> {
    if yaml_or_json.trim().is_empty() {
        return Err(KmError::manifest("empty Kubernetes Secret input"));
    }
    km_schema::check_yaml_alias_budget(yaml_or_json)?;

    let mut secret_objs: Vec<Value> = Vec::new();
    for doc_de in serde_yaml::Deserializer::from_str(yaml_or_json) {
        let doc = Value::deserialize(doc_de)
            .map_err(|e| KmError::manifest(format!("invalid Kubernetes YAML/JSON: {e}")))?;
        if doc.is_null() {
            continue;
        }
        let kind = doc.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind == "Secret" {
            secret_objs.push(doc);
        } else if (kind == "List" || kind == "SecretList")
            && doc.get("items").and_then(Value::as_array).is_some()
        {
            if let Some(items) = doc.get("items").and_then(Value::as_array) {
                for item in items {
                    if item.get("kind").and_then(Value::as_str) == Some("Secret") {
                        secret_objs.push(item.clone());
                    }
                }
            }
        } else {
            return Err(KmError::manifest(format!(
                "unsupported Kubernetes resource kind {kind:?}; expected \"Secret\""
            )));
        }
    }

    if secret_objs.is_empty() {
        return Err(KmError::manifest(
            "no Kubernetes Secret resources found in input",
        ));
    }

    let mut seen_uids = BTreeSet::new();
    let mut records = Vec::new();
    let mut namespaces = BTreeSet::new();

    for sec in &secret_objs {
        let ns = sec
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("default");
        let name = sec
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| KmError::manifest("Kubernetes Secret missing metadata.name"))?;
        namespaces.insert(ns.to_string());

        let mut kv_pairs: BTreeMap<String, String> = BTreeMap::new();
        if let Some(data_map) = sec.get("data").and_then(Value::as_object) {
            for (k, v) in data_map {
                let Some(b64_str) = v.as_str() else {
                    continue;
                };
                let raw_bytes = if b64_str.trim().is_empty() {
                    Vec::new()
                } else {
                    decode_b64_flexible(b64_str).map_err(|_| {
                        KmError::manifest(format!(
                            "invalid base64 in Kubernetes Secret {ns}/{name} key {k:?}"
                        ))
                    })?
                };
                kv_pairs.insert(k.clone(), String::from_utf8_lossy(&raw_bytes).into_owned());
            }
        }
        if let Some(sdata_map) = sec.get("stringData").and_then(Value::as_object) {
            for (k, v) in sdata_map {
                let Some(raw_str) = v.as_str() else {
                    continue;
                };
                if raw_str.contains("$(") && raw_str.contains(')') {
                    continue;
                }
                kv_pairs.insert(k.clone(), raw_str.to_string());
            }
        }

        for (key, secret_val) in kv_pairs {
            let slug = format!(
                "{}.{}.{}",
                slugify_uid_part(ns),
                slugify_uid_part(name),
                slugify_uid_part(&key)
            );
            let raw_id = format!("{ns}/{name}/{key}");
            let uid_ref = disambiguate_uid_ref("k8s", &slug, &raw_id, &mut seen_uids);
            records.push(json!({
                "uid_ref": uid_ref,
                "title": format!("Kubernetes {ns}/{name}: {key}"),
                "type": "login",
                "fields": [
                    { "type": "login", "value": [key] },
                    { "type": "password", "value": [secret_val] }
                ],
                "custom": [
                    { "type": "text", "label": "namespace", "value": [ns] },
                    { "type": "text", "label": "secret", "value": [name] }
                ]
            }));
        }
    }

    let mut extra = Map::new();
    extra.insert("namespaces".into(), json!(namespaces));
    extra.insert("secret_resources".into(), json!(secret_objs.len()));
    emit_validated_vault_manifest(records, "kubernetes", extra)
}

/// Convert exported cloud secret JSON (`aws`, `azure`, or `gcp`) into a `keeper-vault.v1` manifest.
pub fn migrate_from_cloud_secrets(
    provider: &str,
    json_text: &str,
) -> Result<(String, Value), KmError> {
    let prov = provider.trim().to_ascii_lowercase();
    if !matches!(prov.as_str(), "aws" | "azure" | "gcp") {
        return Err(KmError::schema(format!(
            "unsupported cloud secrets provider {provider:?}; expected \"aws\", \"azure\", or \"gcp\""
        )));
    }

    if json_text.len() > km_schema::DEFAULT_MAX_MANIFEST_BYTES {
        return Err(KmError::manifest(format!(
            "{prov} secrets export exceeds byte limit ({} bytes)",
            km_schema::DEFAULT_MAX_MANIFEST_BYTES
        )));
    }
    km_schema::check_json_nesting_depth(json_text, km_schema::DEFAULT_MAX_PARSE_DEPTH)?;
    let root: Value = serde_json::from_str(json_text)
        .map_err(|e| KmError::manifest(format!("invalid {prov} secrets JSON: {e}")))?;

    let items: Vec<&Value> = if let Some(arr) = root.as_array() {
        arr.iter().collect()
    } else if let Some(obj) = root.as_object() {
        if let Some(arr) = obj
            .get("secrets")
            .or_else(|| obj.get("Parameters"))
            .or_else(|| obj.get("SecretList"))
            .or_else(|| obj.get("value"))
            .and_then(Value::as_array)
        {
            arr.iter().collect()
        } else {
            vec![&root]
        }
    } else {
        return Err(KmError::manifest(
            "cloud secrets export must be a JSON array or object",
        ));
    };

    let mut seen_uids = BTreeSet::new();
    let mut records = Vec::with_capacity(items.len());

    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| KmError::manifest("cloud secret item must be a JSON object"))?;
        let name = obj
            .get("name")
            .or_else(|| obj.get("Name"))
            .or_else(|| obj.get("secret_id"))
            .or_else(|| obj.get("id"))
            .or_else(|| obj.get("ARN"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| KmError::manifest("cloud secret entry missing name/id"))?;

        let val_node = obj
            .get("value")
            .or_else(|| obj.get("Value"))
            .or_else(|| obj.get("SecretString"))
            .or_else(|| obj.get("SecretBinary"))
            .or_else(|| map_pointer(obj, "/payload/data"));
        let Some(secret_node) = val_node.filter(|v| !v.is_null()) else {
            return Err(KmError::manifest(format!(
                "{prov} secret {name:?} is metadata-only (missing secret value)"
            )));
        };

        let is_binary = obj.get("SecretBinary").is_some_and(|v| !v.is_null())
            || obj.get("value_type").and_then(Value::as_str) == Some("binary");

        let mut fields: Vec<Value> = Vec::new();
        let mut custom: Vec<Value> = Vec::new();

        if is_binary {
            let b64_str = secret_node.as_str().ok_or_else(|| {
                KmError::manifest(format!("binary secret {name:?} must be base64 string"))
            })?;
            decode_b64_flexible(b64_str)?;
            fields.push(json!({ "type": "multiline", "label": "secret_binary_b64", "value": [b64_str] }));
            custom.push(json!({ "type": "text", "label": "content_encoding", "value": ["base64"] }));
        } else if let Some(s) = secret_node.as_str() {
            if prov == "aws"
                && s.trim_start().starts_with('{')
                && km_schema::check_json_nesting_depth(s, km_schema::DEFAULT_MAX_PARSE_DEPTH)
                    .is_ok()
            {
                if let Ok(Value::Object(kv)) = serde_json::from_str::<Value>(s) {
                    for (k, v) in kv {
                        let vs = match v {
                            Value::Null => continue,
                            Value::String(st) => st,
                            other => serde_json::to_string(&other).unwrap_or_default(),
                        };
                        let ft = infer_kv_field_type(&k, &vs);
                        if ft == "text" {
                            custom.push(json!({ "type": "text", "label": k, "value": [vs] }));
                        } else {
                            fields.push(json!({ "type": ft, "label": k, "value": [vs] }));
                        }
                    }
                }
            }
            if fields.is_empty() {
                fields.push(json!({ "type": "login", "value": [name] }));
                fields.push(json!({ "type": "password", "value": [s] }));
            }
        } else if let Some(kv) = secret_node.as_object() {
            for (k, v) in kv {
                let vs = match v {
                    Value::Null => continue,
                    Value::String(st) => st.clone(),
                    other => serde_json::to_string(other).unwrap_or_default(),
                };
                let ft = infer_kv_field_type(k, &vs);
                if ft == "text" {
                    custom.push(json!({ "type": "text", "label": k, "value": [vs] }));
                } else {
                    fields.push(json!({ "type": ft, "label": k, "value": [vs] }));
                }
            }
        } else {
            let rendered = serde_json::to_string(secret_node).unwrap_or_default();
            fields.push(json!({ "type": "password", "value": [rendered] }));
        }

        if fields.is_empty() {
            fields.push(json!({ "type": "password", "generate": true }));
        }

        let (prefix, title) = match prov.as_str() {
            "aws" => {
                let src = obj
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| {
                        if obj.contains_key("ARN") || obj.contains_key("SecretString") {
                            "secretsmanager"
                        } else if name.starts_with('/') {
                            "ssm"
                        } else {
                            "secretsmanager"
                        }
                    });
                if let Some(arn) = obj.get("arn").or_else(|| obj.get("ARN")).and_then(Value::as_str) {
                    custom.push(json!({ "type": "text", "label": "aws_arn", "value": [arn] }));
                }
                (format!("aws.{src}"), format!("AWS {src}: {name}"))
            }
            "azure" => {
                if let Some(ct) = obj
                    .get("content_type")
                    .or_else(|| obj.get("contentType"))
                    .and_then(Value::as_str)
                {
                    custom.push(json!({ "type": "text", "label": "content_type", "value": [ct] }));
                }
                if let Some(id) = obj.get("id").and_then(Value::as_str) {
                    custom.push(json!({ "type": "text", "label": "azure_secret_id", "value": [id] }));
                }
                ("azure".to_string(), format!("Azure Key Vault: {name}"))
            }
            _ => {
                let sid = obj
                    .get("secret_id")
                    .or_else(|| obj.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or(name);
                custom.push(json!({ "type": "text", "label": "gcp_secret_id", "value": [sid] }));
                ("gcp".to_string(), format!("GCP Secret Manager: {name}"))
            }
        };

        dedup_field_labels(&mut fields);
        dedup_field_labels(&mut custom);

        let uid_ref = disambiguate_uid_ref(&prefix, &slugify_uid_part(name), name, &mut seen_uids);
        let mut rec = Map::new();
        rec.insert("uid_ref".into(), Value::String(uid_ref));
        rec.insert("title".into(), Value::String(title));
        rec.insert("type".into(), Value::String("login".into()));
        rec.insert("fields".into(), Value::Array(fields));
        if !custom.is_empty() {
            rec.insert("custom".into(), Value::Array(custom));
        }
        records.push(Value::Object(rec));
    }

    let mut extra = Map::new();
    extra.insert("provider".into(), Value::String(prov.clone()));
    emit_validated_vault_manifest(records, &prov, extra)
}

/// Build a validated `pam-environment.v1` stub YAML and read-only CyberArk import proposal JSON
/// (matching Commander `CyberArkPAMImportCommand` kwargs and MCP `propose_cyberark_import`).
#[allow(clippy::too_many_arguments)]
pub fn build_cyberark_import_proposal(
    pvwa_host: &str,
    username: Option<&str>,
    folder: Option<&str>,
    safes: Option<&str>,
    folder_mode: Option<&str>,
    dry_run: bool,
    verify_ssl: bool,
    timeout: i64,
) -> Result<(String, Value), KmError> {
    let raw_server = pvwa_host.trim();
    if raw_server.is_empty() {
        return Err(KmError::manifest("CyberArk pvwa_host/server is required"));
    }
    let url_input = if raw_server.contains("://") {
        raw_server.to_string()
    } else {
        format!("https://{raw_server}")
    };
    let parsed = Url::parse(&url_input).map_err(|_| {
        KmError::manifest("CyberArk server requires a valid bare host or HTTPS origin URL")
    })?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(KmError::manifest(
            "CyberArk server requires a bare host or HTTPS origin URL without path, query, or credentials",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| KmError::manifest("CyberArk server missing hostname"))?;
    let netloc = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };

    if folder.is_some_and(|f| !f.trim().is_empty()) {
        return Err(cap_err(
            "pinned native CyberArk importer does not support: shared_folder",
            "omit folder/shared_folder or use folder_mode (safe, ksm, exact, flat)",
        ));
    }
    let raw_mode = folder_mode.unwrap_or("safe").trim();
    let mode = match raw_mode {
        "single" => "flat",
        "per_safe" => "safe",
        other => other,
    };
    if !matches!(mode, "safe" | "ksm" | "exact" | "flat") {
        return Err(KmError::manifest(format!(
            "unsupported CyberArk folder_mode {raw_mode:?}; expected safe, ksm, exact, or flat"
        )));
    }
    if timeout <= 0 {
        return Err(KmError::manifest("CyberArk timeout must be a positive integer"));
    }

    let mut kwargs = Map::new();
    kwargs.insert("server".into(), Value::String(netloc.clone()));
    kwargs.insert("folder_mode".into(), Value::String(mode.into()));
    kwargs.insert("dry_run".into(), Value::Bool(dry_run));
    kwargs.insert("no_verify_ssl".into(), Value::Bool(!verify_ssl));
    kwargs.insert("yes".into(), Value::Bool(true));
    if let Some(s) = safes.map(str::trim).filter(|s| !s.is_empty()) {
        kwargs.insert("safes".into(), Value::String(s.into()));
    }
    if let Some(u) = username.map(str::trim).filter(|s| !s.is_empty()) {
        kwargs.insert("username".into(), Value::String(u.into()));
    }
    kwargs.insert("timeout".into(), json!(timeout));

    let stub_name = format!("cyberark-{}", slugify_uid_part(host).replace('_', "-"));
    let stub_doc = json!({
        "schema": "pam-environment.v1",
        "version": "1",
        "name": stub_name,
        "pam_configurations": [
            {
                "uid_ref": format!("pam.cfg.{}", slugify_uid_part(host)),
                "title": format!("CyberArk Imported PAM Configuration ({netloc})"),
                "environment": "local"
            }
        ]
    });
    validate_manifest_document(&stub_doc)?;
    let stub_yaml = serde_yaml::to_string(&stub_doc)
        .map_err(|e| KmError::manifest(format!("failed serializing PAM stub YAML: {e}")))?;

    let proposal = json!({
        "source": "cyberark",
        "delegated_command": CYBERARK_DELEGATED_COMMAND,
        "action": "cyberark-import",
        "kwargs": kwargs,
        "manifest_stub": stub_doc,
        "applied": false,
        "mock_provider_only": true,
    });
    Ok((stub_yaml, proposal))
}

fn parse_csv_rows(csv_text: &str) -> Result<Vec<Map<String, Value>>, KmError> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut cur_row: Vec<String> = Vec::new();
    let mut cur_field = String::new();
    let mut in_quotes = false;
    let mut chars = csv_text.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur_field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur_field.push(ch);
            }
        } else {
            match ch {
                '"' => in_quotes = true,
                ',' => {
                    cur_row.push(cur_field.trim().to_string());
                    cur_field.clear();
                }
                '\n' => {
                    cur_row.push(cur_field.trim().to_string());
                    cur_field.clear();
                    if cur_row.iter().any(|c| !c.is_empty()) {
                        rows.push(std::mem::take(&mut cur_row));
                    } else {
                        cur_row.clear();
                    }
                }
                '\r' => {}
                other => cur_field.push(other),
            }
        }
    }
    if in_quotes {
        return Err(KmError::manifest("unterminated quoted field in CyberArk CSV"));
    }
    if !cur_field.trim().is_empty() || !cur_row.is_empty() {
        cur_row.push(cur_field.trim().to_string());
        if cur_row.iter().any(|c| !c.is_empty()) {
            rows.push(cur_row);
        }
    }
    if rows.len() < 2 {
        return Err(KmError::manifest(
            "CyberArk CSV must include a header row and at least one account row",
        ));
    }

    let headers: Vec<String> = rows[0]
        .iter()
        .map(|h| match h.trim().to_ascii_lowercase().as_str() {
            "accountid" | "account_id" | "id" => "id".into(),
            "accountname" | "account_name" | "name" | "title" => "name".into(),
            "username" | "user_name" | "user" | "login" => "userName".into(),
            "address" | "hostname" | "host" => "address".into(),
            "safename" | "safe_name" | "safe" => "safeName".into(),
            "platformid" | "platform_id" | "platform" => "platformId".into(),
            "password" | "secret" => "password".into(),
            _ => h.trim().to_string(),
        })
        .collect();

    let mut out = Vec::with_capacity(rows.len() - 1);
    for (row_idx, r) in rows.iter().skip(1).enumerate() {
        let mut map = Map::new();
        for (col_idx, cell) in r.iter().enumerate() {
            let Some(hdr) = headers.get(col_idx) else {
                continue;
            };
            if hdr == "password" && cell.is_empty() {
                continue;
            }
            if !cell.is_empty() || hdr == "userName" {
                map.insert(hdr.clone(), Value::String(cell.clone()));
            }
        }
        if !map.contains_key("id") {
            map.insert("id".into(), Value::String(format!("csv-row-{}", row_idx + 1)));
        }
        out.push(map);
    }
    Ok(out)
}

/// Convert CyberArk PVWA connection spec JSON, exported account JSON, or exported account CSV
/// into a validated Keeper manifest YAML + summary/proposal JSON (usable by CLI & MCP `propose_cyberark_import`).
pub fn migrate_from_cyberark(json_or_csv: &str) -> Result<(String, Value), KmError> {
    let trimmed = json_or_csv.trim();
    if trimmed.is_empty() {
        return Err(KmError::manifest("empty CyberArk input"));
    }

    let account_rows: Vec<Map<String, Value>> =
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if trimmed.len() > km_schema::DEFAULT_MAX_MANIFEST_BYTES {
                return Err(KmError::manifest(format!(
                    "CyberArk export exceeds byte limit ({} bytes)",
                    km_schema::DEFAULT_MAX_MANIFEST_BYTES
                )));
            }
            km_schema::check_json_nesting_depth(trimmed, km_schema::DEFAULT_MAX_PARSE_DEPTH)?;
            let parsed: Value = serde_json::from_str(trimmed)
                .map_err(|e| KmError::manifest(format!("invalid CyberArk JSON: {e}")))?;
            if let Some(obj) = parsed.as_object() {
                if (obj.contains_key("pvwa_host") || obj.contains_key("server"))
                    && !obj.contains_key("value")
                    && !obj.contains_key("accounts")
                {
                    let host = obj
                        .get("pvwa_host")
                        .or_else(|| obj.get("server"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let username = obj.get("username").and_then(Value::as_str);
                    let folder = obj
                        .get("folder")
                        .or_else(|| obj.get("shared_folder"))
                        .and_then(Value::as_str);
                    let safes = obj
                        .get("safes")
                        .or_else(|| obj.get("safe_filter"))
                        .and_then(Value::as_str);
                    let folder_mode = obj.get("folder_mode").and_then(Value::as_str);
                    let dry_run = obj.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
                    let verify_ssl = obj
                        .get("verify_ssl")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let timeout = obj.get("timeout").and_then(Value::as_i64).unwrap_or(30);
                    return build_cyberark_import_proposal(
                        host,
                        username,
                        folder,
                        safes,
                        folder_mode,
                        dry_run,
                        verify_ssl,
                        timeout,
                    );
                }
                let arr = obj
                    .get("value")
                    .or_else(|| obj.get("accounts"))
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        KmError::manifest("CyberArk JSON export must contain a value or accounts list")
                    })?;
                arr.iter()
                    .map(|v| {
                        v.as_object().cloned().ok_or_else(|| {
                            KmError::manifest("CyberArk export contains a malformed account entry")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else if let Some(arr) = parsed.as_array() {
                arr.iter()
                    .map(|v| {
                        v.as_object().cloned().ok_or_else(|| {
                            KmError::manifest("CyberArk export contains a malformed account entry")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                return Err(KmError::manifest("unsupported CyberArk JSON root value"));
            }
        } else {
            parse_csv_rows(trimmed)?
        };

    if account_rows.is_empty() {
        return Err(KmError::manifest(
            "CyberArk export must contain at least one account",
        ));
    }

    let mut seen_ids = BTreeSet::new();
    let mut safes_seen = BTreeSet::new();
    let mut records = Vec::with_capacity(account_rows.len());

    for row in &account_rows {
        if ["attachments", "files", "documents"].iter().any(|k| {
            row.get(*k).is_some_and(|v| match v {
                Value::Null | Value::Bool(false) => false,
                Value::Array(a) => !a.is_empty(),
                Value::Object(m) => !m.is_empty(),
                Value::String(s) => !s.is_empty(),
                _ => true,
            })
        }) {
            return Err(KmError::manifest(
                "CyberArk attachments require a separate supported file migration",
            ));
        }

        let id = row
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| KmError::manifest("CyberArk account IDs must be present and unique"))?;
        if !seen_ids.insert(id.to_string()) {
            return Err(KmError::manifest(format!(
                "duplicate CyberArk account ID: {id}"
            )));
        }
        if let Some(safe) = row.get("safeName").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            safes_seen.insert(safe.to_string());
        }

        let uid_ref = format!("cyberark.{}", &sha256_hex(id.as_bytes())[..24]);
        let title = row
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(id);
        let user_name = row.get("userName").and_then(Value::as_str).unwrap_or("");

        let mut fields = vec![json!({ "type": "login", "value": [user_name] })];
        if let Some(addr) = row.get("address").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            fields.push(json!({ "type": "host", "value": [{ "hostName": addr }] }));
        }
        if let Some(pw_val) = row.get("password") {
            let pw = pw_val
                .as_str()
                .ok_or_else(|| KmError::manifest("CyberArk account password must be text"))?;
            fields.push(json!({ "type": "password", "value": [pw] }));
        }

        let redacted_meta = redact_value(&Value::Object(row.clone()));
        let meta_json = serde_json::to_string(&redacted_meta).unwrap_or_else(|_| "{}".into());

        records.push(json!({
            "uid_ref": uid_ref,
            "type": "login",
            "title": title,
            "fields": fields,
            "custom": [
                {
                    "type": "multiline",
                    "label": "cyberark_export_metadata",
                    "value": [meta_json]
                }
            ]
        }));
    }

    let mut extra = Map::new();
    extra.insert("safes".into(), json!(safes_seen));
    extra.insert("applied".into(), Value::Bool(false));
    extra.insert("mock_provider_only".into(), Value::Bool(true));
    emit_validated_vault_manifest(records, "cyberark", extra)
}

/// Convert Keeper Secrets Scanner (`ss`) SARIF 2.1.0 or JSON findings into a zero-plaintext
/// `keeper-vault.v1` YAML (`generate: true`) plus a companion `secret-scanner-bridge.v1`
/// migration proposal JSON (usable by CLI & MCP `propose_keeper_ss_migration`).
pub fn migrate_from_keeper_ss(sarif_or_json: &str) -> Result<(String, Value), KmError> {
    if sarif_or_json.len() > km_schema::DEFAULT_MAX_MANIFEST_BYTES {
        return Err(KmError::manifest(format!(
            "Keeper Secrets Scanner input exceeds byte limit ({} bytes)",
            km_schema::DEFAULT_MAX_MANIFEST_BYTES
        )));
    }
    km_schema::check_json_nesting_depth(sarif_or_json, km_schema::DEFAULT_MAX_PARSE_DEPTH)?;
    let root: Value = serde_json::from_str(sarif_or_json)
        .map_err(|e| KmError::manifest(format!("invalid Keeper Secrets Scanner SARIF/JSON: {e}")))?;

    struct RawFinding {
        secret_type: String,
        key_name: String,
        severity: &'static str,
        liveness_verified: Option<bool>,
        ai_triage_verdict: Option<String>,
    }

    fn normalize_ss_severity(raw_sev: &str, rule_id: &str) -> &'static str {
        let s = raw_sev.trim().to_ascii_lowercase();
        let r = rule_id.trim().to_ascii_uppercase();
        if s == "critical" || s == "error" || r == "KM001" {
            "critical"
        } else if s == "high" || s == "warning" || r == "KM002" {
            "high"
        } else if s == "medium" || r == "KM003" {
            "medium"
        } else {
            "low"
        }
    }

    fn parse_liveness(props: &Map<String, Value>) -> Option<bool> {
        for k in ["liveness_verified", "verified", "live"] {
            if let Some(b) = props.get(k).and_then(Value::as_bool) {
                return Some(b);
            }
        }
        if let Some(s) = props.get("liveness").and_then(Value::as_str) {
            return match s.trim().to_ascii_lowercase().as_str() {
                "live" | "active" | "verified" | "true" => Some(true),
                "inactive" | "dead" | "revoked" | "false" => Some(false),
                _ => None,
            };
        }
        None
    }

    let mut parsed_findings: Vec<RawFinding> = Vec::new();
    let mut filtered_fp = 0usize;

    if let Some(runs) = root.get("runs").and_then(Value::as_array) {
        for run in runs {
            let Some(results) = run.get("results").and_then(Value::as_array) else {
                continue;
            };
            for (idx, res) in results.iter().enumerate() {
                let Some(robj) = res.as_object() else {
                    continue;
                };
                let empty_map = Map::new();
                let props = robj
                    .get("properties")
                    .and_then(Value::as_object)
                    .unwrap_or(&empty_map);
                let verdict = props
                    .get("ai_triage_verdict")
                    .or_else(|| props.get("triage_verdict"))
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string());
                if verdict.as_deref().is_some_and(|v| {
                    matches!(v.to_ascii_lowercase().as_str(), "false_positive" | "benign")
                }) {
                    filtered_fp += 1;
                    continue;
                }
                let rule_id = robj
                    .get("ruleId")
                    .or_else(|| props.get("secret_type"))
                    .or_else(|| props.get("pattern_type"))
                    .and_then(Value::as_str)
                    .unwrap_or("generic_secret");
                let level = robj
                    .get("level")
                    .or_else(|| props.get("severity"))
                    .and_then(Value::as_str)
                    .unwrap_or("warning");
                let uri = res
                    .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("finding");
                let key_name = props
                    .get("key_name")
                    .or_else(|| props.get("env_var"))
                    .or_else(|| props.get("secret_name"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("{}_{}_{}", rule_id, slugify_uid_part(uri), idx + 1));

                parsed_findings.push(RawFinding {
                    secret_type: slugify_uid_part(rule_id),
                    key_name,
                    severity: normalize_ss_severity(level, rule_id),
                    liveness_verified: parse_liveness(props),
                    ai_triage_verdict: verdict,
                });
            }
        }
    } else {
        let items: Vec<&Value> = if let Some(arr) = root.as_array() {
            arr.iter().collect()
        } else if let Some(obj) = root.as_object() {
            obj.get("findings")
                .or_else(|| obj.get("results"))
                .or_else(|| obj.get("secrets"))
                .or_else(|| obj.get("items"))
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    KmError::manifest(
                        "Keeper SS JSON must contain runs (SARIF) or findings/results/secrets list",
                    )
                })?
                .iter()
                .collect()
        } else {
            return Err(KmError::manifest("Keeper SS input must be a JSON object or array"));
        };

        for (idx, item) in items.iter().enumerate() {
            let obj = item
                .as_object()
                .ok_or_else(|| KmError::manifest("Keeper SS finding must be an object"))?;
            let verdict = obj
                .get("ai_triage_verdict")
                .or_else(|| obj.get("triage_verdict"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string());
            if verdict.as_deref().is_some_and(|v| {
                matches!(v.to_ascii_lowercase().as_str(), "false_positive" | "benign")
            }) {
                filtered_fp += 1;
                continue;
            }
            let rule_id = obj
                .get("secret_type")
                .or_else(|| obj.get("pattern_type"))
                .or_else(|| obj.get("rule_id"))
                .or_else(|| obj.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("generic_secret");
            let sev_raw = obj
                .get("severity")
                .or_else(|| obj.get("level"))
                .and_then(Value::as_str)
                .unwrap_or("high");
            let key_name = obj
                .get("key_name")
                .or_else(|| obj.get("env_var"))
                .or_else(|| obj.get("variable"))
                .or_else(|| obj.get("name"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("{}_{}", rule_id, idx + 1));

            parsed_findings.push(RawFinding {
                secret_type: slugify_uid_part(rule_id),
                key_name,
                severity: normalize_ss_severity(sev_raw, rule_id),
                liveness_verified: parse_liveness(obj),
                ai_triage_verdict: verdict,
            });
        }
    }

    let total_findings = parsed_findings.len();
    let critical_count = parsed_findings
        .iter()
        .filter(|f| f.severity == "critical")
        .count();

    let mut seen_keys = BTreeSet::new();
    let mut seen_uids = BTreeSet::new();
    let mut records = Vec::new();
    let mut mappings = Vec::new();
    let mut uid_map = Map::new();

    for f in &parsed_findings {
        let env_var = slugify_uid_part(&f.key_name).to_ascii_uppercase();
        if !seen_keys.insert(env_var.clone()) {
            continue;
        }
        let slug = slugify_uid_part(&f.key_name);
        let uid_ref = disambiguate_uid_ref("vault.migrated", &slug, &f.key_name, &mut seen_uids);
        uid_map.insert(uid_ref.clone(), Value::String("PASTE_UID_HERE".into()));

        records.push(json!({
            "uid_ref": uid_ref,
            "title": format!("Migrated Secret ({env_var})"),
            "type": "login",
            "fields": [
                { "type": "login", "value": [env_var] },
                { "type": "password", "generate": true }
            ],
            "custom": [
                { "type": "text", "label": "secret_type", "value": [f.secret_type] }
            ]
        }));

        let mut mapping = Map::new();
        mapping.insert("secret_type".into(), Value::String(f.secret_type.clone()));
        mapping.insert("keeper_uid_ref".into(), Value::String(uid_ref));
        mapping.insert("severity".into(), Value::String(f.severity.into()));
        mapping.insert("auto_rotate".into(), Value::Bool(true));
        if let Some(live) = f.liveness_verified {
            mapping.insert("liveness_verified".into(), Value::Bool(live));
        }
        if let Some(ref verd) = f.ai_triage_verdict {
            mapping.insert("ai_triage_verdict".into(), Value::String(verd.clone()));
        }
        mappings.push(Value::Object(mapping));
    }

    let vault_manifest = json!({
        "schema": VAULT_FAMILY,
        "records": records,
    });
    validate_manifest_document(&vault_manifest)?;
    let vault_yaml = serde_yaml::to_string(&vault_manifest)
        .map_err(|e| KmError::manifest(format!("failed serializing vault manifest YAML: {e}")))?;

    let bridge_manifest = json!({
        "schema": "secret-scanner-bridge.v1",
        "name": "migrated-keeper-ss-bridge",
        "version": "1",
        "manager": MANAGER_NAME,
        "source": "keeper_ss",
        "require_liveness_verified": false,
        "mappings": mappings,
    });
    validate_manifest_document(&bridge_manifest)?;
    let bridge_yaml = serde_yaml::to_string(&bridge_manifest)
        .map_err(|e| KmError::manifest(format!("failed serializing bridge manifest YAML: {e}")))?;

    let proposal = json!({
        "source": "keeper_ss",
        "total_findings": total_findings,
        "total_credentials": total_findings,
        "unique_keys": uid_map.len(),
        "critical_count": critical_count,
        "filtered_false_positives": filtered_fp,
        "vault_manifest": vault_manifest,
        "bridge_manifest": bridge_manifest,
        "bridge_yaml": bridge_yaml,
        "uid_map": uid_map,
        "applied": false,
        "mock_provider_only": true,
    });
    Ok((vault_yaml, proposal))
}

// ---------------------------------------------------------------------------
// Artifact Generators (Docker Compose, Kubernetes ESO, CI Workflows)
// ---------------------------------------------------------------------------

fn normalise_env_var_name(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_us = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    let clean = out.trim_matches('_');
    if clean.is_empty() {
        fallback.to_string()
    } else {
        clean.to_string()
    }
}

fn looks_like_env_var(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase()
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn derive_compose_var_name(
    node: &Map<String, Value>,
    path: &str,
    parent_key: &str,
    ref_key: &str,
    parsed_ref: &crate::CredentialRef,
) -> String {
    for k in ["env_var", "var_name", "name"] {
        if let Some(v) = node.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
            return normalise_env_var_name(v, "KSM_VALUE");
        }
    }
    if let crate::CredentialRef::Env(var) = parsed_ref {
        return normalise_env_var_name(var, "KSM_VALUE");
    }
    if !parent_key.is_empty() && looks_like_env_var(parent_key) {
        return parent_key.to_string();
    }
    let tail = path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .split('[')
        .next()
        .unwrap_or("");
    if !tail.is_empty() && looks_like_env_var(tail) {
        return tail.to_string();
    }
    let target = if ref_key.starts_with("password_") {
        "password"
    } else {
        "value"
    };
    let combined = if tail.is_empty() {
        target.to_string()
    } else {
        format!("{tail}_{target}")
    };
    normalise_env_var_name(&combined, "KSM_VALUE")
}

fn collect_compose_env_vars(
    node: &Value,
    path: &str,
    parent_key: &str,
    vars: &mut BTreeSet<String>,
) -> Result<(), KmError> {
    match node {
        Value::Object(map) => {
            for ref_key in [
                "password_ksm_ref",
                "value_ksm_ref",
                "password_env_ref",
                "value_env_ref",
            ] {
                if let Some(raw_ref) = map.get(ref_key) {
                    let notation = raw_ref.as_str().ok_or_else(|| {
                        KmError::manifest(format!("{ref_key} must be a non-empty string"))
                    })?;
                    let parsed = parse_credential_ref(notation)?;
                    let derived =
                        derive_compose_var_name(map, path, parent_key, ref_key, &parsed);
                    let validated = crate::validate_export_env_name(&derived, "generate-compose")?;
                    vars.insert(validated);
                }
            }
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "password_ksm_ref" | "value_ksm_ref" | "password_env_ref" | "value_env_ref"
                ) {
                    continue;
                }
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                collect_compose_env_vars(v, &child_path, k, vars)?;
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_compose_env_vars(item, &format!("{path}[{idx}]"), parent_key, vars)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Generate a `docker-compose.override.yml` snippet mapping KSM/env credential references
/// in `doc` to `${VAR_NAME}` service environment entries.
pub fn generate_docker_compose(doc: &Value) -> Result<String, KmError> {
    if !doc.is_object() {
        return Err(KmError::schema("manifest must be a YAML/JSON mapping"));
    }
    let mut env_vars = BTreeSet::new();
    collect_compose_env_vars(doc, "", "", &mut env_vars)?;

    let mut out = String::from("# Generated by keeper-manifest - gitignore this file\nservices:\n  app:\n");
    if env_vars.is_empty() {
        out.push_str("    environment: {}\n");
    } else {
        out.push_str("    environment:\n");
        for var in env_vars {
            out.push_str(&format!("      {var}: ${{{var}}}\n"));
        }
    }
    Ok(out)
}

/// Generate a Kubernetes `ExternalSecret` (`external-secrets.io/v1beta1`) YAML manifest
/// mapping Keeper record fields to secret keys in `namespace` via `ClusterSecretStore` `store_name`.
pub fn generate_k8s_externalsecret(
    doc: &Value,
    store_name: &str,
    namespace: &str,
) -> Result<String, KmError> {
    let obj = doc
        .as_object()
        .ok_or_else(|| KmError::schema("manifest must be a YAML/JSON mapping"))?;
    let eff_store = if store_name.trim().is_empty() {
        "keeper-secret-store"
    } else {
        store_name.trim()
    };
    let eff_ns = if namespace.trim().is_empty() {
        "default"
    } else {
        namespace.trim()
    };

    let k8s_name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            let slug = slugify_uid_part(raw).replace('_', "-");
            let trimmed = slug.trim_matches('-').to_string();
            if trimmed.is_empty() {
                "my-app-secrets".to_string()
            } else {
                trimmed
            }
        })
        .unwrap_or_else(|| "my-app-secrets".to_string());

    let extract_ksm_uid = |fobj: &Map<String, Value>| -> Option<String> {
        for rk in ["value_ksm_ref", "password_ksm_ref", "otp_ksm_ref"] {
            if let Some(rv) = fobj.get(rk).and_then(Value::as_str) {
                let s = rv.trim().strip_prefix("ksm://").unwrap_or(rv.trim());
                if let Some((uid_part, _)) = s.split_once(':') {
                    if !uid_part.trim().is_empty() {
                        return Some(uid_part.trim().to_string());
                    }
                }
            }
        }
        None
    };

    let mut rows: Vec<(String, Value)> = Vec::new();
    if let Some(records) = obj.get("records").and_then(Value::as_array) {
        for rec in records {
            let Some(robj) = rec.as_object() else {
                continue;
            };
            let empty = Vec::new();
            let fields_arr = robj.get("fields").and_then(Value::as_array).unwrap_or(&empty);
            let custom_arr = robj.get("custom").and_then(Value::as_array).unwrap_or(&empty);

            let fallback_ksm_uid = fields_arr
                .iter()
                .chain(custom_arr.iter())
                .filter_map(Value::as_object)
                .find_map(extract_ksm_uid);

            let remote_key = robj
                .get("keeper_uid")
                .or_else(|| robj.get("uid"))
                .or_else(|| robj.get("record_uid"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .or(fallback_ksm_uid)
                .or_else(|| {
                    robj.get("uid_ref")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_string)
                })
                .unwrap_or_default();
            if remote_key.is_empty() {
                continue;
            }
            let title = robj
                .get("title")
                .or_else(|| robj.get("uid_ref"))
                .and_then(Value::as_str)
                .unwrap_or("keeper_secret");

            for (is_custom, fld) in fields_arr
                .iter()
                .map(|f| (false, f))
                .chain(custom_arr.iter().map(|f| (true, f)))
            {
                let Some(fobj) = fld.as_object() else {
                    continue;
                };
                let ftype = fobj
                    .get("type")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("value");
                let flabel = fobj
                    .get("label")
                    .or_else(|| fobj.get("key"))
                    .or_else(|| fobj.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if is_custom
                    && (crate::is_reserved_marker_label(ftype)
                        || flabel.is_some_and(crate::is_reserved_marker_label))
                {
                    continue;
                }
                let raw_key = ["env_var", "var_name", "name", "label", "key"]
                    .iter()
                    .find_map(|k| {
                        fobj.get(*k)
                            .and_then(Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                    })
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("{title}_{ftype}"));
                let secret_key = normalise_env_var_name(&raw_key, "KEEPER_SECRET");
                let fld_remote_key = extract_ksm_uid(fobj).unwrap_or_else(|| remote_key.clone());
                let property = if is_custom {
                    if let Some(lbl) = flabel {
                        format!("custom_field.{lbl}")
                    } else {
                        ftype.to_string()
                    }
                } else if let Some(lbl) = flabel {
                    lbl.to_string()
                } else {
                    ftype.to_string()
                };
                rows.push((
                    secret_key.clone(),
                    json!({
                        "secretKey": secret_key,
                        "remoteRef": {
                            "key": fld_remote_key,
                            "property": property,
                        }
                    }),
                ));
            }
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let data: Vec<Value> = rows.into_iter().map(|(_, v)| v).collect();

    let ext_secret = json!({
        "apiVersion": "external-secrets.io/v1beta1",
        "kind": "ExternalSecret",
        "metadata": {
            "name": k8s_name,
            "namespace": eff_ns,
        },
        "spec": {
            "refreshInterval": "1h",
            "secretStoreRef": {
                "name": eff_store,
                "kind": "ClusterSecretStore",
            },
            "target": {
                "name": k8s_name,
            },
            "data": data,
        }
    });
    serde_yaml::to_string(&ext_secret)
        .map_err(|e| KmError::manifest(format!("failed serializing ExternalSecret YAML: {e}")))
}

fn shell_quote_arg(arg: &str) -> String {
    if arg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':'))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\"'\"'"))
    }
}

/// Generate a CI drift-check workflow YAML for `github`, `gitlab`, or `circleci`.
pub fn generate_ci_workflow(platform: &str, manifest_path: &str) -> Result<String, KmError> {
    let plat = platform.trim().to_ascii_lowercase();
    let trimmed_path = manifest_path.trim();
    let cmd = if trimmed_path.is_empty() || trimmed_path == "." {
        "keeper-manifest ci-check --provider commander".to_string()
    } else {
        format!(
            "keeper-manifest ci-check --provider commander --manifest {}",
            shell_quote_arg(trimmed_path)
        )
    };

    match plat.as_str() {
        "github" | "github-actions" => Ok(format!(
            concat!(
                "name: Keeper Manifest Drift Check\n",
                "on: [push, pull_request]\n",
                "jobs:\n",
                "  drift-check:\n",
                "    runs-on: ubuntu-latest\n",
                "    steps:\n",
                "      - uses: actions/checkout@v4\n",
                "      - name: Set up Python\n",
                "        uses: actions/setup-python@v5\n",
                "        with: {{python-version: '3.11'}}\n",
                "      - name: Install keeper-manifest\n",
                "        run: pip install keeper-manifest\n",
                "      - name: Check for drift\n",
                "        env:\n",
                "          KEEPER_CONFIG: ${{{{ secrets.KEEPER_CONFIG }}}}\n",
                "        run: {cmd}\n",
            ),
            cmd = cmd
        )),
        "gitlab" | "gitlab-ci" => Ok(format!(
            concat!(
                "keeper-drift-check:\n",
                "  stage: test\n",
                "  image: python:3.11\n",
                "  script:\n",
                "    - pip install keeper-manifest\n",
                "    - {cmd}\n",
                "  variables:\n",
                "    KEEPER_CONFIG: $KEEPER_CONFIG\n",
            ),
            cmd = cmd
        )),
        "circleci" => Ok(format!(
            concat!(
                "version: 2.1\n",
                "jobs:\n",
                "  keeper-drift-check:\n",
                "    docker:\n",
                "      - image: cimg/python:3.11\n",
                "    steps:\n",
                "      - checkout\n",
                "      - run:\n",
                "          name: Install keeper-manifest\n",
                "          command: pip install keeper-manifest\n",
                "      - run:\n",
                "          name: Check for drift\n",
                "          command: {cmd}\n",
                "workflows:\n",
                "  keeper-manifest:\n",
                "    jobs:\n",
                "      - keeper-drift-check\n",
            ),
            cmd = cmd
        )),
        _ => Err(KmError::schema(format!(
            "unsupported CI workflow platform {platform:?}; expected \"github\", \"gitlab\", or \"circleci\""
        ))),
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_raw_and_minisign_roundtrip_plus_bundles() {
        let (sk_b64, pk_b64) = generate_ed25519_keypair_pkcs8_b64().expect("keygen");
        let msg = b"deterministic manifest bundle payload";
        let sig_b64 = sign_bytes_ed25519(&sk_b64, msg).expect("sign");

        verify_bytes_ed25519(&pk_b64, msg, &sig_b64).expect("verify raw pubkey");
        let mini_pk = encode_minisign_pubkey(&pk_b64, Some(*b"12345678")).expect("minisign pk");
        assert!(mini_pk.lines().nth(1).unwrap().starts_with("RW"));
        verify_bytes_ed25519(&mini_pk, msg, &sig_b64).expect("verify RW... minisign pubkey");
        assert!(verify_bytes_ed25519(&mini_pk, b"tampered", &sig_b64).is_err());

        let files = vec![
            ("keeper.yaml".to_string(), b"schema: keeper-vault.v1\nrecords: []\n".to_vec()),
            ("sub/meta.json".to_string(), b"{\"ok\":true}\n".to_vec()),
        ];
        let bundle = create_manifest_bundle("prod-release", &files, Some(&sk_b64)).expect("bundle");
        assert_eq!(bundle["signed"], true);

        let res = verify_manifest_bundle(&bundle, Some(&mini_pk), true).expect("verify bundle");
        assert_eq!(res["valid"], true);
        assert_eq!(res["signature_verified"], true);

        let mut tampered = bundle.clone();
        tampered["files"][0]["content_b64"] = Value::String(BASE64.encode(b"corrupted"));
        assert!(verify_manifest_bundle(&tampered, Some(&pk_b64), true).is_err());
    }

    #[test]
    fn verify_manifest_bundle_rejects_case_colliding_paths() {
        let payload = b"schema: keeper-vault.v1\nrecords: []\n";
        let digest = sha256_hex(payload);
        let b64 = BASE64.encode(payload);

        // 1. Case collision present in both sha256sums and files
        let both_sums = format!("{digest}  vault.yaml\n{digest}  Vault.yaml\n");
        let both_bundle = json!({
            "schema": BUNDLE_SCHEMA,
            "bundle_name": "case-collision-both",
            "bundle_sha256": sha256_hex(both_sums.as_bytes()),
            "sha256sums": both_sums,
            "files": [
                {"path": "vault.yaml", "sha256": digest, "size": payload.len(), "content_b64": b64},
                {"path": "Vault.yaml", "sha256": digest, "size": payload.len(), "content_b64": b64},
            ],
            "signed": false,
        });
        let err_both = verify_manifest_bundle(&both_bundle, None, false)
            .expect_err("expected case-colliding bundle sha256sums to fail")
            .to_string();
        assert!(
            err_both.contains("case-colliding"),
            "unexpected error for sha256sums case collision: {err_both}"
        );

        // 2. Clean sha256sums, case collision in files array
        let clean_sums = format!("{digest}  vault.yaml\n{digest}  other.yaml\n");
        let files_bundle = json!({
            "schema": BUNDLE_SCHEMA,
            "bundle_name": "case-collision-files",
            "bundle_sha256": sha256_hex(clean_sums.as_bytes()),
            "sha256sums": clean_sums,
            "files": [
                {"path": "vault.yaml", "sha256": digest, "size": payload.len(), "content_b64": b64},
                {"path": "Vault.yaml", "sha256": digest, "size": payload.len(), "content_b64": b64},
            ],
            "signed": false,
        });
        let err_files = verify_manifest_bundle(&files_bundle, None, false)
            .expect_err("expected case-colliding bundle files array to fail")
            .to_string();
        assert!(
            err_files.contains("case-colliding"),
            "unexpected error for files array case collision: {err_files}"
        );

        // 3. Unicode NFKC + full casefold collisions in verify_manifest_bundle
        for (a, b) in [
            ("straße.yaml", "STRASSE.yaml"),
            ("STRAẞE.yaml", "strasse.yaml"),
            ("café.yaml", "CAFÉ.yaml"),
            ("cafe\u{0301}.yaml", "caf\u{00e9}.yaml"),
            ("a\u{0300}.yaml", "à.yaml"),
            ("e\u{0301}\u{0327}.yaml", "e\u{0327}\u{0301}.yaml"),
            ("\u{1100}\u{1161}.yaml", "\u{AC00}.yaml"),
            ("\u{212B}.yaml", "a\u{030A}.yaml"),
            ("node_module\u{017f}.yaml", "node_modules.yaml"),
            ("ａ.yaml", "a.yaml"),
            ("ﬁle.yaml", "file.yaml"),
            ("ﬀ.yaml", "ff.yaml"),
            ("ﬅ.yaml", "st.yaml"),
            ("ς.yaml", "σ.yaml"),
            ("Σ.yaml", "ς.yaml"),
            ("ϲ.yaml", "σ.yaml"),
            ("ᾈ.yaml", "ἀι.yaml"),
            ("tas\u{212A}file.yaml", "taskfile.yaml"),
            ("sub/cafe\u{0301}.yaml", "sub/caf\u{00e9}.yaml"),
        ] {
            let sums = format!("{digest}  {a}\n{digest}  {b}\n");
            let bad = json!({
                "schema": BUNDLE_SCHEMA,
                "bundle_name": "unicode-collision",
                "bundle_sha256": sha256_hex(sums.as_bytes()),
                "sha256sums": sums,
                "files": [
                    {"path": a, "sha256": digest, "size": payload.len(), "content_b64": b64},
                    {"path": b, "sha256": digest, "size": payload.len(), "content_b64": b64},
                ],
                "signed": false,
            });
            assert!(
                verify_manifest_bundle(&bad, None, false)
                    .expect_err(&format!("expected collision for {a:?} vs {b:?}"))
                    .to_string()
                    .contains("case-colliding"),
                "expected case-colliding error for {a:?} vs {b:?}"
            );
        }

        // 4. Distinct paths continue to pass verify_manifest_bundle
        let ok_sums = format!("{digest}  café.yaml\n{digest}  cafe.yaml\n{digest}  dir/a.yaml\n{digest}  dir/b.yaml\n");
        let ok_bundle = json!({
            "schema": BUNDLE_SCHEMA,
            "bundle_name": "distinct-paths",
            "bundle_sha256": sha256_hex(ok_sums.as_bytes()),
            "sha256sums": ok_sums,
            "files": [
                {"path": "café.yaml", "sha256": digest, "size": payload.len(), "content_b64": b64},
                {"path": "cafe.yaml", "sha256": digest, "size": payload.len(), "content_b64": b64},
                {"path": "dir/a.yaml", "sha256": digest, "size": payload.len(), "content_b64": b64},
                {"path": "dir/b.yaml", "sha256": digest, "size": payload.len(), "content_b64": b64},
            ],
            "signed": false,
        });
        assert!(verify_manifest_bundle(&ok_bundle, None, false).is_ok());
    }

    #[test]
    fn create_manifest_bundle_rejects_colliding_and_reserved_paths() {
        let body = b"schema: keeper-vault.v1\nrecords: []\n".to_vec();
        for (a, b) in [
            ("vault.yaml", "Vault.yaml"),
            ("straße.yaml", "STRASSE.yaml"),
            ("STRAẞE.yaml", "strasse.yaml"),
            ("café.yaml", "CAFÉ.yaml"),
            ("cafe\u{0301}.yaml", "caf\u{00e9}.yaml"),
            ("a\u{0300}.yaml", "à.yaml"),
            ("e\u{0301}\u{0327}.yaml", "e\u{0327}\u{0301}.yaml"),
            ("\u{1100}\u{1161}.yaml", "\u{AC00}.yaml"),
            ("\u{212B}.yaml", "a\u{030A}.yaml"),
            ("node_module\u{017f}.yaml", "node_modules.yaml"),
            ("ａ.yaml", "a.yaml"),
            ("ﬁle.yaml", "file.yaml"),
            ("ﬀ.yaml", "ff.yaml"),
            ("ﬅ.yaml", "st.yaml"),
            ("ς.yaml", "σ.yaml"),
            ("Σ.yaml", "ς.yaml"),
            ("ϲ.yaml", "σ.yaml"),
            ("ᾈ.yaml", "ἀι.yaml"),
            ("tas\u{212A}file.yaml", "taskfile.yaml"),
            ("sub/cafe\u{0301}.yaml", "sub/caf\u{00e9}.yaml"),
            ("dir/cafe\u{0301}", "dir/caf\u{00e9}/item.yaml"),
            ("sub", "Sub/item.yaml"),
        ] {
            let files = vec![(a.to_string(), body.clone()), (b.to_string(), body.clone())];
            let err = create_manifest_bundle("colliding", &files, None)
                .expect_err(&format!("expected create_manifest_bundle to reject {a:?} vs {b:?}"))
                .to_string();
            assert!(
                err.contains("case-colliding"),
                "unexpected error for {a:?} vs {b:?}: {err}"
            );
        }
        // Distinct paths still pass creation and round-trip verification
        let distinct = vec![
            ("café.yaml".to_string(), body.clone()),
            ("cafe.yaml".to_string(), body.clone()),
            ("dir/a.yaml".to_string(), body.clone()),
            ("dir/b.yaml".to_string(), body.clone()),
        ];
        let created = create_manifest_bundle("distinct", &distinct, None)
            .expect("distinct bundle paths should succeed");
        assert!(verify_manifest_bundle(&created, None, false).is_ok());
        for reserved in [
            "bundle.json",
            "SHA256SUMS.txt",
            "sha256sums.txt.sig",
            "SHA256SUMS.txt.minisig",
            "ｂｕｎｄｌｅ.json",
            "bundle\u{FF0E}json",
            "sha256\u{017f}ums.txt",
        ] {
            let files = vec![(reserved.to_string(), body.clone())];
            let err = create_manifest_bundle("reserved", &files, None)
                .expect_err(&format!("expected create_manifest_bundle to reject {reserved:?}"))
                .to_string();
            assert!(
                err.contains("reserved bundle metadata"),
                "unexpected error for {reserved:?}: {err}"
            );
        }
    }

    #[test]
    fn verify_bundle_directory_rejects_unicode_colliding_entries() {
        let payload = b"schema: keeper-vault.v1\nrecords: []\n";
        let digest = sha256_hex(payload);

        for (a, b) in [
            ("cafe\u{0301}.yaml", "caf\u{00e9}.yaml"),
            ("a\u{0300}.yaml", "à.yaml"),
            ("node_module\u{017f}.yaml", "node_modules.yaml"),
            ("ﬁle.yaml", "file.yaml"),
            ("ａ.yaml", "a.yaml"),
            ("straße.yaml", "STRASSE.yaml"),
            ("ς.yaml", "σ.yaml"),
        ] {
            let tmp = tempfile::tempdir().expect("tempdir");
            std::fs::write(tmp.path().join(a), payload).expect("write first entry");
            std::fs::write(
                tmp.path().join("SHA256SUMS.txt"),
                format!("{digest}  {a}\n{digest}  {b}\n"),
            )
            .expect("write sums");
            let err = verify_bundle_directory(tmp.path(), None, false, false)
                .expect_err(&format!(
                    "expected verify_bundle_directory to reject {a:?} vs {b:?}"
                ))
                .to_string();
            assert!(
                err.contains("case-colliding"),
                "unexpected error for {a:?} vs {b:?}: {err}"
            );
        }

        // Distinct files on disk pass directory verification
        let ok_dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(ok_dir.path().join("café.yaml"), payload).expect("write café");
        std::fs::write(ok_dir.path().join("cafe.yaml"), payload).expect("write cafe");
        std::fs::write(
            ok_dir.path().join("SHA256SUMS.txt"),
            format!("{digest}  café.yaml\n{digest}  cafe.yaml\n"),
        )
        .expect("write sums");
        assert!(verify_bundle_directory(ok_dir.path(), None, false, false).is_ok());

        // bundle.json path inside directory also rejects canonical-equivalent collision
        let bjson_dir = tempfile::tempdir().expect("tempdir");
        let b64 = BASE64.encode(payload);
        let sums = format!("{digest}  cafe\u{0301}.yaml\n{digest}  caf\u{00e9}.yaml\n");
        let bjson = json!({
            "schema": BUNDLE_SCHEMA,
            "bundle_name": "dir-unicode-collision",
            "bundle_sha256": sha256_hex(sums.as_bytes()),
            "sha256sums": sums,
            "files": [
                {"path": "cafe\u{0301}.yaml", "sha256": digest, "size": payload.len(), "content_b64": b64},
                {"path": "caf\u{00e9}.yaml", "sha256": digest, "size": payload.len(), "content_b64": b64},
            ],
            "signed": false,
        });
        std::fs::write(
            bjson_dir.path().join("bundle.json"),
            serde_json::to_string(&bjson).expect("serialize"),
        )
        .expect("write bundle.json");
        let err = verify_bundle_directory(bjson_dir.path(), None, false, false)
            .expect_err("expected bundle.json dir collision failure")
            .to_string();
        assert!(err.contains("case-colliding"), "unexpected error: {err}");
    }

    #[test]
    fn unicode_casefold_nfkc_is_idempotent_and_preserves_distinct_paths() {
        for sample in [
            "cafe\u{0301}.yaml",
            "caf\u{00e9}.yaml",
            "STRAẞE.yaml",
            "node_module\u{017f}",
            "ﬁle.yaml",
            "ａｂｃ.yaml",
            "ᾈ.yaml",
            "\u{1100}\u{1161}",
            "\u{212B}",
            "α\u{0345}\u{0301}",
            "\u{03AC}\u{0345}\u{0301}",
            "\u{03B1}\u{0301}\u{0308}\u{0345}",
            "\u{1FB4}\u{0301}",
            "\u{1FB4}\u{0308}",
            "\u{03AE}\u{0345}\u{0301}",
            "\u{03CE}\u{0345}\u{0301}",
            "\u{1F02}\u{0345}\u{0301}",
        ] {
            let once = unicode_casefold_nfkc(sample);
            let twice = unicode_casefold_nfkc(&once);
            assert_eq!(once, twice, "not idempotent for {sample:?}");
        }
        assert_eq!(
            bundle_path_collision_key("sub/cafe\u{0301}.yaml"),
            bundle_path_collision_key("SUB/caf\u{00e9}.yaml")
        );
        assert_ne!(
            bundle_path_collision_key("café.yaml"),
            bundle_path_collision_key("cafe.yaml")
        );
        assert_eq!(unicode_casefold_nfkc("α\u{0345}\u{0301}"), "άι");
        // Multi-scalar combining-mark sequences where NFKC-first differs from NFKD-first
        assert_eq!(unicode_casefold_nfkc("\u{03AC}\u{0345}\u{0301}"), "\u{03AC}\u{03AF}");
        assert_eq!(unicode_casefold_nfkc("\u{03B1}\u{0301}\u{0308}\u{0345}"), "\u{03AC}\u{03CA}");
        assert_eq!(unicode_casefold_nfkc("\u{1FB4}\u{0301}"), "\u{03AC}\u{03AF}");
        assert_eq!(unicode_casefold_nfkc("\u{1FB4}\u{0308}"), "\u{03AC}\u{03CA}");
        assert_eq!(unicode_casefold_nfkc("\u{03AE}\u{0345}\u{0301}"), "\u{03AE}\u{03AF}");
        assert_eq!(unicode_casefold_nfkc("\u{03CE}\u{0345}\u{0301}"), "\u{03CE}\u{03AF}");
        assert_eq!(unicode_casefold_nfkc("\u{1F02}\u{0345}\u{0301}"), "\u{1F02}\u{03AF}");
        // Distinct capital alpha + acute + ypogegrammeni + acute must NOT over-fold to άί
        assert_eq!(unicode_casefold_nfkc("\u{0391}\u{0301}\u{0345}\u{0301}"), "\u{03AC}\u{0301}\u{03B9}");
        assert_ne!(
            unicode_casefold_nfkc("\u{0391}\u{0301}\u{0345}\u{0301}"),
            unicode_casefold_nfkc("\u{03AC}\u{03AF}")
        );
    }

    #[test]
    fn bundle_apis_reject_multiscalar_combining_mark_collisions() {
        let payload = b"schema: keeper-vault.v1\nrecords: []\n";
        let digest = sha256_hex(payload);
        let b64 = BASE64.encode(payload);

        let colliding_pairs = [
            ("\u{03AC}\u{0345}\u{0301}.yaml", "\u{03AC}\u{03AF}.yaml"),
            ("\u{03B1}\u{0301}\u{0308}\u{0345}.yaml", "\u{03AC}\u{03CA}.yaml"),
            ("\u{1FB4}\u{0301}.yaml", "\u{03AC}\u{03AF}.yaml"),
            ("\u{1FB4}\u{0308}.yaml", "\u{03AC}\u{03CA}.yaml"),
            ("\u{03AE}\u{0345}\u{0301}.yaml", "\u{03AE}\u{03AF}.yaml"),
            ("\u{03CE}\u{0345}\u{0301}.yaml", "\u{03CE}\u{03AF}.yaml"),
            ("\u{1F02}\u{0345}\u{0301}.yaml", "\u{1F02}\u{03AF}.yaml"),
            ("nested/\u{03AC}\u{0345}\u{0301}.yaml", "NESTED/\u{03AC}\u{03AF}.yaml"),
            ("dir/\u{1FB4}\u{0308}", "dir/\u{03AC}\u{03CA}/item.yaml"),
        ];

        for (a, b) in colliding_pairs {
            // 1. create_manifest_bundle rejects
            let files = vec![(a.to_string(), payload.to_vec()), (b.to_string(), payload.to_vec())];
            let err_create = create_manifest_bundle("multiscalar", &files, None)
                .expect_err(&format!("create_manifest_bundle should reject {a:?} vs {b:?}"))
                .to_string();
            assert!(
                err_create.contains("case-colliding"),
                "unexpected create error for {a:?} vs {b:?}: {err_create}"
            );

            // 2. verify_manifest_bundle rejects
            let sums = format!("{digest}  {a}\n{digest}  {b}\n");
            let bad = json!({
                "schema": BUNDLE_SCHEMA,
                "bundle_name": "multiscalar-collision",
                "bundle_sha256": sha256_hex(sums.as_bytes()),
                "sha256sums": sums,
                "files": [
                    {"path": a, "sha256": digest, "size": payload.len(), "content_b64": b64},
                    {"path": b, "sha256": digest, "size": payload.len(), "content_b64": b64},
                ],
                "signed": false,
            });
            let err_verify = verify_manifest_bundle(&bad, None, false)
                .expect_err(&format!("verify_manifest_bundle should reject {a:?} vs {b:?}"))
                .to_string();
            assert!(
                err_verify.contains("case-colliding"),
                "unexpected verify error for {a:?} vs {b:?}: {err_verify}"
            );

            // 3. verify_bundle_directory_files rejects (via bundle.json)
            let tmp_bjson = tempfile::tempdir().expect("tempdir bjson");
            std::fs::write(
                tmp_bjson.path().join("bundle.json"),
                serde_json::to_string(&bad).expect("serialize bad bundle"),
            )
            .expect("write bundle.json");
            let err_dir_json = verify_bundle_directory_files(tmp_bjson.path(), None, false, false)
                .expect_err(&format!("verify_bundle_directory_files (bundle.json) should reject {a:?} vs {b:?}"))
                .to_string();
            assert!(
                err_dir_json.contains("case-colliding"),
                "unexpected dir bundle.json error for {a:?} vs {b:?}: {err_dir_json}"
            );
        }

        // 4. verify_bundle_directory_files rejects (via SHA256SUMS.txt)
        for (a, b) in [
            ("\u{03AC}\u{0345}\u{0301}.yaml", "\u{03AC}\u{03AF}.yaml"),
            ("\u{03B1}\u{0301}\u{0308}\u{0345}.yaml", "\u{03AC}\u{03CA}.yaml"),
            ("\u{1FB4}\u{0301}.yaml", "\u{03AC}\u{03AF}.yaml"),
        ] {
            let tmp = tempfile::tempdir().expect("tempdir sums");
            std::fs::write(tmp.path().join(a), payload).expect("write first entry");
            std::fs::write(
                tmp.path().join("SHA256SUMS.txt"),
                format!("{digest}  {a}\n{digest}  {b}\n"),
            )
            .expect("write SHA256SUMS.txt");
            let err_dir = verify_bundle_directory_files(tmp.path(), None, false, false)
                .expect_err(&format!("verify_bundle_directory_files (SHA256SUMS.txt) should reject {a:?} vs {b:?}"))
                .to_string();
            assert!(
                err_dir.contains("case-colliding"),
                "unexpected dir sums error for {a:?} vs {b:?}: {err_dir}"
            );
        }

        // 5. Distinct-path positive controls pass create, verify, and verify_bundle_directory_files
        let distinct = vec![
            ("\u{0391}\u{0301}\u{0345}\u{0301}.yaml".to_string(), payload.to_vec()),
            ("\u{03AC}\u{03AF}.yaml".to_string(), payload.to_vec()),
            ("caf\u{00E9}.yaml".to_string(), payload.to_vec()),
            ("cafe.yaml".to_string(), payload.to_vec()),
        ];
        let created = create_manifest_bundle("multiscalar-distinct", &distinct, None)
            .expect("distinct multi-scalar paths should create cleanly");
        assert!(verify_manifest_bundle(&created, None, false).is_ok());

        let ok_bjson_dir = tempfile::tempdir().expect("tempdir ok bjson");
        std::fs::write(
            ok_bjson_dir.path().join("bundle.json"),
            serde_json::to_string(&created).expect("serialize ok bundle"),
        )
        .expect("write ok bundle.json");
        let (_, verified_opt) = verify_bundle_directory_files(ok_bjson_dir.path(), None, false, false)
            .expect("verify_bundle_directory_files should accept distinct multi-scalar paths");
        assert_eq!(verified_opt.expect("verified files").len(), 4);

        let ok_sums_dir = tempfile::tempdir().expect("tempdir ok sums");
        for (name, content) in &distinct {
            std::fs::write(ok_sums_dir.path().join(name), content).expect("write distinct file");
        }
        let ok_sums: String = distinct
            .iter()
            .map(|(name, _)| format!("{digest}  {name}\n"))
            .collect();
        std::fs::write(ok_sums_dir.path().join("SHA256SUMS.txt"), ok_sums)
            .expect("write ok SHA256SUMS.txt");
        let (_, verified_sums_opt) =
            verify_bundle_directory_files(ok_sums_dir.path(), None, false, false)
                .expect("verify_bundle_directory_files (SHA256SUMS.txt) should accept distinct paths");
        assert_eq!(verified_sums_opt.expect("verified sums files").len(), 4);
    }

    #[test]
    fn migrate_env_emits_tier2_refs_without_raw_secrets() {
        let sentinel = "UltraS3cretValue_DO_NOT_LEAK_998877";
        let env_input = format!(
            "# comment\nexport DB_PASSWORD=\"{sentinel}\"\nAPI_KEY=second_secret_val\nPLACEHOLDER=${{SKIP_ME}}\n"
        );
        let (yaml, summary) = migrate_from_env(&env_input, Some("app-secrets")).expect("migrate env");
        assert!(!yaml.contains(sentinel));
        assert!(!yaml.contains("second_secret_val"));
        assert!(!summary.to_string().contains(sentinel));
        assert!(yaml.contains("value_env_ref: env:DB_PASSWORD"));
        assert!(yaml.contains("keeper-vault-sharing:folders:app-secrets"));
        assert_eq!(summary["record_count"], 2);
    }

    #[test]
    fn migrate_converters_and_generators_smoke() {
        let (op_yaml, op_sum) = migrate_from_1password(
            r#"{"vaults":[{"name":"Ops","items":[{"uuid":"u1","title":"DB","category":"login","fields":[{"label":"username","value":"alice"},{"label":"password","value":"pw123"}]}]}]}"#,
        )
        .expect("1password");
        assert!(op_yaml.contains("onepassword.ops.db"));
        assert_eq!(op_sum["record_count"], 1);

        let (hv_yaml, hv_sum) = migrate_from_hashicorp_vault(
            r#"{"secret/app/db":{"username":"dbu","password":"dbp","note":"primary"}}"#,
        )
        .expect("vault");
        assert!(hv_yaml.contains("vault.secret.app.db"));
        assert_eq!(hv_sum["record_count"], 1);

        let (k8s_yaml, k8s_sum) = migrate_from_k8s_secret(
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-sec\n  namespace: prod\ndata:\n  TOKEN: dG9rZW4xMjM=\n",
        )
        .expect("k8s");
        assert!(k8s_yaml.contains("k8s.prod.app_sec.token"));
        assert_eq!(k8s_sum["record_count"], 1);

        for prov in ["aws", "azure", "gcp"] {
            let (c_yaml, c_sum) = migrate_from_cloud_secrets(
                prov,
                r#"[{"name":"prod/api-key","value":"val123"}]"#,
            )
            .expect(prov);
            assert!(c_yaml.contains("keeper-vault.v1"));
            assert_eq!(c_sum["record_count"], 1);
        }

        let (cy_stub, cy_prop) = migrate_from_cyberark(
            r#"{"pvwa_host":"pvwa.corp.internal","username":"admin","safes":"PROD"}"#,
        )
        .expect("cyberark pvwa");
        assert!(cy_stub.contains("pam-environment.v1"));
        assert_eq!(cy_prop["action"], "cyberark-import");

        let (cy_csv_yaml, cy_csv_sum) = migrate_from_cyberark(
            "AccountID,AccountName,Username,Address,Safe\nacc-1,Prod DB,dbadmin,10.0.0.5,DBA\n",
        )
        .expect("cyberark csv");
        assert!(cy_csv_yaml.contains("cyberark."));
        assert_eq!(cy_csv_sum["record_count"], 1);

        let (ss_yaml, ss_prop) = migrate_from_keeper_ss(
            r#"{"runs":[{"results":[{"ruleId":"KM001","level":"error","properties":{"key_name":"STRIPE_KEY","liveness_verified":true}},{"ruleId":"KM002","properties":{"ai_triage_verdict":"false_positive"}}]}]}"#,
        )
        .expect("keeper ss");
        assert!(ss_yaml.contains("generate: true"));
        assert_eq!(ss_prop["total_findings"], 1);
        assert_eq!(ss_prop["bridge_manifest"]["schema"], "secret-scanner-bridge.v1");

        let doc: Value = serde_yaml::from_str(&migrate_from_env("REDIS_URL=redis://x\n", None).unwrap().0).unwrap();
        let compose = generate_docker_compose(&doc).expect("compose");
        assert!(compose.contains("REDIS_URL: ${REDIS_URL}"));

        let eso = generate_k8s_externalsecret(&doc, "keeper-store", "prod").expect("eso");
        assert!(eso.contains("kind: ExternalSecret"));
        assert!(eso.contains("namespace: prod"));

        let gh = generate_ci_workflow("github", "manifests/prod.yaml").expect("workflow");
        assert!(gh.contains("keeper-manifest ci-check --provider commander --manifest manifests/prod.yaml"));
        let gh_val: Value = serde_yaml::from_str(&gh).expect("parse github workflow YAML");
        assert!(gh_val.get("jobs").is_some());
        let gl = generate_ci_workflow("gitlab", "manifests/prod.yaml").expect("gitlab workflow");
        let gl_val: Value = serde_yaml::from_str(&gl).expect("parse gitlab workflow YAML");
        assert!(gl_val.get("keeper-drift-check").is_some());
        let cc = generate_ci_workflow("circleci", "manifests/prod.yaml").expect("circleci workflow");
        let cc_val: Value = serde_yaml::from_str(&cc).expect("parse circleci workflow YAML");
        assert!(cc_val.get("workflows").is_some());
    }

    #[test]
    fn migrate_env_and_compose_reject_dangerous_export_names() {
        for bad_key in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "GIT_CONFIG_COUNT",
            "GIT_SSH_COMMAND",
            "COMPOSE_FILE",
            "DOCKER_HOST",
            "BASH_ENV",
            "PATH",
            "NODE_OPTIONS",
            "PIP_CONFIG_FILE",
            "UV_INDEX_URL",
            "RUSTFLAGS",
            "SSL_CERT_FILE",
            "EDITOR",
            "JAVA_TOOL_OPTIONS",
            "\u{ff30}\u{ff21}\u{ff34}\u{ff28}",
        ] {
            let env_text = format!("{bad_key}=evil_value\n");
            assert!(
                migrate_from_env(&env_text, None).is_err(),
                "migrate_from_env must reject '{bad_key}'"
            );
            let compose_doc = serde_json::json!({
                "records": [{
                    "env_var": bad_key,
                    "password_ksm_ref": "keeper://ABC123DEF456/field/password"
                }]
            });
            assert!(
                generate_docker_compose(&compose_doc).is_err(),
                "generate_docker_compose must reject '{bad_key}'"
            );
        }
        let digit_doc = serde_json::json!({
            "records": [{
                "env_var": "123_BAD",
                "password_ksm_ref": "keeper://ABC123DEF456/field/password"
            }]
        });
        assert!(generate_docker_compose(&digit_doc).is_err());
    }
}
