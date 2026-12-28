//! Pure-Rust read-only Keeper Secrets Manager (`get_secret`) client for
//! `--ksm-creds-record-uid` / `--ksm-config` bootstrap and `ksm-ref` inspection.
//!
//! Uses `keeper_api::ksm_transport::KsmTransport` + `keeper_crypto` + `p256` directly
//! with zero runtime Python dependency and strictly read-only config handling.

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use keeper_api::ksm_transport::{KsmTransport, KsmTransportError};
use keeper_api::tls::TlsConfig;
use keeper_crypto::{
    decrypt_aes_v1, decrypt_aes_v2, decrypt_ec, encrypt_aes_v2, generate_ec_keypair,
};
use km_core::{extract_field_label, field_label_eq, redact_str};
use km_schema::KmError;
use p256::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};
use zeroize::Zeroizing;

const KSM_CLIENT_VERSION: &str = "mp17.2.1";

/// Decrypted Keeper account credentials retrieved from a KSM Vault record.
pub struct KsmKeeperCredentials {
    pub email: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub totp_secret: Option<Zeroizing<String>>,
    pub server: String,
    pub record_uid: String,
}

/// Summary of a resolved KSM configuration source (for `doctor` diagnostics, zero secrets).
#[derive(Debug, Clone)]
pub struct KsmConfigSummary {
    pub source: String,
    pub hostname: String,
    pub has_app_key: bool,
}

struct ParsedKsmConfig {
    source_label: String,
    hostname: String,
    client_id: String,
    private_key_scalar: Zeroizing<[u8; 32]>,
    app_key: Zeroizing<[u8; 32]>,
    server_key_id: i32,
    server_public_key: Option<Vec<u8>>,
    tls_config: TlsConfig,
}

fn decode_b64_any(raw: &str, field: &str) -> Result<Vec<u8>, KmError> {
    let trimmed = raw.trim();
    let unpadded = trimmed.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(unpadded)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| BASE64.decode(trimmed))
        .or_else(|_| {
            let mut padded = unpadded.replace('-', "+").replace('_', "/");
            while !padded.len().is_multiple_of(4) {
                padded.push('=');
            }
            BASE64.decode(&padded)
        })
        .map_err(|e| {
            KmError::capability(
                format!("KSM config field '{field}' is not valid base64: {e}"),
                Some("verify KSM config JSON (clientId, privateKey, appKey)".to_string()),
            )
        })
}

fn parse_p256_private_scalar(raw_b64: &str) -> Result<Zeroizing<[u8; 32]>, KmError> {
    let bytes = Zeroizing::new(decode_b64_any(raw_b64, "privateKey")?);
    if bytes.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    let sk = p256::SecretKey::from_pkcs8_der(&bytes)
        .or_else(|_| p256::SecretKey::from_sec1_der(&bytes))
        .map_err(|_| {
            KmError::capability(
                "KSM config 'privateKey' is not a valid P-256 PKCS#8/SEC1/raw private key",
                Some("provide a bound KSM JSON/base64 configuration".to_string()),
            )
        })?;
    let scalar_bytes = sk.to_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(scalar_bytes.as_slice());
    Ok(out)
}

const KNOWN_KEEPER_HOSTS: &[&str] = &[
    "keepersecurity.com",
    "keepersecurity.eu",
    "keepersecurity.com.au",
    "keepersecurity.ca",
    "keepersecurity.jp",
    "govcloud.keepersecurity.us",
];

fn strip_ascii_http_scheme(s: &str) -> &str {
    if s.as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"))
    {
        &s[8..]
    } else if s
        .as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"http://"))
    {
        &s[7..]
    } else {
        s
    }
}

fn normalize_ksm_hostname(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = strip_ascii_http_scheme(trimmed);
    let host = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme)
        .trim();
    match host.to_ascii_uppercase().as_str() {
        "" | "US" => "keepersecurity.com".to_string(),
        "EU" => "keepersecurity.eu".to_string(),
        "AU" => "keepersecurity.com.au".to_string(),
        "CA" => "keepersecurity.ca".to_string(),
        "JP" => "keepersecurity.jp".to_string(),
        "US_GOV" | "GOV" => "govcloud.keepersecurity.us".to_string(),
        _ => host.to_string(),
    }
}

fn env_flag_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|val| matches!(val.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn validate_ksm_config_hostname(raw: &str, allow_custom_host: bool) -> Result<String, KmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(KmError::capability(
            "KSM config 'hostname' must not be empty",
            None,
        ));
    }

    // Reject explicit non-HTTPS schemes (including `http://`).
    if trimmed.contains("://") {
        let is_https = trimmed
            .as_bytes()
            .get(..8)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"));
        if !is_https {
            return Err(KmError::capability(
                format!("refusing non-HTTPS KSM hostname scheme: '{trimmed}'"),
                Some("use a Keeper cloud hostname or https:// URL".to_string()),
            ));
        }
    }

    if let Some(known) = normalize_valid_keeper_server(trimmed) {
        return Ok(known);
    }

    if !allow_custom_host {
        return Err(KmError::capability(
            format!("refusing untrusted KSM hostname '{trimmed}' (not in known Keeper hosts)"),
            Some("use a Keeper cloud region/host or set KEEPER_ALLOW_CUSTOM_KSM_HOST=1 only for trusted self-hosted/test endpoints".to_string()),
        ));
    }

    let rest = if trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"))
    {
        &trimmed[8..]
    } else {
        trimmed
    };
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("").trim();
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err(KmError::capability(
            format!("invalid custom KSM hostname '{trimmed}'"),
            None,
        ));
    }

    let (host_part, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return Err(KmError::capability(
                format!("invalid IPv6 KSM hostname '{trimmed}'"),
                None,
            ));
        };
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            let p = p_str.parse::<u16>().ok().filter(|&n| n > 0).ok_or_else(|| {
                KmError::capability(format!("invalid port in KSM hostname '{trimmed}'"), None)
            })?;
            Some(p)
        } else if tail.is_empty() {
            None
        } else {
            return Err(KmError::capability(
                format!("invalid custom KSM hostname '{trimmed}'"),
                None,
            ));
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, p_str)) = authority.split_once(':') {
        if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(KmError::capability(
                format!("invalid port in KSM hostname '{trimmed}'"),
                None,
            ));
        }
        let p = p_str.parse::<u16>().ok().filter(|&n| n > 0).ok_or_else(|| {
            KmError::capability(format!("invalid port in KSM hostname '{trimmed}'"), None)
        })?;
        (h.to_ascii_lowercase(), Some(p))
    } else {
        (authority.to_ascii_lowercase(), None)
    };

    let bare_ip_str = host_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host_part);
    if let Ok(ip) = bare_ip_str.parse::<std::net::IpAddr>() {
        let is_blocked_ip = match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                v6.is_unspecified()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_link_local() || v4.is_unspecified())
            }
        };
        if is_blocked_ip {
            return Err(KmError::capability(
                format!("refusing link-local/IMDS or unspecified KSM IP '{ip}'"),
                None,
            ));
        }
    } else {
        if host_part.is_empty()
            || host_part.starts_with('.')
            || host_part.ends_with('.')
            || host_part.contains("..")
        {
            return Err(KmError::capability(
                format!("invalid custom KSM hostname '{trimmed}'"),
                None,
            ));
        }
        for label in host_part.split('.') {
            if label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(KmError::capability(
                    format!("invalid custom KSM hostname '{trimmed}'"),
                    None,
                ));
            }
        }
    }

    Ok(match port {
        Some(p) => format!("{host_part}:{p}"),
        None => host_part,
    })
}

fn normalize_valid_keeper_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if !trimmed.contains(['/', ':', '?', '#', '@', '.', '\\']) {
        return match trimmed.to_ascii_uppercase().as_str() {
            "US" => Some("keepersecurity.com".to_string()),
            "EU" => Some("keepersecurity.eu".to_string()),
            "AU" => Some("keepersecurity.com.au".to_string()),
            "CA" => Some("keepersecurity.ca".to_string()),
            "JP" => Some("keepersecurity.jp".to_string()),
            "US_GOV" | "GOV" => Some("govcloud.keepersecurity.us".to_string()),
            _ => None,
        };
    }

    let rest = if trimmed.contains("://") {
        if trimmed
            .as_bytes()
            .get(..8)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"))
        {
            &trimmed[8..]
        } else if trimmed
            .as_bytes()
            .get(..7)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"http://"))
        {
            &trimmed[7..]
        } else {
            return None;
        }
    } else {
        trimmed
    };

    let authority = rest.split(['/', '?', '#', '\\']).next()?.trim();
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return None;
    }

    let (host_part, port) = if let Some((h, p)) = authority.split_once(':') {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let parsed_port = p.parse::<u16>().ok().filter(|&n| n > 0)?;
        (h, Some(parsed_port))
    } else {
        (authority, None)
    };

    let h = host_part.to_ascii_lowercase();
    if h.is_empty() || h.starts_with('.') || h.ends_with('.') || h.contains("..") {
        return None;
    }
    for label in h.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }

    let is_known_keeper_host = KNOWN_KEEPER_HOSTS.iter().any(|&kh| {
        h == kh
            || h.strip_suffix(kh)
                .is_some_and(|prefix| prefix.ends_with('.'))
    });
    if !is_known_keeper_host {
        return None;
    }

    Some(match port {
        Some(p) => format!("{h}:{p}"),
        None => h,
    })
}

const MAX_KSM_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_CA_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Returns `false` when `KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY` is explicitly
/// set to a falsy value (`0`, `false`, `no`, `off`).
fn ksm_config_autodiscovery_allowed() -> bool {
    match std::env::var("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY") {
        Ok(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

fn resolve_raw_ksm_config_input(
    explicit_path: Option<&Path>,
) -> Result<(String, Zeroizing<String>, bool), KmError> {
    if let Some(p) = explicit_path {
        let text = km_schema::read_file_nofollow_bounded(p, MAX_KSM_CONFIG_BYTES, "KSM config")
            .map_err(|e| {
                KmError::capability(
                    format!("could not read --ksm-config '{}': {e}", p.display()),
                    Some("pass a readable KSM config JSON file path via --ksm-config".to_string()),
                )
            })?;
        return Ok((format!("file:{}", p.display()), Zeroizing::new(text), false));
    }

    for env_name in ["KEEPER_MANIFEST_KSM_CONFIG", "KSM_CONFIG"] {
        if let Ok(val) = std::env::var(env_name) {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('{') {
                return Ok((
                    format!("env:{env_name}(inline-json)"),
                    Zeroizing::new(trimmed.to_string()),
                    false,
                ));
            }
            let as_path = Path::new(trimmed);
            if as_path.is_file() {
                let text = km_schema::read_file_nofollow_bounded(
                    as_path,
                    MAX_KSM_CONFIG_BYTES,
                    "KSM config",
                )
                .map_err(|e| {
                    KmError::capability(
                        format!("could not read {env_name} file '{}': {e}", as_path.display()),
                        None,
                    )
                })?;
                return Ok((
                    format!("env:{env_name}({})", as_path.display()),
                    Zeroizing::new(text),
                    false,
                ));
            }
            if let Ok(decoded) = decode_b64_any(trimmed, env_name) {
                if let Ok(s) = String::from_utf8(decoded) {
                    if s.trim_start().starts_with('{') {
                        return Ok((
                            format!("env:{env_name}(base64)"),
                            Zeroizing::new(s),
                            false,
                        ));
                    }
                }
            }
            return Err(KmError::capability(
                format!(
                    "{env_name} is neither an existing KSM JSON file nor valid inline JSON/base64"
                ),
                Some("set --ksm-config / KEEPER_MANIFEST_KSM_CONFIG to a bound ksm-config.json path".to_string()),
            ));
        }
    }

    if ksm_config_autodiscovery_allowed() {
        let home_dir = std::env::var_os("HOME")
            .filter(|v| !v.to_string_lossy().trim().is_empty())
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .filter(|v| !v.to_string_lossy().trim().is_empty())
            })
            .map(PathBuf::from);
        if let Some(home) = home_dir {
            let candidates = [
                home.join(".config/keeper/ksm-config.json"),
                home.join(".keeper/ksm-config.json"),
            ];
            for cand in candidates {
                if cand.is_file() {
                    if let Ok(text) = km_schema::read_file_nofollow_bounded(
                        &cand,
                        MAX_KSM_CONFIG_BYTES,
                        "KSM config",
                    ) {
                        return Ok((format!("file:{}", cand.display()), Zeroizing::new(text), true));
                    }
                }
            }
        }
    } else {
        return Err(KmError::capability(
            "no explicit KSM configuration provided and KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY=0 disables implicit config probing",
            Some(
                "pass --ksm-config <path> (or set KEEPER_MANIFEST_KSM_CONFIG / KSM_CONFIG) pointing to a bound ksm-config.json"
                    .to_string(),
            ),
        ));
    }

    Err(KmError::capability(
        "no KSM configuration found for --ksm-creds-record-uid",
        Some(
            "pass --ksm-config <path> (or set KEEPER_MANIFEST_KSM_CONFIG / KSM_CONFIG) pointing to a bound ksm-config.json"
                .to_string(),
        ),
    ))
}

fn load_ksm_config(explicit_path: Option<&Path>) -> Result<ParsedKsmConfig, KmError> {
    load_ksm_config_inner(explicit_path, true)
}

fn load_ksm_config_inner(
    explicit_path: Option<&Path>,
    enforce_host_allowlist: bool,
) -> Result<ParsedKsmConfig, KmError> {
    let (source_label, raw_text, is_auto_discovered) = resolve_raw_ksm_config_input(explicit_path)?;
    let v: Value = serde_json::from_str(&raw_text).map_err(|e| {
        KmError::capability(
            format!("KSM config ({source_label}) is not valid JSON: {e}"),
            Some("provide a bound KSM JSON configuration (not a one-time US:... token)".to_string()),
        )
    })?;

    let client_id = v
        .get("clientId")
        .or_else(|| v.get("client_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            KmError::capability(
                format!("KSM config ({source_label}) missing 'clientId'"),
                None,
            )
        })?
        .to_string();

    let pk_str = v
        .get("privateKey")
        .or_else(|| v.get("private_key"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            KmError::capability(
                format!("KSM config ({source_label}) missing 'privateKey'"),
                None,
            )
        })?;
    let private_key_scalar = parse_p256_private_scalar(pk_str)?;

    let app_key_str = v
        .get("appKey")
        .or_else(|| v.get("app_key"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            KmError::capability(
                format!(
                    "KSM config ({source_label}) has no bound 'appKey'; unbound one-time KSM tokens cannot be bound in read-only mode"
                ),
                Some("bind the KSM config once before passing it to keeper-manifest".to_string()),
            )
        })?;
    let app_key_vec = Zeroizing::new(decode_b64_any(app_key_str, "appKey")?);
    if app_key_vec.len() != 32 {
        return Err(KmError::capability(
            format!(
                "KSM config 'appKey' must decode to 32 bytes (got {})",
                app_key_vec.len()
            ),
            None,
        ));
    }
    let mut app_key = Zeroizing::new([0u8; 32]);
    app_key.copy_from_slice(&app_key_vec);

    let allow_custom_host = env_flag_truthy("KEEPER_ALLOW_CUSTOM_KSM_HOST");
    let raw_hostname_opt = v
        .get("hostname")
        .or_else(|| v.get("server"))
        .and_then(Value::as_str);
    let hostname = if enforce_host_allowlist {
        match raw_hostname_opt {
            Some(raw) => validate_ksm_config_hostname(raw, allow_custom_host)?,
            None => "keepersecurity.com".to_string(),
        }
    } else {
        raw_hostname_opt
            .map(normalize_ksm_hostname)
            .unwrap_or_else(|| "keepersecurity.com".to_string())
    };

    let raw_kid = v
        .get("serverPublicKeyId")
        .or_else(|| v.get("server_public_key_id"))
        .and_then(|val| {
            val.as_i64()
                .or_else(|| val.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        })
        .unwrap_or(10) as i32;
    let server_key_id = if raw_kid < 7 { 10 } else { raw_kid };

    let server_public_key = v
        .get("serverPublicKey")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| keeper_api::server_keys::parse_ec_public_key(s).ok());

    let env_skip_tls_verify = std::env::var("KEEPER_INSECURE_SKIP_TLS_VERIFY")
        .ok()
        .is_some_and(|val| matches!(val.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let cfg_skip_tls_verify = v.get("verifySsl").and_then(Value::as_bool) == Some(false);
    let skip_tls_verify = env_skip_tls_verify || (!is_auto_discovered && cfg_skip_tls_verify);
    if is_auto_discovered && cfg_skip_tls_verify && !env_skip_tls_verify {
        eprintln!(
            "warning: ignoring verifySsl=false in auto-discovered KSM config '{source_label}'; set KEEPER_INSECURE_SKIP_TLS_VERIFY=1 only if intentionally insecure"
        );
    }

    let tls_config = if skip_tls_verify {
        eprintln!(
            "warning: TLS certificate verification is disabled for KSM connection; connection is insecure"
        );
        TlsConfig::insecure_skip_verify()
    } else if let Ok(ca_file) = std::env::var("KEEPER_CA_FILE") {
        let trimmed = ca_file.trim();
        if trimmed.is_empty() {
            TlsConfig::default()
        } else {
            let pem = km_schema::read_file_nofollow_bounded(
                Path::new(trimmed),
                MAX_CA_FILE_BYTES,
                "KEEPER_CA_FILE",
            )
            .map_err(|e| {
                KmError::capability(
                    format!("could not read KEEPER_CA_FILE '{trimmed}': {e}"),
                    None,
                )
            })?;
            TlsConfig::with_ca_pem(&pem).map_err(|e| {
                KmError::capability(format!("invalid KEEPER_CA_FILE '{trimmed}': {e}"), None)
            })?
        }
    } else if let Some(ca_pem) = v
        .get("caCert")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        TlsConfig::with_ca_pem(ca_pem)
            .map_err(|e| KmError::capability(format!("invalid KSM config 'caCert': {e}"), None))?
    } else {
        TlsConfig::default()
    };

    Ok(ParsedKsmConfig {
        source_label,
        hostname,
        client_id,
        private_key_scalar,
        app_key,
        server_key_id,
        server_public_key,
        tls_config,
    })
}

/// Returns `true` when `--ksm-config` or `KEEPER_MANIFEST_KSM_CONFIG` / `KSM_CONFIG` is explicitly set.
pub fn has_explicit_or_env_ksm_config(explicit_path: Option<&Path>) -> bool {
    if explicit_path.is_some() {
        return true;
    }
    for env_name in ["KEEPER_MANIFEST_KSM_CONFIG", "KSM_CONFIG"] {
        if let Ok(val) = std::env::var(env_name) {
            if !val.trim().is_empty() {
                return true;
            }
        }
    }
    false
}

/// Inspect whether a bound KSM configuration is discoverable (zero secret material returned).
pub fn discover_ksm_config_source(explicit_path: Option<&Path>) -> Option<KsmConfigSummary> {
    let cfg = load_ksm_config_inner(explicit_path, false).ok()?;
    Some(KsmConfigSummary {
        source: cfg.source_label,
        hostname: cfg.hostname,
        has_app_key: true,
    })
}

fn decrypt_ksm_blob(cipher: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, KmError> {
    decrypt_aes_v2(cipher, key)
        .or_else(|_| decrypt_aes_v1(cipher, key))
        .map_err(|e| KmError::capability(format!("KSM record decryption failed: {e}"), None))
}

fn decrypt_ksm_record_entry(rec: &Value, secret_key: &[u8; 32]) -> Result<(String, Value), KmError> {
    let uid = rec
        .get("recordUid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let mut rec_key = Zeroizing::new(*secret_key);
    if let Some(rk_b64) = rec
        .get("recordKey")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let rk_enc = decode_b64_any(rk_b64, "recordKey")?;
        let rk_plain = Zeroizing::new(decrypt_ksm_blob(&rk_enc, secret_key)?);
        if rk_plain.len() == 32 {
            rec_key.copy_from_slice(&rk_plain);
        }
    }
    let data_b64 = rec
        .get("data")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| KmError::capability("KSM record entry missing encrypted 'data'", None))?;
    let data_enc = decode_b64_any(data_b64, "data")?;
    let data_plain = Zeroizing::new(decrypt_ksm_blob(&data_enc, &rec_key)?);
    let mut parsed: Value = serde_json::from_slice(&data_plain)
        .map_err(|e| KmError::capability(format!("KSM record JSON parse failed: {e}"), None))?;
    if let Some(obj) = parsed.as_object_mut() {
        obj.entry("uid".to_string())
            .or_insert_with(|| Value::String(uid.clone()));
    }
    Ok((uid, parsed))
}

async fn execute_ksm_get_secret(
    cfg: &ParsedKsmConfig,
    requested_records: Option<&[String]>,
) -> Result<Vec<(String, Value)>, KmError> {
    let transport = KsmTransport::new()
        .with_tls(&cfg.tls_config)
        .with_request_timeout(Some(Duration::from_secs(30)))
        .with_server_public_key(cfg.server_public_key.clone());

    let mut body = json!({
        "clientVersion": KSM_CLIENT_VERSION,
        "clientId": cfg.client_id,
    });
    if let Some(uids) = requested_records.filter(|s| !s.is_empty()) {
        body["requestedRecords"] = json!(uids);
    }
    let payload_str = body.to_string();

    let mut key_id = cfg.server_key_id;
    let resp_bytes = match transport
        .execute(
            &cfg.hostname,
            "get_secret",
            &payload_str,
            &*cfg.private_key_scalar,
            key_id,
        )
        .await
    {
        Ok(b) => b,
        Err(KsmTransportError::KeyRotation(new_kid)) => {
            key_id = new_kid;
            transport
                .execute(
                    &cfg.hostname,
                    "get_secret",
                    &payload_str,
                    &*cfg.private_key_scalar,
                    key_id,
                )
                .await
                .map_err(|e| {
                    KmError::capability(
                        format!("KSM get_secret failed after key rotation: {}", redact_str(&e.to_string())),
                        None,
                    )
                })?
        }
        Err(e) => {
            return Err(KmError::capability(
                format!("KSM get_secret failed: {}", redact_str(&e.to_string())),
                Some("verify KSM network connectivity and application share permissions".to_string()),
            ));
        }
    };

    let resp_json: Value = serde_json::from_slice(&resp_bytes)
        .map_err(|e| KmError::capability(format!("invalid KSM get_secret JSON: {e}"), None))?;

    let mut out = Vec::new();
    if let Some(recs) = resp_json.get("records").and_then(Value::as_array) {
        for r in recs {
            if let Ok(pair) = decrypt_ksm_record_entry(r, &cfg.app_key) {
                out.push(pair);
            }
        }
    }
    if let Some(folders) = resp_json.get("folders").and_then(Value::as_array) {
        for f in folders {
            let Some(fk_b64) = f
                .get("folderKey")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Ok(fk_enc) = decode_b64_any(fk_b64, "folderKey") else {
                continue;
            };
            let Ok(fk_plain) = decrypt_ksm_blob(&fk_enc, &cfg.app_key) else {
                continue;
            };
            if fk_plain.len() != 32 {
                continue;
            }
            let mut folder_key = Zeroizing::new([0u8; 32]);
            folder_key.copy_from_slice(&fk_plain);
            if let Some(f_recs) = f.get("records").and_then(Value::as_array) {
                for r in f_recs {
                    if let Ok(pair) = decrypt_ksm_record_entry(r, &folder_key) {
                        if !out.iter().any(|(u, _)| u == &pair.0) {
                            out.push(pair);
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Fetch and decrypt a single KSM record's full Vault v3 JSON payload by UID.
pub async fn fetch_ksm_record_json(
    record_uid: &str,
    explicit_ksm_config: Option<&Path>,
) -> Result<Value, KmError> {
    let uid = record_uid.trim();
    if uid.is_empty() {
        return Err(KmError::capability(
            "--ksm-creds-record-uid must not be empty",
            None,
        ));
    }
    let cfg = load_ksm_config(explicit_ksm_config)?;
    let req_slice = [uid.to_string()];
    let first = execute_ksm_get_secret(&cfg, Some(&req_slice)).await?;
    if let Some((_, val)) = first.into_iter().find(|(u, _)| u == uid) {
        return Ok(val);
    }
    // Fallback for folder-shared records when server filters requestedRecords strictly to direct shares:
    let all = execute_ksm_get_secret(&cfg, None).await?;
    if let Some((_, val)) = all.into_iter().find(|(u, _)| u == uid) {
        return Ok(val);
    }
    Err(KmError::capability(
        format!("KSM record '{uid}' was not found or is not shared with this KSM application"),
        Some("share the credential record with your KSM application or check --ksm-config".to_string()),
    ))
}

/// List all records accessible to the configured KSM application (redacted metadata only).
pub async fn list_ksm_accessible_records(
    explicit_ksm_config: Option<&Path>,
) -> Result<Vec<(String, Value)>, KmError> {
    let cfg = load_ksm_config(explicit_ksm_config)?;
    execute_ksm_get_secret(&cfg, None).await
}

fn extract_ksm_field_str(record_json: &Value, field_types: &[&str], custom_labels: &[&str]) -> Option<String> {
    for section in ["fields", "custom"] {
        if let Some(arr) = record_json.get(section).and_then(Value::as_array) {
            for item in arr {
                let ft = item.get("type").and_then(Value::as_str).unwrap_or("");
                let lbl = extract_field_label(item).unwrap_or("");
                let type_match = field_types.iter().any(|t| ft.eq_ignore_ascii_case(t));
                let label_match = !lbl.is_empty()
                    && custom_labels.iter().any(|l| field_label_eq(lbl, l));
                if type_match || label_match {
                    if let Some(val_arr) = item.get("value").and_then(Value::as_array) {
                        for v in val_arr {
                            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                return Some(s.to_string());
                            }
                        }
                    } else if let Some(s) = item
                        .get("value")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        return Some(s.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Fetch Keeper account login credentials (`login`, `password`, optional `oneTimeCode`)
/// directly from a KSM record in pure Rust without touching environment variables or Python.
pub async fn fetch_ksm_keeper_credentials(
    record_uid: &str,
    explicit_ksm_config: Option<&Path>,
) -> Result<KsmKeeperCredentials, KmError> {
    let cfg = load_ksm_config(explicit_ksm_config)?;
    let req_slice = [record_uid.trim().to_string()];
    let mut found = execute_ksm_get_secret(&cfg, Some(&req_slice))
        .await?
        .into_iter()
        .find(|(u, _)| u == record_uid.trim());
    if found.is_none() {
        found = execute_ksm_get_secret(&cfg, None)
            .await?
            .into_iter()
            .find(|(u, _)| u == record_uid.trim());
    }
    let Some((uid, rec_json)) = found else {
        return Err(KmError::capability(
            format!(
                "KSM credential record '{}' not found in KSM application ({})",
                record_uid.trim(),
                cfg.source_label
            ),
            Some("verify --ksm-creds-record-uid and --ksm-config".to_string()),
        ));
    };

    let email = extract_ksm_field_str(&rec_json, &["login", "email"], &["username", "email", "login"])
        .ok_or_else(|| {
            KmError::capability(
                format!("KSM credential record '{uid}' is missing a 'login' field"),
                None,
            )
        })?;
    let password = extract_ksm_field_str(&rec_json, &["password"], &["password", "master_password"])
        .ok_or_else(|| {
            KmError::capability(
                format!("KSM credential record '{uid}' is missing a 'password' field"),
                None,
            )
        })?;
    let totp_secret = extract_ksm_field_str(
        &rec_json,
        &["oneTimeCode", "otp"],
        &["totp", "totp_secret", "oneTimeCode", "otp"],
    )
    .map(Zeroizing::new);

    let allow_custom_host = env_flag_truthy("KEEPER_ALLOW_CUSTOM_KSM_HOST");
    let server = std::env::var("KEEPER_SERVER")
        .ok()
        .and_then(|s| validate_ksm_config_hostname(&s, allow_custom_host).ok())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            extract_ksm_field_str(&rec_json, &["url"], &["server", "keeper_server"])
                .and_then(|u| normalize_valid_keeper_server(&u))
        })
        .unwrap_or(cfg.hostname);

    Ok(KsmKeeperCredentials {
        email: Zeroizing::new(email),
        password: Zeroizing::new(password),
        totp_secret,
        server,
        record_uid: uid,
    })
}

fn scalar_value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(arr) => arr.iter().find_map(scalar_value_to_string),
        _ => None,
    }
}

/// Extract a specific standard or custom field value from a decrypted KSM Vault v3 record JSON.
pub fn extract_ksm_secret_field(
    record_json: &Value,
    field_type: &str,
    label: Option<&str>,
) -> Result<String, KmError> {
    let uid = record_json
        .get("uid")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>");
    let ft_norm = field_type.trim();
    let lbl_norm = label.map(str::trim).filter(|s| !s.is_empty());

    if ft_norm.eq_ignore_ascii_case("title") {
        if let Some(t) = record_json.get("title").and_then(scalar_value_to_string) {
            return Ok(t);
        }
    }
    if ft_norm.eq_ignore_ascii_case("notes") || ft_norm.eq_ignore_ascii_case("note") {
        if let Some(n) = record_json.get("notes").and_then(scalar_value_to_string) {
            return Ok(n);
        }
    }

    let is_custom_selector =
        ft_norm.eq_ignore_ascii_case("custom") || ft_norm.eq_ignore_ascii_case("custom_field");

    if is_custom_selector {
        if let Some(target_lbl) = lbl_norm {
            for section in ["custom", "fields"] {
                if let Some(arr) = record_json.get(section).and_then(Value::as_array) {
                    for item in arr {
                        let item_lbl = extract_field_label(item).unwrap_or("");
                        if field_label_eq(item_lbl, target_lbl) {
                            if let Some(val) = item.get("value").and_then(scalar_value_to_string) {
                                return Ok(val);
                            }
                        }
                    }
                }
            }
        }
    } else {
        // First pass: match field `type` (and `label` if explicitly specified)
        for section in ["fields", "custom"] {
            if let Some(arr) = record_json.get(section).and_then(Value::as_array) {
                for item in arr {
                    let item_ft = item.get("type").and_then(Value::as_str).unwrap_or("");
                    let item_lbl = extract_field_label(item).unwrap_or("");
                    let ft_ok = item_ft.eq_ignore_ascii_case(ft_norm);
                    let lbl_ok = match lbl_norm {
                        Some(l) => field_label_eq(item_lbl, l),
                        None => true,
                    };
                    if ft_ok && lbl_ok {
                        if let Some(val) = item.get("value").and_then(scalar_value_to_string) {
                            return Ok(val);
                        }
                    }
                }
            }
        }
        // Second pass: if no explicit label was passed, allow matching custom field `label == field_type`
        if lbl_norm.is_none() {
            for section in ["custom", "fields"] {
                if let Some(arr) = record_json.get(section).and_then(Value::as_array) {
                    for item in arr {
                        let item_lbl = extract_field_label(item).unwrap_or("");
                        if !item_lbl.is_empty() && field_label_eq(item_lbl, ft_norm) {
                            if let Some(val) = item.get("value").and_then(scalar_value_to_string) {
                                return Ok(val);
                            }
                        }
                    }
                }
            }
        }
        // Third pass: for PEM/private key selectors, also inspect `keyPair` object values (`sshKeys` records)
        if matches!(
            ft_norm.to_ascii_lowercase().as_str(),
            "privatepemkey" | "private_pem_key" | "private_key" | "privatekey" | "keypair"
        ) {
            for section in ["fields", "custom"] {
                if let Some(arr) = record_json.get(section).and_then(Value::as_array) {
                    for item in arr {
                        let item_ft = item.get("type").and_then(Value::as_str).unwrap_or("");
                        if item_ft.eq_ignore_ascii_case("keyPair") {
                            if let Some(vals) = item.get("value").and_then(Value::as_array) {
                                for v in vals {
                                    if let Some(obj) = v.as_object() {
                                        if let Some(pk) = obj
                                            .get("privateKey")
                                            .or_else(|| obj.get("private_key"))
                                            .and_then(Value::as_str)
                                            .filter(|s| !s.is_empty())
                                        {
                                            return Ok(pk.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Err(KmError::capability(
        format!(
            "KSM record '{uid}' does not contain a non-empty field matching type='{ft_norm}'{}",
            lbl_norm
                .map(|l| format!(", label='{l}'"))
                .unwrap_or_default()
        ),
        Some("verify the field type/label in the KSM record".to_string()),
    ))
}

/// Generate an ephemeral EC P-256 server keypair (`(private_scalar_32, base64_uncompressed_pubkey)`)
/// for offline KSM transport integration tests.
pub fn generate_ephemeral_ksm_server_keypair() -> Result<([u8; 32], String), KmError> {
    let (priv_vec, pub_key) = generate_ec_keypair()
        .map_err(|e| KmError::capability(format!("failed generating EC keypair: {e}"), None))?;
    let priv_key: [u8; 32] = priv_vec
        .try_into()
        .map_err(|_| KmError::capability("unexpected EC private key length", None))?;
    Ok((priv_key, BASE64.encode(pub_key)))
}

/// Decrypt an incoming KSM `get_secret` request and seal a valid AES-GCM response payload
/// (used by offline local TLS mock KSM server tests).
pub fn seal_mock_ksm_get_secret_response(
    server_priv_key: &[u8; 32],
    app_key: &[u8; 32],
    transmission_key_b64: &str,
    encrypted_req_body: &[u8],
    records_plain: &[(String, Value)],
) -> Result<Vec<u8>, String> {
    let enc_tk = decode_b64_any(transmission_key_b64, "TransmissionKey")
        .map_err(|e| e.to_string())?;
    let tk_vec = decrypt_ec(&enc_tk, server_priv_key).map_err(|e| e.to_string())?;
    let tk: [u8; 32] = tk_vec
        .try_into()
        .map_err(|_| "invalid transmission key length".to_string())?;

    let req_plain = decrypt_aes_v2(encrypted_req_body, &tk).map_err(|e| e.to_string())?;
    let req_json: Value = serde_json::from_slice(&req_plain).map_err(|e| e.to_string())?;
    let filter_uids: Option<Vec<String>> = req_json
        .get("requestedRecords")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        });

    let mut enc_records = Vec::new();
    for (uid, rec_val) in records_plain {
        if let Some(ref wanted) = filter_uids {
            if !wanted.is_empty() && !wanted.iter().any(|w| w == uid) {
                continue;
            }
        }
        let rec_bytes = serde_json::to_vec(rec_val).map_err(|e| e.to_string())?;
        let data_enc = encrypt_aes_v2(&rec_bytes, app_key).map_err(|e| e.to_string())?;
        enc_records.push(json!({
            "recordUid": uid,
            "data": URL_SAFE_NO_PAD.encode(data_enc),
        }));
    }

    let resp_json = json!({
        "records": enc_records,
        "folders": [],
    });
    let resp_bytes = serde_json::to_vec(&resp_json).map_err(|e| e.to_string())?;
    encrypt_aes_v2(&resp_bytes, &tk).map_err(|e| e.to_string())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn ksm_config_discovery_pkcs8_parsing_and_credential_extraction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("ksm-config.json");
        // Generate an ephemeral P-256 scalar and wrap in SEC1 / raw 32-byte base64 for config test
        let raw_scalar = [0x11_u8; 32];
        let raw_app_key = [0x22_u8; 32];
        let cfg_json = json!({
            "hostname": "https://keepersecurity.com",
            "clientId": URL_SAFE_NO_PAD.encode([0x33_u8; 32]),
            "privateKey": URL_SAFE_NO_PAD.encode(raw_scalar),
            "appKey": URL_SAFE_NO_PAD.encode(raw_app_key),
            "serverPublicKeyId": "10"
        });
        std::fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();

        let summary = discover_ksm_config_source(Some(&cfg_path)).expect("summary");
        assert_eq!(summary.hostname, "keepersecurity.com");
        assert!(summary.has_app_key);

        let parsed = load_ksm_config(Some(&cfg_path)).expect("load_ksm_config");
        assert_eq!(parsed.hostname, "keepersecurity.com");
        assert_eq!(parsed.server_key_id, 10);

        let rec = json!({
            "title": "Lab Admin",
            "type": "login",
            "fields": [
                { "type": "login", "value": ["admin@acme.example"] },
                { "type": "password", "value": ["TestOnlyPlaceholderPw!"] },
                { "type": "oneTimeCode", "value": ["otpauth://totp/Keeper?secret=JBSWY3DPEHPK3PXP"] }
            ],
            "custom": [
                { "type": "text", "label": "keeper_server", "value": ["keepersecurity.com"] }
            ]
        });
        assert_eq!(
            extract_ksm_field_str(&rec, &["login"], &[]).as_deref(),
            Some("admin@acme.example")
        );
        assert!(extract_ksm_field_str(&rec, &["oneTimeCode"], &["totp"]).is_some());
    }

    #[test]
    fn ksm_keeper_host_suffix_validation_accepts_canonical_hosts_and_rejects_spoofs() {
        for (raw, expected) in [
            ("https://keepersecurity.com/vault", "keepersecurity.com"),
            ("https://keepersecurity.eu", "keepersecurity.eu"),
            ("https://keepersecurity.com.au", "keepersecurity.com.au"),
            ("https://keepersecurity.ca", "keepersecurity.ca"),
            ("https://keepersecurity.jp", "keepersecurity.jp"),
            ("https://govcloud.keepersecurity.us", "govcloud.keepersecurity.us"),
            ("https://us.keepersecurity.com", "us.keepersecurity.com"),
            ("https://keepersecurity.eu:443/api", "keepersecurity.eu:443"),
        ] {
            assert_eq!(
                normalize_valid_keeper_server(raw).as_deref(),
                Some(expected),
                "expected {raw} to normalize to {expected}"
            );
        }

        for spoof in [
            "",
            "https://keepersecurity.com.evil.invalid",
            "https://evil-keepersecurity.com",
            "https://evilkeepersecurity.com",
            "https://keepersecurity.com@evil.invalid",
            "https://evil.invalid?x=.keepersecurity.com",
            "https://evil.invalid#.keepersecurity.com",
            "ftp://keepersecurity.com",
            "https://keepersecurity.com:0",
            "伺服器://keepersecurity.com",
            "müncheä://keepersecurity.com",
            "a🔒🔒://keepersecurity.com",
            "abcdefä.keepersecurity.com",
            "https://伺服器.keepersecurity.com",
            "https://keepersecurity.com.伺服器",
        ] {
            assert!(
                normalize_valid_keeper_server(spoof).is_none(),
                "spoofed or invalid Keeper URL '{spoof}' must be rejected"
            );
        }

        for (raw_host, expected_norm) in [
            ("abcdefä.keepersecurity.com", "abcdefä.keepersecurity.com"),
            ("伺服器://keepersecurity.com", "伺服器:"),
            ("müncheä://keepersecurity.com", "müncheä:"),
            ("a🔒🔒://keepersecurity.com", "a🔒🔒:"),
            (
                "HTTPS://abcdefä.keepersecurity.com/vault",
                "abcdefä.keepersecurity.com",
            ),
        ] {
            assert_eq!(normalize_ksm_hostname(raw_host), expected_norm);
        }
    }

    #[test]
    fn extract_ksm_secret_field_reads_ssh_keys_keypair_private_key() {
        let ssh_rec = json!({
            "uid": "SSH_REC_1",
            "type": "sshKeys",
            "title": "Lab Rocky SSH Key",
            "fields": [
                { "type": "login", "value": ["ec2-user"] },
                {
                    "type": "keyPair",
                    "value": [{
                        "privateKey": "-----BEGIN RSA PRIVATE KEY-----\nTEST\n-----END RSA PRIVATE KEY-----",
                        "publicKey": "ssh-rsa AAAAB3..."
                    }]
                }
            ]
        });
        let pem = extract_ksm_secret_field(&ssh_rec, "privatePEMKey", None)
            .expect("must extract privateKey from sshKeys keyPair object");
        assert!(pem.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
    }

    #[test]
    fn rt27_ksm_config_hostname_rejects_untrusted_http_and_imds_targets() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let write_cfg = |host: &str| {
            let p = tmp.path().join("ksm.json");
            let doc = json!({
                "hostname": host,
                "clientId": URL_SAFE_NO_PAD.encode([0x11_u8; 32]),
                "privateKey": URL_SAFE_NO_PAD.encode([0x22_u8; 32]),
                "appKey": URL_SAFE_NO_PAD.encode([0x33_u8; 32]),
                "serverPublicKeyId": "10",
            });
            std::fs::write(&p, serde_json::to_string(&doc).unwrap()).unwrap();
            p
        };

        // Untrusted host, IMDS IP, loopback without opt-in, and plaintext http:// are rejected.
        for bad in [
            "attacker.example.com",
            "169.254.169.254",
            "127.0.0.1:8443",
            "http://keepersecurity.com",
            "https://keepersecurity.com.evil.invalid",
            "https://keepersecurity.com@evil.invalid",
        ] {
            let p = write_cfg(bad);
            assert!(
                load_ksm_config_inner(Some(&p), true).is_err(),
                "expected rejection for hostname={bad:?}"
            );
            assert!(
                validate_ksm_config_hostname(bad, false).is_err(),
                "expected validate rejection for hostname={bad:?}"
            );
        }

        // Canonical Keeper regions and hosts pass without opt-in.
        for (raw, expected) in [
            ("US", "keepersecurity.com"),
            ("EU", "keepersecurity.eu"),
            ("https://keepersecurity.com.au", "keepersecurity.com.au"),
            ("govcloud.keepersecurity.us", "govcloud.keepersecurity.us"),
        ] {
            assert_eq!(
                validate_ksm_config_hostname(raw, false).ok().as_deref(),
                Some(expected)
            );
        }

        // Even with allow_custom_host=true, IMDS, unspecified, and http:// stay blocked.
        for still_bad in [
            "169.254.169.254",
            "0.0.0.0:443",
            "[fe80::1]:443",
            "http://127.0.0.1:8443",
        ] {
            assert!(
                validate_ksm_config_hostname(still_bad, true).is_err(),
                "expected rejection even with opt-in for {still_bad:?}"
            );
        }
        assert_eq!(
            validate_ksm_config_hostname("127.0.0.1:8443", true)
                .ok()
                .as_deref(),
            Some("127.0.0.1:8443")
        );
    }

    #[test]
    fn ksm_config_autodiscovery_respects_env_opt_out() {
        let prev = std::env::var_os("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY");
        let prev_home = std::env::var_os("HOME");
        let prev_ksm = std::env::var_os("KEEPER_MANIFEST_KSM_CONFIG");
        let prev_ksm2 = std::env::var_os("KSM_CONFIG");

        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_dir = tmp.path().join(".config/keeper");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir");
        let cfg_path = cfg_dir.join("ksm-config.json");
        std::fs::write(&cfg_path, "{}").expect("write");

        std::env::set_var("HOME", tmp.path());
        std::env::remove_var("KEEPER_MANIFEST_KSM_CONFIG");
        std::env::remove_var("KSM_CONFIG");
        std::env::set_var("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "0");

        let blocked = resolve_raw_ksm_config_input(None);
        assert!(blocked.is_err(), "autodiscovery must fail closed when =0");
        assert!(
            blocked
                .unwrap_err()
                .to_string()
                .contains("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY=0")
        );
        // Explicit path still works even when autodiscovery=0.
        assert!(resolve_raw_ksm_config_input(Some(&cfg_path)).is_ok());

        match prev {
            Some(v) => std::env::set_var("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", v),
            None => std::env::remove_var("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY"),
        }
        match prev_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        match prev_ksm {
            Some(v) => std::env::set_var("KEEPER_MANIFEST_KSM_CONFIG", v),
            None => std::env::remove_var("KEEPER_MANIFEST_KSM_CONFIG"),
        }
        match prev_ksm2 {
            Some(v) => std::env::set_var("KSM_CONFIG", v),
            None => std::env::remove_var("KSM_CONFIG"),
        }
    }
}
