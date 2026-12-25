//! Provider implementations (`MockProvider` and `KprProvider` backed by `keeper-sdk`).

use std::io::Write;
use std::path::Path;

use async_trait::async_trait;
use base64::{
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use chrono::{Duration, Utc};
use keeper_core::traits::DeviceApprovalDecision;
use keeper_sdk::{
    AuthError, Error, ErrorKind, Keeper, KeeperOptions, LoginOptions, LoginUi, SecureBytes,
    SecureString, SessionData, TlsSettings, TwoFactorChannel, TwoFactorDuration,
    generate_totp_code, generate_totp_from_secret,
};
use zeroize::Zeroizing;

// Reference workspace crates so dependency edges stay live across Stage 1-3 builds.
use km_core as _;
use km_schema as _;

pub mod kpr;
pub mod kpr_enterprise_msp;
pub mod kpr_pam_workflow;
pub mod kpr_proto_workflows;
pub mod kpr_vault_sharing_drive;
pub mod ksm_client;
pub mod mock;
pub mod mock_families;
pub mod tenant;

pub use kpr::{
    KprConnectConfig, KprProvider, NsfTrashEntry, OtsCreatedEntry, OtsShareEntry,
    PushWaitOutcome, RecordRevisionEntry, TrashRecordEntry,
};
pub use mock::{MockProvider, plan_generic_mock_document};
pub use mock_families::MockFamilyStore;

/// Verify that an authenticated [`Keeper`] session persisted any rotated
/// single-use clone code cleanly.
///
/// When `Keeper::from_config_with_reauth*` spends a single-use clone code on the
/// server, `keeper.session_save_error()` reports `Some(Error)` (`ErrorKind::Config`)
/// if writing the rotated code back to disk failed. Surfacing this explicitly
/// prevents silent profile bricking.
pub fn ensure_session_persisted(keeper: &Keeper) -> Result<(), Error> {
    if let Some(err) = keeper.session_save_error() {
        return Err(Error::new(
            err.kind(),
            format!(
                "Rotated Keeper session/clone-code persistence failed ({:?}): {}",
                ErrorKind::Config,
                err
            ),
        ));
    }
    Ok(())
}

/// Authenticate from a Python Keeper Commander `config.json` with inter-process
/// `<config>.lock` serialization, optional self-hosted `server_public_key` override,
/// and fail-closed atomic `0600` clone-code persistence.
///
/// Hardens three upstream `Keeper::from_commander_config_with_options` behaviors:
/// 1. Acquires `keeper_sdk::config_lock::lock_config_async(path)` *before* reading
///    the single-use `clone_code` and holds it until writeback completes, preventing
///    concurrent processes from double-spending `C1` (KA-6170 device revocation).
/// 2. Supports an explicit or `KEEPER_SERVER_PUBLIC_KEY` deployment public key while
///    defaulting to `None` (compiled Keeper production keys) for Keeper-hosted clouds.
/// 3. Enforces writable target checks + `0600` atomic temp-file rename and returns an
///    explicit `ErrorKind::Config` error if persistence fails.
pub async fn login_from_commander_config_with_options(
    path: &Path,
    server_public_key: Option<String>,
    options: &KeeperOptions,
) -> Result<Keeper, Error> {
    let _lock = keeper_sdk::config_lock::lock_config_async(path).await?;
    let target = keeper_sdk::config_lock::resolve_write_target(path)
        .unwrap_or_else(|_| path.to_path_buf());

    let raw_text = tokio::fs::read_to_string(&target).await.map_err(|e| {
        Error::new(
            ErrorKind::ConfigNotFound,
            format!("Could not read Commander config '{}': {e}", target.display()),
        )
    })?;

    let env_spk = server_public_key.or_else(|| {
        std::env::var("KEEPER_SERVER_PUBLIC_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let (parsed_json, session_data) = parse_commander_config_value(&raw_text, env_spk)?;

    let (keeper, rotated) =
        Keeper::from_session_with_reauth_and_options(session_data, options).await?;

    if let Some(fresh) = rotated {
        if let Some(cc_std) = fresh.clone_code.as_deref() {
            let cc_bytes = zeroize::Zeroizing::new(BASE64.decode(cc_std).map_err(|e| {
                Error::new(
                    ErrorKind::Config,
                    format!("Rotated clone_code base64 decode failed: {e}"),
                )
            })?);
            persist_commander_clone_code_atomic(&target, parsed_json, &cc_bytes)?;
        }
    }

    ensure_session_persisted(&keeper)?;
    Ok(keeper)
}

fn parse_commander_config_value(
    text: &str,
    server_public_key: Option<String>,
) -> Result<(serde_json::Value, SessionData), Error> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| {
        Error::new(
            ErrorKind::Config,
            format!("Commander config is not valid JSON: {e}"),
        )
    })?;

    if let Some(storage) = v.get("config_storage").and_then(|s| s.as_str()) {
        if storage != "file" {
            return Err(Error::new(
                ErrorKind::Config,
                format!(
                    "Commander config uses '{storage}' storage; only inline (file) configs are supported"
                ),
            ));
        }
    }

    let user = require_non_empty_str(&v, "user")?;
    let raw_server = v
        .get("server")
        .and_then(|s| s.as_str())
        .unwrap_or("keepersecurity.com");
    let server = normalize_commander_server(raw_server)?;
    let device_token = reencode_commander_b64(&require_non_empty_str(&v, "device_token")?, "device_token")?;
    let private_key = reencode_commander_b64(&require_non_empty_str(&v, "private_key")?, "private_key")?;
    let clone_code = reencode_commander_b64(&require_non_empty_str(&v, "clone_code")?, "clone_code")?;
    let server_key_id = v
        .get("server_key_id")
        .and_then(|n| n.as_i64())
        .map(|n| n as i32)
        .unwrap_or(10);

    let session = SessionData {
        username: user,
        server,
        session_token: String::new(),
        data_key: String::new(),
        device_token,
        private_key,
        clone_code: Some(clone_code),
        rsa_private_key: None,
        ec_private_key: None,
        account_uid: None,
        server_key_id,
        server_public_key,
        router_url: None,
        tls: TlsSettings::default(),
        // Force immediate clone-code re-authentication under the held config lock.
        session_expires: Some(Utc::now() - Duration::days(1)),
        message_session_uid: None,
    };
    Ok((v, session))
}

fn require_non_empty_str(v: &serde_json::Value, key: &str) -> Result<String, Error> {
    v.get(key)
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            Error::new(
                ErrorKind::Config,
                format!("Commander config missing required string field '{key}'"),
            )
        })
}

fn normalize_commander_server(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::new(
            ErrorKind::Config,
            "Commander config 'server' must not be empty",
        ));
    }
    if trimmed.to_ascii_lowercase().starts_with("http://") {
        return Err(Error::new(
            ErrorKind::Config,
            "Commander config 'server' must use https:// (plaintext http:// is forbidden)",
        ));
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .unwrap_or(trimmed);
    let host_part = without_scheme.trim_end_matches('/');
    if host_part.is_empty()
        || host_part.contains(['@', '/', '\\', '?', '#'])
        || host_part.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Error::new(
            ErrorKind::Config,
            "Commander config 'server' contains invalid host or userinfo characters",
        ));
    }
    Ok(host_part.to_string())
}

fn reencode_commander_b64(input: &str, field: &str) -> Result<String, Error> {
    let trimmed = input.trim_end_matches('=');
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| BASE64.decode(input))
        .map_err(|e| {
            Error::new(
                ErrorKind::Config,
                format!("Commander config field '{field}' is not valid base64: {e}"),
            )
        })?;
    Ok(BASE64.encode(bytes))
}

fn persist_commander_clone_code_atomic(
    target: &Path,
    mut doc: serde_json::Value,
    new_clone_code: &[u8],
) -> Result<(), Error> {
    // Fail closed if the target file itself is read-only (e.g. chmod 0400), because
    // POSIX rename(2) checks parent directory permissions rather than target mode.
    if let Ok(meta) = std::fs::metadata(target) {
        if meta.permissions().readonly() {
            return Err(Error::new(
                ErrorKind::Config,
                format!(
                    "Commander config '{}' is read-only; cannot persist rotated clone_code",
                    target.display()
                ),
            ));
        }
    }

    if let Some(obj) = doc.as_object_mut() {
        obj.insert(
            "clone_code".to_string(),
            serde_json::Value::String(URL_SAFE_NO_PAD.encode(new_clone_code)),
        );
    } else {
        return Err(Error::new(
            ErrorKind::Config,
            "Commander config root must be a JSON object",
        ));
    }

    let serialized = zeroize::Zeroizing::new(serde_json::to_string_pretty(&doc).map_err(|e| {
        Error::new(
            ErrorKind::Config,
            format!("Failed to serialize rotated Commander config: {e}"),
        )
    })?);

    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("commander-config.json");
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut tmp_file = opts.open(&tmp_path).map_err(|e| {
        Error::new(
            ErrorKind::Config,
            format!(
                "Could not create temporary Commander config in '{}': {e}",
                parent.display()
            ),
        )
    })?;

    if let Err(e) = tmp_file
        .write_all(serialized.as_bytes())
        .and_then(|()| tmp_file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(Error::new(
            ErrorKind::Config,
            format!("Failed writing rotated Commander config '{}': {e}", tmp_path.display()),
        ));
    }
    drop(tmp_file);

    if let Err(e) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(Error::new(
            ErrorKind::Config,
            format!(
                "Failed atomically replacing Commander config '{}': {e}",
                target.display()
            ),
        ));
    }
    Ok(())
}

struct HeadlessEnvLoginUi {
    password: Zeroizing<String>,
    totp_secret: Option<Zeroizing<String>>,
}

impl HeadlessEnvLoginUi {
    async fn compute_fresh_totp(&self) -> Result<String, AuthError> {
        let Some(secret_raw) = self
            .totp_secret
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            return Err(AuthError::TwoFactorRequired);
        };

        // L063 TOTP window-edge guard: avoid generating a code in the final 2 seconds of a 30s step.
        let rem_in_window = Utc::now().timestamp().rem_euclid(30);
        if rem_in_window >= 28 {
            tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
        }

        let totp = if secret_raw.starts_with("otpauth://") {
            generate_totp_code(secret_raw, None)
        } else {
            let cleaned: String = secret_raw.chars().filter(|c| !c.is_whitespace()).collect();
            generate_totp_from_secret(&cleaned)
        }
        .map_err(|_| AuthError::InvalidTwoFactorCode)?;
        Ok(totp.code)
    }
}

#[async_trait]
impl LoginUi for HeadlessEnvLoginUi {
    async fn prompt_password(&self, _username: &str) -> Result<SecureString, AuthError> {
        Ok(SecureString::from((*self.password).clone()))
    }

    async fn prompt_two_factor(
        &self,
        channels: &[TwoFactorChannel],
    ) -> Result<(String, Vec<u8>, TwoFactorDuration), AuthError> {
        let target_channel = channels
            .iter()
            .find(|c| matches!(c, TwoFactorChannel::Totp { .. }))
            .or_else(|| channels.first())
            .ok_or(AuthError::TwoFactorRequired)?;
        let code = self.compute_fresh_totp().await?;
        Ok((
            code,
            target_channel.uid().to_vec(),
            TwoFactorDuration::ThirtyDays,
        ))
    }

    async fn notify_device_approval(&self, _channels: &[String]) -> Result<(), AuthError> {
        Err(AuthError::DeviceNotApproved)
    }

    async fn prompt_device_approval(
        &self,
        _channels: &[String],
        error: Option<&str>,
    ) -> Result<DeviceApprovalDecision, AuthError> {
        if error.is_none() {
            if let Ok(code) = self.compute_fresh_totp().await {
                return Ok(DeviceApprovalDecision::SubmitTwoFactorCode {
                    code,
                    duration: TwoFactorDuration::ThirtyDays,
                });
            }
        }
        Err(AuthError::DeviceNotApproved)
    }

    async fn handle_sso_redirect(&self, url: &str, _is_cloud: bool) -> Result<Vec<u8>, AuthError> {
        Err(AuthError::SsoRequired(url.to_string()))
    }
}

fn decode_commander_b64_raw(input: &str, field: &str) -> Result<Vec<u8>, Error> {
    let trimmed = input.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| BASE64.decode(input))
        .map_err(|e| {
            Error::new(
                ErrorKind::Config,
                format!("Commander config field '{field}' is not valid base64: {e}"),
            )
        })
}

/// In-memory headless Keeper credentials (never written to process environment variables).
pub struct HeadlessCredentials {
    pub email: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub totp_secret: Option<Zeroizing<String>>,
    pub server: Option<String>,
}

/// Perform a pure-Rust headless login from explicit in-memory credentials.
pub async fn login_headless_with_credentials(
    creds: HeadlessCredentials,
    kpr_config_path: Option<&Path>,
    device_seed_commander_path: Option<&Path>,
    options: &KeeperOptions,
) -> Result<Keeper, Error> {
    let mut server = if let Some(raw_srv) = creds.server.as_deref().filter(|s| !s.trim().is_empty()) {
        normalize_commander_server(raw_srv)?
    } else if let Ok(raw_srv) = std::env::var("KEEPER_SERVER") {
        if raw_srv.trim().is_empty() {
            "keepersecurity.com".to_string()
        } else {
            normalize_commander_server(&raw_srv)?
        }
    } else {
        "keepersecurity.com".to_string()
    };

    let mut device_token = None;
    let mut device_private_key = None;

    if let Some(seed_path) = device_seed_commander_path {
        if let Ok(raw) = tokio::fs::read_to_string(seed_path).await {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(storage) = v.get("config_storage").and_then(|s| s.as_str()) {
                    if storage != "file"
                        && v.get("device_token")
                            .and_then(|s| s.as_str())
                            .map(str::trim)
                            .unwrap_or("")
                            .is_empty()
                    {
                        eprintln!(
                            "warning: KEEPER_DEVICE_SEED_CONFIG '{}' uses external storage '{storage}' without inline device_token; proceeding with headless TOTP device approval",
                            seed_path.display()
                        );
                    }
                }
                if let (Ok(dt_str), Ok(pk_str)) = (
                    require_non_empty_str(&v, "device_token"),
                    require_non_empty_str(&v, "private_key"),
                ) {
                    if let (Ok(dt), Ok(pk)) = (
                        decode_commander_b64_raw(&dt_str, "device_token"),
                        decode_commander_b64_raw(&pk_str, "private_key"),
                    ) {
                        device_token = Some(dt);
                        device_private_key = Some(SecureBytes::new(pk));
                    }
                }
                if creds.server.is_none() && std::env::var("KEEPER_SERVER").is_err() {
                    if let Some(srv) = v.get("server").and_then(|s| s.as_str()) {
                        let norm = normalize_commander_server(srv)?;
                        server = norm;
                    }
                }
            }
        }
    }

    let ui = HeadlessEnvLoginUi {
        password: creds.password,
        totp_secret: creds.totp_secret,
    };
    let login_opts = LoginOptions {
        config_path: kpr_config_path.map(Path::to_path_buf),
        make_default: true,
        device_token,
        device_private_key,
        client_name: Some("keeper-manifest-rs".to_string()),
        ..Default::default()
    };

    let keeper = Keeper::login_interactive_with_options(
        creds.email.trim(),
        &server,
        &ui,
        login_opts,
        options,
    )
    .await?;
    ensure_session_persisted(&keeper)?;
    Ok(keeper)
}

/// Perform a pure-Rust headless login via `KEEPER_EMAIL` (or `KEEPER_USERNAME`),
/// `KEEPER_PASSWORD`, and optional `KEEPER_TOTP_SECRET`.
pub async fn login_headless_from_env_with_options(
    kpr_config_path: Option<&Path>,
    device_seed_commander_path: Option<&Path>,
    options: &KeeperOptions,
) -> Result<Keeper, Error> {
    let email = std::env::var("KEEPER_EMAIL")
        .or_else(|_| std::env::var("KEEPER_USERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::config("Neither KEEPER_EMAIL nor KEEPER_USERNAME environment variable is set")
        })?;
    let password = std::env::var("KEEPER_PASSWORD")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::config("KEEPER_PASSWORD environment variable is not set"))?;
    let totp_secret = std::env::var("KEEPER_TOTP_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new);
    let server = match std::env::var("KEEPER_SERVER") {
        Ok(s) if !s.trim().is_empty() => Some(normalize_commander_server(&s)?),
        _ => None,
    };

    login_headless_with_credentials(
        HeadlessCredentials {
            email: Zeroizing::new(email),
            password: Zeroizing::new(password),
            totp_secret,
            server,
        },
        kpr_config_path,
        device_seed_commander_path,
        options,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::normalize_commander_server;

    #[test]
    fn normalize_commander_server_rejects_http_and_userinfo() {
        assert_eq!(
            normalize_commander_server("https://keepersecurity.com/").unwrap(),
            "keepersecurity.com"
        );
        assert_eq!(
            normalize_commander_server("keepersecurity.eu").unwrap(),
            "keepersecurity.eu"
        );
        assert!(normalize_commander_server("http://keepersecurity.com").is_err());
        assert!(normalize_commander_server("https://user:pass@keepersecurity.com").is_err()); // pragma: allowlist secret
        assert!(normalize_commander_server("keepersecurity.com/extra").is_err());
        assert!(normalize_commander_server("   ").is_err());
    }
}
