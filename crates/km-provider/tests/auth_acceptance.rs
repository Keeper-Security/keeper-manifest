//! Stage 1 Acceptance Suite — Auth, Persistence, Concurrency & MSP Isolation.
//!
//! Exercises the real `keeper-sdk` (`Keeper`) wire authentication, config
//! locking, clone-code rotation persistence, and MSP `login_to_mc()` context
//! switching against an in-process TLS mock Keeper server:
//! 1. Clone-code rotation on both `KprConfig` and `CommanderConfig` across
//!    consecutive re-authentications (single-use clone code enforced).
//! 2. Persistence failures (`0o500` read-only dir for `KprConfig`, `0o400`
//!    read-only file for `CommanderConfig`) reporting `ErrorKind::Config` via
//!    `session_save_error()` and caught by `km_provider::ensure_session_persisted`.
//! 3. Concurrent process/task coordination on `<config>.lock`:
//!    - Concurrent re-authentication serializes so the single-use clone code is
//!      spent only ONCE and the second waiter adopts the newly saved session.
//!    - A wedged external process holding `<config>.lock` fails cleanly with
//!      `ErrorKind::Config` without corrupting `config.json`.
//! 4. MSP tenant isolation (`msp().login_to_mc()`): child MC `Keeper` receives
//!    an isolated MC session token and MC enterprise state (`Child Tenant 42`)
//!    while parent MSP `Keeper` retains its own MSP session and enterprise tree
//!    (`Acme MSP Parent`).
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use base64::{
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
    Engine,
};
use keeper_api::proto::authentication::{
    ApiRequest, ApiRequestPayload, EncryptedDataKeyType, LoginResponse, LoginState,
    StartLoginRequest,
};
use keeper_api::proto::enterprise::{
    BackupKeyType, CacheStatus, EnterpriseData, EnterpriseDataEntity, EnterpriseDataResponse,
    GeneralDataEntity, GetEnterpriseDataKeysResponse, License, LoginToMcRequest, LoginToMcResponse,
    ManagedCompany, Node, TreeKey,
};
use keeper_sdk::{CacheMode, ErrorKind, Keeper, KeeperOptions, SessionData, TlsSettings};
use prost::Message;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

enum MockReply {
    Message(Vec<u8>),
    Empty,
    Error(u16, &'static str, &'static str),
}

impl MockReply {
    fn proto(msg: &impl Message) -> Self {
        Self::Message(msg.encode_to_vec())
    }
}

struct RequestCtx {
    endpoint: String,
    payload: Vec<u8>,
    session_token: Vec<u8>,
}

type Handler = dyn Fn(&RequestCtx) -> MockReply + Send + Sync;

struct MockKeeperServer {
    server: String,
    ca_pem: String,
    public_key: Vec<u8>,
    #[allow(clippy::type_complexity)]
    calls: Arc<Mutex<Vec<(String, Vec<u8>, Vec<u8>)>>>,
}

impl MockKeeperServer {
    async fn start(handler: impl Fn(&RequestCtx) -> MockReply + Send + Sync + 'static) -> Self {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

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

        let (private_key, public_key) = keeper_crypto::generate_ec_keypair().unwrap();
        let private_key = Arc::new(private_key);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let handler: Arc<Handler> = Arc::new(handler);

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let private_key = private_key.clone();
                let handler = handler.clone();
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    // Handle HTTP/1.1 request on the TLS stream (Connection: close).
                    if let Some((path, body)) = read_http_request(&mut tls).await {
                        let endpoint = path.trim_start_matches("/api/rest/").to_string();
                        let api_req = ApiRequest::decode(body.as_slice()).unwrap();
                        let transmission_key: [u8; 32] = keeper_crypto::decrypt_ec(
                            &api_req.encrypted_transmission_key,
                            &private_key,
                        )
                        .unwrap()
                        .try_into()
                        .unwrap();
                        let req_payload = ApiRequestPayload::decode(
                            keeper_crypto::decrypt_aes_v2(
                                &api_req.encrypted_payload,
                                &transmission_key,
                            )
                            .unwrap()
                            .as_slice(),
                        )
                        .unwrap();

                        let ctx = RequestCtx {
                            endpoint: endpoint.clone(),
                            payload: req_payload.payload.clone(),
                            session_token: req_payload.encrypted_session_token.clone(),
                        };
                        let reply = handler(&ctx);
                        recorded.lock().unwrap().push((
                            endpoint,
                            req_payload.payload,
                            req_payload.encrypted_session_token,
                        ));

                        let (status, content_type, resp_body) = match reply {
                            MockReply::Message(bytes) => (
                                "200 OK",
                                "application/octet-stream",
                                keeper_crypto::encrypt_aes_v2(&bytes, &transmission_key).unwrap(),
                            ),
                            MockReply::Empty => {
                                ("200 OK", "application/octet-stream", Vec::new())
                            }
                            MockReply::Error(code, err_code, msg) => (
                                match code {
                                    400 => "400 Bad Request",
                                    401 => "401 Unauthorized",
                                    403 => "403 Forbidden",
                                    _ => "500 Internal Server Error",
                                },
                                "application/json",
                                format!(r#"{{"error":"{err_code}","message":"{msg}"}}"#)
                                    .into_bytes(),
                            ),
                        };
                        let header = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = tls.write_all(header.as_bytes()).await;
                        let _ = tls.write_all(&resp_body).await;
                        let _ = tls.flush().await;
                    }
                });
            }
        });

        Self {
            server: format!("localhost:{port}"),
            ca_pem: ca.pem(),
            public_key,
            calls,
        }
    }

    fn keeper_options(&self) -> KeeperOptions {
        KeeperOptions::new()
            .with_cache_mode(CacheMode::Off)
            .with_tls(TlsSettings::new().with_ca_cert(self.ca_pem.clone()))
    }

    fn count_endpoint(&self, endpoint: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(e, _, _)| e == endpoint)
            .count()
    }
}

async fn read_http_request<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&buf[..end]).to_string();
        let path = head.split_whitespace().nth(1)?.to_string();
        let len = head
            .to_ascii_lowercase()
            .lines()
            .find_map(|l| l.strip_prefix("content-length:").map(str::to_string))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if buf.len() >= end + 4 + len {
            return Some((path, buf[end + 4..end + 4 + len].to_vec()));
        }
    }
}

/// Start a server that strictly enforces single-use clone-code rotation:
/// `code_1 -> code_2 -> code_3`. Replaying a spent code returns HTTP 403.
async fn rotating_clone_code_server(
    device_public_key: Vec<u8>,
    initial_code: [u8; 16],
) -> MockKeeperServer {
    let expected = Arc::new(Mutex::new(initial_code.to_vec()));
    let step = Arc::new(Mutex::new(1u8));
    MockKeeperServer::start(move |ctx| match ctx.endpoint.as_str() {
        "authentication/start_login" => {
            let req = StartLoginRequest::decode(ctx.payload.as_slice()).unwrap();
            let mut exp = expected.lock().unwrap();
            if req.clone_code != *exp {
                return MockReply::Error(403, "auth_failed", "stale or invalid single-use clone code");
            }
            let mut s = step.lock().unwrap();
            *s += 1;
            let next_code = vec![*s; 16];
            *exp = next_code.clone();
            MockReply::proto(&LoginResponse {
                login_state: LoginState::LoggedIn as i32,
                account_uid: vec![9; 16],
                primary_username: "lab-test@example.com".to_string(),
                encrypted_data_key: keeper_crypto::encrypt_ec(&[7; 32], &device_public_key)
                    .unwrap(),
                encrypted_data_key_type: EncryptedDataKeyType::ByDevicePublicKey as i32,
                encrypted_session_token: vec![*s; 32],
                clone_code: next_code,
                ..Default::default()
            })
        }
        _ => MockReply::Empty,
    })
    .await
}

fn write_expired_kpr_config(
    path: &Path,
    server: &MockKeeperServer,
    device_private: &[u8],
    clone_code: &[u8],
) {
    let expired = (chrono::Utc::now() - chrono::Duration::days(2)).to_rfc3339();
    let cfg = serde_json::json!({
        "current_user": "lab-test@example.com",
        "users": [{
            "username": "lab-test@example.com",
            "server": server.server,
            "session_token": BASE64.encode([0u8; 32]),
            "data_key": BASE64.encode([7u8; 32]),
            "device_token": BASE64.encode([3u8; 32]),
            "private_key": BASE64.encode(device_private),
            "clone_code": BASE64.encode(clone_code),
            "server_key_id": 7,
            "server_public_key": BASE64.encode(&server.public_key),
            "tls": {
                "ca_cert": server.ca_pem,
            },
            "session_expires": expired,
            "message_session_uid": BASE64.encode([5u8; 16]),
        }]
    });
    std::fs::write(path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
}

// Mutex serializing tests that touch process-level KEEPER_SERVER_PUBLIC_KEY env var.
static ENV_MUTEX: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

#[tokio::test]
async fn clone_code_rotation_persists_across_consecutive_kpr_and_commander_logins() {
    let _env_guard = ENV_MUTEX.lock().await;

    // 1. KprConfig consecutive clone-code rotation (C1 -> C2 -> C3)
    let (dev_priv, dev_pub) = keeper_crypto::generate_ec_keypair().unwrap();
    let server = rotating_clone_code_server(dev_pub, [1u8; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let kpr_cfg = dir.path().join("kpr-config.json");
    write_expired_kpr_config(&kpr_cfg, &server, &dev_priv, &[1u8; 16]);

    let keeper1 = Keeper::from_config_with_reauth_and_options(&kpr_cfg, None, &server.keeper_options())
        .await
        .expect("first KprConfig reauth with C1 must succeed");
    km_provider::ensure_session_persisted(&keeper1).expect("C2 must persist cleanly");

    let saved1: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&kpr_cfg).unwrap()).unwrap();
    assert_eq!(
        saved1["users"][0]["clone_code"].as_str(),
        Some(BASE64.encode([2u8; 16]).as_str()),
        "KprConfig must persist rotated C2 in standard base64"
    );

    // Expire the saved session timestamp to force a second clone-code reauth using C2 -> C3.
    let mut force_expire = saved1;
    force_expire["users"][0]["session_expires"] =
        serde_json::Value::String((chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339());
    std::fs::write(&kpr_cfg, serde_json::to_string_pretty(&force_expire).unwrap()).unwrap();

    let keeper2 = Keeper::from_config_with_reauth_and_options(&kpr_cfg, None, &server.keeper_options())
        .await
        .expect("second KprConfig reauth must present rotated C2 and receive C3");
    km_provider::ensure_session_persisted(&keeper2).expect("C3 must persist cleanly");
    let saved2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&kpr_cfg).unwrap()).unwrap();
    assert_eq!(
        saved2["users"][0]["clone_code"].as_str(),
        Some(BASE64.encode([3u8; 16]).as_str()),
        "KprConfig must persist rotated C3"
    );

    // 2. CommanderConfig consecutive clone-code rotation (C1 -> C2 -> C3, base64url-no-pad)
    let (cmd_priv, cmd_pub) = keeper_crypto::generate_ec_keypair().unwrap();
    let cmd_server = rotating_clone_code_server(cmd_pub, [1u8; 16]).await;
    let cmd_cfg = dir.path().join("commander-config.json");
    let initial_cmd_json = serde_json::json!({
        "user": "lab-test@example.com",
        "server": cmd_server.server,
        "device_token": URL_SAFE_NO_PAD.encode([3u8; 32]),
        "private_key": URL_SAFE_NO_PAD.encode(&cmd_priv),
        "clone_code": URL_SAFE_NO_PAD.encode([1u8; 16]),
        "custom_extra_key": "preserved-across-rotation"
    });
    std::fs::write(&cmd_cfg, serde_json::to_string_pretty(&initial_cmd_json).unwrap()).unwrap();

    let cmd_spk = Some(BASE64.encode(&cmd_server.public_key));
    let c_keeper1 = km_provider::login_from_commander_config_with_options(
        &cmd_cfg,
        cmd_spk.clone(),
        &cmd_server.keeper_options(),
    )
    .await
    .expect("first CommanderConfig login with C1 must succeed");
    km_provider::ensure_session_persisted(&c_keeper1).expect("Commander C2 must persist");

    let c_saved1: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cmd_cfg).unwrap()).unwrap();
    assert_eq!(
        c_saved1["clone_code"].as_str(),
        Some(URL_SAFE_NO_PAD.encode([2u8; 16]).as_str()),
        "CommanderConfig must persist rotated C2 in URL_SAFE_NO_PAD base64"
    );
    assert_eq!(
        c_saved1["custom_extra_key"].as_str(),
        Some("preserved-across-rotation"),
        "CommanderConfig rotation must preserve unrelated keys"
    );

    let c_keeper2 = km_provider::login_from_commander_config_with_options(
        &cmd_cfg,
        cmd_spk,
        &cmd_server.keeper_options(),
    )
    .await
    .expect("second CommanderConfig login must present rotated C2 and receive C3");
    km_provider::ensure_session_persisted(&c_keeper2).expect("Commander C3 must persist");
    let c_saved2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cmd_cfg).unwrap()).unwrap();
    assert_eq!(
        c_saved2["clone_code"].as_str(),
        Some(URL_SAFE_NO_PAD.encode([3u8; 16]).as_str()),
    );
}

#[cfg(unix)]
#[tokio::test]
async fn persistence_failures_surface_explicit_config_error_on_kpr_and_commander_configs() {
    use std::os::unix::fs::PermissionsExt;
    let _env_guard = ENV_MUTEX.lock().await;

    // 1. Read-only directory (0o500) blocks KprConfig atomic temp-file write
    let (dev_priv, dev_pub) = keeper_crypto::generate_ec_keypair().unwrap();
    let server = rotating_clone_code_server(dev_pub, [1u8; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let kpr_cfg = dir.path().join("config.json");
    let lock_path = dir.path().join("config.json.lock");
    write_expired_kpr_config(&kpr_cfg, &server, &dev_priv, &[1u8; 16]);
    // Pre-create lock file so flock succeeds while atomic temp write in dir fails.
    std::fs::write(&lock_path, b"").unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();

    let k_res = Keeper::from_config_with_reauth_and_options(&kpr_cfg, None, &server.keeper_options()).await;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    let keeper = k_res.expect("in-memory session succeeds even when save fails");
    let save_err = km_provider::ensure_session_persisted(&keeper)
        .expect_err("ensure_session_persisted must reject failed clone-code writeback");
    assert_eq!(save_err.kind(), ErrorKind::Config, "{save_err}");

    // 2. Read-only Commander config file (0o400) blocks Commander clone-code writeback fail-closed
    let (cmd_priv, cmd_pub) = keeper_crypto::generate_ec_keypair().unwrap();
    let cmd_server = rotating_clone_code_server(cmd_pub, [1u8; 16]).await;
    let cmd_dir = tempfile::tempdir().unwrap();
    let cmd_cfg = cmd_dir.path().join("commander-config.json");
    let cmd_json = serde_json::json!({
        "user": "lab-test@example.com",
        "server": cmd_server.server,
        "device_token": URL_SAFE_NO_PAD.encode([3u8; 32]),
        "private_key": URL_SAFE_NO_PAD.encode(&cmd_priv),
        "clone_code": URL_SAFE_NO_PAD.encode([1u8; 16]),
    });
    std::fs::write(&cmd_cfg, serde_json::to_string_pretty(&cmd_json).unwrap()).unwrap();
    std::fs::set_permissions(&cmd_cfg, std::fs::Permissions::from_mode(0o400)).unwrap();

    let c_save_err = match km_provider::login_from_commander_config_with_options(
        &cmd_cfg,
        Some(BASE64.encode(&cmd_server.public_key)),
        &cmd_server.keeper_options(),
    )
    .await
    {
        Ok(_) => panic!("read-only Commander config must fail closed with ErrorKind::Config"),
        Err(err) => err,
    };
    std::fs::set_permissions(&cmd_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(c_save_err.kind(), ErrorKind::Config, "{c_save_err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_reauth_serializes_via_config_lock_without_double_spending_clone_code() {
    let (dev_priv, dev_pub) = keeper_crypto::generate_ec_keypair().unwrap();
    let server = rotating_clone_code_server(dev_pub, [1u8; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let kpr_cfg = dir.path().join("shared-config.json");
    write_expired_kpr_config(&kpr_cfg, &server, &dev_priv, &[1u8; 16]);

    // 1. KprConfig: launch two concurrent tasks attempting to resume & reauth the same expired config.
    let cfg_a = kpr_cfg.clone();
    let opt_a = server.keeper_options();
    let cfg_b = kpr_cfg.clone();
    let opt_b = server.keeper_options();

    let (res_a, res_b) = tokio::join!(
        Keeper::from_config_with_reauth_and_options(&cfg_a, None, &opt_a),
        Keeper::from_config_with_reauth_and_options(&cfg_b, None, &opt_b),
    );

    let keeper_a = res_a.expect("concurrent worker A must succeed");
    let keeper_b = res_b.expect("concurrent worker B must adopt rotated session without replaying C1");
    km_provider::ensure_session_persisted(&keeper_a).unwrap();
    km_provider::ensure_session_persisted(&keeper_b).unwrap();

    assert_eq!(
        server.count_endpoint("authentication/start_login"),
        1,
        "single-use clone code C1 must be spent exactly ONCE across concurrent KprConfig callers"
    );

    let final_cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&kpr_cfg).unwrap()).unwrap();
    assert_eq!(
        final_cfg["users"][0]["clone_code"].as_str(),
        Some(BASE64.encode([2u8; 16]).as_str())
    );

    // 2. CommanderConfig: launch two concurrent tasks sharing the same commander-config.json;
    // lock serialization ensures worker 1 spends C1 -> C2 and worker 2 reads C2 -> C3 without replay!
    let (cmd_priv, cmd_pub) = keeper_crypto::generate_ec_keypair().unwrap();
    let cmd_server = rotating_clone_code_server(cmd_pub, [1u8; 16]).await;
    let cmd_cfg = dir.path().join("shared-commander.json");
    let cmd_json = serde_json::json!({
        "user": "lab-test@example.com",
        "server": cmd_server.server,
        "device_token": URL_SAFE_NO_PAD.encode([3u8; 32]),
        "private_key": URL_SAFE_NO_PAD.encode(&cmd_priv),
        "clone_code": URL_SAFE_NO_PAD.encode([1u8; 16]),
    });
    std::fs::write(&cmd_cfg, serde_json::to_string_pretty(&cmd_json).unwrap()).unwrap();

    let c_spk = Some(BASE64.encode(&cmd_server.public_key));
    let c_opt_a = cmd_server.keeper_options();
    let c_opt_b = cmd_server.keeper_options();
    let (c_res_a, c_res_b) = tokio::join!(
        km_provider::login_from_commander_config_with_options(
            &cmd_cfg,
            c_spk.clone(),
            &c_opt_a,
        ),
        km_provider::login_from_commander_config_with_options(
            &cmd_cfg,
            c_spk,
            &c_opt_b,
        ),
    );
    c_res_a.expect("concurrent Commander worker A must succeed");
    c_res_b.expect("concurrent Commander worker B must serialize and spend C2 -> C3 cleanly");
    let c_final: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cmd_cfg).unwrap()).unwrap();
    assert_eq!(
        c_final["clone_code"].as_str(),
        Some(URL_SAFE_NO_PAD.encode([3u8; 16]).as_str()),
        "CommanderConfig concurrent callers must serialize C1 -> C2 -> C3 without double-spend"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_process_holding_config_lock_releases_cleanly_to_waiting_client() {
    let (dev_priv, dev_pub) = keeper_crypto::generate_ec_keypair().unwrap();
    let server = rotating_clone_code_server(dev_pub, [1u8; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let kpr_cfg = dir.path().join("contended-config.json");
    let lock_path = dir.path().join("contended-config.json.lock");
    write_expired_kpr_config(&kpr_cfg, &server, &dev_priv, &[1u8; 16]);

    // Spawn a separate OS child process (python3 fcntl.flock) holding `<config>.lock`
    // exclusively for 350ms to prove inter-process advisory lock serialization.
    let mut child = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            "import fcntl, sys, time; f = open(sys.argv[1], 'w'); \
             fcntl.flock(f, fcntl.LOCK_EX); sys.stdout.write('LOCKED\\n'); sys.stdout.flush(); \
             time.sleep(0.35)",
        )
        .arg(&lock_path)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn python3 lock holder");

    let mut out_buf = [0u8; 7];
    use std::io::Read;
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut out_buf)
        .unwrap();
    assert_eq!(&out_buf, b"LOCKED\n");

    let started = std::time::Instant::now();
    let keeper = Keeper::from_config_with_reauth_and_options(&kpr_cfg, None, &server.keeper_options())
        .await
        .expect("client must wait for external process flock release and succeed");
    let elapsed = started.elapsed();
    let _ = child.wait();

    assert!(
        elapsed >= std::time::Duration::from_millis(250),
        "client must block on external process flock (elapsed: {elapsed:?})"
    );
    km_provider::ensure_session_persisted(&keeper).unwrap();
}

#[tokio::test]
async fn msp_login_to_mc_isolates_tenant_session_and_enterprise_tree_from_parent() {
    let data_key = [0x44u8; 32];
    let msp_tree_key = [0x55u8; 32];
    let mc_tree_key = [0x66u8; 32];
    let msp_session_token = vec![0xAAu8; 32];
    let mc_session_token = vec![0xBBu8; 32];

    let msp_tok_cmp = msp_session_token.clone();
    let mc_tok_cmp = mc_session_token.clone();
    let mc_tok_reply = mc_session_token.clone();

    let server = MockKeeperServer::start(move |ctx| match ctx.endpoint.as_str() {
        "enterprise/get_enterprise_data_keys" => {
            if ctx.session_token == msp_tok_cmp {
                let enc_tree = keeper_crypto::encrypt_aes_v2(&msp_tree_key, &data_key).unwrap();
                MockReply::proto(&GetEnterpriseDataKeysResponse {
                    tree_key: Some(TreeKey {
                        tree_key: URL_SAFE_NO_PAD.encode(enc_tree),
                        key_type_id: BackupKeyType::EncryptedByDataKeyGcm as i32,
                    }),
                    ..Default::default()
                })
            } else {
                // MC session must NOT derive tree key via get_enterprise_data_keys when
                // sync_data_with_tree_key(Some(mc_tree_key)) is used, or if queried it has none.
                MockReply::proto(&GetEnterpriseDataKeysResponse::default())
            }
        }
        "enterprise/get_enterprise_data_for_user" => {
            if ctx.session_token == msp_tok_cmp {
                let root_node_data = keeper_crypto::encrypt_aes_v1(
                    br#"{"displayname":"MSP Root"}"#,
                    &msp_tree_key,
                )
                .unwrap();
                let msp_node = Node {
                    node_id: 1000,
                    parent_id: 0,
                    encrypted_data: URL_SAFE_NO_PAD.encode(root_node_data),
                    ..Default::default()
                };
                let mc_entry = ManagedCompany {
                    mc_enterprise_id: 4242,
                    mc_enterprise_name: "Child Tenant 42".to_string(),
                    msp_node_id: 1000,
                    number_of_seats: 25,
                    number_of_users: 5,
                    product_id: "enterprise".to_string(),
                    is_expired: false,
                    ..Default::default()
                };
                let lic = License {
                    paid: true,
                    number_of_seats: 100,
                    name: "MSP Enterprise".to_string(),
                    license_status: "msp".to_string(),
                    ..Default::default()
                };
                MockReply::proto(&EnterpriseDataResponse {
                    cache_status: CacheStatus::Clear as i32,
                    has_more: false,
                    general_data: Some(GeneralDataEntity {
                        enterprise_name: "Acme MSP Parent".to_string(),
                        ..Default::default()
                    }),
                    data: vec![
                        EnterpriseData {
                            entity: EnterpriseDataEntity::Nodes as i32,
                            delete: false,
                            data: vec![msp_node.encode_to_vec()],
                        },
                        EnterpriseData {
                            entity: EnterpriseDataEntity::Licenses as i32,
                            delete: false,
                            data: vec![lic.encode_to_vec()],
                        },
                        EnterpriseData {
                            entity: EnterpriseDataEntity::ManagedCompanies as i32,
                            delete: false,
                            data: vec![mc_entry.encode_to_vec()],
                        },
                    ],
                    ..Default::default()
                })
            } else if ctx.session_token == mc_tok_cmp {
                let mc_node_data = keeper_crypto::encrypt_aes_v1(
                    br#"{"displayname":"Tenant 42 Engineering"}"#,
                    &mc_tree_key,
                )
                .unwrap();
                let mc_node = Node {
                    node_id: 9001,
                    parent_id: 0,
                    encrypted_data: URL_SAFE_NO_PAD.encode(mc_node_data),
                    ..Default::default()
                };
                MockReply::proto(&EnterpriseDataResponse {
                    cache_status: CacheStatus::Clear as i32,
                    has_more: false,
                    general_data: Some(GeneralDataEntity {
                        enterprise_name: "Child Tenant 42".to_string(),
                        ..Default::default()
                    }),
                    data: vec![EnterpriseData {
                        entity: EnterpriseDataEntity::Nodes as i32,
                        delete: false,
                        data: vec![mc_node.encode_to_vec()],
                    }],
                    ..Default::default()
                })
            } else {
                MockReply::Error(401, "session_token", "unrecognized session token")
            }
        }
        "authentication/login_to_mc" => {
            if ctx.session_token != msp_tok_cmp {
                return MockReply::Error(403, "access_denied", "only MSP session can login_to_mc");
            }
            let req = LoginToMcRequest::decode(ctx.payload.as_slice()).unwrap();
            assert_eq!(req.mc_enterprise_id, 4242);
            let enc_mc_tree = keeper_crypto::encrypt_aes_v2(&mc_tree_key, &msp_tree_key).unwrap();
            MockReply::proto(&LoginToMcResponse {
                encrypted_session_token: mc_tok_reply.clone(),
                encrypted_tree_key: URL_SAFE_NO_PAD.encode(enc_mc_tree),
                ..Default::default()
            })
        }
        _ => MockReply::Empty,
    })
    .await;

    let (dev_priv, _) = keeper_crypto::generate_ec_keypair().unwrap();
    let msp_session = SessionData {
        username: "msp-admin@example.com".to_string(),
        server: server.server.clone(),
        session_token: BASE64.encode(&msp_session_token),
        data_key: BASE64.encode(data_key),
        device_token: BASE64.encode([3u8; 32]),
        private_key: BASE64.encode(dev_priv),
        clone_code: None,
        rsa_private_key: None,
        ec_private_key: None,
        account_uid: None,
        server_key_id: 7,
        server_public_key: Some(BASE64.encode(&server.public_key)),
        router_url: None,
        tls: TlsSettings::new().with_ca_cert(server.ca_pem.clone()),
        session_expires: Some(chrono::Utc::now() + chrono::Duration::hours(2)),
        message_session_uid: None,
    };

    let msp_keeper = Keeper::from_session_with_options(msp_session, &server.keeper_options())
        .await
        .expect("construct MSP Keeper");

    let companies = msp_keeper
        .enterprise()
        .msp()
        .list_companies()
        .await
        .expect("list MSP managed companies");
    assert_eq!(companies.len(), 1);
    assert_eq!(companies[0].mc_enterprise_id, 4242);

    // Switch into MC 4242 -> yields an isolated Keeper client.
    let mc_keeper = msp_keeper
        .enterprise()
        .msp()
        .login_to_mc(4242)
        .await
        .expect("login_to_mc(4242) must succeed");

    // Verify child MC identity & decrypted MC node isolation.
    let mc_info = mc_keeper.enterprise().info().await.unwrap();
    let mc_nodes = mc_keeper.enterprise().nodes().list().await.unwrap();
    assert_eq!(mc_info.enterprise_name, "Child Tenant 42");
    assert_eq!(mc_nodes.len(), 1);
    assert_eq!(mc_nodes[0].node_id, 9001);
    assert_eq!(mc_nodes[0].display_name, "Tenant 42 Engineering");
    assert_eq!(
        mc_keeper.session_data().unwrap().session_token,
        BASE64.encode(&mc_session_token),
        "MC client must carry isolated MC session token"
    );

    // Verify parent MSP Keeper retained its own session token and MSP enterprise state!
    let msp_info = msp_keeper.enterprise().info().await.unwrap();
    let msp_nodes = msp_keeper.enterprise().nodes().list().await.unwrap();
    assert_eq!(msp_info.enterprise_name, "Acme MSP Parent");
    assert_eq!(msp_nodes.len(), 1);
    assert_eq!(msp_nodes[0].node_id, 1000);
    assert_eq!(msp_nodes[0].display_name, "MSP Root");
    assert_eq!(
        msp_keeper.session_data().unwrap().session_token,
        BASE64.encode(&msp_session_token),
        "parent MSP client session token must remain untouched"
    );

    // Verify MC client cannot call MSP-only operations on a non-MSP child enterprise.
    let mc_msp_err = mc_keeper
        .enterprise()
        .msp()
        .list_companies()
        .await
        .expect_err("child MC without MSP license must refuse list_companies");
    assert_eq!(mc_msp_err.kind(), ErrorKind::InvalidOperation);
}
