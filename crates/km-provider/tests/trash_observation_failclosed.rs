//! Fault-injected regression tests for fail-closed Vault Trash observation.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use keeper_api::proto::authentication::{ApiRequest, ApiRequestPayload};
use keeper_sdk::{CacheMode, Keeper, KeeperOptions, SessionData, TlsSettings};
use km_core::{
    apply_vault_trash_conflicts, compute_vault_diff, Change, ChangeKind, LiveRecord, Plan,
    TrashObservation,
};
use km_provider::KprProvider;
use km_schema::VaultManifestV1;
use prost::Message;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

enum MockReply {
    JsonBytes(Vec<u8>),
    Error(u16, &'static str, &'static str),
}

struct MockKeeperServer {
    server: String,
    ca_pem: String,
    public_key: Vec<u8>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl MockKeeperServer {
    async fn start(handler: impl Fn(&str, &[u8]) -> MockReply + Send + Sync + 'static) -> Self {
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
        let handler = Arc::new(handler);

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
                    if let Some((path, body)) = read_http_request(&mut tls).await {
                        let endpoint = path.trim_start_matches("/api/rest/").to_string();
                        let api_req = ApiRequest::decode(body.as_slice()).unwrap();
                        let tk: [u8; 32] = keeper_crypto::decrypt_ec(
                            &api_req.encrypted_transmission_key,
                            &private_key,
                        )
                        .unwrap()
                        .try_into()
                        .unwrap();
                        let req_payload = ApiRequestPayload::decode(
                            keeper_crypto::decrypt_aes_v2(&api_req.encrypted_payload, &tk)
                                .unwrap()
                                .as_slice(),
                        )
                        .unwrap();
                        recorded.lock().unwrap().push(endpoint.clone());
                        let (status, ctype, resp_body) = match handler(&endpoint, &req_payload.payload)
                        {
                            MockReply::JsonBytes(bytes) => (
                                "200 OK",
                                "application/octet-stream",
                                keeper_crypto::encrypt_aes_v2(&bytes, &tk).unwrap(),
                            ),
                            MockReply::Error(code, err_code, msg) => (
                                match code {
                                    403 => "403 Forbidden",
                                    _ => "500 Internal Server Error",
                                },
                                "application/json",
                                format!(r#"{{"error":"{err_code}","message":"{msg}"}}"#)
                                    .into_bytes(),
                            ),
                        };
                        let hdr = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = tls.write_all(hdr.as_bytes()).await;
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

    async fn build_provider(&self, data_key: [u8; 32], folder_uid: Option<String>) -> KprProvider {
        let (dev_priv, _) = keeper_crypto::generate_ec_keypair().unwrap();
        let opts = KeeperOptions::new()
            .with_cache_mode(CacheMode::Off)
            .with_tls(TlsSettings::new().with_ca_cert(self.ca_pem.clone()));
        let session = SessionData {
            username: "trash-test@example.com".to_string(),
            server: self.server.clone(),
            session_token: BASE64.encode([0xAAu8; 32]),
            data_key: BASE64.encode(data_key),
            device_token: BASE64.encode([0x11u8; 32]),
            private_key: BASE64.encode(dev_priv),
            clone_code: None,
            rsa_private_key: None,
            ec_private_key: None,
            account_uid: None,
            server_key_id: 7,
            server_public_key: Some(BASE64.encode(&self.public_key)),
            router_url: None,
            tls: TlsSettings::new().with_ca_cert(self.ca_pem.clone()),
            session_expires: Some(chrono::Utc::now() + chrono::Duration::hours(2)),
            message_session_uid: None,
        };
        let keeper = Keeper::from_session_with_options(session, &opts)
            .await
            .expect("in-memory Keeper session");
        KprProvider::from_authenticated(keeper, folder_uid)
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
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

fn sample_vault_manifest() -> VaultManifestV1 {
    VaultManifestV1::from_document(&json!({
        "schema": "keeper-vault.v1",
        "name": "trash-failclosed-test",
        "records": [
            {
                "uid_ref": "app_rec",
                "type": "login",
                "title": "Prod App"
            }
        ]
    }))
    .expect("valid vault manifest")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trash_list_http_error_fails_closed_with_redaction_and_zero_creates() {
    let data_key = [0x44u8; 32];
    let server = MockKeeperServer::start(|endpoint, _payload| {
        if endpoint == "vault/execute_v2_command" {
            return MockReply::Error(
                403,
                "access_denied",
                "trash denied token=SYNTHETIC_SECRET_TOKEN_99",
            );
        }
        MockReply::Error(500, "unexpected", "unexpected endpoint called")
    })
    .await;
    let provider = server
        .build_provider(data_key, Some("FOLDER_UID_01".to_string()))
        .await;

    // 1. KprProvider::trash_list() must propagate error and never swallow into Ok(vec![]).
    let err = provider
        .trash_list()
        .await
        .expect_err("trash_list must propagate API error");
    assert!(
        !err.to_string().contains("SYNTHETIC_SECRET_TOKEN_99"),
        "trash_list error must be redacted, got: {err}"
    );

    // 2. observe_vault_trash() returns TrashObservation::Unavailable with redacted reason.
    let obs = provider.observe_vault_trash().await;
    match &obs {
        TrashObservation::Unavailable(reason) => {
            assert!(
                !reason.contains("SYNTHETIC_SECRET_TOKEN_99"),
                "reason must be redacted, got: {reason}"
            );
        }
        other => panic!("expected TrashObservation::Unavailable, got: {other:?}"),
    }

    // 3. Vault diff with a planned CREATE converts to Conflict (exit 4), create_count == 0.
    let vm = sample_vault_manifest();
    let mut changes = compute_vault_diff(&vm, &[], "trash-failclosed-test", false, false)
        .expect("compute_vault_diff");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, ChangeKind::Create);

    apply_vault_trash_conflicts(&vm, &obs, &mut changes);
    let plan = Plan::new("trash-failclosed-test", changes, vec!["app_rec".to_string()]);
    assert_eq!(plan.creates().len(), 0);
    assert_eq!(plan.conflicts().len(), 1);
    assert_eq!(plan.exit_code(), 4);
    let reason = plan.conflicts()[0].reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("cannot verify Keeper Trash:")
            && reason.contains("refusing to CREATE without verified Trash observation"),
        "unexpected conflict reason: {reason}"
    );

    // 4. Even if invoked directly, apply_vault_plan performs zero create/write HTTP calls
    //    because Plan::ordered() excludes Conflict entries.
    let calls_before_apply = server.calls().len();
    let outcomes = provider
        .apply_vault_plan(&vm, &plan, false, None)
        .await
        .expect("apply_vault_plan executes nothing for conflict-only plan");
    assert!(
        outcomes.is_empty(),
        "expected zero apply outcomes on conflict-only plan, got: {outcomes:?}"
    );
    assert_eq!(
        server.calls().len(),
        calls_before_apply,
        "apply on conflict plan must perform zero HTTP mutations, saw: {:?}",
        server.calls()
    );

    // 5. Zero-CREATE plans (Noop / Update) are NOT falsely blocked by Unavailable observation.
    let mut update_only = vec![
        Change::new(ChangeKind::Noop, Some("r_noop".into()), "login", "Existing"),
        Change::new(ChangeKind::Update, Some("r_upd".into()), "login", "Changed"),
    ];
    apply_vault_trash_conflicts(&vm, &obs, &mut update_only);
    let update_plan = Plan::new("trash-failclosed-test", update_only, vec![]);
    assert_eq!(update_plan.conflicts().len(), 0);
    assert_eq!(update_plan.updates().len(), 1);
    assert_eq!(update_plan.noops().len(), 1);
    assert_eq!(update_plan.exit_code(), 2);

    // Verify no mutation endpoints were ever hit.
    let recorded = server.calls();
    assert!(
        recorded.iter().all(|ep| ep == "vault/execute_v2_command"),
        "unexpected endpoints called: {recorded:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trash_list_v2_failure_result_fails_closed() {
    let data_key = [0x45u8; 32];
    let server = MockKeeperServer::start(|endpoint, _payload| {
        if endpoint == "vault/execute_v2_command" {
            let body = serde_json::to_vec(&json!({
                "result": "access_denied",
                "message": "insufficient scope"
            }))
            .unwrap();
            return MockReply::JsonBytes(body);
        }
        MockReply::Error(500, "unexpected", "unexpected endpoint called")
    })
    .await;
    let provider = server
        .build_provider(data_key, Some("FOLDER_UID_01".to_string()))
        .await;

    let obs = provider.observe_vault_trash().await;
    assert!(
        matches!(obs, TrashObservation::Unavailable(_)),
        "v2 result=access_denied must map to Unavailable, got: {obs:?}"
    );

    let vm = sample_vault_manifest();
    let mut changes = compute_vault_diff(&vm, &[], "trash-failclosed-test", false, false)
        .expect("compute_vault_diff");
    apply_vault_trash_conflicts(&vm, &obs, &mut changes);
    let plan = Plan::new("trash-failclosed-test", changes, vec![]);
    assert_eq!(plan.creates().len(), 0);
    assert_eq!(plan.conflicts().len(), 1);
    assert_eq!(plan.exit_code(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trash_list_verified_trashed_record_blocks_create_with_restore_hint() {
    let data_key = [0x46u8; 32];
    let rec_key = [0x77u8; 32];
    let enc_rec_key = keeper_crypto::encrypt_aes_v2(&rec_key, &data_key).unwrap();
    let enc_rec_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(enc_rec_key);
    let rec_payload = serde_json::to_vec(&json!({
        "title": "Prod App",
        "type": "login",
        "fields": []
    }))
    .unwrap();
    let enc_data = keeper_crypto::encrypt_aes_v2(&rec_payload, &rec_key).unwrap();
    let enc_data_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(enc_data);

    let server = MockKeeperServer::start(move |endpoint, _payload| {
        if endpoint == "vault/execute_v2_command" {
            let body = serde_json::to_vec(&json!({
                "result": "success",
                "records": [
                    {
                        "record_uid": "TRASH_UID_42",
                        "record_key": enc_rec_key_b64,
                        "record_key_type": 3,
                        "data": enc_data_b64,
                        "version": 3,
                        "date_deleted": 1735000000
                    }
                ],
                "non_access_records": []
            }))
            .unwrap();
            return MockReply::JsonBytes(body);
        }
        MockReply::Error(500, "unexpected", "unexpected endpoint called")
    })
    .await;
    let provider = server
        .build_provider(data_key, Some("FOLDER_UID_01".to_string()))
        .await;

    let obs = provider.observe_vault_trash().await;
    let TrashObservation::Verified(ref items) = obs else {
        panic!("expected Verified Trash observation, got: {obs:?}");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].0, "TRASH_UID_42");
    assert_eq!(items[0].1, "login");
    assert_eq!(items[0].2, "Prod App");

    let vm = sample_vault_manifest();
    let live_other: Vec<LiveRecord> = Vec::new();
    let mut changes = compute_vault_diff(&vm, &live_other, "trash-failclosed-test", false, false)
        .expect("compute_vault_diff");
    apply_vault_trash_conflicts(&vm, &obs, &mut changes);
    let plan = Plan::new("trash-failclosed-test", changes, vec![]);
    assert_eq!(plan.creates().len(), 0);
    assert_eq!(plan.conflicts().len(), 1);
    assert_eq!(plan.exit_code(), 4);
    assert!(plan.conflicts()[0]
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("trash restore TRASH_UID_42"));
}
