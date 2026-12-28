//! WI-2 Regression Suite: Live mutation error propagation & redacted tolerated warnings.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::sync::{Arc, Mutex};

use base64::{
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
    Engine,
};
use keeper_api::proto::authentication::{ApiRequest, ApiRequestPayload};
use keeper_api::proto::enterprise::{
    BackupKeyType, CacheStatus, EnterpriseData, EnterpriseDataEntity, EnterpriseDataResponse,
    GeneralDataEntity, GetEnterpriseDataKeysResponse, Node, Role, TreeKey,
};
use keeper_api::proto::public_api::PublicApiTokenResponse;
use keeper_sdk::{CacheMode, Keeper, KeeperOptions, SessionData, TlsSettings};
use km_core::{Change, ChangeKind, Plan};
use km_provider::KprProvider;
use km_schema::VaultManifestV1;
use prost::Message;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

enum MockReply {
    Message(Vec<u8>),
    Error(u16, &'static str, &'static str),
}

struct RequestCtx {
    endpoint: String,
    #[allow(dead_code)]
    payload: Vec<u8>,
}

type Handler = dyn Fn(&RequestCtx) -> MockReply + Send + Sync;

struct MockKeeperServer {
    server: String,
    ca_pem: String,
    public_key: Vec<u8>,
    calls: Arc<Mutex<Vec<String>>>,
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
                        let reply = handler(&RequestCtx {
                            endpoint,
                            payload: req_payload.payload,
                        });
                        let (status, ctype, resp_body) = match reply {
                            MockReply::Message(bytes) => (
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

    async fn build_keeper(&self, data_key: [u8; 32]) -> Keeper {
        let (dev_priv, _) = keeper_crypto::generate_ec_keypair().unwrap();
        let opts = KeeperOptions::new()
            .with_cache_mode(CacheMode::Off)
            .with_tls(TlsSettings::new().with_ca_cert(self.ca_pem.clone()));
        let session = SessionData {
            username: "wi2-test@example.com".to_string(),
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
        Keeper::from_session_with_options(session, &opts)
            .await
            .expect("in-memory Keeper session")
    }

    fn count_endpoint(&self, endpoint: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.as_str() == endpoint)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wi2_class_a_mutations_propagate_errors_and_abort_follow_up_creates() {
    if std::env::var("RUN_SUBPROCESS_STDERR").is_ok() {
        return;
    }
    let data_key = [0x44u8; 32];
    let tree_key = [0x55u8; 32];

    let server = MockKeeperServer::start(move |ctx| match ctx.endpoint.as_str() {
        "public_api/revoke_token" => {
            MockReply::Error(403, "access_denied", "mock api key revoke failure")
        }
        "public_api/generate_token" => MockReply::Message(
            PublicApiTokenResponse {
                token: "minted-despite-failed-revoke".to_string(),
                ..Default::default()
            }
            .encode_to_vec(),
        ),
        "enterprise/get_enterprise_data_keys" => {
            let enc_tree = keeper_crypto::encrypt_aes_v2(&tree_key, &data_key).unwrap();
            MockReply::Message(
                GetEnterpriseDataKeysResponse {
                    tree_key: Some(TreeKey {
                        tree_key: URL_SAFE_NO_PAD.encode(enc_tree),
                        key_type_id: BackupKeyType::EncryptedByDataKeyGcm as i32,
                    }),
                    ..Default::default()
                }
                .encode_to_vec(),
            )
        }
        "enterprise/get_enterprise_data_for_user" => {
            let node_data =
                keeper_crypto::encrypt_aes_v1(br#"{"displayname":"Root"}"#, &tree_key).unwrap();
            let role_data =
                keeper_crypto::encrypt_aes_v1(br#"{"displayname":"SecOps"}"#, &tree_key).unwrap();
            let node = Node {
                node_id: 1000,
                parent_id: 0,
                encrypted_data: URL_SAFE_NO_PAD.encode(node_data),
                ..Default::default()
            };
            let role = Role {
                role_id: 2001,
                node_id: 1000,
                encrypted_data: URL_SAFE_NO_PAD.encode(role_data),
                key_type: "encrypted_by_data_key".to_string(),
                visible_below: true,
                new_user_inherit: false,
                role_type: String::new(),
                is_scim_managed: false,
            };
            MockReply::Message(
                EnterpriseDataResponse {
                    cache_status: CacheStatus::Clear as i32,
                    has_more: false,
                    general_data: Some(GeneralDataEntity {
                        enterprise_name: "WI2 Test".to_string(),
                        ..Default::default()
                    }),
                    data: vec![
                        EnterpriseData {
                            entity: EnterpriseDataEntity::Nodes as i32,
                            delete: false,
                            data: vec![node.encode_to_vec()],
                        },
                        EnterpriseData {
                            entity: EnterpriseDataEntity::Roles as i32,
                            delete: false,
                            data: vec![role.encode_to_vec()],
                        },
                    ],
                    ..Default::default()
                }
                .encode_to_vec(),
            )
        }
        "vault/execute_v2_command" => {
            MockReply::Error(403, "access_denied", "mock v2 mutation failure")
        }
        _ => MockReply::Error(
            500,
            "mock_error",
            "mock failure secret=wi2_unredacted_secret_value_777",
        ),
    })
    .await;

    let raw_keeper = server.build_keeper(data_key).await;
    let provider = KprProvider::from_authenticated(raw_keeper, None);
    let keeper = provider.keeper();
    let tmp = tempfile::tempdir().unwrap();

    // 1. R3.2 Definitely (a): Enterprise API key Update must fail on revoke error and NOT call generate_token!
    let mut ak_upd = Change::new(
        ChangeKind::Update,
        Some("key.siem".to_string()),
        "enterprise_api_key",
        "siem-key-v2",
    );
    ak_upd.keeper_uid = Some("siem-key-v1".to_string());
    ak_upd.before = json!({ "name": "siem-key-v1" }).as_object().unwrap().clone();
    ak_upd.after = json!({
        "name": "siem-key-v2",
        "roles": [{ "name": "SIEM", "action": "read_write" }],
        "expires": "30d"
    })
    .as_object()
    .unwrap()
    .clone();
    let ak_plan = Plan::new("ak-test", vec![ak_upd], Vec::new());
    let ak_res = km_provider::kpr_enterprise_msp::apply_slice2_live(
        keeper,
        None,
        "keeper-enterprise-api-key.v1",
        &json!({ "schema": "keeper-enterprise-api-key.v1" }),
        &ak_plan,
        false,
    )
    .await;
    assert!(
        ak_res.is_err(),
        "failed api_keys().revoke must fail Update instead of returning Ok: {ak_res:?}"
    );
    assert_eq!(
        server.count_endpoint("public_api/generate_token"),
        0,
        "api_keys().generate MUST NOT execute when api_keys().revoke fails"
    );

    // 2. R3.2 Definitely (a): roles_api().remove_enforcement must propagate failure!
    let mut pol_del = Change::new(
        ChangeKind::Delete,
        Some("pol.mfa".to_string()),
        "two_fa_policy",
        "MFA Policy",
    );
    pol_del.keeper_uid = Some("2001".to_string());
    pol_del.before = json!({ "require_two_factor": true })
        .as_object()
        .unwrap()
        .clone();
    let mut pol_plan = Plan::new("pol-test", vec![pol_del], Vec::new());
    pol_plan.allow_delete = true;
    let pol_res = km_provider::kpr_enterprise_msp::apply_slice2_live(
        keeper,
        None,
        "keeper-policy.v1",
        &json!({ "schema": "keeper-policy.v1" }),
        &pol_plan,
        false,
    )
    .await;
    assert!(pol_res.is_err(), "pol_res expected err but was {pol_res:?}"); println!("pol_res err: {:?}", pol_res);
    assert_eq!(server.count_endpoint("vault/execute_v2_command"), 1);

    // 3. R3.2 Definitely (a): reconcile_ksm_app_admins grant AND revoke must propagate failure!
    let mut ksm_grant_ch = Change::new(
        ChangeKind::Noop,
        Some("keeper-ksm:apps:app.ci".to_string()),
        "ksm_app",
        "CI App",
    );
    ksm_grant_ch.keeper_uid = Some("NonUidAppTitleRef".to_string());
    let ksm_doc_grant = json!({
        "schema": "keeper-ksm.v1",
        "apps": [{ "uid_ref": "app.ci", "name": "CI App", "admin_users": ["admin@example.com"] }]
    });
    let ksm_grant_plan = Plan::new("ksm-test", vec![ksm_grant_ch], Vec::new());
    let ksm_grant_res = provider
        .apply_any_family("keeper-ksm.v1", &ksm_doc_grant, &ksm_grant_plan, false, tmp.path(), None)
        .await;
    assert!(
        ksm_grant_res.is_err(),
        "failed reconcile_ksm_app_admins grant must propagate Err: {ksm_grant_res:?}"
    );

    let mut ksm_rev_ch = Change::new(
        ChangeKind::Noop,
        Some("keeper-ksm:apps:app.ci".to_string()),
        "ksm_app",
        "CI App",
    );
    ksm_rev_ch.keeper_uid = Some("NonUidAppTitleRef".to_string());
    ksm_rev_ch.before = json!({ "admin_users": ["old-admin@example.com"] })
        .as_object()
        .unwrap()
        .clone();
    let ksm_doc_rev = json!({
        "schema": "keeper-ksm.v1",
        "apps": [{ "uid_ref": "app.ci", "name": "CI App", "admin_users": [] }]
    });
    let mut ksm_rev_plan = Plan::new("ksm-test", vec![ksm_rev_ch], Vec::new());
    ksm_rev_plan.allow_delete = true;
    let ksm_rev_res = provider
        .apply_any_family("keeper-ksm.v1", &ksm_doc_rev, &ksm_rev_plan, false, tmp.path(), None)
        .await;
    assert!(
        ksm_rev_res.is_err(),
        "failed reconcile_ksm_app_admins revoke must propagate Err: {ksm_rev_res:?}"
    );

    // 4. Slice 1 MCP agent_revoke & Vault attachment delete must propagate failure!
    let mut mcp_del = Change::new(
        ChangeKind::Delete,
        Some("mcp.bind".to_string()),
        "mcp_server_binding",
        "MCP Agent",
    );
    mcp_del.keeper_uid = Some("McpAgentUid00000000001".to_string());
    let mut mcp_plan = Plan::new("mcp-test", vec![mcp_del], Vec::new());
    mcp_plan.allow_delete = true;
    let mcp_res = km_provider::kpr_vault_sharing_drive::apply_slice1_live(
        keeper,
        None,
        "mcp-secrets-binding.v1",
        &json!({ "schema": "mcp-secrets-binding.v1" }),
        &mcp_plan,
        false,
        None,
    )
    .await;
    assert!(mcp_res.is_err(), "failed mcp().agent_revoke must propagate Err");

    let vault_manifest: VaultManifestV1 =
        serde_json::from_value(json!({ "schema": "keeper-vault.v1", "records": [] })).unwrap();
    let mut att_del = Change::new(
        ChangeKind::Delete,
        Some("att.cert".to_string()),
        "attachment",
        "cert.pem",
    );
    att_del.keeper_uid = Some("FileUid000000000000001".to_string());
    att_del.before = json!({ "record_uid": "RecUid0000000000000001" })
        .as_object()
        .unwrap()
        .clone();
    let mut att_plan = Plan::new("vault-test", vec![att_del], Vec::new());
    att_plan.allow_delete = true;
    let att_res = provider.apply_vault_plan(&vault_manifest, &att_plan, false, None).await;
    assert!(att_res.is_err(), "failed vault attachment files().delete must propagate Err");

    // 5. Slice 4 ai-token.v1 Update must fail on clients().remove before minting new client!
    let mut ai_upd = Change::new(
        ChangeKind::Update,
        Some("tok.agent".to_string()),
        "ai_capability_token",
        "agent-token",
    );
    ai_upd.keeper_uid = Some("NonUidAppTitleRef:cid1".to_string());
    ai_upd.after = json!({ "name": "agent-token", "ksm_app_uid": "NonUidAppTitleRef" })
        .as_object()
        .unwrap()
        .clone();
    let ai_plan = Plan::new("ai-test", vec![ai_upd], Vec::new());
    let ai_res = km_provider::kpr_proto_workflows::apply_slice4_live(
        Some(keeper),
        None,
        "ai-token.v1",
        &json!({ "schema": "ai-token.v1" }),
        &ai_plan,
        false,
        tmp.path(),
    )
    .await;
    assert!(ai_res.is_err(), "failed ai-token clients().remove must propagate Err");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wi2_tolerated_sync_logs_redacted_warning() {
    if std::env::var("RUN_SUBPROCESS_STDERR").is_err() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .env("RUN_SUBPROCESS_STDERR", "1")
            .arg("--exact")
            .arg("wi2_tolerated_sync_logs_redacted_warning").arg("--nocapture")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("warning:"), "missing warning");
        assert!(stderr.contains("***redacted***"), "missing redaction");
        assert!(!stderr.contains("wi2_unredacted_secret_value_777"), "leaked secret!");
        return;
    }
    let data_key = [0x44u8; 32];
    let server = MockKeeperServer::start(move |ctx| match ctx.endpoint.as_str() {
        "vault/sync_down" => MockReply::Error(
            500,
            "mock_error",
            "sync error secret=wi2_unredacted_secret_value_777",
        ),
        "vault/record_update" => MockReply::Message(vec![]),
        _ => MockReply::Error(500, "mock_error", "mock failure"),
    })
    .await;
    let raw_keeper = server.build_keeper(data_key).await;
    let provider = KprProvider::from_authenticated(raw_keeper, None);
    let _ = provider.breach_watch_summary().await;
}
