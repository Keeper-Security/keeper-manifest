#![allow(clippy::await_holding_lock)]
//! WI-7 Regression Suite: Attachment & Keeper Drive `source_path` containment beneath manifest directory.
#![allow(clippy::disallowed_methods)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use keeper_api::proto::authentication::{ApiRequest, ApiRequestPayload};
use keeper_sdk::{CacheMode, Keeper, KeeperOptions, SessionData, TlsSettings};
use km_core::{Change, ChangeKind, Plan, compute_any_family_plan};
use km_provider::KprProvider;
use km_schema::{VaultManifestV1, validate_manifest_document};
use prost::Message;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct CwdGuard {
    original: PathBuf,
}

impl CwdGuard {
    fn enter(target: &Path) -> Self {
        let original = std::env::current_dir().expect("capture original cwd");
        std::env::set_current_dir(target).expect("switch cwd for test");
        Self { original }
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.original);
    }
}

struct MockKeeperServer {
    server: String,
    ca_pem: String,
    public_key: Vec<u8>,
    endpoints: Arc<Mutex<Vec<String>>>,
}

impl MockKeeperServer {
    async fn start() -> Self {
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
        let endpoints = Arc::new(Mutex::new(Vec::new()));
        let recorded = endpoints.clone();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let private_key = private_key.clone();
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if let Some((path, body)) = read_http_request(&mut tls).await {
                        let endpoint = path.trim_start_matches("/api/rest/").to_string();
                        if let Ok(api_req) = ApiRequest::decode(body.as_slice()) {
                            if let Ok(tk_vec) = keeper_crypto::decrypt_ec(
                                &api_req.encrypted_transmission_key,
                                &private_key,
                            ) {
                                let tk: Result<[u8; 32], _> = tk_vec.try_into();
                                if let Ok(tk_arr) = tk {
                                    if let Ok(dec) = keeper_crypto::decrypt_aes_v2(
                                        &api_req.encrypted_payload,
                                        &tk_arr,
                                    ) {
                                        let _ = ApiRequestPayload::decode(dec.as_slice());
                                    }
                                }
                            }
                        }
                        recorded.lock().unwrap().push(endpoint);
                        let resp_body =
                            br#"{"error":"mock_server_called","message":"unexpected_remote_mutation"}"#;
                        let hdr = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = tls.write_all(hdr.as_bytes()).await;
                        let _ = tls.write_all(resp_body).await;
                        let _ = tls.flush().await;
                    }
                });
            }
        });

        Self {
            server: format!("localhost:{port}"),
            ca_pem: ca.pem(),
            public_key,
            endpoints,
        }
    }

    async fn build_keeper(&self) -> Keeper {
        let data_key = [0x33u8; 32];
        let (dev_priv, _) = keeper_crypto::generate_ec_keypair().unwrap();
        let opts = KeeperOptions::new()
            .with_cache_mode(CacheMode::Off)
            .with_tls(TlsSettings::new().with_ca_cert(self.ca_pem.clone()));
        let session = SessionData {
            username: "wi7-test@example.com".to_string(),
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

    fn clear_endpoints(&self) {
        self.endpoints.lock().unwrap().clear();
    }

    fn recorded_endpoints(&self) -> Vec<String> {
        self.endpoints.lock().unwrap().clone()
    }

    fn saw_upload_or_mutation(&self) -> bool {
        self.endpoints.lock().unwrap().iter().any(|ep| {
            ep.contains("upload")
                || ep.contains("file")
                || ep.contains("record_update")
                || ep.contains("execute_v2_command")
                || ep.contains("folder")
        })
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

fn vault_manifest_with_attachment(source_path: &str) -> VaultManifestV1 {
    serde_json::from_value(json!({
        "schema": "keeper-vault.v1",
        "records": [],
        "attachments": [
            {
                "uid_ref": "att.cert",
                "record_uid_ref": "RecUid0000000000000001",
                "source_path": source_path,
                "name": "cert.pem"
            }
        ]
    }))
    .expect("valid vault manifest fixture")
}

fn drive_doc_and_plan_with_source(source_path: Option<&str>) -> (serde_json::Value, Plan) {
    let mut file_doc = json!({
        "uid_ref": "file.runbook",
        "name": "runbook.pdf",
        "folder_uid_ref": "keeper-drive:folders:fld.docs",
    });
    if let Some(sp) = source_path {
        file_doc["source_path"] = json!(sp);
    }
    let doc = json!({
        "schema": "keeper-drive.v1",
        "folders": [
            { "uid_ref": "fld.docs", "name": "Docs" }
        ],
        "files": [file_doc]
    });
    let mut file_ch = Change::new(
        ChangeKind::Create,
        Some("keeper-drive:files:file.runbook".to_string()),
        "keeper_drive_file",
        "runbook.pdf",
    );
    let mut after_obj = json!({
        "uid_ref": "file.runbook",
        "name": "runbook.pdf",
        "folder_uid_ref": "FldUid0000000000000001",
    });
    if let Some(sp) = source_path {
        after_obj["source_path"] = json!(sp);
    }
    file_ch.after = after_obj.as_object().unwrap().clone();
    let plan = Plan::new(
        "wi7-drive-test",
        vec![file_ch],
        vec!["keeper-drive:files:file.runbook".to_string()],
    );
    (doc, plan)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wi7_vault_attachments_reject_abs_dotdot_symlinks_and_cwd_fallback() {
    let server = MockKeeperServer::start().await;
    let keeper = server.build_keeper().await;
    let provider =
        KprProvider::from_authenticated(keeper, Some("FolderUid0000000000001".to_string()));
    let empty_plan = Plan::new("wi7-vault", Vec::new(), Vec::new());

    let tmp = tempfile::tempdir().unwrap();
    let manifest_dir = tmp.path().join("manifest_dir");
    let files_dir = manifest_dir.join("files");
    let outside_dir = tmp.path().join("outside_dir");
    let other_cwd = tmp.path().join("other_cwd");
    std::fs::create_dir_all(&files_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::create_dir_all(&other_cwd).unwrap();

    let safe_cert = files_dir.join("cert.pem");
    std::fs::write(&safe_cert, b"SAFE-PEM-CONTENT\n").unwrap();
    let outside_secret = outside_dir.join("secret.txt");
    std::fs::write(&outside_secret, b"OUTSIDE-SECRET\n").unwrap();
    std::fs::write(other_cwd.join("cwd_only.txt"), b"CWD-SECRET\n").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&safe_cert, files_dir.join("sym_intra.pem")).unwrap();
        std::os::unix::fs::symlink(&outside_secret, files_dir.join("sym_escape.pem")).unwrap();
        std::os::unix::fs::symlink(
            files_dir.join("nonexistent_target.pem"),
            files_dir.join("sym_dangling.pem"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_dir, manifest_dir.join("sym_dir")).unwrap();
    }

    // 1. Valid relative file beneath manifest_dir (under macOS /tmp or /var symlinked temp root) succeeds in dry_run.
    let ok_manifest = vault_manifest_with_attachment("files/cert.pem");
    let ok_res = provider
        .apply_vault_plan_with_workdir(&ok_manifest, &empty_plan, true, Some(&manifest_dir), None)
        .await;
    assert!(
        ok_res.is_ok(),
        "valid relative source_path beneath manifest_dir should pass: {ok_res:?}"
    );

    // 2. Reject empty/whitespace, absolute path, `..` traversal, and symlinks (intra-dir, escaping, dangling, intermediate dir).
    let abs_outside = std::fs::canonicalize(&outside_secret)
        .unwrap()
        .to_string_lossy()
        .to_string();
    let mut bad_paths = vec![
        String::new(),
        "   ".to_string(),
        abs_outside,
        "../outside_dir/secret.txt".to_string(),
        "files/../../outside_dir/secret.txt".to_string(),
    ];
    #[cfg(unix)]
    {
        bad_paths.push("files/sym_intra.pem".to_string());
        bad_paths.push("files/sym_escape.pem".to_string());
        bad_paths.push("files/sym_dangling.pem".to_string());
        bad_paths.push("sym_dir/secret.txt".to_string());
    }

    for bad in &bad_paths {
        let m = vault_manifest_with_attachment(bad);
        let dry_res = provider
            .apply_vault_plan_with_workdir(&m, &empty_plan, true, Some(&manifest_dir), None)
            .await;
        assert!(
            dry_res.is_err(),
            "unsafe vault attachment source_path '{bad}' must be rejected in dry_run"
        );

        server.clear_endpoints();
        let live_res = provider
            .apply_vault_plan_with_workdir(&m, &empty_plan, false, Some(&manifest_dir), None)
            .await;
        let err_txt = match live_res {
            Err(e) => e.to_string(),
            Ok(v) => panic!("unsafe vault attachment source_path '{bad}' succeeded in live apply: {v:?}"),
        };
        assert!(
            !err_txt.contains("unexpected_remote_mutation"),
            "unsafe vault attachment '{bad}' reached remote mutation instead of failing locally: {err_txt}"
        );
        assert!(
            !server.saw_upload_or_mutation(),
            "unsafe vault attachment '{bad}' triggered upload/mutation endpoint"
        );
    }

    // 3. Reject CWD fallback both when workdir=Some(manifest_dir) and when workdir=None.
    {
        #[allow(clippy::await_holding_lock)]
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _cwd = CwdGuard::enter(&other_cwd);
        let cwd_manifest = vault_manifest_with_attachment("cwd_only.txt");
        let with_wd = provider
            .apply_vault_plan_with_workdir(
                &cwd_manifest,
                &empty_plan,
                true,
                Some(&manifest_dir),
                None,
            )
            .await;
        assert!(
            with_wd.is_err(),
            "missing file in manifest_dir must not fall back to process CWD"
        );

        let without_wd = provider
            .apply_vault_plan(&cwd_manifest, &empty_plan, true, None)
            .await;
        assert!(
            without_wd.is_err(),
            "apply_vault_plan (workdir=None) must reject relative source_path instead of using process CWD"
        );
    }

    {
        #[allow(clippy::await_holding_lock)]
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _cwd = CwdGuard::enter(&manifest_dir);
        let without_wd_in_mdir = provider
            .apply_vault_plan(&ok_manifest, &empty_plan, true, None)
            .await;
        assert!(
            without_wd_in_mdir.is_err(),
            "apply_vault_plan (workdir=None) must fail closed even if CWD happens to contain the relative path"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wi7_keeper_drive_source_path_enforces_containment_and_rejects_whitespace_symlinks_traversal_and_cwd()
{
    let server = MockKeeperServer::start().await;
    let keeper = server.build_keeper().await;
    let provider = KprProvider::from_authenticated(keeper, None);

    let tmp = tempfile::tempdir().unwrap();
    let manifest_dir = tmp.path().join("drive_mdir");
    let files_dir = manifest_dir.join("blobs");
    let outside_dir = tmp.path().join("drive_outside");
    let other_cwd = tmp.path().join("drive_cwd");
    std::fs::create_dir_all(&files_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::create_dir_all(&other_cwd).unwrap();

    let safe_blob = files_dir.join("runbook.pdf");
    std::fs::write(&safe_blob, b"%PDF-1.4\nsafe\n").unwrap();
    let outside_secret = outside_dir.join("secret.pdf");
    std::fs::write(&outside_secret, b"TOP-SECRET-DRIVE\n").unwrap();
    std::fs::write(other_cwd.join("cwd_drive.pdf"), b"CWD-DRIVE\n").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&safe_blob, files_dir.join("sym_intra.pdf")).unwrap();
        std::os::unix::fs::symlink(&outside_secret, files_dir.join("sym_escape.pdf")).unwrap();
        std::os::unix::fs::symlink(
            files_dir.join("missing.pdf"),
            files_dir.join("sym_dangling.pdf"),
        )
        .unwrap();
    }

    // 1a. Valid relative source_path beneath manifest_dir passes dry_run.
    let (ok_doc, ok_plan) = drive_doc_and_plan_with_source(Some("blobs/runbook.pdf"));
    let ok_res = provider
        .apply_any_family("keeper-drive.v1", &ok_doc, &ok_plan, true, &manifest_dir, None)
        .await;
    assert!(
        ok_res.is_ok(),
        "valid relative Drive source_path beneath manifest_dir should succeed in dry_run: {ok_res:?}"
    );

    // 1b. Omitted source_path (metadata-only Drive file placeholder) remains valid in dry_run.
    let (meta_doc, meta_plan) = drive_doc_and_plan_with_source(None);
    let meta_res = provider
        .apply_any_family("keeper-drive.v1", &meta_doc, &meta_plan, true, &manifest_dir, None)
        .await;
    assert!(
        meta_res.is_ok(),
        "omitted Drive source_path placeholder should remain valid in dry_run: {meta_res:?}"
    );

    // 1c. Confirm schema-valid whitespace `"   "` passes JSON schema minLength=1 so runtime check is essential.
    let (ws_doc_check, _) = drive_doc_and_plan_with_source(Some("   "));
    assert_eq!(
        validate_manifest_document(&ws_doc_check).expect("whitespace source_path is schema-valid"),
        "keeper-drive.v1"
    );

    // 2. Empty, whitespace, absolute, `..`, and symlink paths fail closed in BOTH dry_run and live mode
    //    with zero remote mutations.
    let abs_outside = std::fs::canonicalize(&outside_secret)
        .unwrap()
        .to_string_lossy()
        .to_string();
    let mut bad_paths = vec![
        String::new(),
        "   ".to_string(),
        abs_outside,
        "../drive_outside/secret.pdf".to_string(),
        "blobs/../../drive_outside/secret.pdf".to_string(),
    ];
    #[cfg(unix)]
    {
        bad_paths.push("blobs/sym_intra.pdf".to_string());
        bad_paths.push("blobs/sym_escape.pdf".to_string());
        bad_paths.push("blobs/sym_dangling.pdf".to_string());
    }

    for bad in &bad_paths {
        let (doc, plan) = drive_doc_and_plan_with_source(Some(bad));
        let dry_res = provider
            .apply_any_family("keeper-drive.v1", &doc, &plan, true, &manifest_dir, None)
            .await;
        assert!(
            dry_res.is_err(),
            "unsafe Drive source_path {bad:?} must be rejected in dry_run"
        );

        server.clear_endpoints();
        let live_res = provider
            .apply_any_family("keeper-drive.v1", &doc, &plan, false, &manifest_dir, None)
            .await;
        let err_txt = match live_res {
            Err(e) => e.to_string(),
            Ok(v) => panic!("unsafe Drive source_path {bad:?} succeeded in live apply: {v:?}"),
        };
        assert!(
            !err_txt.contains("unexpected_remote_mutation"),
            "unsafe Drive source_path {bad:?} attempted remote NSF mutation before failing containment: {err_txt}"
        );
        assert!(
            !server.saw_upload_or_mutation() && server.recorded_endpoints().is_empty(),
            "unsafe Drive source_path {bad:?} must fail before any remote endpoints are hit, saw: {:?}",
            server.recorded_endpoints()
        );
    }

    // 2b. Also reject whitespace `source_path` present in `doc["files"]` even when `change.after` omits `source_path`.
    let (_, doc_only_plan) = drive_doc_and_plan_with_source(None);
    let (ws_doc, _) = drive_doc_and_plan_with_source(Some("   "));
    server.clear_endpoints();
    let doc_ws_dry = provider
        .apply_any_family(
            "keeper-drive.v1",
            &ws_doc,
            &doc_only_plan,
            true,
            &manifest_dir,
            None,
        )
        .await;
    assert!(
        doc_ws_dry.is_err(),
        "whitespace source_path in doc['files'] must fail closed in dry_run"
    );
    let doc_ws_live = provider
        .apply_any_family(
            "keeper-drive.v1",
            &ws_doc,
            &doc_only_plan,
            false,
            &manifest_dir,
            None,
        )
        .await;
    assert!(
        doc_ws_live.is_err() && server.recorded_endpoints().is_empty(),
        "whitespace source_path in doc['files'] must fail closed with 0 remote calls"
    );

    // 3. Process CWD file absent from manifest_dir must be rejected.
    {
        #[allow(clippy::await_holding_lock)]
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _cwd = CwdGuard::enter(&other_cwd);
        let (cwd_doc, cwd_plan) = drive_doc_and_plan_with_source(Some("cwd_drive.pdf"));
        let cwd_res = provider
            .apply_any_family(
                "keeper-drive.v1",
                &cwd_doc,
                &cwd_plan,
                true,
                &manifest_dir,
                None,
            )
            .await;
        assert!(
            cwd_res.is_err(),
            "Drive source_path absent from manifest_dir must not fall back to process CWD"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wi7_keeper_drive_multi_resource_plan_preflights_source_path_before_remote_folder_mutations()
{
    let server = MockKeeperServer::start().await;
    let keeper = server.build_keeper().await;
    let provider =
        KprProvider::from_authenticated(keeper, Some("FolderUid0000000000001".to_string()));

    let tmp = tempfile::tempdir().unwrap();
    let manifest_dir = tmp.path().join("multi_drive_mdir");
    let sub_dir = manifest_dir.join("sub");
    let outside_dir = tmp.path().join("multi_drive_outside");
    std::fs::create_dir_all(&sub_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let safe_cert = sub_dir.join("cert.pem");
    std::fs::write(&safe_cert, b"CERT\n").unwrap();
    let outside_secret = outside_dir.join("secret.pem");
    std::fs::write(&outside_secret, b"SECRET\n").unwrap();

    let mut invalid_sources = vec!["../multi_drive_outside/secret.pem", "   ", ""];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_secret, sub_dir.join("link.pem")).unwrap();
        invalid_sources.insert(0, "sub/link.pem");
    }

    for bad_sp in invalid_sources {
        let multi_doc = json!({
            "schema": "keeper-drive.v1",
            "folders": [
                { "uid_ref": "fld.docs", "name": "Docs" }
            ],
            "files": [
                {
                    "uid_ref": "file.bad",
                    "name": "bad.pem",
                    "folder_uid_ref": "keeper-drive:folders:fld.docs",
                    "source_path": bad_sp
                }
            ]
        });
        let multi_plan = compute_any_family_plan(
            "keeper-drive.v1",
            &multi_doc,
            &json!({}),
            "wi7-multi-drive",
            false,
            true,
        )
        .expect("compute multi-resource keeper-drive.v1 plan");

        let dry_res = provider
            .apply_any_family(
                "keeper-drive.v1",
                &multi_doc,
                &multi_plan,
                true,
                &manifest_dir,
                None,
            )
            .await;
        assert!(
            dry_res.is_err(),
            "multi-resource keeper-drive.v1 plan with invalid source_path {bad_sp:?} must fail in dry_run"
        );

        server.clear_endpoints();
        let live_res = provider
            .apply_any_family(
                "keeper-drive.v1",
                &multi_doc,
                &multi_plan,
                false,
                &manifest_dir,
                None,
            )
            .await;
        let err_txt = match live_res {
            Err(e) => e.to_string(),
            Ok(v) => panic!(
                "multi-resource keeper-drive.v1 plan with invalid source_path {bad_sp:?} succeeded in live mode: {v:?}"
            ),
        };
        assert!(
            !err_txt.contains("unexpected_remote_mutation"),
            "multi-resource keeper-drive.v1 plan with {bad_sp:?} hit remote mutation before pre-flight failure: {err_txt}"
        );
        assert!(
            !server.saw_upload_or_mutation() && server.recorded_endpoints().is_empty(),
            "multi-resource keeper-drive.v1 plan with {bad_sp:?} must fail closed before issuing vault/folders/v3/add or any remote calls; saw endpoints: {:?}",
            server.recorded_endpoints()
        );
    }
}
