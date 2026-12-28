#![allow(clippy::await_holding_lock)]
//! WI-9 Regression Suite: KSM client config discovery, USERPROFILE fallback, exact Keeper host
//! suffix validation, multi-byte UTF-8 boundary safety, and stderr warning when TLS verification is disabled.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use km_provider::ksm_client::{
    discover_ksm_config_source, fetch_ksm_keeper_credentials,
    generate_ephemeral_ksm_server_keypair, seal_mock_ksm_get_secret_response,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static ENV_LOCK: Mutex<()> = Mutex::new(());

const TRACKED_ENV_KEYS: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "KEEPER_MANIFEST_KSM_CONFIG",
    "KSM_CONFIG",
    "KEEPER_INSECURE_SKIP_TLS_VERIFY",
    "KEEPER_ALLOW_CUSTOM_KSM_HOST",
    "KEEPER_SERVER",
    "KEEPER_CA_FILE",
];

struct EnvSnapshot {
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvSnapshot {
    fn capture_and_clear() -> Self {
        let mut saved = Vec::with_capacity(TRACKED_ENV_KEYS.len());
        for &k in TRACKED_ENV_KEYS {
            saved.push((k, std::env::var_os(k)));
            std::env::remove_var(k);
        }
        Self { saved }
    }
}

impl Drop for EnvSnapshot {
    fn drop(&mut self) {
        for (k, val) in &self.saved {
            match val {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn synthetic_ksm_json(hostname: &str, verify_ssl: Option<bool>) -> String {
    let mut obj = json!({
        "hostname": hostname,
        "clientId": URL_SAFE_NO_PAD.encode([0x33_u8; 32]),
        "privateKey": URL_SAFE_NO_PAD.encode([0x11_u8; 32]),
        "appKey": URL_SAFE_NO_PAD.encode([0x22_u8; 32]),
        "serverPublicKeyId": "10"
    });
    if let Some(vssl) = verify_ssl {
        obj["verifySsl"] = Value::Bool(vssl);
    }
    serde_json::to_string_pretty(&obj).unwrap()
}

fn write_file_with_parents(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

async fn read_ksm_http_request<S: AsyncReadExt + Unpin>(
    stream: &mut S,
) -> Option<(String, Vec<u8>)> {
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
        let mut tk = String::new();
        let mut content_len = 0usize;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("TransmissionKey") {
                    tk = v.trim().to_string();
                } else if k.trim().eq_ignore_ascii_case("Content-Length") {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                }
            }
        }
        if buf.len() >= end + 4 + content_len {
            return Some((tk, buf[end + 4..end + 4 + content_len].to_vec()));
        }
    }
}

struct LoopbackKsmServer {
    host_port: String,
    ca_pem: String,
    server_pub_b64: String,
    app_key: [u8; 32],
}

impl LoopbackKsmServer {
    async fn start(records: Vec<(String, Value)>) -> Self {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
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

        let (server_priv, server_pub_b64) =
            generate_ephemeral_ksm_server_keypair().expect("ephemeral KSM server keypair");
        let app_key = [0x55_u8; 32];
        let records = Arc::new(records);

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let records = records.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if let Some((tk_b64, req_body)) = read_ksm_http_request(&mut tls).await {
                        let resp_body = seal_mock_ksm_get_secret_response(
                            &server_priv,
                            &app_key,
                            &tk_b64,
                            &req_body,
                            &records,
                        )
                        .expect("seal mock KSM get_secret response");
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
            host_port: format!("127.0.0.1:{port}"),
            ca_pem: ca.pem(),
            server_pub_b64,
            app_key,
        }
    }

    fn write_bound_config(&self, path: &Path) {
        let cfg = json!({
            "hostname": self.host_port,
            "clientId": URL_SAFE_NO_PAD.encode([0x44_u8; 32]),
            "privateKey": URL_SAFE_NO_PAD.encode([0x66_u8; 32]),
            "appKey": URL_SAFE_NO_PAD.encode(self.app_key),
            "serverPublicKeyId": "10",
            "serverPublicKey": self.server_pub_b64,
            "caCert": self.ca_pem,
        });
        std::fs::write(path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    }
}

fn make_cred_record(url_val: &str) -> Value {
    json!({
        "title": "Keeper Creds",
        "type": "login",
        "fields": [
            { "type": "login", "value": ["se@example.com"] },
            { "type": "password", "value": ["PlaceholderTestPass!99"] },
            { "type": "url", "value": [url_val] }
        ],
        "custom": []
    })
}

#[test]
fn wi9_dev_profile_paths_ignored_userprofile_fallback_and_utf8_hostname_safe() {
    #[allow(clippy::await_holding_lock)]
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _snap = EnvSnapshot::capture_and_clear();
    std::env::set_var("KEEPER_ALLOW_CUSTOM_KSM_HOST", "1");
    let tmp = tempfile::tempdir().unwrap();

    // 1. Removed developer paths `.config/dsk/profiles/lab/ksm-config.json` and
    //    `.keeper/caravan-ksm-config.json` MUST be ignored (`None`).
    let dev_home = tmp.path().join("dev_home");
    write_file_with_parents(
        &dev_home.join(".config/dsk/profiles/lab/ksm-config.json"),
        &synthetic_ksm_json("keepersecurity.com", None),
    );
    write_file_with_parents(
        &dev_home.join(".keeper/caravan-ksm-config.json"),
        &synthetic_ksm_json("keepersecurity.eu", None),
    );
    std::env::set_var("HOME", &dev_home);
    assert!(
        discover_ksm_config_source(None).is_none(),
        "developer KSM config candidates must not be auto-discovered"
    );

    // 2. When `HOME` is unset OR empty (`""`), fall back to non-empty `USERPROFILE`.
    let win_prof = tmp.path().join("win_userprofile");
    write_file_with_parents(
        &win_prof.join(".config/keeper/ksm-config.json"),
        &synthetic_ksm_json("keepersecurity.ca", None),
    );
    std::env::remove_var("HOME");
    std::env::set_var("USERPROFILE", &win_prof);
    let from_unset_home = discover_ksm_config_source(None)
        .expect("USERPROFILE should be used when HOME is unset");
    assert_eq!(from_unset_home.hostname, "keepersecurity.ca");

    std::env::set_var("HOME", "");
    let from_empty_home = discover_ksm_config_source(None)
        .expect("USERPROFILE should be used when HOME is empty");
    assert_eq!(from_empty_home.hostname, "keepersecurity.ca");

    // 3. Empty `USERPROFILE` fails closed (`None`).
    std::env::remove_var("HOME");
    std::env::set_var("USERPROFILE", "");
    assert!(
        discover_ksm_config_source(None).is_none(),
        "empty USERPROFILE must fail closed"
    );

    // 4. Standard `.config/keeper/ksm-config.json` and `.keeper/ksm-config.json` remain discovered.
    let std_home = tmp.path().join("std_home");
    write_file_with_parents(
        &std_home.join(".keeper/ksm-config.json"),
        &synthetic_ksm_json("keepersecurity.jp", None),
    );
    std::env::set_var("HOME", &std_home);
    let std_found =
        discover_ksm_config_source(None).expect("standard .keeper/ksm-config.json discovered");
    assert_eq!(std_found.hostname, "keepersecurity.jp");

    // 5. Multi-byte UTF-8 characters straddling byte indices 7 and 8 in KSM config `hostname`
    //    must NEVER panic during `discover_ksm_config_source` (exercised by `doctor --json`).
    for (idx, (raw_host, expected_host)) in [
        ("abcdefä.keepersecurity.com", "abcdefä.keepersecurity.com"),
        ("伺服器://keepersecurity.com", "伺服器:"),
        ("müncheä://keepersecurity.com", "müncheä:"),
        ("a🔒🔒://keepersecurity.com", "a🔒🔒:"),
        (
            "HTTPS://abcdefä.keepersecurity.com/vault?x=1",
            "abcdefä.keepersecurity.com",
        ),
    ]
    .iter()
    .enumerate()
    {
        let utf8_cfg = tmp.path().join(format!("utf8_host_{idx}.json"));
        std::fs::write(&utf8_cfg, synthetic_ksm_json(raw_host, None)).unwrap();
        let summary = discover_ksm_config_source(Some(&utf8_cfg))
            .expect("UTF-8 KSM config hostname must parse without panicking");
        assert_eq!(summary.hostname, *expected_host);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wi9_loopback_ksm_rejects_spoofed_and_multibyte_utf8_urls_and_accepts_canonical_hosts() {
    let spoofed_and_utf8_cases = [
        ("uid.spoof.1", "https://keepersecurity.com.evil.invalid"),
        ("uid.spoof.2", "https://evil-keepersecurity.com"),
        ("uid.spoof.3", "https://evilkeepersecurity.com"),
        ("uid.spoof.4", "https://keepersecurity.com@evil.invalid"),
        ("uid.spoof.5", "https://evil.invalid?x=.keepersecurity.com"),
        ("uid.spoof.6", "https://evil.invalid#.keepersecurity.com"),
        // Multi-byte UTF-8 code points straddling byte offsets 7 and 8:
        ("uid.utf8.1", "伺服器://keepersecurity.com"),
        ("uid.utf8.2", "müncheä://keepersecurity.com"),
        ("uid.utf8.3", "a🔒🔒://keepersecurity.com"),
        ("uid.utf8.4", "abcdefä.keepersecurity.com"),
        ("uid.utf8.5", "https://伺服器.keepersecurity.com"),
        ("uid.utf8.6", "https://keepersecurity.com.伺服器"),
    ];
    let valid_cases = [
        ("uid.ok.us", "https://keepersecurity.com/vault", "keepersecurity.com"),
        ("uid.ok.eu", "https://keepersecurity.eu", "keepersecurity.eu"),
        (
            "uid.ok.au",
            "https://keepersecurity.com.au",
            "keepersecurity.com.au",
        ),
        ("uid.ok.ca", "https://keepersecurity.ca", "keepersecurity.ca"),
        ("uid.ok.jp", "https://keepersecurity.jp", "keepersecurity.jp"),
        (
            "uid.ok.gov",
            "https://govcloud.keepersecurity.us",
            "govcloud.keepersecurity.us",
        ),
        (
            "uid.ok.sub",
            "https://us.keepersecurity.com",
            "us.keepersecurity.com",
        ),
        (
            "uid.ok.port",
            "https://keepersecurity.eu:443/api",
            "keepersecurity.eu:443",
        ),
    ];

    let mut records = Vec::new();
    for (uid, u) in &spoofed_and_utf8_cases {
        records.push(((*uid).to_string(), make_cred_record(u)));
    }
    for (uid, u, _) in &valid_cases {
        records.push(((*uid).to_string(), make_cred_record(u)));
    }

    let srv = LoopbackKsmServer::start(records).await;
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("bound-ksm.json");
    srv.write_bound_config(&cfg_path);

    #[allow(clippy::await_holding_lock)]
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _snap = EnvSnapshot::capture_and_clear();
    std::env::set_var("KEEPER_ALLOW_CUSTOM_KSM_HOST", "1");

    for (uid, spoof_url) in &spoofed_and_utf8_cases {
        let creds = fetch_ksm_keeper_credentials(uid, Some(&cfg_path))
            .await
            .unwrap_or_else(|e| panic!("fetch_ksm_keeper_credentials({uid}) erred: {e}"));
        assert_eq!(
            creds.server, srv.host_port,
            "spoofed or non-ASCII record URL '{spoof_url}' must not panic and must fall back to cfg.hostname"
        );
    }

    for (uid, raw_url, expected_host) in &valid_cases {
        let creds = fetch_ksm_keeper_credentials(uid, Some(&cfg_path))
            .await
            .unwrap_or_else(|e| panic!("fetch_ksm_keeper_credentials({uid}) erred: {e}"));
        assert_eq!(
            creds.server, *expected_host,
            "canonical Keeper URL '{raw_url}' should normalize to '{expected_host}'"
        );
    }

    // Also verify KEEPER_SERVER env var with multi-byte UTF-8 straddling byte index 7/8 never panics.
    for env_srv in [
        "abcdefä.keepersecurity.com",
        "伺服器://keepersecurity.com",
        "müncheä://keepersecurity.com",
        "a🔒🔒://keepersecurity.com",
    ] {
        std::env::set_var("KEEPER_SERVER", env_srv);
        let creds = fetch_ksm_keeper_credentials("uid.ok.us", Some(&cfg_path))
            .await
            .expect("KEEPER_SERVER with multi-byte UTF-8 must not panic");
        assert!(!creds.server.is_empty());
    }
    std::env::remove_var("KEEPER_SERVER");
}

#[test]
fn wi9_tls_skip_env_or_verify_ssl_false_emits_stderr_warning_with_clean_json_stdout() {
    if let Ok(cfg_str) = std::env::var("WI9_TLS_PROBE_CFG") {
        let summary =
            discover_ksm_config_source(Some(Path::new(&cfg_str))).expect("probe KSM config should parse");
        if std::env::var_os("WI9_EMIT_DOCTOR_JSON").is_some() {
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "source": summary.source,
                    "hostname": summary.hostname,
                    "has_app_key": summary.has_app_key,
                }))
                .unwrap()
            );
        }
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let std_cfg = tmp.path().join("ksm_std.json");
    let nossl_cfg = tmp.path().join("ksm_nossl.json");
    let utf8_cfg = tmp.path().join("ksm_utf8_doctor.json");
    let utf8_nossl_cfg = tmp.path().join("ksm_utf8_nossl_doctor.json");
    std::fs::write(&std_cfg, synthetic_ksm_json("127.0.0.1:9", None)).unwrap();
    std::fs::write(&nossl_cfg, synthetic_ksm_json("127.0.0.1:9", Some(false))).unwrap();
    std::fs::write(
        &utf8_cfg,
        synthetic_ksm_json("abcdefä.keepersecurity.com", None),
    )
    .unwrap();
    std::fs::write(
        &utf8_nossl_cfg,
        synthetic_ksm_json("伺服器://keepersecurity.com", Some(false)),
    )
    .unwrap();

    let exe = std::env::current_exe().expect("test binary path");

    // 1. `KEEPER_INSECURE_SKIP_TLS_VERIFY=1` emits warning to stderr, zero TLS warning on stdout.
    let env_out = Command::new(&exe)
        .args([
            "--exact",
            "wi9_tls_skip_env_or_verify_ssl_false_emits_stderr_warning_with_clean_json_stdout",
            "--nocapture",
        ])
        .env("WI9_TLS_PROBE_CFG", &std_cfg)
        .env("KEEPER_INSECURE_SKIP_TLS_VERIFY", "1")
        .output()
        .expect("spawn env-skip probe");
    assert!(env_out.status.success(), "env-skip probe exited non-zero");
    let env_stderr = String::from_utf8_lossy(&env_out.stderr).to_ascii_lowercase();
    let env_stdout = String::from_utf8_lossy(&env_out.stdout).to_ascii_lowercase();
    assert!(
        env_stderr.contains("tls")
            && (env_stderr.contains("warning")
                || env_stderr.contains("verification")
                || env_stderr.contains("insecure")),
        "expected TLS verification warning on stderr for KEEPER_INSECURE_SKIP_TLS_VERIFY=1, got: {env_stderr:?}"
    );
    assert!(
        !env_stdout.contains("insecure") && !env_stdout.contains("certificate"),
        "TLS warning must not pollute stdout: {env_stdout:?}"
    );

    // 2. `verifySsl: false` in KSM config emits warning to stderr, zero TLS warning on stdout.
    let cfg_out = Command::new(&exe)
        .args([
            "--exact",
            "wi9_tls_skip_env_or_verify_ssl_false_emits_stderr_warning_with_clean_json_stdout",
            "--nocapture",
        ])
        .env("WI9_TLS_PROBE_CFG", &nossl_cfg)
        .env_remove("KEEPER_INSECURE_SKIP_TLS_VERIFY")
        .output()
        .expect("spawn verifySsl=false probe");
    assert!(cfg_out.status.success(), "verifySsl=false probe exited non-zero");
    let cfg_stderr = String::from_utf8_lossy(&cfg_out.stderr).to_ascii_lowercase();
    let cfg_stdout = String::from_utf8_lossy(&cfg_out.stdout).to_ascii_lowercase();
    assert!(
        cfg_stderr.contains("tls")
            && (cfg_stderr.contains("warning")
                || cfg_stderr.contains("verification")
                || cfg_stderr.contains("insecure")),
        "expected TLS verification warning on stderr for verifySsl=false, got: {cfg_stderr:?}"
    );
    assert!(
        !cfg_stdout.contains("insecure") && !cfg_stdout.contains("certificate"),
        "TLS warning must not pollute stdout: {cfg_stdout:?}"
    );

    // 3. Normal TLS-verified config emits no TLS warning on stderr.
    let clean_out = Command::new(&exe)
        .args([
            "--exact",
            "wi9_tls_skip_env_or_verify_ssl_false_emits_stderr_warning_with_clean_json_stdout",
            "--nocapture",
        ])
        .env("WI9_TLS_PROBE_CFG", &std_cfg)
        .env_remove("KEEPER_INSECURE_SKIP_TLS_VERIFY")
        .output()
        .expect("spawn normal TLS probe");
    assert!(clean_out.status.success());
    let clean_stderr = String::from_utf8_lossy(&clean_out.stderr).to_ascii_lowercase();
    assert!(
        !clean_stderr.contains("tls"),
        "unexpected TLS warning when TLS verification is enabled: {clean_stderr:?}"
    );

    // 4. Multi-byte UTF-8 KSM config hostnames (`abcdefä.keepersecurity.com`, `伺服器://keepersecurity.com`)
    //    exit 0 without panic and produce valid JSON output on stdout.
    for (cfg_file, expected_host, expect_tls_warn) in [
        (&utf8_cfg, "abcdefä.keepersecurity.com", false),
        (&utf8_nossl_cfg, "伺服器:", true),
    ] {
        let utf8_out = Command::new(&exe)
            .args([
                "--exact",
                "wi9_tls_skip_env_or_verify_ssl_false_emits_stderr_warning_with_clean_json_stdout",
                "--nocapture",
            ])
            .env("WI9_TLS_PROBE_CFG", cfg_file)
            .env("WI9_EMIT_DOCTOR_JSON", "1")
            .env_remove("KEEPER_INSECURE_SKIP_TLS_VERIFY")
            .output()
            .expect("spawn UTF-8 doctor JSON probe");
        assert!(
            utf8_out.status.success(),
            "UTF-8 KSM config probe panicked or failed: status={:?}, stderr={}",
            utf8_out.status,
            String::from_utf8_lossy(&utf8_out.stderr)
        );
        let json_line = String::from_utf8_lossy(&utf8_out.stdout)
            .lines()
            .find(|l| l.trim_start().starts_with('{'))
            .unwrap_or("")
            .to_string();
        let parsed: Value = serde_json::from_str(&json_line)
            .unwrap_or_else(|e| panic!("expected valid JSON line on stdout, got {json_line:?}: {e}"));
        assert_eq!(parsed["hostname"].as_str(), Some(expected_host));
        let stderr_lc = String::from_utf8_lossy(&utf8_out.stderr).to_ascii_lowercase();
        if expect_tls_warn {
            assert!(stderr_lc.contains("tls"));
        } else {
            assert!(!stderr_lc.contains("tls"));
        }
    }
}
