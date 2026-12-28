//! Focused regression suite for Wave 2 P0 & P1 gap closures:
//! 1. `spiffe-verify`: cryptographic Ed25519 (`EdDSA`) JWKS verification against a local HTTP
//!    server, rejection of tampered payloads / wrong keys / `alg=none`, and `--offline` exit 4
//!    fail-closed without inline JWKS.
//! 2. `panic-revoke`: preserves `# PANIC-REVOKE` comment on strict `keeper-vault.v1` manifests
//!    (`additionalProperties: false`) so `keeper-manifest validate` continues to exit 0.
//! 3. `env --reveal` vs `env`: decrypts real KSM secrets from a local TLS mock KSM server when
//!    `--reveal` is set, while redacting (`***redacted***`) when `--reveal` is omitted.
//! 4. `run`: fails closed on `--provider kpr` when live credentials are missing and
//!    `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH` is unset (child command never spawned).
//! 5. `validate --online` (`keeper-vault-sharing.v1`), `plan --notify-webhook` (SSRF guard +
//!    local drift delivery), and MCP `propose_keeper_ss_migration` (`require_liveness_verified`)
//!    + `nhi_audit` (`tier_limit`).
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use km_provider::ksm_client::{
    generate_ephemeral_ksm_server_keypair, seal_mock_ksm_get_secret_response,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_keeper-manifest");

struct RunOut {
    code: i32,
    stdout: String,
    stderr: String,
}

impl RunOut {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| {
            panic!(
                "stdout is not valid JSON ({e}):\nSTDOUT:\n{}\nSTDERR:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

fn run_cli(cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> RunOut {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd).args(args);
    for k in [
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "KEEPER_MANIFEST_PROVIDER",
        "KEEPER_DECLARATIVE_FOLDER",
        "KEEPER_CONFIG",
        "KEEPER_COMMANDER_CONFIG",
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID",
        "KEEPER_MANIFEST_KSM_CONFIG",
        "KSM_CONFIG",
        "KEEPER_DEVICE_SEED_CONFIG",
        "KEEPER_USERNAME",
        "KEEPER_PASSWORD",
        "KEEPER_MANIFEST_SIGNING_KEY",
        "KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH",
        "KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK",
        "KEEPER_CA_FILE",
        "KEEPER_INSECURE_SKIP_TLS_VERIFY",
    ] {
        cmd.env_remove(k);
    }
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn keeper-manifest");
    RunOut {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn read_raw_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head_str.lines();
    let req_line = lines.next()?;
    let path = req_line.split_whitespace().nth(1)?.to_string();
    let mut headers = Vec::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse::<usize>().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[body_start..(body_start + content_len).min(buf.len())].to_vec();
    Some((path, headers, body))
}

fn sign_ed25519_jwt(kp: &Ed25519KeyPair, header: &Value, claims: &Value) -> String {
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
    let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{h_b64}.{c_b64}");
    let sig = kp.sign(signing_input.as_bytes());
    let s_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{signing_input}.{s_b64}")
}

#[tokio::test]
async fn spiffe_verify_ed25519_jwks_signature_and_offline_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let rng = SystemRandom::new();

    let pkcs8_good = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp_good = Ed25519KeyPair::from_pkcs8(pkcs8_good.as_ref()).unwrap();
    let x_good = URL_SAFE_NO_PAD.encode(kp_good.public_key().as_ref());

    let pkcs8_wrong = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp_wrong = Ed25519KeyPair::from_pkcs8(pkcs8_wrong.as_ref()).unwrap();

    let jwk_good = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": "spire-ed25519-1",
        "x": x_good,
    });
    let jwks_body = serde_json::to_vec(&json!({ "keys": [jwk_good.clone()] })).unwrap();

    // Serve JWKS at `/.well-known/jwks.json` while returning 404 on `/` to verify discovery fallback!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let jwks_arc = Arc::new(jwks_body);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let jwks_arc = jwks_arc.clone();
            tokio::spawn(async move {
                if let Some((path, _, _)) = read_raw_http_request(&mut stream).await {
                    let (status, body): (&str, &[u8]) = if path == "/.well-known/jwks.json" {
                        ("200 OK", jwks_arc.as_slice())
                    } else {
                        ("404 Not Found", b"{}")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    let _ = stream.flush().await;
                }
            });
        }
    });

    let manifest_no_inline = tmp.path().join("spiffe.yaml");
    fs::write(
        &manifest_no_inline,
        concat!(
            "schema: spiffe-svid-binding.v1\n",
            "trust_domain: acme.internal\n",
            "audience: keeper-manifest\n",
            "workloads:\n",
            "  - spiffe_id: spiffe://acme.internal/ns/prod/sa/payments\n",
        ),
    )
    .unwrap();

    let now_ts = chrono::Utc::now().timestamp();
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": "spire-ed25519-1" });
    let valid_claims = json!({
        "sub": "spiffe://acme.internal/ns/prod/sa/payments",
        "aud": ["keeper-manifest"],
        "iat": now_ts - 10,
        "nbf": now_ts - 5,
        "exp": now_ts + 600,
    });
    let valid_jwt = sign_ed25519_jwt(&kp_good, &header, &valid_claims);
    let jwks_root_url = format!("http://127.0.0.1:{port}");

    // 0. Plaintext HTTP loopback JWKS without opt-in env MUST fail closed.
    let m_str_deny = manifest_no_inline.to_str().unwrap().to_string();
    let valid_jwt_deny = valid_jwt.clone();
    let jwks_url_deny = jwks_root_url.clone();
    let tmp_path_deny = tmp.path().to_path_buf();
    let deny_out = tokio::task::spawn_blocking(move || {
        run_cli(
            &tmp_path_deny,
            &[
                "spiffe-verify",
                &m_str_deny,
                "--jwt",
                &valid_jwt_deny,
                "--jwks-url",
                &jwks_url_deny,
                "--json",
            ],
            &[],
        )
    })
    .await
    .unwrap();
    assert_ne!(deny_out.code, 0, "plaintext http:// JWKS must fail closed without local opt-in");

    // 1. Valid Ed25519 JWT-SVID against local HTTP JWKS server (with explicit local test opt-in) -> exit 0
    let m_str = manifest_no_inline.to_str().unwrap().to_string();
    let valid_jwt_cl = valid_jwt.clone();
    let jwks_url_cl = jwks_root_url.clone();
    let tmp_path = tmp.path().to_path_buf();
    let ok_out = tokio::task::spawn_blocking(move || {
        run_cli(
            &tmp_path,
            &[
                "spiffe-verify",
                &m_str,
                "--jwt",
                &valid_jwt_cl,
                "--jwks-url",
                &jwks_url_cl,
                "--json",
            ],
            &[("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK", "1")],
        )
    })
    .await
    .unwrap();
    assert_eq!(ok_out.code, 0, "stderr: {}", ok_out.stderr);
    let ok_json = ok_out.json();
    assert_eq!(ok_json["verified"], true);
    assert_eq!(ok_json["signature_verified"], true);
    assert_eq!(ok_json["alg"], "EdDSA");

    // 2. Tampered payload with original signature -> non-zero rejection
    let orig_parts: Vec<&str> = valid_jwt.split('.').collect();
    let tampered_claims_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "sub": "spiffe://acme.internal/ns/prod/sa/payments",
            "aud": ["keeper-manifest"],
            "exp": now_ts + 9999,
        }))
        .unwrap(),
    );
    let tampered_jwt = format!("{}.{}.{}", orig_parts[0], tampered_claims_b64, orig_parts[2]);
    let m_path_2 = manifest_no_inline.clone();
    let jwks_url_2 = jwks_root_url.clone();
    let tmp_path_2 = tmp.path().to_path_buf();
    let tamp_out = tokio::task::spawn_blocking(move || {
        run_cli(
            &tmp_path_2,
            &[
                "spiffe-verify",
                m_path_2.to_str().unwrap(),
                "--jwt",
                &tampered_jwt,
                "--jwks-url",
                &jwks_url_2,
                "--json",
            ],
            &[("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK", "1")],
        )
    })
    .await
    .unwrap();
    assert_ne!(tamp_out.code, 0, "tampered payload must be rejected");
    assert_eq!(tamp_out.json()["signature_verified"], false);

    // 3. Wrong Ed25519 signing key -> non-zero rejection
    let wrong_key_jwt = sign_ed25519_jwt(&kp_wrong, &header, &valid_claims);
    let m_path_3 = manifest_no_inline.clone();
    let jwks_url_3 = jwks_root_url.clone();
    let tmp_path_3 = tmp.path().to_path_buf();
    let wrong_out = tokio::task::spawn_blocking(move || {
        run_cli(
            &tmp_path_3,
            &[
                "spiffe-verify",
                m_path_3.to_str().unwrap(),
                "--jwt",
                &wrong_key_jwt,
                "--jwks-url",
                &jwks_url_3,
                "--json",
            ],
            &[("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK", "1")],
        )
    })
    .await
    .unwrap();
    assert_ne!(wrong_out.code, 0, "wrong signing key must be rejected");
    assert_eq!(wrong_out.json()["signature_verified"], false);

    // 4. `alg: "none"` -> immediate non-zero rejection
    let alg_none_jwt = format!(
        "{}.{}.c2ln",
        URL_SAFE_NO_PAD.encode(b"{\"alg\":\"none\",\"typ\":\"JWT\"}"),
        orig_parts[1]
    );
    let none_out = run_cli(
        tmp.path(),
        &[
            "spiffe-verify",
            manifest_no_inline.to_str().unwrap(),
            "--jwt",
            &alg_none_jwt,
            "--offline",
        ],
        &[],
    );
    assert_ne!(none_out.code, 0, "alg=none must be rejected");

    // 5. `--offline` WITHOUT inline JWKS -> fail closed with EXIT_CONFLICT (4)!
    let offline_fail = run_cli(
        tmp.path(),
        &[
            "spiffe-verify",
            manifest_no_inline.to_str().unwrap(),
            "--jwt",
            &valid_jwt,
            "--offline",
            "--json",
        ],
        &[],
    );
    assert_eq!(
        offline_fail.code, 4,
        "offline without inline JWKS must fail closed with exit 4, got {} (stderr: {})",
        offline_fail.code, offline_fail.stderr
    );

    // 6a. `--offline` WITH inline `jwks.keys` but NO `workloads`/`rules` MUST fail closed (C1).
    let manifest_empty_rules = tmp.path().join("spiffe-empty-rules.yaml");
    let empty_doc = json!({
        "schema": "spiffe-svid-binding.v1",
        "trust_domain": "acme.internal",
        "audience": "keeper-manifest",
        "jwks": { "keys": [jwk_good.clone()] },
    });
    fs::write(
        &manifest_empty_rules,
        serde_yaml::to_string(&empty_doc).unwrap(),
    )
    .unwrap();
    let empty_fail = run_cli(
        tmp.path(),
        &[
            "spiffe-verify",
            manifest_empty_rules.to_str().unwrap(),
            "--jwt",
            &valid_jwt,
            "--offline",
            "--json",
        ],
        &[],
    );
    assert_ne!(empty_fail.code, 0, "empty workloads/rules must fail closed");

    // 6b. `--offline` WITH inline `jwks.keys` AND matching `rules[]` -> exit 0!
    let manifest_inline = tmp.path().join("spiffe-inline.yaml");
    let inline_doc = json!({
        "schema": "spiffe-svid-binding.v1",
        "trust_domain": "acme.internal",
        "audience": "keeper-manifest",
        "rules": [{ "spiffe_id": "spiffe://acme.internal/ns/prod/sa/payments" }],
        "jwks": { "keys": [jwk_good] },
    });
    fs::write(
        &manifest_inline,
        serde_yaml::to_string(&inline_doc).unwrap(),
    )
    .unwrap();
    let offline_ok = run_cli(
        tmp.path(),
        &[
            "spiffe-verify",
            manifest_inline.to_str().unwrap(),
            "--jwt",
            &valid_jwt,
            "--offline",
            "--json",
        ],
        &[],
    );
    assert_eq!(offline_ok.code, 0, "stderr: {}", offline_ok.stderr);
    assert_eq!(offline_ok.json()["verified"], true);
}

#[test]
fn panic_revoke_preserves_yaml_comment_and_passes_strict_schema_validation() {
    let tmp = TempDir::new().unwrap();
    let manifest_path = tmp.path().join("vault.yaml");
    fs::write(
        &manifest_path,
        concat!(
            "schema: keeper-vault.v1\n",
            "name: prod-vault\n",
            "records:\n",
            "  - uid_ref: rec.db.primary\n",
            "    type: login\n",
            "    title: Primary Database\n",
            "    fields:\n",
            "      - type: password\n",
            "        generate: true\n",
        ),
    )
    .unwrap();

    let leak_candidate = "IncidentTokenValue999";
    let revoke_out = run_cli(
        tmp.path(),
        &[
            "panic-revoke",
            "rec.db.primary",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--reason",
            &format!("Rotated after alert token={leak_candidate}"),
            "--json",
        ],
        &[],
    );
    assert_eq!(revoke_out.code, 0, "stderr: {}", revoke_out.stderr);

    let updated_yaml = fs::read_to_string(&manifest_path).unwrap();
    assert!(
        updated_yaml.contains("# PANIC-REVOKE (")
            && updated_yaml.contains("uid_ref=rec.db.primary"),
        "expected # PANIC-REVOKE YAML comment in:\n{updated_yaml}"
    );
    assert!(
        !updated_yaml.contains("panic_revoked"),
        "must not inject top-level panic_revoked key into strict schema manifest"
    );
    assert!(
        !updated_yaml.contains(leak_candidate),
        "reason inline secrets must be redacted in comment"
    );

    let val_out = run_cli(
        tmp.path(),
        &["validate", manifest_path.to_str().unwrap(), "--json"],
        &[],
    );
    assert_eq!(
        val_out.code, 0,
        "strict keeper-vault.v1 validate must exit 0 after panic-revoke! stdout={} stderr={}",
        val_out.stdout, val_out.stderr
    );
    assert_eq!(val_out.json()["ok"], true);
}

struct ChildKillGuard(Child);

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn env_reveal_decrypts_live_mock_ksm_tls_server_and_redacts_by_default() {
    let tmp = TempDir::new().unwrap();

    // 1. Prepare KSM server EC P-256 keypair + shared appKey + encrypted record fixture
    let (server_priv_key, server_pub_b64) =
        generate_ephemeral_ksm_server_keypair().expect("ephemeral KSM server keypair");
    let app_key = [0x5A_u8; 32];
    let client_priv_scalar = [0x33_u8; 32];
    let client_id_bytes = [0x44_u8; 32];

    let real_db_secret = "DecryptedKsmVaultSecret!2026#Prod";
    let real_api_secret = "DecryptedCustomApiKey_998877";
    let ksm_uid = "KSMREC_PROD_VAULT_001";
    let records_plain = Arc::new(vec![(
        ksm_uid.to_string(),
        json!({
            "uid": ksm_uid,
            "title": "Prod DB Credentials",
            "type": "login",
            "fields": [
                { "type": "login", "value": ["dbadmin@acme.internal"] },
                { "type": "password", "value": [real_db_secret] }
            ],
            "custom": [
                { "type": "secret", "label": "api_key", "value": [real_api_secret] }
            ]
        }),
    )]);

    // 2. Start plain-HTTP Rust KSM crypto responder on localhost
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let records_for_task = records_plain.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = backend_listener.accept().await {
            let recs = records_for_task.clone();
            tokio::spawn(async move {
                if let Some((_path, headers, body)) = read_raw_http_request(&mut stream).await {
                    let tk_b64 = headers
                        .iter()
                        .find(|(k, _)| k == "transmissionkey")
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("");
                    match seal_mock_ksm_get_secret_response(
                        &server_priv_key,
                        &app_key,
                        tk_b64,
                        &body,
                        &recs,
                    ) {
                        Ok(cipher_resp) => {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                cipher_resp.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&cipher_resp).await;
                        }
                        Err(e) => {
                            let msg = e.into_bytes();
                            let head = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                msg.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&msg).await;
                        }
                    }
                    let _ = stream.flush().await;
                }
            });
        }
    });

    // 3. Generate X.509 v3 CA + leaf cert via `openssl` and run a lightweight Python TLS terminator
    //    forwarding HTTPS `/api/rest/sm/v1/get_secret` to the Rust crypto responder
    let ca_cert_pem = tmp.path().join("ksm-ca.pem");
    let ca_key_pem = tmp.path().join("ksm-ca-key.pem");
    let cert_pem = tmp.path().join("ksm-leaf.pem");
    let key_pem = tmp.path().join("ksm-leaf-key.pem");
    let csr_pem = tmp.path().join("ksm-leaf.csr");
    let ossl_cnf = tmp.path().join("openssl.cnf");
    fs::write(
        &ossl_cnf,
        concat!(
            "[req]\n",
            "distinguished_name = dn\n",
            "prompt = no\n",
            "[dn]\n",
            "CN = localhost\n",
            "[v3_ca]\n",
            "basicConstraints = critical, CA:TRUE\n",
            "keyUsage = critical, keyCertSign, cRLSign\n",
            "[v3_leaf]\n",
            "basicConstraints = critical, CA:FALSE\n",
            "keyUsage = critical, digitalSignature, keyEncipherment\n",
            "extendedKeyUsage = serverAuth\n",
            "subjectAltName = DNS:localhost, IP:127.0.0.1\n",
        ),
    )
    .unwrap();
    assert!(Command::new("openssl")
        .args([
            "req", "-x509", "-sha256", "-newkey", "rsa:2048",
            "-nodes", "-keyout", ca_key_pem.to_str().unwrap(), "-out", ca_cert_pem.to_str().unwrap(),
            "-days", "1", "-config", ossl_cnf.to_str().unwrap(), "-extensions", "v3_ca",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl ca")
        .success());
    assert!(Command::new("openssl")
        .args([
            "req", "-new", "-sha256", "-newkey", "rsa:2048",
            "-nodes", "-keyout", key_pem.to_str().unwrap(), "-out", csr_pem.to_str().unwrap(),
            "-config", ossl_cnf.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl csr")
        .success());
    assert!(Command::new("openssl")
        .args([
            "x509", "-req", "-sha256", "-in", csr_pem.to_str().unwrap(),
            "-CA", ca_cert_pem.to_str().unwrap(), "-CAkey", ca_key_pem.to_str().unwrap(),
            "-CAcreateserial", "-out", cert_pem.to_str().unwrap(),
            "-days", "1", "-extfile", ossl_cnf.to_str().unwrap(), "-extensions", "v3_leaf",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl leaf sign")
        .success());

    let free_tls_port = {
        let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };

    let proxy_py = tmp.path().join("tls_proxy.py");
    fs::write(
        &proxy_py,
        r#"import http.client, http.server, ssl, sys

tls_port = int(sys.argv[1])
backend_port = int(sys.argv[2])
cert_file = sys.argv[3]
key_file = sys.argv[4]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(ln)
        tk = self.headers.get("TransmissionKey", "")
        conn = http.client.HTTPConnection("127.0.0.1", backend_port, timeout=10)
        conn.request("POST", self.path, body=body, headers={
            "TransmissionKey": tk,
            "Content-Length": str(len(body)),
        })
        resp = conn.getresponse()
        data = resp.read()
        self.send_response(resp.status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, fmt, *args):
        pass

httpd = http.server.HTTPServer(("127.0.0.1", tls_port), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
sys.stdout.write("READY\n")
sys.stdout.flush()
httpd.serve_forever()
"#,
    )
    .unwrap();

    let mut proxy_child = Command::new("python3")
        .args([
            proxy_py.to_str().unwrap(),
            &free_tls_port.to_string(),
            &backend_port.to_string(),
            cert_pem.to_str().unwrap(),
            key_pem.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 TLS proxy");
    {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(proxy_child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READY", "TLS proxy did not become ready");
    }
    let _guard = ChildKillGuard(proxy_child);

    let ca_pem_text = fs::read_to_string(&ca_cert_pem).unwrap();
    let ksm_cfg_path = tmp.path().join("ksm-config.json");
    let ksm_cfg_json = json!({
        "hostname": format!("127.0.0.1:{free_tls_port}"),
        "clientId": URL_SAFE_NO_PAD.encode(client_id_bytes),
        "privateKey": URL_SAFE_NO_PAD.encode(client_priv_scalar),
        "appKey": URL_SAFE_NO_PAD.encode(app_key),
        "serverPublicKeyId": "10",
        "serverPublicKey": server_pub_b64,
        "caCert": ca_pem_text,
    });
    fs::write(
        &ksm_cfg_path,
        serde_json::to_string_pretty(&ksm_cfg_json).unwrap(),
    )
    .unwrap();

    let manifest_path = tmp.path().join("env-manifest.yaml");
    fs::write(
        &manifest_path,
        format!(
            concat!(
                "schema: keeper-vault.v1\n",
                "name: ksm-env-demo\n",
                "records:\n",
                "  - uid_ref: rec.db.pw\n",
                "    type: login\n",
                "    title: DB Password\n",
                "    fields:\n",
                "      - type: password\n",
                "        value_ksm_ref: \"{uid}:password\"\n",
                "  - uid_ref: rec.api.key\n",
                "    type: login\n",
                "    title: API Key\n",
                "    fields:\n",
                "      - type: secret\n",
                "        value_ksm_ref: \"keeper://{uid}/custom_field/api_key\"\n",
            ),
            uid = ksm_uid
        ),
    )
    .unwrap();

    // 4a. `env` WITHOUT `--reveal` -> prints `***redacted***`, NEVER leaks the decrypted secret
    let ksm_cfg_s = ksm_cfg_path.to_str().unwrap().to_string();
    let m_s = manifest_path.to_str().unwrap().to_string();
    let cwd_a = tmp.path().to_path_buf();
    let redacted_env = tokio::task::spawn_blocking(move || {
        run_cli(
            &cwd_a,
            &["--ksm-config", &ksm_cfg_s, "env", "--manifest", &m_s],
            &[("KEEPER_ALLOW_CUSTOM_KSM_HOST", "1")],
        )
    })
    .await
    .unwrap();
    assert_eq!(redacted_env.code, 0, "stderr: {}", redacted_env.stderr);
    assert!(
        redacted_env.stdout.contains("REC_DB_PW=***redacted***")
            && redacted_env.stdout.contains("REC_API_KEY=***redacted***"),
        "expected redacted sentinel in stdout:\n{}",
        redacted_env.stdout
    );
    assert!(!redacted_env.stdout.contains(real_db_secret));
    assert!(!redacted_env.stdout.contains(real_api_secret));

    // 4b. `env --reveal` -> connects to mock KSM TLS server and prints the REAL decrypted secrets!
    let ksm_cfg_s2 = ksm_cfg_path.to_str().unwrap().to_string();
    let m_s2 = manifest_path.to_str().unwrap().to_string();
    let cwd_b = tmp.path().to_path_buf();
    let revealed_env = tokio::task::spawn_blocking(move || {
        run_cli(
            &cwd_b,
            &[
                "--ksm-config",
                &ksm_cfg_s2,
                "env",
                "--manifest",
                &m_s2,
                "--reveal",
            ],
            &[("KEEPER_ALLOW_CUSTOM_KSM_HOST", "1")],
        )
    })
    .await
    .unwrap();
    assert_eq!(revealed_env.code, 0, "stderr: {}", revealed_env.stderr);
    assert!(
        revealed_env
            .stdout
            .contains(&format!("REC_DB_PW={real_db_secret}")),
        "expected decrypted standard KSM password in stdout, got:\n{}",
        revealed_env.stdout
    );
    assert!(
        revealed_env
            .stdout
            .contains(&format!("REC_API_KEY={real_api_secret}")),
        "expected decrypted keeper:// custom_field secret in stdout, got:\n{}",
        revealed_env.stdout
    );
    assert!(!revealed_env.stdout.contains("keeper://"));
}

#[test]
fn run_on_live_provider_fails_closed_without_credentials() {
    let tmp = TempDir::new().unwrap();
    let missing_cfg = tmp.path().join("nonexistent-kpr-config.json");
    let marker = tmp.path().join("should_never_exist.txt");

    let fail_out = run_cli(
        tmp.path(),
        &[
            "--provider",
            "kpr",
            "--config",
            missing_cfg.to_str().unwrap(),
            "run",
            "--identity",
            "agent.worker.1",
            "--",
            "sh",
            "-c",
            &format!("echo PWNED > '{}'", marker.display()),
        ],
        &[("HOME", tmp.path().to_str().unwrap())],
    );
    assert_ne!(
        fail_out.code, 0,
        "run on --provider kpr without credentials must fail closed"
    );
    assert!(
        !marker.exists(),
        "child command MUST NOT execute when live provider credentials fail!"
    );

    // Explicit `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1` allows passthrough execution
    let pass_marker = tmp.path().join("passthrough_allowed.txt");
    let pass_out = run_cli(
        tmp.path(),
        &[
            "--provider",
            "kpr",
            "--config",
            missing_cfg.to_str().unwrap(),
            "run",
            "--identity",
            "agent.worker.1",
            "--",
            "sh",
            "-c",
            &format!("echo OK > '{}'", pass_marker.display()),
        ],
        &[
            ("HOME", tmp.path().to_str().unwrap()),
            ("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH", "1"),
        ],
    );
    assert_eq!(pass_out.code, 0, "stderr: {}", pass_out.stderr);
    assert!(pass_marker.exists());
}

#[tokio::test]
async fn online_validate_sharing_family_plan_webhook_ssrf_and_mcp_gap_closures() {
    let tmp = TempDir::new().unwrap();

    // 1. `keeper-vault-sharing.v1` is accepted by `ONLINE_VALIDATE_FAMILIES` (fails at provider stage, not family gate)
    let sharing_yaml = tmp.path().join("sharing.yaml");
    fs::write(
        &sharing_yaml,
        "schema: keeper-vault-sharing.v1\nfolders: []\n",
    )
    .unwrap();
    let val_sharing = run_cli(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "validate",
            sharing_yaml.to_str().unwrap(),
            "--online",
            "--json",
        ],
        &[],
    );
    assert_eq!(val_sharing.code, 5);
    assert!(
        val_sharing.json()["error"]
            .as_str()
            .unwrap_or("")
            .contains("requires --provider commander"),
        "keeper-vault-sharing.v1 must pass ONLINE_VALIDATE_FAMILIES gate, got: {}",
        val_sharing.stdout
    );

    // 2. `plan --notify-webhook`: blocks cloud IMDS SSRF, delivers redacted drift payload to allowed webhook
    let vault_yaml = tmp.path().join("drift-vault.yaml");
    let secret_pw = "WebhookMustNeverLeakThisSecret!99";
    fs::write(
        &vault_yaml,
        format!(
            concat!(
                "schema: keeper-vault.v1\n",
                "name: webhook-vault\n",
                "sealed: true\n",
                "records:\n",
                "  - uid_ref: rec.web\n",
                "    type: login\n",
                "    title: Web App\n",
                "    fields:\n",
                "      - type: password\n",
                "        value: [\"{secret_pw}\"]\n",
            ),
            secret_pw = secret_pw
        ),
    )
    .unwrap();

    let ssrf_plan = run_cli(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "plan",
            vault_yaml.to_str().unwrap(),
            "--notify-webhook",
            "http://169.254.169.254/latest/meta-data/",
            "--json",
        ],
        &[("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK", "1")],
    );
    assert_eq!(ssrf_plan.code, 1);
    assert!(
        ssrf_plan.json()["error"]
            .as_str()
            .unwrap_or("")
            .contains("SSRF"),
        "expected SSRF block on 169.254.169.254, got: {}",
        ssrf_plan.stdout
    );

    let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_port = wh_listener.local_addr().unwrap().port();
    let received_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_clone = received_bodies.clone();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = wh_listener.accept().await {
            if let Some((_path, _headers, body)) = read_raw_http_request(&mut stream).await {
                if let Ok(val) = serde_json::from_slice::<Value>(&body) {
                    recv_clone.lock().unwrap().push(val);
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
                let _ = stream.flush().await;
            }
        }
    });

    let v_str = vault_yaml.to_str().unwrap().to_string();
    let wh_url = format!("http://127.0.0.1:{wh_port}/drift");
    let cwd_wh = tmp.path().to_path_buf();
    let drift_plan = tokio::task::spawn_blocking(move || {
        run_cli(
            &cwd_wh,
            &[
                "--provider",
                "mock",
                "plan",
                &v_str,
                "--notify-webhook",
                &wh_url,
                "--json",
            ],
            &[("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK", "1")],
        )
    })
    .await
    .unwrap();
    assert_eq!(drift_plan.code, 2, "stderr: {}", drift_plan.stderr);
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let locked = received_bodies.lock().unwrap();
        assert_eq!(locked.len(), 1, "expected 1 drift webhook POST");
        assert_eq!(locked[0]["event"], "plan.drift");
        assert_eq!(locked[0]["exit_code"], 2);
        assert!(!locked[0].to_string().contains(secret_pw));
    }

    // 3. MCP `propose_keeper_ss_migration` (`require_liveness_verified: true`) & `nhi_audit` (`tier_limit: 1`)
    let mcp_cfg = km_mcp::McpServerConfig::new()
        .with_provider("mock")
        .with_workspace_root(tmp.path());

    let sarif_input = json!({
        "findings": [
            {
                "secret_type": "aws_access_key",
                "key_name": "LIVE_PROD_KEY",
                "severity": "critical",
                "liveness_verified": true
            },
            {
                "secret_type": "generic_token",
                "key_name": "STALE_DEAD_KEY",
                "severity": "high",
                "liveness_verified": false
            }
        ]
    });
    let (ss_res, ss_is_err) = km_mcp::call_tool(
        "keeper-manifest.propose_keeper_ss_migration",
        &json!({
            "sarif_json": sarif_input.to_string(),
            "require_liveness_verified": true,
        }),
        &mcp_cfg,
    )
    .await;
    assert!(!ss_is_err, "propose_keeper_ss_migration error: {ss_res}");
    assert_eq!(ss_res["require_liveness_verified"], true);
    assert_eq!(ss_res["total_findings"], 1);
    assert!(
        ss_res["vault_yaml"]
            .as_str()
            .unwrap()
            .contains("LIVE_PROD_KEY")
            && !ss_res["vault_yaml"]
                .as_str()
                .unwrap()
                .contains("STALE_DEAD_KEY")
    );

    let ksm_manifest = tmp.path().join("nhis.yaml");
    fs::write(
        &ksm_manifest,
        concat!(
            "schema: keeper-ksm.v1\n",
            "apps:\n",
            "  - uid_ref: app.one\n",
            "    name: App One\n",
            "  - uid_ref: app.two\n",
            "    name: App Two\n",
        ),
    )
    .unwrap();
    let (nhi_res, nhi_is_err) = km_mcp::call_tool(
        "keeper-manifest.nhi_audit",
        &json!({
            "manifest_path": "nhis.yaml",
            "tier_limit": 1,
        }),
        &mcp_cfg,
    )
    .await;
    assert!(!nhi_is_err, "nhi_audit error: {nhi_res}");
    assert_eq!(nhi_res["tier_limit"], 1);
    assert_eq!(nhi_res["within_tier_limit"], false);
    assert_eq!(nhi_res["nhis"].as_array().unwrap().len(), 1);
}
