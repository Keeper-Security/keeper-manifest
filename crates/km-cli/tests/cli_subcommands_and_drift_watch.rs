//! Subprocess E2E verification suite for extended CLI subcommands, `drift-watch`,
//! Ed25519/Minisign bundle signing & tamper detection, migration converters & artifact
//! generators, governance/compliance reports, snapshots, sealing, and `mcp serve`.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use km_core::migrate_and_gen::{encode_minisign_pubkey, generate_ed25519_keypair_pkcs8_b64};
use serde_json::{json, Value};
use tempfile::TempDir;

const RUST_BIN: &str = env!("CARGO_BIN_EXE_keeper-manifest");

struct CmdOutput {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_km_env(cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> CmdOutput {
    let mut cmd = Command::new(RUST_BIN);
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("KEEPER_MANIFEST_PROVIDER")
        .env_remove("KEEPER_DECLARATIVE_FOLDER")
        .env_remove("KEEPER_MANIFEST_SIGNING_KEY")
        .env_remove("KEEPER_MANIFEST_SLACK_WEBHOOK")
        .env_remove("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn keeper-manifest");
    CmdOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn run_km(cwd: &Path, args: &[&str]) -> CmdOutput {
    run_km_env(cwd, args, &[])
}

fn parse_stdout_json(out: &CmdOutput, context: &str) -> Value {
    serde_json::from_str(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "{context}: expected valid JSON stdout ({err})\n--- stdout ---\n{}\n--- stderr ---\n{}",
            out.stdout, out.stderr
        )
    })
}

#[test]
fn e2e_drift_watch_once_clean_drift_and_ssrf_guard() {
    let tmp = TempDir::new().expect("tempdir");
    let base_path = tmp.path().join("base.yaml");
    let drifted_path = tmp.path().join("drifted.yaml");

    let base_secret = "BaseVaultSecret_ALPHA_9001!";
    let drifted_secret = "DriftedVaultSecret_BETA_9002!";
    let cache_secret = "CacheVaultSecret_GAMMA_9003!";

    let base_yaml = format!(
        "schema: keeper-vault.v1\nsealed: true\nrecords:\n  - uid_ref: app.db.primary\n    title: Primary Postgres DB\n    type: login\n    fields:\n      - type: login\n        value: [db_admin]\n      - type: password\n        value: [\"{base_secret}\"]\n"
    );
    let drifted_yaml = format!(
        "schema: keeper-vault.v1\nsealed: true\nrecords:\n  - uid_ref: app.db.primary\n    title: Primary Postgres DB\n    type: login\n    fields:\n      - type: login\n        value: [db_admin_rotated]\n      - type: password\n        value: [\"{drifted_secret}\"]\n  - uid_ref: app.redis.cache\n    title: Redis Cache\n    type: login\n    fields:\n      - type: login\n        value: [default]\n      - type: password\n        value: [\"{cache_secret}\"]\n"
    );

    std::fs::write(&base_path, &base_yaml).expect("write base.yaml");
    std::fs::write(&drifted_path, &drifted_yaml).expect("write drifted.yaml");

    let base_s = base_path.to_str().expect("utf8 path");
    let drifted_s = drifted_path.to_str().expect("utf8 path");

    // 1. Clean cycle when seeded from identical state -> exit 0
    let clean_out = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "drift-watch",
            base_s,
            "--state-from",
            base_s,
            "--once",
            "--json",
        ],
    );
    assert_eq!(clean_out.code, 0, "stderr: {}", clean_out.stderr);
    let clean_json = parse_stdout_json(&clean_out, "drift-watch clean");
    assert_eq!(clean_json["status"], "clean");
    assert_eq!(clean_json["exit_code"], 0);
    assert_eq!(clean_json["has_drift"], false);
    assert_eq!(clean_json["has_conflict"], false);
    assert_eq!(clean_json["manifests"][0]["status"], "clean");
    assert_eq!(clean_json["manifests"][0]["family"], "keeper-vault.v1");
    assert_eq!(clean_json["manifests"][0]["summary"]["noop"], 1);
    assert!(!clean_out.stdout.contains(base_secret));
    assert!(!clean_out.stderr.contains(base_secret));

    // 2. Drifted cycle when desired differs from seeded state -> exit 2 + redaction
    let drift_out = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "drift-watch",
            drifted_s,
            "--state-from",
            base_s,
            "--once",
            "--json",
        ],
    );
    assert_eq!(drift_out.code, 2, "stderr: {}", drift_out.stderr);
    let drift_json = parse_stdout_json(&drift_out, "drift-watch drift");
    assert_eq!(drift_json["status"], "drift");
    assert_eq!(drift_json["exit_code"], 2);
    assert_eq!(drift_json["has_drift"], true);
    assert_eq!(drift_json["manifests"][0]["status"], "drift");
    assert_eq!(drift_json["manifests"][0]["summary"]["update"], 1);
    assert_eq!(drift_json["manifests"][0]["summary"]["create"], 1);
    assert!(
        drift_out.stdout.contains("***redacted***"),
        "expected redacted sentinel in drift JSON: {}",
        drift_out.stdout
    );
    for secret in [base_secret, drifted_secret, cache_secret] {
        assert!(!drift_out.stdout.contains(secret), "leaked secret in stdout");
        assert!(!drift_out.stderr.contains(secret), "leaked secret in stderr");
    }

    // 3. SSRF guard blocks cloud metadata IMDS and private RFC1918 HTTP webhooks
    let ssrf_imds = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "drift-watch",
            drifted_s,
            "--once",
            "--webhook-url",
            "http://169.254.169.254/latest/meta-data",
        ],
    );
    assert_ne!(ssrf_imds.code, 0, "IMDS webhook must be rejected");
    assert!(
        ssrf_imds.stderr.to_ascii_lowercase().contains("ssrf")
            || ssrf_imds.stderr.to_ascii_lowercase().contains("imds"),
        "unexpected SSRF stderr: {}",
        ssrf_imds.stderr
    );

    let ssrf_private = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "drift-watch",
            drifted_s,
            "--once",
            "--webhook-url",
            "http://10.20.30.40:8080/webhook",
        ],
    );
    assert_ne!(ssrf_private.code, 0, "private HTTP webhook must be rejected");
}

#[test]
fn e2e_bundle_ed25519_sign_verify_and_tamper_detection() {
    let tmp = TempDir::new().expect("tempdir");
    let manifest_path = tmp.path().join("release.yaml");
    std::fs::write(
        &manifest_path,
        "schema: keeper-vault.v1\nrecords:\n  - uid_ref: prod.api\n    title: Prod API\n    type: login\n    fields:\n      - type: password\n        generate: true\n",
    )
    .expect("write release.yaml");

    let (sk_pkcs8_b64, pk_raw_b64) =
        generate_ed25519_keypair_pkcs8_b64().expect("generate Ed25519 keypair");
    let minisign_pub = encode_minisign_pubkey(&pk_raw_b64, None).expect("encode minisign pubkey");

    let raw_pubkey_path = tmp.path().join("ed25519.pub");
    let minisign_pubkey_path = tmp.path().join("ed25519.minisign.pub");
    std::fs::write(&raw_pubkey_path, &pk_raw_b64).expect("write raw pubkey");
    std::fs::write(&minisign_pubkey_path, &minisign_pub).expect("write minisign pubkey");

    let bundle_dir = tmp.path().join("signed_bundle");
    let manifest_s = manifest_path.to_str().expect("utf8 path");
    let bundle_dir_s = bundle_dir.to_str().expect("utf8 path");
    let raw_pubkey_s = raw_pubkey_path.to_str().expect("utf8 path");
    let minisign_pubkey_s = minisign_pubkey_path.to_str().expect("utf8 path");

    // 1. Create Ed25519-signed bundle via KEEPER_MANIFEST_SIGNING_KEY
    let bundle_out = run_km_env(
        tmp.path(),
        &["bundle", manifest_s, "--output-dir", bundle_dir_s, "--json"],
        &[("KEEPER_MANIFEST_SIGNING_KEY", &sk_pkcs8_b64)],
    );
    assert_eq!(bundle_out.code, 0, "stderr: {}", bundle_out.stderr);
    let bundle_json = parse_stdout_json(&bundle_out, "bundle --json");
    assert_eq!(bundle_json["schema"], "keeper-manifest-bundle.v1");
    assert_eq!(bundle_json["signed"], true);
    assert!(
        bundle_json["signature_b64"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    let bundle_file = bundle_dir.join("bundle.json");
    assert!(bundle_file.is_file(), "bundle.json must be written to output-dir");

    // 2. Verify signed bundle with both raw Ed25519 pubkey and Minisign RW... pubkey
    for pubkey_arg in [raw_pubkey_s, minisign_pubkey_s] {
        let verify_out = run_km(
            tmp.path(),
            &[
                "verify",
                bundle_dir_s,
                "--require-output-signature",
                "--signature-pubkey",
                pubkey_arg,
                "--json",
            ],
        );
        assert_eq!(verify_out.code, 0, "stderr: {}", verify_out.stderr);
        let verify_json = parse_stdout_json(&verify_out, "verify --json");
        assert_eq!(verify_json["valid"], true);
        assert_eq!(verify_json["signature_verified"], true);
        assert_eq!(verify_json["verified_files"], 1);
    }

    // 3. Tamper with bundled manifest payload inside bundle.json -> verify --strict fails
    let mut tampered: Value =
        serde_json::from_str(&std::fs::read_to_string(&bundle_file).expect("read bundle.json"))
            .expect("parse bundle.json");
    tampered["files"][0]["content_b64"] = Value::String(BASE64.encode(
        b"schema: keeper-vault.v1\nrecords:\n  - uid_ref: attacker.injected\n",
    ));
    std::fs::write(
        &bundle_file,
        serde_json::to_string_pretty(&tampered).expect("serialize tampered bundle"),
    )
    .expect("write tampered bundle.json");

    let tampered_strict = run_km(tmp.path(), &["verify", bundle_dir_s, "--strict"]);
    assert_ne!(
        tampered_strict.code, 0,
        "tampered bundle must fail `verify --strict`"
    );

    // Also verify SHA256SUMS.txt directory layout rejects on-disk artifact tampering
    let extracted_dir = tmp.path().join("extracted_run_dir");
    std::fs::create_dir_all(&extracted_dir).expect("create extracted_dir");
    let sums_str = bundle_json["sha256sums"].as_str().expect("sha256sums");
    std::fs::write(extracted_dir.join("SHA256SUMS.txt"), sums_str).expect("write SHA256SUMS.txt");
    std::fs::write(extracted_dir.join("release.yaml"), b"tampered: true\n")
        .expect("write tampered release.yaml");
    let extracted_tampered = run_km(
        tmp.path(),
        &[
            "verify",
            extracted_dir.to_str().expect("utf8 path"),
            "--strict",
        ],
    );
    assert_ne!(
        extracted_tampered.code, 0,
        "tampered extracted artifact must fail `verify --strict`"
    );
}

#[test]
fn e2e_migrate_converters_emit_valid_manifests_and_generators_work() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. migrate from-env
    let env_fixture = tmp.path().join("prod.env");
    let env_secret_a = "DotenvSecretValue_DO_NOT_LEAK_101!";
    let env_secret_b = "DotenvSecretValue_DO_NOT_LEAK_202!";
    std::fs::write(
        &env_fixture,
        format!(
            "# Production dotenv\nexport DATABASE_PASSWORD=\"{env_secret_a}\"\nSTRIPE_API_KEY='{env_secret_b}'\nSKIP_PLACEHOLDER=changeme\n"
        ),
    )
    .expect("write prod.env");
    let env_out = tmp.path().join("migrated_env.yaml");
    let res_env = run_km(
        tmp.path(),
        &[
            "migrate",
            "from-env",
            env_fixture.to_str().unwrap(),
            "-o",
            env_out.to_str().unwrap(),
            "--folder-ref",
            "app-secrets",
        ],
    );
    assert_eq!(res_env.code, 0, "stderr: {}", res_env.stderr);
    let env_yaml_text = std::fs::read_to_string(&env_out).expect("read migrated_env.yaml");
    assert!(!env_yaml_text.contains(env_secret_a));
    assert!(!env_yaml_text.contains(env_secret_b));
    assert!(env_yaml_text.contains("value_env_ref: env:DATABASE_PASSWORD"));

    // 2. migrate from-1password
    let op_fixture = tmp.path().join("1password_export.json");
    std::fs::write(
        &op_fixture,
        serde_json::to_string_pretty(&json!({
            "vaults": [{
                "name": "ProdOps",
                "items": [{
                    "uuid": "item-op-001",
                    "title": "Payments Postgres",
                    "category": "login",
                    "fields": [
                        { "label": "username", "purpose": "USERNAME", "value": "pay_admin" },
                        { "label": "password", "purpose": "PASSWORD", "value": "OpSynthSecret_303!" }
                    ],
                    "urls": [{ "href": "https://db.payments.internal" }]
                }]
            }]
        }))
        .unwrap(),
    )
    .expect("write 1password_export.json");
    let op_out = tmp.path().join("migrated_1p.yaml");
    let res_op = run_km(
        tmp.path(),
        &[
            "migrate",
            "from-1password",
            "--input",
            op_fixture.to_str().unwrap(),
            "-o",
            op_out.to_str().unwrap(),
        ],
    );
    assert_eq!(res_op.code, 0, "stderr: {}", res_op.stderr);

    // 3. migrate from-vault
    let vault_fixture = tmp.path().join("hashicorp_vault.json");
    std::fs::write(
        &vault_fixture,
        serde_json::to_string_pretty(&json!({
            "secrets": [{
                "path": "kv/prod/billing",
                "data": {
                    "data": {
                        "username": "billing_svc",
                        "password": "VaultSynthSecret_404!",
                        "endpoint": "https://billing.internal"
                    }
                }
            }]
        }))
        .unwrap(),
    )
    .expect("write hashicorp_vault.json");
    let vault_out = tmp.path().join("migrated_vault.yaml");
    let res_vault = run_km(
        tmp.path(),
        &[
            "migrate",
            "from-vault",
            "--input",
            vault_fixture.to_str().unwrap(),
            "-o",
            vault_out.to_str().unwrap(),
        ],
    );
    assert_eq!(res_vault.code, 0, "stderr: {}", res_vault.stderr);

    // 4. migrate from-k8s
    let k8s_fixture = tmp.path().join("k8s_secret.yaml");
    std::fs::write(
        &k8s_fixture,
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: billing-creds\n  namespace: prod\ntype: Opaque\ndata:\n  DB_USER: YmlsbGluZ191c2Vy\n  DB_PASS: SzhzU3ludGhTZWNyZXRfNTA1IQ==\n",
    )
    .expect("write k8s_secret.yaml");
    let k8s_out = tmp.path().join("migrated_k8s.yaml");
    let res_k8s = run_km(
        tmp.path(),
        &[
            "migrate",
            "from-k8s",
            k8s_fixture.to_str().unwrap(),
            "-o",
            k8s_out.to_str().unwrap(),
        ],
    );
    assert_eq!(res_k8s.code, 0, "stderr: {}", res_k8s.stderr);

    // Validate all emitted Keeper Vault manifests (`from-env`, `from-1password`, `from-vault`, `from-k8s`)
    for emitted in [&env_out, &op_out, &vault_out, &k8s_out] {
        let val_out = run_km(
            tmp.path(),
            &["validate", emitted.to_str().unwrap(), "--json"],
        );
        assert_eq!(
            val_out.code,
            0,
            "validate failed for {}: {}",
            emitted.display(),
            val_out.stderr
        );
        let val_json = parse_stdout_json(&val_out, "validate emitted manifest");
        assert_eq!(val_json["ok"], true);
        assert_eq!(val_json["family"], "keeper-vault.v1");
    }

    // 5. migrate from-cyberark (JSON account export + PVWA proposal JSON)
    let cyberark_fixture = tmp.path().join("cyberark_accounts.json");
    std::fs::write(
        &cyberark_fixture,
        serde_json::to_string_pretty(&json!({
            "value": [{
                "id": "acc-prod-01",
                "name": "Prod Core Bastion",
                "userName": "sysadmin",
                "address": "10.50.1.10",
                "safeName": "INFRA-PROD"
            }]
        }))
        .unwrap(),
    )
    .expect("write cyberark_accounts.json");
    let cyberark_out = tmp.path().join("migrated_cyberark.yaml");
    let res_cy_yaml = run_km(
        tmp.path(),
        &[
            "migrate",
            "from-cyberark",
            "--input",
            cyberark_fixture.to_str().unwrap(),
            "-o",
            cyberark_out.to_str().unwrap(),
        ],
    );
    assert_eq!(res_cy_yaml.code, 0, "stderr: {}", res_cy_yaml.stderr);
    let val_cy = run_km(
        tmp.path(),
        &["validate", cyberark_out.to_str().unwrap(), "--json"],
    );
    assert_eq!(val_cy.code, 0, "stderr: {}", val_cy.stderr);
    assert_eq!(parse_stdout_json(&val_cy, "validate cyberark")["ok"], true);

    let res_cy_prop = run_km(
        tmp.path(),
        &[
            "migrate",
            "from-cyberark",
            "--server",
            "pvwa.corp.internal",
            "--username",
            "pam_operator",
            "--safe-filter",
            "INFRA-PROD",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(res_cy_prop.code, 0, "stderr: {}", res_cy_prop.stderr);
    let cy_prop_json = parse_stdout_json(&res_cy_prop, "cyberark proposal --json");
    assert_eq!(cy_prop_json["source"], "cyberark");
    assert_eq!(cy_prop_json["action"], "cyberark-import");
    assert_eq!(
        cy_prop_json["manifest_stub"]["schema"],
        "pam-environment.v1"
    );

    // 6. migrate from-keeper-ss (SARIF 2.1.0 findings -> YAML + bridge proposal JSON)
    let ss_fixture = tmp.path().join("keeper_ss.sarif.json");
    std::fs::write(
        &ss_fixture,
        serde_json::to_string_pretty(&json!({
            "version": "2.1.0",
            "runs": [{
                "results": [
                    {
                        "ruleId": "KM001",
                        "level": "error",
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "services/billing/settings.py" }
                            }
                        }],
                        "properties": {
                            "key_name": "STRIPE_WEBHOOK_SECRET",
                            "liveness_verified": true
                        }
                    },
                    {
                        "ruleId": "KM002",
                        "level": "warning",
                        "properties": {
                            "key_name": "MOCK_FIXTURE_TOKEN",
                            "ai_triage_verdict": "false_positive"
                        }
                    }
                ]
            }]
        }))
        .unwrap(),
    )
    .expect("write keeper_ss.sarif.json");
    let ss_out = tmp.path().join("migrated_ss.yaml");
    let res_ss_yaml = run_km(
        tmp.path(),
        &[
            "migrate",
            "from-keeper-ss",
            ss_fixture.to_str().unwrap(),
            "-o",
            ss_out.to_str().unwrap(),
        ],
    );
    assert_eq!(res_ss_yaml.code, 0, "stderr: {}", res_ss_yaml.stderr);
    let val_ss = run_km(
        tmp.path(),
        &["validate", ss_out.to_str().unwrap(), "--json"],
    );
    assert_eq!(val_ss.code, 0, "stderr: {}", val_ss.stderr);
    assert_eq!(parse_stdout_json(&val_ss, "validate keeper-ss")["ok"], true);

    let res_ss_json = run_km(
        tmp.path(),
        &[
            "migrate",
            "from-keeper-ss",
            ss_fixture.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(res_ss_json.code, 0, "stderr: {}", res_ss_json.stderr);
    let ss_prop = parse_stdout_json(&res_ss_json, "keeper-ss --json");
    assert_eq!(ss_prop["source"], "keeper_ss");
    assert_eq!(ss_prop["total_findings"], 1);
    assert_eq!(ss_prop["filtered_false_positives"], 1);
    assert_eq!(
        ss_prop["bridge_manifest"]["schema"],
        "secret-scanner-bridge.v1"
    );

    // 7. Generators: generate-compose, generate-k8s-externalsecret, generate-workflow (github/gitlab/circleci)
    let compose_out = tmp.path().join("docker-compose.override.yml");
    let gen_compose = run_km(
        tmp.path(),
        &[
            "generate-compose",
            "--manifest",
            env_out.to_str().unwrap(),
            "--service",
            "billing-api",
            "--output",
            compose_out.to_str().unwrap(),
        ],
    );
    assert_eq!(gen_compose.code, 0, "stderr: {}", gen_compose.stderr);
    let compose_doc: Value =
        serde_yaml::from_str(&std::fs::read_to_string(&compose_out).expect("read compose"))
            .expect("parse compose YAML");
    assert_eq!(
        compose_doc["services"]["billing-api"]["environment"]["DATABASE_PASSWORD"],
        "${DATABASE_PASSWORD}"
    );
    assert_eq!(
        compose_doc["services"]["billing-api"]["environment"]["STRIPE_API_KEY"],
        "${STRIPE_API_KEY}"
    );

    let eso_out = tmp.path().join("externalsecret.yaml");
    let gen_eso = run_km(
        tmp.path(),
        &[
            "generate-k8s-externalsecret",
            "--manifest",
            env_out.to_str().unwrap(),
            "--store-name",
            "keeper-cluster-store",
            "--namespace",
            "payments",
            "--refresh-interval",
            "15m",
            "--output",
            eso_out.to_str().unwrap(),
        ],
    );
    assert_eq!(gen_eso.code, 0, "stderr: {}", gen_eso.stderr);
    let eso_doc: Value =
        serde_yaml::from_str(&std::fs::read_to_string(&eso_out).expect("read eso"))
            .expect("parse eso YAML");
    assert_eq!(eso_doc["apiVersion"], "external-secrets.io/v1beta1");
    assert_eq!(eso_doc["kind"], "ExternalSecret");
    assert_eq!(eso_doc["metadata"]["namespace"], "payments");
    assert_eq!(eso_doc["spec"]["refreshInterval"], "15m");
    assert_eq!(
        eso_doc["spec"]["secretStoreRef"]["name"],
        "keeper-cluster-store"
    );
    assert!(
        eso_doc["spec"]["data"]
            .as_array()
            .is_some_and(|d| !d.is_empty())
    );

    for (platform, expected_top_key) in [
        ("github", "jobs"),
        ("gitlab", "keeper-drift-check"),
        ("circleci", "workflows"),
    ] {
        let wf_out = tmp.path().join(format!("workflow_{platform}.yml"));
        let gen_wf = run_km(
            tmp.path(),
            &[
                "generate-workflow",
                "--platform",
                platform,
                "--manifest",
                "manifests/prod.yaml",
                "--output",
                wf_out.to_str().unwrap(),
            ],
        );
        assert_eq!(
            gen_wf.code, 0,
            "generate-workflow {platform} failed: {}",
            gen_wf.stderr
        );
        let wf_raw = std::fs::read_to_string(&wf_out).expect("read workflow YAML");
        assert!(wf_raw.contains("keeper-manifest ci-check --provider commander --manifest manifests/prod.yaml"));
        let wf_doc: Value = serde_yaml::from_str(&wf_raw).expect("parse workflow YAML");
        assert!(
            wf_doc.get(expected_top_key).is_some(),
            "missing key '{expected_top_key}' in {platform} workflow: {wf_raw}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_governance_reports_snapshots_seal_mcp_serve_and_diagnostics() {
    let tmp = TempDir::new().expect("tempdir");
    let manifests_dir = tmp.path().join("manifests");
    std::fs::create_dir_all(&manifests_dir).expect("create manifests_dir");

    let base_yaml = manifests_dir.join("base.yaml");
    let drifted_yaml = manifests_dir.join("drifted.yaml");
    let unsealed_yaml = manifests_dir.join("unsealed_vault.yaml");

    std::fs::write(
        &base_yaml,
        "schema: keeper-vault.v1\nsealed: true\nrecords:\n  - uid_ref: svc.db.core\n    title: Core Postgres\n    type: login\n    fields:\n      - type: login\n        value: [core_admin]\n      - type: password\n        value: [\"CorePass_DO_NOT_LEAK_777!\"]\n",
    )
    .expect("write base.yaml");

    std::fs::write(
        &drifted_yaml,
        "schema: keeper-vault.v1\nsealed: true\nrecords:\n  - uid_ref: svc.db.core\n    title: Core Postgres\n    type: login\n    fields:\n      - type: login\n        value: [core_admin_v2]\n      - type: password\n        value: [\"DriftedPass_DO_NOT_LEAK_888!\"]\n",
    )
    .expect("write drifted.yaml");

    std::fs::write(
        &unsealed_yaml,
        "schema: keeper-vault.v1\nrecords:\n  - uid_ref: svc.nhi.bot\n    title: CI Bot Service Account\n    type: login\n    fields:\n      - type: login\n        value: [ci_bot]\n      - type: password\n        value_ksm_ref: \"UID12345678901234567890:password\"\n",
    )
    .expect("write unsealed_vault.yaml");

    let manifests_dir_s = manifests_dir.to_str().unwrap();
    let base_s = base_yaml.to_str().unwrap();
    let drifted_s = drifted_yaml.to_str().unwrap();
    let unsealed_s = unsealed_yaml.to_str().unwrap();

    // 1. Diagnostics & refusal policy surface
    let doctor = run_km(tmp.path(), &["doctor", "--json"]);
    assert_eq!(doctor.code, 0, "stderr: {}", doctor.stderr);
    let doctor_json = parse_stdout_json(&doctor, "doctor --json");
    assert_eq!(doctor_json["ok"], true);
    assert_eq!(doctor_json["engine"], "keeper-manifest-rs");
    assert!(doctor_json["packaged_families"].as_u64().unwrap() >= 58);

    let orient = run_km(tmp.path(), &["orient", "--json"]);
    assert_eq!(orient.code, 0, "stderr: {}", orient.stderr);
    let orient_json = parse_stdout_json(&orient, "orient --json");
    assert_eq!(orient_json["product"], "keeper-manifest");
    assert_eq!(orient_json["mcp_command"], "keeper-manifest mcp serve");

    let shim = run_km(tmp.path(), &["shim-info"]);
    assert_eq!(shim.code, 0, "stderr: {}", shim.stderr);
    let shim_json = parse_stdout_json(&shim, "shim-info");
    assert_eq!(shim_json["shim_contract_version"], "1.0");
    assert_eq!(shim_json["negotiated_output_contract_version"], "1.1");

    let refusal = run_km(
        tmp.path(),
        &["refusal", "--query", "jit-access.v1", "--json", "--exit-zero"],
    );
    assert_eq!(refusal.code, 0, "stderr: {}", refusal.stderr);
    let refusal_json = parse_stdout_json(&refusal, "refusal --query jit-access.v1");
    assert_eq!(refusal_json["families"][0]["family_id"], "jit-access.v1");
    assert_eq!(
        refusal_json["families"][0]["live_plan_apply_supported"],
        false
    );

    // 2. Audit & hygiene commands
    let cap_gap = run_km(tmp.path(), &["audit", "capability-gap", "--format", "json"]);
    assert_eq!(cap_gap.code, 0, "stderr: {}", cap_gap.stderr);
    let cap_gap_json = parse_stdout_json(&cap_gap, "audit capability-gap");
    assert!(cap_gap_json["count"].as_u64().unwrap() >= 58);

    let audit_nhi = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "audit",
            "nhi",
            "--manifest",
            unsealed_s,
            "--json",
        ],
    );
    assert_eq!(audit_nhi.code, 0, "stderr: {}", audit_nhi.stderr);
    let audit_nhi_json = parse_stdout_json(&audit_nhi, "audit nhi");
    assert!(audit_nhi_json["summary"].is_object());
    assert!(audit_nhi_json["tier_compliance"].is_object());

    let audit_refs = run_km(tmp.path(), &["audit-refs", unsealed_s, "--json"]);
    assert_eq!(audit_refs.code, 0, "stderr: {}", audit_refs.stderr);
    let audit_refs_json = parse_stdout_json(&audit_refs, "audit-refs");
    assert_eq!(audit_refs_json["scanned_manifests"], 1);
    assert!(
        audit_refs_json["manifests"][0]["report"]["summary"]["credential_refs"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let orphans = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "orphan-detect",
            "--manifest-dir",
            manifests_dir_s,
            "--json",
        ],
    );
    assert_eq!(orphans.code, 0, "stderr: {}", orphans.stderr);
    let orphans_json = parse_stdout_json(&orphans, "orphan-detect");
    assert!(orphans_json["count"].is_u64());

    let staleness = run_km(tmp.path(), &["--provider", "mock", "staleness-report", "--json"]);
    assert_eq!(staleness.code, 0, "stderr: {}", staleness.stderr);
    let staleness_json = parse_stdout_json(&staleness, "staleness-report");
    assert!(staleness_json["summary"].is_object());

    let rot_cov = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "rotation-coverage",
            "--manifest-dir",
            manifests_dir_s,
            "--json",
        ],
    );
    assert_eq!(rot_cov.code, 0, "stderr: {}", rot_cov.stderr);
    let rot_cov_json = parse_stdout_json(&rot_cov, "rotation-coverage");
    assert!(rot_cov_json["summary"].is_object());

    // 3. Executive, PAM & compliance reports
    for report_kind in ["compliance", "pam-summary", "exec-dashboard"] {
        let rep = run_km(
            tmp.path(),
            &[
                "--provider",
                "mock",
                "report",
                report_kind,
                "--manifest",
                unsealed_s,
                "--json",
            ],
        );
        assert_eq!(rep.code, 0, "report {report_kind} failed: {}", rep.stderr);
        let rep_json = parse_stdout_json(&rep, report_kind);
        assert_eq!(rep_json["ok"], true);
        assert_eq!(rep_json["report"], report_kind);
        assert_eq!(
            rep_json["receipt"]["sha256"].as_str().unwrap().len(),
            64,
            "missing SHA-256 receipt on {report_kind}"
        );
    }

    // 4. Snapshot create & verify, ci-check (clean=0 vs drift=2), scan, seal, ksm-ref, live-smoke
    let snap1 = tmp.path().join("snap1.json");
    let snap_create = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "snapshot",
            "create",
            "-o",
            snap1.to_str().unwrap(),
        ],
    );
    assert_eq!(snap_create.code, 0, "stderr: {}", snap_create.stderr);
    assert!(snap1.is_file());

    let snap_verify = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "snapshot",
            "verify",
            snap1.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(snap_verify.code, 0, "stderr: {}", snap_verify.stderr);
    assert_eq!(parse_stdout_json(&snap_verify, "snapshot verify")["valid"], true);

    let ci_clean = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "ci-check",
            base_s,
            "--state-from",
            base_s,
            "--json",
        ],
    );
    assert_eq!(ci_clean.code, 0, "stderr: {}", ci_clean.stderr);
    assert_eq!(parse_stdout_json(&ci_clean, "ci-check clean")["exit_code"], 0);

    let ci_drift = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "ci-check",
            drifted_s,
            "--state-from",
            base_s,
            "--json",
        ],
    );
    assert_eq!(ci_drift.code, 2, "stderr: {}", ci_drift.stderr);
    let ci_drift_json = parse_stdout_json(&ci_drift, "ci-check drift");
    assert_eq!(ci_drift_json["exit_code"], 2);
    assert!(!ci_drift.stdout.contains("DriftedPass_DO_NOT_LEAK_888!"));

    let secret_file = tmp.path().join("leaked_creds.env");
    let leaked_aws = "AKIAIOSFODNN7EXAMPLE";
    std::fs::write(&secret_file, format!("AWS_ACCESS_KEY_ID={leaked_aws}\n"))
        .expect("write secret_file");
    let scan_out = run_km(tmp.path(), &["scan", secret_file.to_str().unwrap(), "--json"]);
    assert!(matches!(scan_out.code, 0 | 2), "stderr: {}", scan_out.stderr);
    let scan_json = parse_stdout_json(&scan_out, "scan --json");
    assert_eq!(scan_json["clean"], false);
    assert!(scan_json["count"].as_u64().unwrap() >= 1);
    assert_eq!(scan_json["redacted"], true);
    assert!(!scan_out.stdout.contains(leaked_aws));
    assert!(scan_out.stdout.contains("***redacted***"));

    let sealed_yaml = tmp.path().join("sealed_vault.yaml");
    let seal_out = run_km(
        tmp.path(),
        &["seal", unsealed_s, "-o", sealed_yaml.to_str().unwrap()],
    );
    assert_eq!(seal_out.code, 0, "stderr: {}", seal_out.stderr);
    let sealed_raw = std::fs::read_to_string(&sealed_yaml).expect("read sealed_vault.yaml");
    assert!(sealed_raw.contains("sealed: true"));
    let sealed_doc: Value = serde_yaml::from_str(&sealed_raw).expect("parse sealed YAML");
    assert_eq!(sealed_doc["sealed"], true);
    assert_eq!(sealed_doc["lock"]["mode"], "enforce");

    let ksm_show = run_km(
        tmp.path(),
        &["ksm-ref", "show", "UID12345678901234567890", "--json"],
    );
    assert_eq!(ksm_show.code, 0, "stderr: {}", ksm_show.stderr);
    let ksm_show_json = parse_stdout_json(&ksm_show, "ksm-ref show");
    assert_eq!(ksm_show_json["uid"], "UID12345678901234567890");
    assert_eq!(
        ksm_show_json["keeper_uri"],
        "keeper://UID12345678901234567890/field/password"
    );
    assert!(
        ksm_show_json["manifest_refs"]
            .as_array()
            .is_some_and(|a| a.len() >= 3)
    );

    let smoke_workdir = tmp.path().join("smoke_work");
    let smoke_evidence = tmp.path().join("smoke_evidence.json");
    let smoke_out = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "live-smoke",
            "--ksm-record-uid",
            "UID12345678901234567890",
            "--manifest",
            base_s,
            "--workdir",
            smoke_workdir.to_str().unwrap(),
            "--evidence-out",
            smoke_evidence.to_str().unwrap(),
            "--schema-family",
            "keeper-vault.v1",
            "--dry-run",
        ],
    );
    assert_eq!(smoke_out.code, 0, "stderr: {}", smoke_out.stderr);
    let smoke_json = parse_stdout_json(&smoke_out, "live-smoke --dry-run");
    assert_eq!(smoke_json["ok"], true);
    assert_eq!(smoke_json["evidence"]["dry_run"], true);
    assert!(!smoke_evidence.exists(), "--dry-run must not write evidence_out");

    // 5. Spawn `keeper-manifest --provider mock mcp serve` with piped stdio and verify 17-tool parity
    let ndjson_requests = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"cli-e2e","version":"1.0.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        "\n",
    );

    let mut mcp_child = Command::new(RUST_BIN)
        .current_dir(tmp.path())
        .args(["--provider", "mock", "mcp", "serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keeper-manifest mcp serve");

    {
        let mut child_stdin = mcp_child.stdin.take().expect("mcp child stdin");
        child_stdin
            .write_all(ndjson_requests.as_bytes())
            .expect("write NDJSON to mcp serve stdin");
    }

    let mcp_output = mcp_child
        .wait_with_output()
        .expect("wait on keeper-manifest mcp serve");
    assert!(
        mcp_output.status.success(),
        "mcp serve exited non-zero: {}",
        String::from_utf8_lossy(&mcp_output.stderr)
    );

    let cli_frames: Vec<Value> = String::from_utf8_lossy(&mcp_output.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON-RPC frame from mcp serve"))
        .collect();
    assert_eq!(
        cli_frames.len(),
        2,
        "expected initialize + tools/list frames (notifications emit none)"
    );

    // Compare against standalone `keeper-manifest-mcp` stdio stream engine (and sibling binary if built)
    let mut standalone_buf: Vec<u8> = Vec::new();
    km_mcp::run_stdio_streams(
        ndjson_requests.as_bytes(),
        &mut standalone_buf,
        km_mcp::McpServerConfig::new().with_provider("mock"),
    )
    .await
    .expect("standalone km_mcp stdio stream");

    let standalone_frames: Vec<Value> = String::from_utf8_lossy(&standalone_buf)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid standalone JSON-RPC frame"))
        .collect();
    assert_eq!(standalone_frames.len(), 2);

    assert_eq!(
        cli_frames[0]["result"]["protocolVersion"],
        standalone_frames[0]["result"]["protocolVersion"]
    );
    assert_eq!(
        cli_frames[0]["result"]["serverInfo"],
        standalone_frames[0]["result"]["serverInfo"]
    );
    assert_eq!(
        cli_frames[0]["result"]["capabilities"],
        standalone_frames[0]["result"]["capabilities"]
    );
    assert_eq!(
        cli_frames[0]["result"]["instructions"],
        standalone_frames[0]["result"]["instructions"]
    );

    let cli_tools = cli_frames[1]["result"]["tools"]
        .as_array()
        .expect("tools array in tools/list");
    assert_eq!(cli_tools.len(), 17, "expected all 17 canonical MCP tools");
    assert_eq!(
        cli_frames[1]["result"]["tools"],
        standalone_frames[1]["result"]["tools"]
    );
    assert_eq!(
        cli_frames[1]["result"]["tools"],
        serde_json::to_value(km_mcp::all_tool_definitions()).expect("serialize tool defs")
    );

    let tool_names: Vec<&str> = cli_tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(tool_names, km_mcp::CANONICAL_TOOL_NAMES);

    let standalone_bin = Path::new(RUST_BIN).with_file_name(if cfg!(windows) {
        "keeper-manifest-mcp.exe"
    } else {
        "keeper-manifest-mcp"
    });
    if standalone_bin.is_file() {
        let mut sb_child = Command::new(&standalone_bin)
            .current_dir(tmp.path())
            .args(["--provider", "mock"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn standalone keeper-manifest-mcp");
        {
            let mut sb_stdin = sb_child.stdin.take().expect("standalone stdin");
            sb_stdin
                .write_all(ndjson_requests.as_bytes())
                .expect("write NDJSON to standalone keeper-manifest-mcp");
        }
        let sb_out = sb_child.wait_with_output().expect("wait standalone mcp");
        assert!(sb_out.status.success());
        let sb_frames: Vec<Value> = String::from_utf8_lossy(&sb_out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON-RPC frame"))
            .collect();
        assert_eq!(sb_frames.len(), 2);
        assert_eq!(
            cli_frames[0]["result"]["serverInfo"],
            sb_frames[0]["result"]["serverInfo"]
        );
        assert_eq!(
            cli_frames[1]["result"]["tools"],
            sb_frames[1]["result"]["tools"]
        );
    }
}
