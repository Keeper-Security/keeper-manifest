//! CLI-level regression tests for Phase 1 dogfood findings + Tasks 1a & 1b.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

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
        "KEEPER_MANIFEST_SIGNING_KEY",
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

#[test]
fn implicit_mock_apply_hint_seal_unredacted_0600_and_manifest_name_lineage() {
    let tmp = TempDir::new().unwrap();

    // 1. `seal` preserves Tier-1 plaintext password (NOT '***redacted***') and sets 0600 mode,
    //    while `seal --dry-run` redacts stdout!
    let raw_pw = "Tier1BootstrapSecret!2026";
    let unsealed_path = tmp.path().join("unsealed.yaml");
    fs::write(
        &unsealed_path,
        format!(
            "schema: keeper-vault.v1\nname: shared-vault-lineage\nrecords:\n  - uid_ref: rec.seed.1\n    type: login\n    title: Seed Admin\n    fields:\n      - type: password\n        value: [\"{raw_pw}\"]\n"
        ),
    )
    .unwrap();

    let dry_seal = run_cli(
        tmp.path(),
        &["seal", unsealed_path.to_str().unwrap(), "--dry-run"],
        &[],
    );
    assert_eq!(dry_seal.code, 0);
    assert!(
        !dry_seal.stdout.contains(raw_pw) && dry_seal.stdout.contains("***redacted***"),
        "seal --dry-run must redact stdout"
    );

    let sealed_path = tmp.path().join("sealed.yaml");
    let seal_out = run_cli(
        tmp.path(),
        &[
            "seal",
            unsealed_path.to_str().unwrap(),
            "-o",
            sealed_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(seal_out.code, 0, "stderr: {}", seal_out.stderr);
    let sealed_text = fs::read_to_string(&sealed_path).unwrap();
    assert!(
        sealed_text.contains(raw_pw) && !sealed_text.contains("***redacted***"),
        "seal -o must preserve Tier-1 seed secret on disk instead of clobbering with '***redacted***'"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&sealed_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "sealed manifest must be written with 0600 permissions");
    }

    // 2. Task 1b: `apply` WITHOUT `--provider` emits stderr mock-provider note while keeping stdout & rc=0!
    let implicit_apply = run_cli(
        tmp.path(),
        &[
            "apply",
            sealed_path.to_str().unwrap(),
            "--ack-sealed",
            "--auto-approve",
        ],
        &[],
    );
    assert_eq!(implicit_apply.code, 0, "stderr: {}", implicit_apply.stderr);
    assert!(
        implicit_apply.stderr.contains("--provider not specified")
            && implicit_apply.stderr.contains("--provider kpr"),
        "expected implicit mock-provider note on stderr, got: {}",
        implicit_apply.stderr
    );
    assert!(
        !implicit_apply.stdout.contains("--provider not specified"),
        "mock-provider note must never pollute stdout"
    );

    // Explicit `--provider mock` suppresses the implicit warning
    let explicit_apply = run_cli(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "apply",
            sealed_path.to_str().unwrap(),
            "--ack-sealed",
            "--auto-approve",
        ],
        &[],
    );
    assert_eq!(explicit_apply.code, 0);
    assert!(!explicit_apply.stderr.contains("--provider not specified"));

    // 3. Top-level `name: shared-vault-lineage` preserves manifest_name across different filenames (`empty.yaml`)!
    let empty_path = tmp.path().join("empty.yaml");
    fs::write(
        &empty_path,
        "schema: keeper-vault.v1\nname: shared-vault-lineage\nrecords: []\n",
    )
    .unwrap();
    let del_plan = run_cli(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "plan",
            empty_path.to_str().unwrap(),
            "--state-from",
            sealed_path.to_str().unwrap(),
            "--allow-delete",
            "--json",
        ],
        &[],
    )
    .json();
    assert_eq!(del_plan["manifest_name"], "shared-vault-lineage");
    assert_eq!(del_plan["summary"]["delete"], 1);
}

#[test]
fn bundle_keygen_strict_verify_doctor_warnings_json_errors_diff_and_reports() {
    let tmp = TempDir::new().unwrap();

    // 1. `doctor --json` reports version 0.2.0, warns on `os-keychain://` stub, and `--strict` exits 2 when unconfigured
    let stub_cfg = tmp.path().join("commander-stub.json");
    fs::write(
        &stub_cfg,
        r#"{"config_storage": "os-keychain://keeper/lab"}"#,
    )
    .unwrap();
    let doc_warn = run_cli(
        tmp.path(),
        &["doctor", "--json"],
        &[("KEEPER_DEVICE_SEED_CONFIG", stub_cfg.to_str().unwrap())],
    );
    assert_eq!(doc_warn.code, 0);
    let doc_json = doc_warn.json();
    assert_eq!(doc_json["version"], "0.2.0");
    assert_eq!(doc_json["live_auth_ready"], false);
    assert!(
        doc_json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("os-keychain://")),
        "doctor must surface os-keychain:// stub warning"
    );

    let doc_strict = run_cli(tmp.path(), &["doctor", "--strict", "--json"], &[]);
    assert_eq!(doc_strict.code, 2);
    assert_eq!(doc_strict.json()["ok"], false);

    // 2. `validate --json`, `plan --json`, and `diff --json`: structured JSON errors + `diff --json`
    let bad_yaml = tmp.path().join("bad.yaml");
    fs::write(&bad_yaml, "schema: keeper-vault.v1\nunexpected_field: 123\n").unwrap();
    let val_err = run_cli(tmp.path(), &["validate", bad_yaml.to_str().unwrap(), "--json"], &[]);
    assert_eq!(val_err.code, 2);
    let val_err_j = val_err.json();
    assert_eq!(val_err_j["ok"], false);
    assert_eq!(val_err_j["category"], "validation failed");

    let plan_err = run_cli(tmp.path(), &["plan", bad_yaml.to_str().unwrap(), "--json"], &[]);
    assert_eq!(plan_err.code, 2);
    assert_eq!(plan_err.json()["ok"], false);

    let ok_yaml = tmp.path().join("ok.yaml");
    fs::write(
        &ok_yaml,
        "schema: keeper-vault.v1\nname: ok-vault\nrecords:\n  - uid_ref: rec.1\n    type: login\n    title: Web\n    fields:\n      - type: password\n        generate: true\n",
    )
    .unwrap();
    let diff_j = run_cli(tmp.path(), &["diff", ok_yaml.to_str().unwrap(), "--json"], &[]);
    assert_eq!(diff_j.code, 2);
    assert_eq!(diff_j.json()["summary"]["create"], 1);

    // 3. `ksm-ref scan --json` emits `generated_count`, `discover --name --json` sets `name` & 0600, `pull --no-write --json` emits `records`
    let scan_j = run_cli(
        tmp.path(),
        &["ksm-ref", "scan", ok_yaml.to_str().unwrap(), "--json"],
        &[],
    )
    .json();
    assert_eq!(scan_j["generated_count"], 1);

    let raw_live = tmp.path().join("live-input.json");
    fs::write(
        &raw_live,
        r#"[
            {"keeper_uid": "B_UID_1", "title": "Legacy App", "resource_type": "login", "payload": {}, "marker": null},
            {"keeper_uid": "RBI_UID", "title": "Lab Dashboard RBI", "resource_type": "pamRemoteBrowser", "payload": {}, "marker": null},
            {"keeper_uid": "SIDE_1", "title": "Keeper Manifest sharing marker: drv", "resource_type": "encryptedNotes", "payload": {}, "marker": null}
        ]"#,
    )
    .unwrap();
    let disc_out = tmp.path().join("discovered.yaml");
    let disc = run_cli(
        tmp.path(),
        &[
            "discover",
            "--input",
            raw_live.to_str().unwrap(),
            "--name",
            "brownfield-lab",
            "-o",
            disc_out.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(disc.code, 0, "stderr: {}", disc.stderr);
    let disc_j = disc.json();
    assert_eq!(disc_j["name"], "brownfield-lab");
    assert_eq!(disc_j["discovered_count"], 1);
    assert_eq!(disc_j["skipped_pam_count"], 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&disc_out).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let pull_j = run_cli(
        tmp.path(),
        &["pull", ok_yaml.to_str().unwrap(), "--no-write", "--json"],
        &[],
    )
    .json();
    assert!(pull_j["records"].is_array());

    // 4. `bundle keygen` + signed `bundle` + `verify --strict` (accepts signed, rejects unsigned)
    let key_path = tmp.path().join("signing.key");
    let kg = run_cli(
        tmp.path(),
        &["bundle", "keygen", "-o", key_path.to_str().unwrap(), "--json"],
        &[],
    );
    assert_eq!(kg.code, 0, "stderr: {}", kg.stderr);
    let sk_val = fs::read_to_string(&key_path).unwrap();
    let pub_path = tmp.path().join("signing.key.pub");

    let unsigned_dir = tmp.path().join("unsigned_b");
    let ub = run_cli(
        tmp.path(),
        &[
            "bundle",
            ok_yaml.to_str().unwrap(),
            "--output-dir",
            unsigned_dir.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(ub.code, 0);
    let uv_strict = run_cli(
        tmp.path(),
        &["verify", unsigned_dir.to_str().unwrap(), "--strict", "--json"],
        &[],
    );
    assert_ne!(
        uv_strict.code, 0,
        "verify --strict must fail on unsigned bundle"
    );

    let signed_dir = tmp.path().join("signed_b");
    let sb = run_cli(
        tmp.path(),
        &[
            "bundle",
            ok_yaml.to_str().unwrap(),
            "--output-dir",
            signed_dir.to_str().unwrap(),
            "--json",
        ],
        &[("KEEPER_MANIFEST_SIGNING_KEY", sk_val.trim())],
    );
    assert_eq!(sb.code, 0);
    let sv_strict = run_cli(
        tmp.path(),
        &[
            "verify",
            signed_dir.to_str().unwrap(),
            "--strict",
            "--signature-pubkey",
            pub_path.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(sv_strict.code, 0, "stderr: {}", sv_strict.stderr);
    assert_eq!(sv_strict.json()["signature_verified"], true);

    // 5. Distinct domain payloads across `report` subcommands + integer `scim_and_api_keys`
    let rep_msp = run_cli(tmp.path(), &["report", "msp-license", "--json"], &[]).json();
    let rep_ksm = run_cli(tmp.path(), &["report", "ksm-usage", "--json"], &[]).json();
    let rep_exec = run_cli(tmp.path(), &["report", "exec-dashboard", "--json"], &[]).json();
    assert!(rep_msp["data"]["managed_companies"].is_array());
    assert!(rep_ksm["data"]["applications"].is_array());
    assert!(rep_exec["data"]["executive_posture"].is_object());
    assert!(
        rep_exec["data"]["nhi_summary"]["summary"]["by_category"]["scim_and_api_keys"].is_u64(),
        "scim_and_api_keys must remain an integer, not '***redacted***'"
    );
}

#[test]
fn apply_json_and_vault_attachments_convergence_and_delete() {
    let tmp = TempDir::new().unwrap();
    let att_file = tmp.path().join("readme-smoke.txt");
    fs::write(&att_file, "keeper-manifest-rs attachment smoke\n").unwrap();

    let vault_yaml = tmp.path().join("vault-att.yaml");
    fs::write(
        &vault_yaml,
        format!(
            "schema: keeper-vault.v1\nname: vault-att-smoke\nrecords:\n  - uid_ref: rec.att.1\n    type: login\n    title: Attachment Host\n    fields:\n      - type: login\n        value: [\"ops\"]\n      - type: password\n        generate: true\n    custom:\n      - type: text\n        label: tags\n        value: [\"alpha\", \"beta\", \"gamma\"]\nattachments:\n  - uid_ref: att.readme.1\n    record_uid_ref: rec.att.1\n    source_path: {}\n    name: readme-smoke.txt\n    title: Smoke Readme\n    mime_type: text/plain\n",
            att_file.display()
        ),
    )
    .unwrap();

    // 1. Initial plan shows 2 creates (record + attachment)
    let p1 = run_cli(
        tmp.path(),
        &["--provider", "mock", "plan", vault_yaml.to_str().unwrap(), "--json"],
        &[],
    );
    assert_eq!(p1.code, 2, "stderr: {}", p1.stderr);
    assert_eq!(p1.json()["summary"]["create"], 2);

    // 2. `apply --auto-approve --rehearse-convergence --json` succeeds with pure JSON stdout
    let ap = run_cli(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "apply",
            vault_yaml.to_str().unwrap(),
            "--auto-approve",
            "--rehearse-convergence",
            "--json",
        ],
        &[],
    );
    assert_eq!(ap.code, 0, "stderr: {}", ap.stderr);
    let ap_j = ap.json();
    assert_eq!(ap_j["ok"], true);
    assert_eq!(ap_j["convergence_verified"], true);
    assert_eq!(ap_j["summary"]["create"], 2);

    // 3. Re-plan with `--state-from` converges to 0 changes (2 noops)
    let p2 = run_cli(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "plan",
            vault_yaml.to_str().unwrap(),
            "--state-from",
            vault_yaml.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(p2.code, 0, "stderr: {}", p2.stderr);
    let p2_j = p2.json();
    assert_eq!(p2_j["summary"]["create"], 0);
    assert_eq!(p2_j["summary"]["update"], 0);
    assert_eq!(p2_j["summary"]["delete"], 0);
    assert_eq!(p2_j["summary"]["noop"], 2);

    // 4. Empty manifest teardown with `--allow-delete` deletes attachment BEFORE parent record
    let empty_yaml = tmp.path().join("vault-att-empty.yaml");
    fs::write(
        &empty_yaml,
        "schema: keeper-vault.v1\nname: vault-att-smoke\nrecords: []\n",
    )
    .unwrap();
    let teardown = run_cli(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "apply",
            empty_yaml.to_str().unwrap(),
            "--state-from",
            vault_yaml.to_str().unwrap(),
            "--allow-delete",
            "--allow-empty-delete",
            "--auto-approve",
            "--rehearse-convergence",
            "--json",
        ],
        &[],
    );
    assert_eq!(teardown.code, 0, "stderr: {}", teardown.stderr);
    let td_j = teardown.json();
    assert_eq!(td_j["ok"], true);
    assert_eq!(td_j["convergence_verified"], true);
    assert_eq!(td_j["summary"]["delete"], 2);
    let outcomes = td_j["outcomes"].as_array().unwrap();
    assert!(
        outcomes[0]["uid_ref"]
            .as_str()
            .unwrap_or("")
            .starts_with("attachment:"),
        "attachment must be deleted before parent record: {outcomes:?}"
    );
    assert_eq!(outcomes[1]["uid_ref"], "rec.att.1");
}
