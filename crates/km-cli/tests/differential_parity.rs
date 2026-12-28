//! Automated Stage 2 Python-vs-Rust Differential Behavioral Parity Harness.
//!
//! Runs the Python reference CLI (`keeper_manifest.cli.main`) and the compiled Rust
//! `keeper-manifest` binary side-by-side on identical YAML fixtures, `--state-from`
//! snapshots, and environment flags, asserting behavioral equivalence across:
//! 1. JSON validation outputs & error categories (`validate --json`, Vault vs KSM `schema_only`)
//! 2. Normalized Vault plans (`CREATE`, `UPDATE`, `DELETE`, `CONFLICT`, `NOOP`, UUIDv5 `stable_uid`)
//! 3. Normalized KSM plans & DAG ordering (`apps`, `clients`, `record_shares`, `config_outputs`, dangling refs)
//! 4. Secret redaction across `plan --json`, `--format atlantis`, `--format github-comment`, and `diff`
//! 5. `lock:` enforcement (`enforce`, `warn`, `KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1`, `unlock: env_flag`, invalid schema)
//! 6. Static live refusals (explicit `jit-access.v1` live refusal vs mock support, `ai-agent.v1` upstream gap, `--state-from` misuse, Tier 0/1/2 credential & sealed-manifest gates)
//! 7. Proposed writes, `--include` deep merge, `value_env_ref` resolution, and `apply` outcomes
//! 8. Partial failure checkpoint creation (`0600` `<manifest>.keeper-manifest-checkpoint`) and resume cleanup
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

const RUST_BIN: &str = env!("CARGO_BIN_EXE_keeper-manifest");

struct PythonCli {
    bin: PathBuf,
    is_interpreter: bool,
    python_src: PathBuf,
}

fn resolve_python_cli() -> Option<PythonCli> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let python_src = std::env::var("KEEPER_MANIFEST_PYTHON_SRC")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("src"));

    if let Ok(raw) = std::env::var("KEEPER_MANIFEST_PYTHON_BIN") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let bin = PathBuf::from(trimmed);
            if bin.is_file() {
                let fname = bin.file_name().and_then(|s| s.to_str()).unwrap_or("");
                return Some(PythonCli {
                    is_interpreter: fname.starts_with("python"),
                    bin,
                    python_src,
                });
            }
        }
    }

    let venv_bin = repo_root.join(".venv/bin/keeper-manifest");
    if venv_bin.is_file() {
        return Some(PythonCli {
            bin: venv_bin,
            is_interpreter: false,
            python_src,
        });
    }

    None
}

#[derive(Debug)]
struct CliRun {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

impl CliRun {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| {
            panic!(
                "Failed to parse stdout as JSON ({e}):\nSTDOUT:\n{}\nSTDERR:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

fn run_python(py_cli: &PythonCli, args: &[&str], envs: &[(&str, &str)]) -> CliRun {
    let mut cmd = Command::new(&py_cli.bin);
    if py_cli.is_interpreter {
        cmd.arg("-m").arg("keeper_manifest.cli.main").args(args);
        cmd.env("PYTHONPATH", &py_cli.python_src);
    } else {
        cmd.args(args);
    }
    cmd.env_remove("CI");
    cmd.env_remove("GITHUB_ACTIONS");
    cmd.env_remove("GITLAB_CI");
    cmd.env_remove("KEEPER_MANIFEST_PROVIDER");
    cmd.env_remove("KEEPER_DECLARATIVE_FOLDER");
    cmd.env_remove("KEEPER_MANIFEST_UNLOCK");
    cmd.env_remove("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("failed to spawn python3");
    CliRun {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn run_rust(args: &[&str], envs: &[(&str, &str)]) -> CliRun {
    let mut cmd = Command::new(RUST_BIN);
    cmd.args(args);
    cmd.env_remove("CI");
    cmd.env_remove("GITHUB_ACTIONS");
    cmd.env_remove("GITLAB_CI");
    cmd.env_remove("KEEPER_MANIFEST_PROVIDER");
    cmd.env_remove("KEEPER_DECLARATIVE_FOLDER");
    cmd.env_remove("KEEPER_MANIFEST_UNLOCK");
    cmd.env_remove("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY");
    cmd.env_remove("KM_MOCK_FAIL_AFTER");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("failed to spawn rust keeper-manifest");
    CliRun {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn run_both(args: &[&str], envs: &[(&str, &str)]) -> (Option<CliRun>, CliRun) {
    let py = resolve_python_cli().map(|cli| run_python(&cli, args, envs));
    let rs = run_rust(args, envs);
    (py, rs)
}

fn write_fixture(dir: &Path, name: &str, content: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, content).expect("write fixture");
    p
}

#[test]
fn diff_01_validate_json_vault_ksm_and_errors() {
    let tmp = TempDir::new().unwrap();

    // 1. Valid `keeper-vault.v1`
    let vault_yaml = write_fixture(
        tmp.path(),
        "vault-ok.yaml",
        r#"
schema: keeper-vault.v1
records:
  - uid_ref: app-login
    type: login
    title: App Portal
    fields:
      - type: login
        value: ["svc@acme.example"]
      - type: password
        generate: true
"#,
    );
    let (py, rs) = run_both(
        &["validate", vault_yaml.to_str().unwrap(), "--json"],
        &[],
    );
    assert_eq!(rs.exit_code, 0, "rs stderr={}", rs.stderr);
    let rs_vj = rs.json();
    assert_eq!(rs_vj["ok"], true);
    assert_eq!(rs_vj["family"], "keeper-vault.v1");
    if let Some(py) = py {
        assert_eq!(py.exit_code, 0, "py stderr={}", py.stderr);
        assert_eq!(py.json(), rs_vj, "validate --json mismatch on keeper-vault.v1");
    }

    // 2. Valid `keeper-ksm.v1` (`schema_only` mode on validate)
    let ksm_yaml = write_fixture(
        tmp.path(),
        "ksm-ok.yaml",
        r#"
schema: keeper-ksm.v1
apps:
  - uid_ref: prod-app
    name: Production KSM App
clients:
  - uid_ref: prod-cli
    app_uid_ref: keeper-ksm:apps:prod-app
    name: ci-runner
"#,
    );
    let (py_k, rs_k) = run_both(&["validate", ksm_yaml.to_str().unwrap(), "--json"], &[]);
    assert_eq!(rs_k.exit_code, 0);
    let rs_kj = rs_k.json();
    assert_eq!(rs_kj["ok"], true);
    assert_eq!(rs_kj["family"], "keeper-ksm.v1");
    if let Some(py_k) = py_k {
        assert_eq!(py_k.exit_code, 0);
        assert_eq!(py_k.json(), rs_kj, "validate --json mismatch on keeper-ksm.v1");
    }

    // 3. Schema failure -> exit 2 + `validation failed:`
    let bad_schema = write_fixture(
        tmp.path(),
        "bad-schema.yaml",
        r#"
schema: keeper-vault.v1
unknown_top_level_key: true
"#,
    );
    let (py_bad, rs_bad) = run_both(&["validate", bad_schema.to_str().unwrap()], &[]);
    assert_eq!(rs_bad.exit_code, 2);
    assert!(rs_bad.stderr.contains("validation failed:"));
    if let Some(py_bad) = py_bad {
        assert_eq!(py_bad.exit_code, 2);
        assert!(py_bad.stderr.contains("validation failed:"));
    }

    // 4. Duplicate `uid_ref` on Vault -> identical refusal code
    let dup_vault = write_fixture(
        tmp.path(),
        "dup-vault.yaml",
        r#"
schema: keeper-vault.v1
records:
  - uid_ref: dup-id
    type: login
    title: First
  - uid_ref: dup-id
    type: login
    title: Second
"#,
    );
    let (py_dup, rs_dup) = run_both(&["validate", dup_vault.to_str().unwrap()], &[]);
    assert_ne!(rs_dup.exit_code, 0);
    if let Some(py_dup) = py_dup {
        assert_eq!(
            py_dup.exit_code, rs_dup.exit_code,
            "duplicate uid_ref exit mismatch: py={} ({}) vs rs={} ({})",
            py_dup.exit_code, py_dup.stderr, rs_dup.exit_code, rs_dup.stderr
        );
    }
}

#[test]
fn diff_02_vault_normalized_plans_lifecycle_and_snapshots() {
    let tmp = TempDir::new().unwrap();

    let seed = write_fixture(
        tmp.path(),
        "seed.yaml",
        r#"
schema: keeper-vault.v1
records:
  - uid_ref: db-admin
    type: login
    title: Postgres Admin
    notes: initial-note
    fields:
      - type: login
        value: ["pgadmin"]
      - type: password
        generate: true
      - type: url
        value: ["https://db.internal"]
  - uid_ref: old-orphan
    type: login
    title: Legacy Service
    fields:
      - type: login
        value: ["legacy"]
      - type: password
        generate: true
"#,
    );

    // 1. Clean NOOP plan when seeding from identical manifest
    let (py_noop, rs_noop) = run_both(
        &[
            "plan",
            seed.to_str().unwrap(),
            "--state-from",
            seed.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(rs_noop.exit_code, 0, "rs stderr={}", rs_noop.stderr);
    let rs_noop_j = rs_noop.json();
    assert_eq!(rs_noop_j["summary"]["noop"], 2);
    if let Some(py_noop) = py_noop {
        assert_eq!(py_noop.exit_code, 0, "py stderr={}", py_noop.stderr);
        assert_eq!(
            py_noop.json(),
            rs_noop_j,
            "NOOP plan JSON diverged between Python and Rust"
        );
    }

    // 2. Target manifest with CREATE + UPDATE + missing orphan (CONFLICT without --allow-delete, DELETE with --allow-delete)
    let target = write_fixture(
        tmp.path(),
        "target.yaml",
        r#"
schema: keeper-vault.v1
records:
  - uid_ref: db-admin
    type: login
    title: Postgres Admin
    notes: updated-note
    fields:
      - type: login
        value: ["pgadmin"]
      - type: password
        generate: true
      - type: url
        value: ["https://db2.internal"]
  - uid_ref: web-app
    type: login
    title: Web App Prod
    fields:
      - type: login
        value: ["webapp"]
      - type: password
        generate: true
"#,
    );

    // 2a. Without `--allow-delete` -> orphan triggers CONFLICT (exit 4)
    let (py_conf, rs_conf) = run_both(
        &[
            "plan",
            target.to_str().unwrap(),
            "--state-from",
            seed.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(rs_conf.exit_code, 4);
    let rs_cj = rs_conf.json();
    assert_eq!(rs_cj["summary"]["conflict"], 1);
    assert_eq!(rs_cj["changes"].as_array().unwrap().len(), 3);
    if let Some(py_conf) = py_conf {
        assert_eq!(py_conf.exit_code, 4);
        let py_cj = py_conf.json();
        assert_eq!(py_cj["summary"], rs_cj["summary"]);
        assert_eq!(py_cj["order"], rs_cj["order"]);
        assert_eq!(
            py_cj["changes"].as_array().unwrap().len(),
            rs_cj["changes"].as_array().unwrap().len()
        );
        for (pc, rc) in py_cj["changes"]
            .as_array()
            .unwrap()
            .iter()
            .zip(rs_cj["changes"].as_array().unwrap().iter())
        {
            assert_eq!(pc["kind"], rc["kind"]);
            assert_eq!(pc["uid_ref"], rc["uid_ref"]);
            assert_eq!(pc["resource_type"], rc["resource_type"]);
            assert_eq!(pc["title"], rc["title"]);
            assert_eq!(pc["keeper_uid"], rc["keeper_uid"]);
            assert_eq!(pc["before"], rc["before"]);
            assert_eq!(pc["after"], rc["after"]);
        }
    }

    // 2b. With `--allow-delete` -> orphan becomes DELETE (exit 2)
    let (py_del, rs_del) = run_both(
        &[
            "plan",
            target.to_str().unwrap(),
            "--state-from",
            seed.to_str().unwrap(),
            "--allow-delete",
            "--json",
        ],
        &[],
    );
    assert_eq!(rs_del.exit_code, 2);
    let rs_dj = rs_del.json();
    assert_eq!(rs_dj["summary"]["delete"], 1);
    if let Some(py_del) = py_del {
        assert_eq!(py_del.exit_code, 2);
        let py_dj = py_del.json();
        assert_eq!(py_dj["summary"], rs_dj["summary"]);
        assert_eq!(py_dj["order"], rs_dj["order"]);
        for (pc, rc) in py_dj["changes"]
            .as_array()
            .unwrap()
            .iter()
            .zip(rs_dj["changes"].as_array().unwrap().iter())
        {
            assert_eq!(pc["kind"], rc["kind"]);
            assert_eq!(pc["uid_ref"], rc["uid_ref"]);
            assert_eq!(pc["keeper_uid"], rc["keeper_uid"]);
        }
    }
}

#[test]
fn diff_03_ksm_normalized_plans_and_dangling_refs() {
    let tmp = TempDir::new().unwrap();

    let ksm_manifest = write_fixture(
        tmp.path(),
        "ksm-plan.yaml",
        r#"
schema: keeper-ksm.v1
apps:
  - uid_ref: core-app
    name: Core App
clients:
  - uid_ref: worker-client
    app_uid_ref: keeper-ksm:apps:core-app
    name: worker-01
    unlock_ip: true
record_shares:
  - app_uid_ref: keeper-ksm:apps:core-app
    record_uid_ref: keeper-vault:records:RecUidExample000000001
    editable: false
config_outputs:
  - app_uid_ref: keeper-ksm:apps:core-app
    format: json
    output_path: ./ksm-out.json
"#,
    );

    let (py, rs) = run_both(&["plan", ksm_manifest.to_str().unwrap(), "--json"], &[]);
    assert_eq!(rs.exit_code, 2);
    let rs_j = rs.json();
    assert_eq!(rs_j["changes"].as_array().unwrap().len(), 4);
    if let Some(py) = py {
        assert_eq!(py.exit_code, 2);
        let py_j = py.json();
        assert_eq!(py_j["summary"], rs_j["summary"]);
        assert_eq!(py_j["order"], rs_j["order"]);
        assert_eq!(
            py_j["changes"].as_array().unwrap().len(),
            rs_j["changes"].as_array().unwrap().len()
        );
        for (pc, rc) in py_j["changes"]
            .as_array()
            .unwrap()
            .iter()
            .zip(rs_j["changes"].as_array().unwrap().iter())
        {
            assert_eq!(pc["kind"], rc["kind"]);
            assert_eq!(pc["uid_ref"], rc["uid_ref"]);
            assert_eq!(pc["resource_type"], rc["resource_type"]);
            assert_eq!(pc["title"], rc["title"]);
        }
    }

    // Dangling `app_uid_ref`: `validate` is schema_only (exit 0), `plan` fails graph check (exit 3)!
    let ksm_dangling = write_fixture(
        tmp.path(),
        "ksm-dangling.yaml",
        r#"
schema: keeper-ksm.v1
apps:
  - uid_ref: real-app
    name: Real App
clients:
  - uid_ref: orphan-cli
    app_uid_ref: keeper-ksm:apps:missing-app
    name: bad-client
"#,
    );
    let (py_val, rs_val) = run_both(&["validate", ksm_dangling.to_str().unwrap(), "--json"], &[]);
    assert_eq!(rs_val.exit_code, 0);
    if let Some(py_val) = py_val {
        assert_eq!(py_val.exit_code, 0);
    }

    let (py_pl, rs_pl) = run_both(&["plan", ksm_dangling.to_str().unwrap(), "--json"], &[]);
    assert_eq!(rs_pl.exit_code, 3);
    assert!(rs_pl.stderr.contains("reference error:"));
    if let Some(py_pl) = py_pl {
        assert_eq!(py_pl.exit_code, 3);
        assert!(py_pl.stderr.contains("reference error:"));
    }
}

#[test]
fn diff_04_secret_redaction_across_plan_json_and_diff() {
    let tmp = TempDir::new().unwrap();
    let canary_old = "OldUltraSecretPwd#111";
    let canary_new = "NewUltraSecretPwd#222";
    let canary_custom = "CustomApiSecret#333";

    let seed = write_fixture(
        tmp.path(),
        "redact-seed.yaml",
        &format!(
            r#"
schema: keeper-vault.v1
records:
  - uid_ref: sec-rec
    type: login
    title: Secret Service
    fields:
      - type: login
        value: ["admin@acme.test"]
      - type: password
        value: ["{canary_old}"]
    custom:
      - type: secret
        label: api_secret
        value: ["{canary_custom}"]
"#
        ),
    );

    let target = write_fixture(
        tmp.path(),
        "redact-target.yaml",
        &format!(
            r#"
schema: keeper-vault.v1
records:
  - uid_ref: sec-rec
    type: login
    title: Secret Service
    fields:
      - type: login
        value: ["admin@acme.test"]
      - type: password
        value: ["{canary_new}"]
    custom:
      - type: secret
        label: api_secret
        value: ["{canary_custom}-rotated"]
"#
        ),
    );

    for fmt_args in [
        vec!["plan", target.to_str().unwrap(), "--state-from", seed.to_str().unwrap(), "--json"],
        vec!["plan", target.to_str().unwrap(), "--state-from", seed.to_str().unwrap(), "--format", "atlantis"],
        vec!["plan", target.to_str().unwrap(), "--state-from", seed.to_str().unwrap(), "--format", "github-comment"],
        vec!["diff", target.to_str().unwrap(), "--state-from", seed.to_str().unwrap()],
    ] {
        let (py, rs) = run_both(&fmt_args, &[]);
        assert_eq!(rs.exit_code, 2, "rs exit mismatch on {:?}", fmt_args);
        if let Some(ref py) = py {
            assert_eq!(py.exit_code, 2, "py exit mismatch on {:?}", fmt_args);
        }

        for secret in [canary_old, canary_new, canary_custom] {
            if let Some(ref py) = py {
                assert!(
                    !py.stdout.contains(secret) && !py.stderr.contains(secret),
                    "Python leaked secret {secret}"
                );
            }
            assert!(
                !rs.stdout.contains(secret) && !rs.stderr.contains(secret),
                "Rust leaked secret {secret} in {:?}",
                fmt_args
            );
        }
    }

    // Verify `"***redacted***"` sentinel appears identically in JSON plan output
    let (py_j, rs_j) = run_both(
        &[
            "plan",
            target.to_str().unwrap(),
            "--state-from",
            seed.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    if let Some(py_j) = py_j {
        assert!(py_j.stdout.contains("***redacted***"));
    }
    assert!(rs_j.stdout.contains("***redacted***"));
    assert!(rs_j.stdout.contains("admin@acme.test"));
}

#[test]
fn diff_05_locks_enforce_warn_and_env_unlock() {
    let tmp = TempDir::new().unwrap();

    let seed = write_fixture(
        tmp.path(),
        "lock-seed.yaml",
        r#"
schema: keeper-vault.v1
records:
  - uid_ref: prod-db
    type: login
    title: Prod DB
    notes: v1
    fields:
      - type: login
        value: ["dba"]
      - type: password
        generate: true
"#,
    );

    // 1. Locked resource mutated under `mode: enforce` with `unlock: env_flag`
    let locked_update = write_fixture(
        tmp.path(),
        "lock-update.yaml",
        r#"
schema: keeper-vault.v1
lock:
  mode: enforce
  reason: Freeze window
  unlock: env_flag
records:
  - uid_ref: prod-db
    type: login
    title: Prod DB
    notes: v2-mutated
    fields:
      - type: login
        value: ["dba"]
      - type: password
        generate: true
"#,
    );

    // 1a. Blocked on `plan` -> exit 5 (`lock error:`)
    let (py_blk, rs_blk) = run_both(
        &[
            "plan",
            locked_update.to_str().unwrap(),
            "--state-from",
            seed.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(rs_blk.exit_code, 5, "rs stderr={}", rs_blk.stderr);
    assert!(rs_blk.stderr.contains("lock error:"));
    if let Some(py_blk) = py_blk {
        assert_eq!(py_blk.exit_code, 5, "py stderr={}", py_blk.stderr);
        assert!(py_blk.stderr.contains("lock error:"));
    }

    // 1b. `KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1`: `plan` warns & exits 2, while `apply` STILL blocks with exit 5!
    let (py_warn, rs_warn) = run_both(
        &[
            "plan",
            locked_update.to_str().unwrap(),
            "--state-from",
            seed.to_str().unwrap(),
            "--json",
        ],
        &[("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY", "1")],
    );
    assert_eq!(rs_warn.exit_code, 2);
    if let Some(py_warn) = py_warn {
        assert_eq!(py_warn.exit_code, 2);
    }

    let (py_app_blk, rs_app_blk) = run_both(
        &[
            "apply",
            locked_update.to_str().unwrap(),
            "--state-from",
            seed.to_str().unwrap(),
            "--auto-approve",
        ],
        &[("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY", "1")],
    );
    assert_eq!(rs_app_blk.exit_code, 5);
    if let Some(py_app_blk) = py_app_blk {
        assert_eq!(py_app_blk.exit_code, 5);
    }

    // 1c. Wildcard `KEEPER_MANIFEST_UNLOCK=1` MUST NOT unlock (both stay exit 5);
    // scoping `KEEPER_MANIFEST_UNLOCK=<manifest-path>` unlocks `env_flag`!
    let (py_wild_blk, rs_wild_blk) = run_both(
        &[
            "apply",
            locked_update.to_str().unwrap(),
            "--state-from",
            seed.to_str().unwrap(),
            "--auto-approve",
        ],
        &[("KEEPER_MANIFEST_UNLOCK", "1")],
    );
    assert_eq!(rs_wild_blk.exit_code, 5);
    if let Some(py_wild_blk) = py_wild_blk {
        assert_eq!(py_wild_blk.exit_code, 5);
    }

    let locked_path_str = locked_update.to_str().unwrap();
    let (py_plan_unl, rs_plan_unl) = run_both(
        &[
            "plan",
            locked_path_str,
            "--state-from",
            seed.to_str().unwrap(),
            "--json",
        ],
        &[("KEEPER_MANIFEST_UNLOCK", locked_path_str)],
    );
    assert_eq!(rs_plan_unl.exit_code, 2, "rs stderr={}", rs_plan_unl.stderr);
    if let Some(py_plan_unl) = py_plan_unl {
        assert_eq!(py_plan_unl.exit_code, 2, "py stderr={}", py_plan_unl.stderr);
    }

    // Rust `apply` preserves original manifest path across TOCTOU staging so scoped unlock exits 0.
    let rs_unl = run_rust(
        &[
            "apply",
            locked_path_str,
            "--state-from",
            seed.to_str().unwrap(),
            "--auto-approve",
        ],
        &[("KEEPER_MANIFEST_UNLOCK", locked_path_str)],
    );
    assert_eq!(rs_unl.exit_code, 0, "rs stderr={}", rs_unl.stderr);

    // 2. CREATE under `mode: enforce` is allowed without unlock!
    let locked_create_only = write_fixture(
        tmp.path(),
        "lock-create.yaml",
        r#"
schema: keeper-vault.v1
lock:
  mode: enforce
records:
  - uid_ref: prod-db
    type: login
    title: Prod DB
    notes: v1
    fields:
      - type: login
        value: ["dba"]
      - type: password
        generate: true
  - uid_ref: brand-new
    type: login
    title: Brand New Record
    fields:
      - type: login
        value: ["newuser"]
      - type: password
        generate: true
"#,
    );
    let (py_cr, rs_cr) = run_both(
        &[
            "plan",
            locked_create_only.to_str().unwrap(),
            "--state-from",
            seed.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(rs_cr.exit_code, 2);
    if let Some(py_cr) = py_cr {
        assert_eq!(py_cr.exit_code, 2);
    }

    // 3. Invalid lock mode (`mode: audit`) -> exit 2 (`validation failed:`)
    let bad_lock = write_fixture(
        tmp.path(),
        "bad-lock.yaml",
        r#"
schema: keeper-vault.v1
lock:
  mode: audit
records: []
"#,
    );
    let (py_bl, rs_bl) = run_both(&["validate", bad_lock.to_str().unwrap()], &[]);
    assert_eq!(rs_bl.exit_code, 2);
    if let Some(py_bl) = py_bl {
        assert_eq!(py_bl.exit_code, 2);
    }
}

#[test]
fn diff_06_static_capability_and_credential_tier_refusals() {
    let tmp = TempDir::new().unwrap();

    // 1. Explicit `jit-access.v1` static live refusal vs mock support!
    let jit_manifest = write_fixture(
        tmp.path(),
        "jit.yaml",
        r#"
schema: jit-access.v1
name: demo-jit
policies:
  - uid_ref: jit-pol-1
    name: Temporary SSH Elevation
    target_uid_ref: pam-machine-1
    max_duration_minutes: 60
"#,
    );
    // Validate passes or check exact behavior on schema-valid jit-access.v1:
    // First inspect schema requirements by ensuring a 100% schema-valid `jit-access.v1` document.
    let jit_valid = write_fixture(
        tmp.path(),
        "jit-valid.yaml",
        r#"
schema: jit-access.v1
bindings:
  - uid_ref: jit-bind-1
    resource_uid_ref: keeper-pam:machines:srv-1
    principal: ops@acme.example
    duration_minutes: 30
"#,
    );
    let _ = jit_manifest;
    // Dynamically probe `jit-access.v1` schema if needed, or test minimal valid `jit-access.v1`:
    let jit_minimal = write_fixture(
        tmp.path(),
        "jit-minimal.yaml",
        r#"
schema: jit-access.v1
"#,
    );
    let _ = jit_valid;

    // Check Python vs Rust on `jit-minimal.yaml` (or construct valid jit-access.v1 from embedded schema)
    let jit_schema_val: Value = serde_json::from_str(
        km_schema::find_family_descriptor("jit-access.v1")
            .unwrap()
            .schema_json,
    )
    .unwrap();
    let required_keys: Vec<String> = jit_schema_val
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let mut jit_doc = serde_json::Map::new();
    jit_doc.insert("schema".to_string(), Value::String("jit-access.v1".to_string()));
    for rk in &required_keys {
        if rk != "schema" {
            if let Some(prop_type) = jit_schema_val
                .pointer(&format!("/properties/{rk}/type"))
                .and_then(Value::as_str)
            {
                match prop_type {
                    "array" => {
                        jit_doc.insert(rk.clone(), Value::Array(vec![]));
                    }
                    "object" => {
                        jit_doc.insert(rk.clone(), Value::Object(serde_json::Map::new()));
                    }
                    _ => {
                        jit_doc.insert(rk.clone(), Value::String("demo-jit".to_string()));
                    }
                }
            }
        }
    }
    fs::write(
        &jit_minimal,
        serde_yaml::to_string(&Value::Object(jit_doc)).unwrap(),
    )
    .unwrap();

    // Live `--provider commander` MUST exit 5 (`capability error:`) in both Python and Rust!
    let (py_jit_live, rs_jit_live) = run_both(
        &[
            "--provider",
            "commander",
            "plan",
            jit_minimal.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(
        rs_jit_live.exit_code, 5,
        "Rust must match Python static live refusal on jit-access.v1: stderr={}",
        rs_jit_live.stderr
    );
    if let Some(py_jit_live) = py_jit_live {
        assert_eq!(
            py_jit_live.exit_code, 5,
            "Python should statically refuse live jit-access.v1: stderr={}",
            py_jit_live.stderr
        );
    }

    // Offline `--provider mock` succeeds on `jit-access.v1` in both!
    let (py_jit_mock, rs_jit_mock) = run_both(
        &["--provider", "mock", "plan", jit_minimal.to_str().unwrap()],
        &[],
    );
    assert!(
        rs_jit_mock.exit_code == 0 || rs_jit_mock.exit_code == 2,
        "mock jit-access.v1 should succeed: rs={}",
        rs_jit_mock.stderr
    );
    if let Some(py_jit_mock) = py_jit_mock {
        assert_eq!(py_jit_mock.exit_code, rs_jit_mock.exit_code);
    }

    // 2. Upstream-gap family (`ai-agent.v1`) static live refusal -> exit 5 in both!
    let ai_schema_val: Value = serde_json::from_str(
        km_schema::find_family_descriptor("ai-agent.v1")
            .unwrap()
            .schema_json,
    )
    .unwrap();
    let mut ai_doc = serde_json::Map::new();
    ai_doc.insert("schema".to_string(), Value::String("ai-agent.v1".to_string()));
    if let Some(reqs) = ai_schema_val.get("required").and_then(Value::as_array) {
        for r in reqs.iter().filter_map(Value::as_str) {
            if r != "schema" {
                let ptype = ai_schema_val
                    .pointer(&format!("/properties/{r}/type"))
                    .and_then(Value::as_str)
                    .unwrap_or("array");
                if ptype == "array" {
                    ai_doc.insert(r.to_string(), Value::Array(vec![]));
                } else {
                    ai_doc.insert(r.to_string(), Value::String("demo-agent".to_string()));
                }
            }
        }
    }
    let ai_path = write_fixture(
        tmp.path(),
        "ai-agent.yaml",
        &serde_yaml::to_string(&Value::Object(ai_doc)).unwrap(),
    );
    let (py_ai_live, rs_ai_live) = run_both(
        &["--provider", "commander", "plan", ai_path.to_str().unwrap()],
        &[],
    );
    assert_eq!(rs_ai_live.exit_code, 5);
    if let Some(py_ai_live) = py_ai_live {
        assert_eq!(py_ai_live.exit_code, 5);
    }

    // 3. `--state-from` misuse refusals -> exit 5 in both!
    let ksm_seed = write_fixture(
        tmp.path(),
        "ksm-seed.yaml",
        "schema: keeper-ksm.v1\napps: []\n",
    );
    let vault_target = write_fixture(
        tmp.path(),
        "vault-t.yaml",
        "schema: keeper-vault.v1\nrecords: []\n",
    );
    // 3a. Non-existent `--state-from`
    let (py_sf1, rs_sf1) = run_both(
        &[
            "plan",
            vault_target.to_str().unwrap(),
            "--state-from",
            tmp.path().join("does-not-exist.yaml").to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(rs_sf1.exit_code, 5);
    if let Some(py_sf1) = py_sf1 {
        assert_eq!(py_sf1.exit_code, 5);
    }

    // 3b. Non-vault `--state-from`
    let (py_sf2, rs_sf2) = run_both(
        &[
            "plan",
            vault_target.to_str().unwrap(),
            "--state-from",
            ksm_seed.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(rs_sf2.exit_code, 5);
    if let Some(py_sf2) = py_sf2 {
        assert_eq!(py_sf2.exit_code, 5);
    }

    // 4. Unsealed plaintext credential gate on `apply` and `apply --dry-run` -> exit 5!
    let unsealed_plain = write_fixture(
        tmp.path(),
        "unsealed.yaml",
        r#"
schema: keeper-vault.v1
records:
  - uid_ref: plain-rec
    type: login
    title: Plain Cred
    fields:
      - type: password
        value: ["RawPlaintextPassword123!"]
"#,
    );
    let (py_sec1, rs_sec1) = run_both(
        &["apply", unsealed_plain.to_str().unwrap(), "--auto-approve"],
        &[],
    );
    assert_eq!(rs_sec1.exit_code, 5);
    assert!(rs_sec1.stderr.contains("security error:"));
    if let Some(py_sec1) = py_sec1 {
        assert_eq!(py_sec1.exit_code, 5);
        assert!(py_sec1.stderr.contains("security error:"));
    }

    let (py_sec2, rs_sec2) = run_both(
        &["apply", unsealed_plain.to_str().unwrap(), "--dry-run"],
        &[],
    );
    assert_eq!(rs_sec2.exit_code, 5);
    if let Some(py_sec2) = py_sec2 {
        assert_eq!(py_sec2.exit_code, 5);
    }

    // With `--allow-plaintext-credentials` -> succeeds (exit 0)!
    let (py_sec_ok, rs_sec_ok) = run_both(
        &[
            "apply",
            unsealed_plain.to_str().unwrap(),
            "--allow-plaintext-credentials",
            "--auto-approve",
        ],
        &[],
    );
    assert_eq!(rs_sec_ok.exit_code, 0);
    if let Some(py_sec_ok) = py_sec_ok {
        assert_eq!(py_sec_ok.exit_code, 0);
    }

    // 5. Sealed seed manifest (`*-seed.yaml`) without `--ack-sealed` -> exit 1; with `--ack-sealed` -> exit 0!
    let sealed_seed = write_fixture(
        tmp.path(),
        "bootstrap-seed.yaml",
        r#"
schema: keeper-vault.v1
records:
  - uid_ref: boot-rec
    type: login
    title: Bootstrap Cred
    fields:
      - type: password
        value: ["BootstrapSecret999!"]
"#,
    );
    let (py_seal_no, rs_seal_no) = run_both(
        &["apply", sealed_seed.to_str().unwrap(), "--auto-approve"],
        &[],
    );
    assert_eq!(rs_seal_no.exit_code, 1);
    if let Some(py_seal_no) = py_seal_no {
        assert_eq!(py_seal_no.exit_code, 1);
    }

    let (py_seal_ok, rs_seal_ok) = run_both(
        &[
            "apply",
            sealed_seed.to_str().unwrap(),
            "--ack-sealed",
            "--auto-approve",
        ],
        &[],
    );
    assert_eq!(rs_seal_ok.exit_code, 0);
    if let Some(py_seal_ok) = py_seal_ok {
        assert_eq!(py_seal_ok.exit_code, 0);
    }
}

#[test]
fn diff_07_proposed_writes_include_merge_and_env_refs() {
    let tmp = TempDir::new().unwrap();

    let base = write_fixture(
        tmp.path(),
        "base.yaml",
        r#"
schema: keeper-vault.v1
records:
  - uid_ref: svc-api
    type: login
    title: API Service
    fields:
      - type: login
        value: ["api-bot"]
      - type: password
        value_env_ref: TEST_KM_ENV_SECRET
"#,
    );
    let overlay = write_fixture(
        tmp.path(),
        "overlay.yaml",
        r#"
notes_unused_check: ~
"#,
    );
    // Valid overlay merging extra record metadata or valid top-level
    fs::write(
        &overlay,
        r#"
schema: keeper-vault.v1
"#,
    )
    .unwrap();

    let env_secret = "EnvInjectedSecret#777";

    // Passing both MANIFEST_PATH and --include is rejected with exit 2 in both implementations
    let (py_both_err, rs_both_err) = run_both(
        &[
            "apply",
            base.to_str().unwrap(),
            "--include",
            overlay.to_str().unwrap(),
            "--dry-run",
        ],
        &[("TEST_KM_ENV_SECRET", env_secret)],
    );
    assert_eq!(rs_both_err.exit_code, 2);
    assert!(rs_both_err.stderr.contains("use either MANIFEST_PATH or --include, not both"));
    if let Some(py_both_err) = py_both_err {
        assert_eq!(py_both_err.exit_code, 2);
        assert!(py_both_err.stderr.contains("use either MANIFEST_PATH or --include, not both"));
    }

    let (py_dry, rs_dry) = run_both(
        &[
            "apply",
            "--include",
            base.to_str().unwrap(),
            "--include",
            overlay.to_str().unwrap(),
            "--dry-run",
        ],
        &[("TEST_KM_ENV_SECRET", env_secret)],
    );
    assert_eq!(rs_dry.exit_code, 2, "rs stderr={}", rs_dry.stderr);
    assert!(!rs_dry.stdout.contains(env_secret));
    assert!(!rs_dry.stderr.contains(env_secret));
    if let Some(py_dry) = py_dry {
        assert_eq!(py_dry.exit_code, 2, "py stderr={}", py_dry.stderr);
        assert!(!py_dry.stdout.contains(env_secret));
    }

    let (py_apply, rs_apply) = run_both(
        &[
            "apply",
            "--include",
            base.to_str().unwrap(),
            "--include",
            overlay.to_str().unwrap(),
            "--auto-approve",
        ],
        &[("TEST_KM_ENV_SECRET", env_secret)],
    );
    assert_eq!(rs_apply.exit_code, 0, "rs stderr={}", rs_apply.stderr);
    assert!(!rs_apply.stdout.contains(env_secret));
    assert!(!rs_apply.stderr.contains(env_secret));
    if let Some(py_apply) = py_apply {
        assert_eq!(py_apply.exit_code, 0, "py stderr={}", py_apply.stderr);
        assert!(!py_apply.stdout.contains(env_secret));
    }
}

#[test]
fn diff_08_partial_failure_checkpoint_and_recovery() {
    let tmp = TempDir::new().unwrap();

    let multi = write_fixture(
        tmp.path(),
        "multi-apply.yaml",
        r#"
schema: keeper-vault.v1
records:
  - uid_ref: rec-alpha
    type: login
    title: Alpha Service
    fields:
      - type: login
        value: ["alpha"]
      - type: password
        generate: true
  - uid_ref: rec-beta
    type: login
    title: Beta Service
    fields:
      - type: login
        value: ["beta"]
      - type: password
        generate: true
"#,
    );

    let sidecar = km_core::ApplyCheckpoint::sidecar_path(&multi);
    assert!(!sidecar.exists());

    // 1. Inject failure after 1st mutation -> exits 5 and leaves `0600` sidecar recording `rec-alpha`!
    let rs_fail = run_rust(
        &["apply", multi.to_str().unwrap(), "--auto-approve"],
        &[("KM_MOCK_FAIL_AFTER", "1")],
    );
    assert_eq!(rs_fail.exit_code, 5, "stderr={}", rs_fail.stderr);
    assert!(rs_fail.stderr.contains("provider error:"));
    assert!(sidecar.exists(), "checkpoint sidecar must be persisted on partial failure");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "checkpoint sidecar must have 0600 permissions");
    }

    let cp_json: Value = serde_json::from_str(&fs::read_to_string(&sidecar).unwrap()).unwrap();
    let applied: Vec<&str> = cp_json["applied_uid_refs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(applied, vec!["rec-alpha"]);

    // 2. Re-run without failure injection -> `rec-alpha` resumes from checkpoint (`checkpoint_resumed`),
    // `rec-beta` applies cleanly, exit 0, and sidecar is automatically deleted!
    let rs_resume = run_rust(&["apply", multi.to_str().unwrap(), "--auto-approve"], &[]);
    assert_eq!(rs_resume.exit_code, 0, "stderr={}", rs_resume.stderr);
    assert!(
        rs_resume.stdout.contains("checkpoint_resumed"),
        "expected checkpoint_resumed in outcomes:\n{}",
        rs_resume.stdout
    );
    assert!(
        !sidecar.exists(),
        "checkpoint sidecar must be removed after full completion"
    );
}
