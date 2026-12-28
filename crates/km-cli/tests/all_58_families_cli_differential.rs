//! Comprehensive 58-Family Subprocess CLI Differential & Capability Gate Suite.
//!
//! Verifies the compiled `keeper-manifest` Rust binary end-to-end as an OS subprocess:
//! 1. All 58 canonical schema families (`validate --json` + `--provider mock plan --json`)
//!    against Python 3.14 ground truth (`python_58_mock_plans_full.json`), including
//!    `keeper-manifest-apply-envelope.v1` multi-context sub-plans.
//! 2. All 9 static live-refusal families (`!live_plan_apply_supported`, including
//!    `jit-access.v1`) failing closed with `EXIT_CAPABILITY` (`5`) before touching
//!    any `--config` file, credentials, or network socket.
//! 3. Cross-domain `--rehearse-convergence` (`plan` + `apply` in `TempDir`) and live
//!    side-by-side Python 3.14 vs Rust subprocess parity spot checks.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use km_schema::{FAMILY_DESCRIPTORS, packaged_schema_families};
use serde_json::Value;
use tempfile::TempDir;

const RUST_BIN: &str = env!("CARGO_BIN_EXE_keeper-manifest");
const GROUND_TRUTH_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../km-core/tests/fixtures/python_58_mock_plans_full.json"
);
const APPLY_ENVELOPE_FAMILY: &str = "keeper-manifest-apply-envelope.v1";

struct PythonCli {
    bin: PathBuf,
    is_interpreter: bool,
    python_src: PathBuf,
}

fn resolve_example_path(raw: &str) -> PathBuf {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if let Some(rel) = raw.strip_prefix("examples/") {
        if let Ok(override_dir) = std::env::var("KEEPER_MANIFEST_EXAMPLES_DIR") {
            let trimmed = override_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join(rel);
            }
        }
        let candidate = repo_root.join("examples").join(rel);
        if candidate.exists() {
            return candidate;
        }
    }
    let repo_rel = repo_root.join(raw);
    if repo_rel.exists() {
        return repo_rel;
    }
    PathBuf::from(raw)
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

const SANITIZED_ENV_VARS: &[&str] = &[
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "KEEPER_MANIFEST_PROVIDER",
    "KEEPER_DECLARATIVE_FOLDER",
    "KEEPER_MANIFEST_UNLOCK",
    "KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY",
    "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID",
    "KEEPER_CONFIG",
    "KEEPER_COMMANDER_CONFIG",
    "KEEPER_EMAIL",
    "KEEPER_USERNAME",
    "KEEPER_PASSWORD",
    "KEEPER_TOTP_SECRET",
    "KEEPER_DEVICE_SEED_CONFIG",
    "KM_MOCK_FAIL_AFTER",
];

#[derive(Debug)]
struct CliRun {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

impl CliRun {
    fn json(&self, context: &str) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| {
            panic!(
                "[{context}] failed to parse stdout as JSON ({e}):\nSTDOUT:\n{}\nSTDERR:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

fn sanitize_env(cmd: &mut Command) {
    for &key in SANITIZED_ENV_VARS {
        cmd.env_remove(key);
    }
}

fn run_rust(args: &[&str]) -> CliRun {
    let mut cmd = Command::new(RUST_BIN);
    cmd.args(args);
    sanitize_env(&mut cmd);
    let out = cmd.output().expect("failed to spawn rust keeper-manifest");
    CliRun {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn run_python(py_cli: &PythonCli, args: &[&str]) -> CliRun {
    let mut cmd = Command::new(&py_cli.bin);
    if py_cli.is_interpreter {
        cmd.arg("-m").arg("keeper_manifest.cli.main").args(args);
        cmd.env("PYTHONPATH", &py_cli.python_src);
    } else {
        cmd.args(args);
    }
    sanitize_env(&mut cmd);
    let out = cmd.output().expect("failed to spawn python3 reference CLI");
    CliRun {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn load_ground_truth() -> BTreeMap<String, Value> {
    let raw = fs::read_to_string(GROUND_TRUTH_PATH)
        .unwrap_or_else(|e| panic!("failed reading ground truth {GROUND_TRUTH_PATH}: {e}"));
    serde_json::from_str(&raw).expect("ground truth JSON must parse as family -> entry map")
}

#[test]
fn cli_all_58_families_validate_and_mock_plan_match_python_ground_truth() {
    let gt_map = load_ground_truth();

    let packaged: BTreeSet<String> = packaged_schema_families()
        .into_iter()
        .map(str::to_string)
        .collect();
    let gt_families: BTreeSet<String> = gt_map.keys().cloned().collect();
    assert_eq!(packaged.len(), 58, "expected 58 canonical packaged families");
    assert_eq!(gt_map.len(), 58, "expected 58 ground-truth family entries");
    assert_eq!(
        gt_families, packaged,
        "ground truth keys must match km_schema::packaged_schema_families()"
    );

    let mut mismatches: Vec<String> = Vec::new();

    for (family, entry) in &gt_map {
        let example_raw = entry["example"]
            .as_str()
            .unwrap_or_else(|| panic!("missing example path for {family}"));
        let example_buf = resolve_example_path(example_raw);
        assert!(
            example_buf.is_file(),
            "[{family}] example manifest missing on disk: {}",
            example_buf.display()
        );
        let example = example_buf.to_str().expect("utf-8 example path");

        let exp_validate_rc = entry["validate_rc"]
            .as_i64()
            .unwrap_or_else(|| panic!("missing validate_rc for {family}"))
            as i32;
        let exp_plan_rc = entry["plan_rc"]
            .as_i64()
            .unwrap_or_else(|| panic!("missing plan_rc for {family}"))
            as i32;

        // (a) `keeper-manifest validate <example> --json`
        let val_run = run_rust(&["validate", example, "--json"]);
        if val_run.exit_code != exp_validate_rc {
            mismatches.push(format!(
                "[{family}] validate exit_code={} != expected={exp_validate_rc} (stderr={})",
                val_run.exit_code,
                val_run.stderr.trim()
            ));
            continue;
        }
        if exp_validate_rc == 0 {
            let val_json = val_run.json(&format!("{family}:validate"));
            if val_json["ok"] != Value::Bool(true) {
                mismatches.push(format!(
                    "[{family}] validate json['ok']={} != true",
                    val_json["ok"]
                ));
            }
            if val_json["family"].as_str() != Some(family.as_str()) {
                mismatches.push(format!(
                    "[{family}] validate json['family']={} != {family}",
                    val_json["family"]
                ));
            }
        }

        // (b) `keeper-manifest --provider mock plan <example> --json`
        let plan_run = run_rust(&["--provider", "mock", "plan", example, "--json"]);
        if plan_run.exit_code != exp_plan_rc {
            mismatches.push(format!(
                "[{family}] plan exit_code={} != expected={exp_plan_rc} (stderr={})",
                plan_run.exit_code,
                plan_run.stderr.trim()
            ));
            continue;
        }

        let exp = &entry["plan"];
        if !exp.is_object() {
            continue;
        }
        let act = plan_run.json(&format!("{family}:plan"));

        if let Some(exp_name) = exp.get("manifest_name") {
            if &act["manifest_name"] != exp_name {
                mismatches.push(format!(
                    "[{family}] manifest_name actual={} != expected={exp_name}",
                    act["manifest_name"]
                ));
            }
        }

        if family == APPLY_ENVELOPE_FAMILY {
            if act["context_order"] != exp["context_order"] {
                mismatches.push(format!(
                    "[{family}] context_order actual={} != expected={}",
                    act["context_order"], exp["context_order"]
                ));
            }
            if act["summary_by_context"] != exp["summary_by_context"] {
                mismatches.push(format!(
                    "[{family}] summary_by_context actual={} != expected={}",
                    act["summary_by_context"], exp["summary_by_context"]
                ));
            }
            for ctx in exp["context_order"]
                .as_array()
                .expect("envelope context_order must be array")
            {
                let ctx_str = ctx.as_str().expect("envelope context entry must be string");
                let act_sub = &act["plans"][ctx_str];
                let exp_sub = &exp["plans"][ctx_str];
                if act_sub["summary"] != exp_sub["summary"] {
                    mismatches.push(format!(
                        "[{family}:{ctx_str}] sub-plan summary actual={} != expected={}",
                        act_sub["summary"], exp_sub["summary"]
                    ));
                }
                if act_sub["order"] != exp_sub["order"] {
                    mismatches.push(format!(
                        "[{family}:{ctx_str}] sub-plan order actual={} != expected={}",
                        act_sub["order"], exp_sub["order"]
                    ));
                }
            }
            continue;
        }

        if act["summary"] != exp["summary"] {
            mismatches.push(format!(
                "[{family}] summary actual={} != expected={}",
                act["summary"], exp["summary"]
            ));
        }
        if act["order"] != exp["order"] {
            mismatches.push(format!(
                "[{family}] order actual={} != expected={}",
                act["order"], exp["order"]
            ));
        }

        let act_changes = act["changes"]
            .as_array()
            .unwrap_or_else(|| panic!("[{family}] actual changes must be array"));
        let exp_changes = exp["changes"]
            .as_array()
            .unwrap_or_else(|| panic!("[{family}] expected changes must be array"));

        if act_changes.len() != exp_changes.len() {
            mismatches.push(format!(
                "[{family}] changes.len() actual={} != expected={}",
                act_changes.len(),
                exp_changes.len()
            ));
        } else {
            for (idx, (a_ch, e_ch)) in act_changes.iter().zip(exp_changes.iter()).enumerate() {
                if a_ch["kind"] != e_ch["kind"] || a_ch["resource_type"] != e_ch["resource_type"] {
                    mismatches.push(format!(
                        "[{family}] change[{idx}] actual=({}, {}) != expected=({}, {})",
                        a_ch["kind"], a_ch["resource_type"], e_ch["kind"], e_ch["resource_type"]
                    ));
                }
            }
        }
    }

    assert!(
        mismatches.is_empty(),
        "{} mismatch(es) across 58 CLI subprocess differential checks:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

#[test]
fn cli_all_9_static_live_refusal_families_fail_closed_before_network() {
    let gt_map = load_ground_truth();

    let refusal_descs: Vec<_> = FAMILY_DESCRIPTORS
        .iter()
        .filter(|desc| !desc.live_plan_apply_supported)
        .collect();
    assert_eq!(
        refusal_descs.len(),
        9,
        "expected exactly 9 families with !live_plan_apply_supported"
    );

    let refusal_ids: BTreeSet<&str> = refusal_descs.iter().map(|d| d.family_id).collect();
    assert!(
        refusal_ids.contains("jit-access.v1"),
        "jit-access.v1 must be statically refused on live providers"
    );

    let never_touched_cfg = "/nonexistent/kpr-never-touched.json";
    assert!(
        !Path::new(never_touched_cfg).exists(),
        "{never_touched_cfg} must not exist"
    );

    for desc in refusal_descs {
        let entry = gt_map
            .get(desc.family_id)
            .unwrap_or_else(|| panic!("missing ground truth entry for {}", desc.family_id));
        let example_raw = entry["example"]
            .as_str()
            .unwrap_or_else(|| panic!("missing example path for {}", desc.family_id));
        let example_buf = resolve_example_path(example_raw);
        let example = example_buf.to_str().expect("utf-8 example path");

        let run = run_rust(&[
            "--provider",
            "kpr",
            "--config",
            never_touched_cfg,
            "plan",
            example,
        ]);

        assert_eq!(
            run.exit_code, 5,
            "[{}] expected EXIT_CAPABILITY (5), got {} (stdout={}, stderr={})",
            desc.family_id, run.exit_code, run.stdout, run.stderr
        );
        assert!(
            !run.stderr.trim().is_empty(),
            "[{}] expected non-empty capability refusal stderr",
            desc.family_id
        );
        assert!(
            run.stderr.contains("capability error:") && run.stderr.contains(desc.family_id),
            "[{}] stderr must report static capability refusal for family, got: {}",
            desc.family_id,
            run.stderr
        );
        assert!(
            !run.stderr.contains("kpr-never-touched.json"),
            "[{}] static refusal must fire before reading --config path: {}",
            desc.family_id,
            run.stderr
        );
    }
}

#[test]
fn cli_multi_domain_rehearse_convergence_and_live_python_spot_check() {
    let gt_map = load_ground_truth();

    // (a1) Cross-domain `plan --rehearse-convergence --json` across 10 canonical families
    let rehearse_families = [
        "keeper-ksm.v1",
        "keeper-enterprise.v1",
        "pam-environment.v1",
        "keeper-automator.v1",
        "epm-policy.v1",
        "cloud-jit.v1",
        "keeper-drive.v1",
        "msp-environment.v1",
        "agentic-skill-policy.v1",
        APPLY_ENVELOPE_FAMILY,
    ];

    for fam in rehearse_families {
        let entry = &gt_map[fam];
        assert_eq!(
            entry["plan_rc"].as_i64(),
            Some(2),
            "[{fam}] expected canonical ground-truth plan_rc == 2"
        );
        let example_buf = resolve_example_path(entry["example"].as_str().expect("example path"));
        let example = example_buf.to_str().expect("utf-8 example path");
        let run = run_rust(&[
            "--provider",
            "mock",
            "plan",
            example,
            "--rehearse-convergence",
            "--json",
        ]);
        assert_eq!(
            run.exit_code, 2,
            "[{fam}] plan --rehearse-convergence must succeed with exit_code=2 (stderr={})",
            run.stderr
        );
        assert!(
            !run.stderr.contains("convergence failed") && !run.stderr.contains("rehearsal error"),
            "[{fam}] unexpected rehearsal failure on stderr: {}",
            run.stderr
        );
        let _ = run.json(&format!("{fam}:rehearse-plan"));
    }

    // (a2) Clean multi-domain `apply --rehearse-convergence` in isolated TempDir
    let tmp = TempDir::new().expect("create TempDir");
    let multi_domain_fixture = tmp.path().join("multi-domain-envelope.yaml");
    fs::write(
        &multi_domain_fixture,
        r#"schema: keeper-manifest-apply-envelope.v1
name: acme-multi-domain-convergence
contexts:
  - name: msp
    manifest:
      schema: msp-environment.v1
      name: acme-msp-rehearse
      managed_companies:
        - name: Acme Rehearsal Corp
          plan: enterprise
          seats: 15
  - name: vault
    manifest:
      schema: keeper-vault.v1
      records:
        - uid_ref: rec.rehearse.portal
          type: login
          title: Rehearsal Portal
          fields:
            - type: login
              value: ["ops@acme.example"]
            - type: password
              generate: true
        - uid_ref: rec.rehearse.note
          type: generalNote
          title: Rehearsal Runbook Note
"#,
    )
    .expect("write multi-domain envelope fixture");

    let mut apply_targets = vec![multi_domain_fixture];
    for fam in [
        "keeper-ksm.v1",
        "keeper-enterprise.v1",
        "agentic-skill-policy.v1",
    ] {
        let src_buf = resolve_example_path(gt_map[fam]["example"].as_str().expect("example path"));
        let src_path = src_buf.as_path();
        let dst_path = tmp.path().join(format!(
            "copy-{}",
            src_path.file_name().and_then(|s| s.to_str()).unwrap_or("manifest.yaml")
        ));
        fs::copy(src_path, &dst_path).expect("copy canonical manifest into TempDir");
        apply_targets.push(dst_path);
    }

    for target in &apply_targets {
        let target_str = target.to_str().expect("utf-8 temp path");
        let apply_run = run_rust(&[
            "--provider",
            "mock",
            "apply",
            target_str,
            "--auto-approve",
            "--allow-plaintext-credentials",
            "--ack-sealed",
            "--rehearse-convergence",
        ]);
        assert_eq!(
            apply_run.exit_code, 0,
            "[{}] mock apply --rehearse-convergence must exit 0 (stdout={}, stderr={})",
            target.display(),
            apply_run.stdout,
            apply_run.stderr
        );
        assert!(
            !apply_run.stdout.trim().is_empty(),
            "[{}] expected apply plan/outcome table on stdout",
            target.display()
        );
        assert!(
            !apply_run.stderr.contains("convergence failed"),
            "[{}] unexpected convergence error: {}",
            target.display(),
            apply_run.stderr
        );
    }

    for dir_entry in fs::read_dir(tmp.path()).expect("read TempDir") {
        let entry = dir_entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains("keeper-manifest-checkpoint"),
            "clean mock apply must clear sidecar checkpoint, found leftover: {name}"
        );
    }

    // (b) Side-by-side Python vs Rust subprocess parity across 6 domains (plus ground-truth check when Python CLI absent)
    let spot_check_families = [
        "keeper-enterprise.v1",
        "pam-environment.v1",
        "keeper-automator.v1",
        "epm-policy.v1",
        "cloud-jit.v1",
        "keeper-drive.v1",
    ];

    let py_cli = resolve_python_cli();
    for fam in spot_check_families {
        let example_buf = resolve_example_path(gt_map[fam]["example"].as_str().expect("example path"));
        let example = example_buf.to_str().expect("utf-8 example path");
        let rs_run = run_rust(&["--provider", "mock", "plan", example, "--json"]);
        let exp_rc = gt_map[fam]["plan_rc"].as_i64().expect("plan_rc") as i32;
        assert_eq!(
            rs_run.exit_code, exp_rc,
            "[{fam}] Rust exit_code ({}) != ground-truth plan_rc ({exp_rc})\nRS STDERR: {}",
            rs_run.exit_code, rs_run.stderr
        );
        let rs_json = rs_run.json(&format!("{fam}:rust-plan"));
        assert_eq!(
            rs_json["summary"], gt_map[fam]["plan"]["summary"],
            "[{fam}] Rust summary != ground-truth summary"
        );
        assert_eq!(
            rs_json["order"], gt_map[fam]["plan"]["order"],
            "[{fam}] Rust order != ground-truth order"
        );

        if let Some(ref cli) = py_cli {
            let py_run = run_python(cli, &["--provider", "mock", "plan", example, "--json"]);
            assert_eq!(
                rs_run.exit_code, py_run.exit_code,
                "[{fam}] Rust exit_code ({}) != Python exit_code ({})\nRS STDERR: {}\nPY STDERR: {}",
                rs_run.exit_code, py_run.exit_code, rs_run.stderr, py_run.stderr
            );
            let py_json = py_run.json(&format!("{fam}:python-plan"));
            assert_eq!(
                rs_json["summary"], py_json["summary"],
                "[{fam}] Rust summary != Python summary"
            );
            assert_eq!(
                rs_json["order"], py_json["order"],
                "[{fam}] Rust order != Python order"
            );
        }
    }
}
