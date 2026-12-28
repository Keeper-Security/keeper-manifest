#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn km_bin() -> &'static str {
    env!("CARGO_BIN_EXE_keeper-manifest")
}

struct CliResult {
    code: i32,
    stdout: String,
    stderr: String,
}

impl CliResult {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| {
            panic!(
                "expected JSON stdout (code={}), err={e}\nstdout={}\nstderr={}",
                self.code, self.stdout, self.stderr
            )
        })
    }
}

fn run_cli(cwd: &Path, args: &[&str]) -> CliResult {
    let out = Command::new(km_bin())
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run keeper-manifest");
    CliResult {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[test]
fn rs08_plan_json_includes_schema_and_tf06_rejects_projects_and_msp07_is_compact() {
    let tmp = TempDir::new().unwrap();

    // 1. RS-08: `plan --json` emits top-level `"schema"` key
    let vault_yaml = tmp.path().join("vault.yaml");
    fs::write(
        &vault_yaml,
        "schema: keeper-vault.v1\nname: schema-key-test\nrecords:\n  - uid_ref: rec.1\n    type: login\n    title: Demo\n",
    )
    .unwrap();
    let plan_res = run_cli(
        tmp.path(),
        &["--provider", "mock", "plan", vault_yaml.to_str().unwrap(), "--json"],
    );
    assert_eq!(plan_res.code, 2, "stderr: {}", plan_res.stderr);
    let pj = plan_res.json();
    assert_eq!(pj["schema"], "keeper-vault.v1");
    assert_eq!(pj["summary"]["create"], 1);

    // 2. TF-06: `validate` rejects `pam-environment.v1` manifests declaring preview top-level `projects[]`
    let bad_pam = tmp.path().join("bad-pam.yaml");
    fs::write(
        &bad_pam,
        "schema: pam-environment.v1\nname: bad-preview\nprojects:\n  - project: acme\n    title: Acme\n",
    )
    .unwrap();
    let val_res = run_cli(tmp.path(), &["validate", bad_pam.to_str().unwrap(), "--json"]);
    assert_eq!(val_res.code, 2, "expected exit 2 for preview projects[]");
    let vj = val_res.json();
    assert_eq!(vj["ok"], false);
    assert!(
        vj["error"]
            .as_str()
            .unwrap_or("")
            .contains("projects[]"),
        "expected projects[] preview error, got: {vj}"
    );

    // 3. MSP-07: `report msp-license --json` stays compact (omits unrelated vault staleness & nhi_summary)
    let rep_msp = run_cli(tmp.path(), &["report", "msp-license", "--json"]);
    assert_eq!(rep_msp.code, 0, "stderr: {}", rep_msp.stderr);
    let rj = rep_msp.json();
    assert!(rj["data"]["managed_companies"].is_array());
    assert!(
        rj["data"].get("staleness").is_none(),
        "msp-license must not bundle unrelated vault staleness"
    );
    assert!(
        rj["data"].get("nhi_summary").is_none(),
        "msp-license must not bundle unrelated vault nhi_summary"
    );
}
