use std::path::Path;
use std::process::Command;

use km_core::governance::append_audit_chain_entry;
use serde_json::{Value, json};
use tempfile::TempDir;

struct CliOut {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_km(cwd: &Path, args: &[&str], envs: &[(&str, &str)], remove_envs: &[&str]) -> CliOut {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_keeper-manifest"));
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("KEEPER_MANIFEST_AUDIT_HMAC_KEY")
        .env_remove("CUSTOM_AUDIT_HMAC_KEY");
    for k in remove_envs {
        cmd.env_remove(k);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn keeper-manifest binary");
    CliOut {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[test]
fn run_with_audit_sink_fails_closed_when_hmac_key_unset_empty_or_whitespace() {
    let tmp = TempDir::new().unwrap();

    let bad_env_cases: [(&str, Option<&str>); 3] = [
        ("unset", None),
        ("empty", Some("")),
        ("whitespace", Some("   \t  ")),
    ];

    for (label, val_opt) in bad_env_cases {
        let sink = tmp.path().join(format!("audit_{label}.jsonl"));
        let canary = tmp.path().join(format!("canary_{label}.txt"));
        let env_pairs: Vec<(&str, &str)> = match val_opt {
            Some(v) => vec![("KEEPER_MANIFEST_AUDIT_HMAC_KEY", v)],
            None => vec![],
        };

        let out = run_km(
            tmp.path(),
            &[
                "--provider",
                "mock",
                "run",
                "--identity",
                "svc.wi6",
                "--audit-sink",
                sink.to_str().unwrap(),
                "--",
                "/bin/sh",
                "-c",
                &format!("echo RAN > '{}'", canary.display()),
            ],
            &env_pairs,
            &[],
        );

        assert_ne!(
            out.code, 0,
            "run --audit-sink unexpectedly succeeded when HMAC key was {label}"
        );
        assert!(
            !canary.exists(),
            "child command must not spawn when HMAC key is {label}"
        );
        assert!(
            !sink.exists(),
            "audit sink must not be written when HMAC key is {label}"
        );
        let diag_lower = format!("{}\n{}", out.stdout, out.stderr).to_ascii_lowercase();
        assert!(
            diag_lower.contains("keeper_manifest_audit_hmac_key")
                && diag_lower.contains("hmac key")
                && diag_lower.contains("audit chain"),
            "unexpected diagnostic for {label}: {}\n{}",
            out.stdout,
            out.stderr
        );

        let dry_sink = tmp.path().join(format!("audit_dry_{label}.jsonl"));
        let dry_out = run_km(
            tmp.path(),
            &[
                "--provider",
                "mock",
                "run",
                "--dry-run",
                "--identity",
                "svc.wi6",
                "--audit-sink",
                dry_sink.to_str().unwrap(),
                "--",
                "/usr/bin/true",
            ],
            &env_pairs,
            &[],
        );
        assert_ne!(
            dry_out.code, 0,
            "run --dry-run --audit-sink unexpectedly succeeded when HMAC key was {label}"
        );
        assert!(
            !dry_sink.exists(),
            "audit sink must not be written in dry-run when HMAC key is {label}"
        );
    }
}

#[test]
fn audit_explain_fails_closed_when_default_or_custom_hmac_key_env_unset_empty_or_whitespace() {
    let tmp = TempDir::new().unwrap();
    let legacy_log = tmp.path().join("legacy.jsonl");

    // Sign a log with the former hardcoded fallback key to prove unset env NEVER falls back to it
    let legacy_fallback = format!("keeper-manifest-{}-audit-key", "default");
    append_audit_chain_entry(
        &legacy_log,
        &json!({"event": "agent.run", "identity": "svc.legacy"}),
        legacy_fallback.as_bytes(),
    )
    .unwrap();

    for (label, val_opt) in [
        ("unset", None),
        ("empty", Some("")),
        ("whitespace", Some("   \t  ")),
    ] {
        let envs: Vec<(&str, &str)> = match val_opt {
            Some(v) => vec![("KEEPER_MANIFEST_AUDIT_HMAC_KEY", v)],
            None => vec![],
        };
        let out = run_km(
            tmp.path(),
            &["audit", "explain", legacy_log.to_str().unwrap()],
            &envs,
            &[],
        );
        assert_ne!(
            out.code, 0,
            "audit explain unexpectedly succeeded with default env {label}"
        );
        let diag_lower = format!("{}\n{}", out.stdout, out.stderr).to_ascii_lowercase();
        assert!(
            diag_lower.contains("keeper_manifest_audit_hmac_key")
                || diag_lower.contains("hmac key"),
            "missing HMAC key diagnostic on default env {label}: {diag_lower}"
        );
    }

    for (label, val_opt) in [
        ("custom_unset", None),
        ("custom_empty", Some("")),
        ("custom_whitespace", Some("  \t\n ")),
    ] {
        let envs: Vec<(&str, &str)> = match val_opt {
            Some(v) => vec![("CUSTOM_AUDIT_HMAC_KEY", v)],
            None => vec![],
        };
        let out = run_km(
            tmp.path(),
            &[
                "audit",
                "explain",
                legacy_log.to_str().unwrap(),
                "--hmac-key-env",
                "CUSTOM_AUDIT_HMAC_KEY",
            ],
            &envs,
            &[],
        );
        assert_ne!(
            out.code, 0,
            "audit explain unexpectedly succeeded with custom env {label}"
        );
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        assert!(
            combined.contains("CUSTOM_AUDIT_HMAC_KEY"),
            "diagnostic did not mention CUSTOM_AUDIT_HMAC_KEY for {label}: {combined}"
        );
    }
}

#[test]
fn explicit_hmac_key_roundtrips_run_audit_sink_and_audit_explain_cleanly() {
    let tmp = TempDir::new().unwrap();
    let sink = tmp.path().join("valid_chain.jsonl");
    let marker = tmp.path().join("child_ok.txt");
    let explicit_key = "wi6-explicit-hmac-secret-2026";

    let run_out = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "run",
            "--identity",
            "svc.wi6",
            "--audit-sink",
            sink.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            &format!("echo OK > '{}'", marker.display()),
        ],
        &[("KEEPER_MANIFEST_AUDIT_HMAC_KEY", explicit_key)],
        &[],
    );
    assert_eq!(run_out.code, 0, "stderr: {}", run_out.stderr);
    assert!(marker.exists(), "child did not execute under valid HMAC key");
    assert!(sink.exists(), "audit sink was not created");

    let explain_json = run_km(
        tmp.path(),
        &["audit", "explain", sink.to_str().unwrap()],
        &[("KEEPER_MANIFEST_AUDIT_HMAC_KEY", explicit_key)],
        &[],
    );
    assert_eq!(
        explain_json.code, 0,
        "audit explain returned non-zero on valid chain: stdout={} stderr={}",
        explain_json.stdout, explain_json.stderr
    );
    let parsed: Value = serde_json::from_str(&explain_json.stdout).unwrap();
    assert_eq!(parsed["verified"], Value::Bool(true));
    assert_eq!(parsed["entries"], json!(1));

    let explain_summary = run_km(
        tmp.path(),
        &["audit", "explain", sink.to_str().unwrap(), "--summary"],
        &[("CUSTOM_AUDIT_HMAC_KEY", explicit_key)],
        &[],
    );
    assert_ne!(explain_summary.code, 0);

    let explain_custom_ok = run_km(
        tmp.path(),
        &[
            "audit",
            "explain",
            sink.to_str().unwrap(),
            "--summary",
            "--hmac-key-env",
            "CUSTOM_AUDIT_HMAC_KEY",
        ],
        &[("CUSTOM_AUDIT_HMAC_KEY", explicit_key)],
        &[],
    );
    assert_eq!(
        explain_custom_ok.code, 0,
        "stderr: {}",
        explain_custom_ok.stderr
    );
    assert!(
        explain_custom_ok
            .stdout
            .contains("audit chain valid=true entries=1"),
        "unexpected summary stdout: {}",
        explain_custom_ok.stdout
    );
}
