#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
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

#[cfg(unix)]
#[test]
fn run_dry_run_audit_sink_rejects_symlinked_parent_and_allows_private_dir() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().unwrap();
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let alias = tmp.path().join("alias");
    symlink(&outside, &alias).unwrap();

    let symlink_sink = alias.join("sub").join("audit.jsonl");
    let bad = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "run",
            "--dry-run",
            "--identity",
            "svc.sink",
            "--audit-sink",
            symlink_sink.to_str().unwrap(),
            "--",
            "/usr/bin/true",
        ],
        &[("KEEPER_MANIFEST_AUDIT_HMAC_KEY", "test-hmac-key")],
        &[],
    );
    assert_ne!(
        bad.code, 0,
        "run --dry-run --audit-sink unexpectedly succeeded through symlinked parent"
    );
    assert!(!outside.join("sub").exists());
    assert!(!outside.join("sub").join("audit.jsonl").exists());

    let priv_dir = tmp.path().join("priv");
    std::fs::create_dir_all(&priv_dir).unwrap();
    std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let good_sink = priv_dir.join("audit.jsonl");
    let ok = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "run",
            "--dry-run",
            "--identity",
            "svc.sink",
            "--audit-sink",
            good_sink.to_str().unwrap(),
            "--",
            "/usr/bin/true",
        ],
        &[("KEEPER_MANIFEST_AUDIT_HMAC_KEY", "test-hmac-key")],
        &[],
    );
    assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
    assert!(good_sink.exists(), "private audit sink should be written");
}

#[test]
fn history_audit_log_fails_closed_on_forged_or_unverified_and_verifies_signed_chain() {
    let tmp = TempDir::new().unwrap();
    let key = "history-verify-key";

    let forged_log = tmp.path().join("forged.jsonl");
    std::fs::write(
        &forged_log,
        "{\"event\":\"FORGED_SYNTHETIC_EVENT\",\"prev_hash\":\"invalid\",\"signature\":\"invalid\"}\n",
    )
    .unwrap();

    // 1. Without key and without --allow-unverified: fails closed.
    let no_key = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "history",
            "--audit-log",
            forged_log.to_str().unwrap(),
            "--json",
        ],
        &[],
        &[],
    );
    assert_ne!(no_key.code, 0, "expected non-zero without key or flag");

    // 2. With key on forged entry: fails closed even if --allow-unverified is passed.
    let bad_sig = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "history",
            "--audit-log",
            forged_log.to_str().unwrap(),
            "--json",
            "--allow-unverified",
        ],
        &[("KEEPER_MANIFEST_AUDIT_HMAC_KEY", key)],
        &[],
    );
    assert_ne!(
        bad_sig.code, 0,
        "expected non-zero when key is set and signature is forged"
    );

    // 3. Without key and with explicit --allow-unverified: succeeds and marks verified=false.
    let unverified = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "history",
            "--audit-log",
            forged_log.to_str().unwrap(),
            "--json",
            "--allow-unverified",
        ],
        &[],
        &[],
    );
    assert_eq!(unverified.code, 0, "stderr: {}", unverified.stderr);
    assert!(
        unverified.stderr.contains("--allow-unverified"),
        "expected warning on stderr: {}",
        unverified.stderr
    );
    let unv_json: Value = serde_json::from_str(&unverified.stdout).unwrap();
    assert_eq!(unv_json["verified"], Value::Bool(false));
    assert_eq!(unv_json["event_count"], json!(1));

    // 4. Valid signed chain with key: succeeds and marks verified=true.
    let signed_log = tmp.path().join("signed.jsonl");
    append_audit_chain_entry(&signed_log, &json!({"event": "VALID_SIGNED_EVENT"}), key.as_bytes())
        .unwrap();
    let ok = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "history",
            "--audit-log",
            signed_log.to_str().unwrap(),
            "--json",
        ],
        &[("KEEPER_MANIFEST_AUDIT_HMAC_KEY", key)],
        &[],
    );
    assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
    let ok_json: Value = serde_json::from_str(&ok.stdout).unwrap();
    assert_eq!(ok_json["verified"], Value::Bool(true));
    assert_eq!(ok_json["event_count"], json!(1));
    assert_eq!(ok_json["events"][0]["event"], "VALID_SIGNED_EVENT");
}
