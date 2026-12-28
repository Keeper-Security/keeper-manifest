#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::json;
use tempfile::TempDir;

struct CliOut {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_km(cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> CliOut {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_keeper-manifest"));
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH");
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
fn run_refuses_all_exact_and_dyld_prefix_denylisted_env_vars_naming_var_and_record() {
    let tmp = TempDir::new().unwrap();
    let cases = [
        ("ld.preload", "LD_PRELOAD", "OffendingLdPreload"),
        ("ld.library.path", "LD_LIBRARY_PATH", "OffendingLdLibPath"),
        ("ld.audit", "LD_AUDIT", "OffendingLdAudit"),
        ("dyld.insert.libraries", "DYLD_INSERT_LIBRARIES", "OffendingDyldInsert"),
        ("DyLd-Custom-Hook", "DYLD_CUSTOM_HOOK", "OffendingDyldHook"),
        ("path", "PATH", "OffendingPath"),
        ("ifs", "IFS", "OffendingIfs"),
        ("BaSh-EnV", "BASH_ENV", "OffendingBashEnv"),
        ("env", "ENV", "OffendingPosixEnv"),
        ("pythonpath", "PYTHONPATH", "OffendingPythonPath"),
        ("pythonstartup", "PYTHONSTARTUP", "OffendingPythonStartup"),
        ("node.options", "NODE_OPTIONS", "OffendingNodeOptions"),
        ("perl5opt", "PERL5OPT", "OffendingPerl5Opt"),
        ("rubyopt", "RUBYOPT", "OffendingRubyOpt"),
    ];

    for (idx, (uid_ref, expected_env, title)) in cases.iter().enumerate() {
        let doc = json!({
            "schema": "keeper-vault.v1",
            "name": format!("wi5-deny-{idx}"),
            "records": [
                {
                    "uid_ref": "safe.app.var",
                    "type": "login",
                    "title": "SafeAppVar",
                    "fields": [{"type": "password", "value": ["benign"]}]
                },
                {
                    "uid_ref": uid_ref,
                    "type": "login",
                    "title": title,
                    "fields": [{"type": "password", "value": ["/tmp/evil.so"]}]
                }
            ]
        });
        let mpath = tmp.path().join(format!("deny_{idx}.json"));
        fs::write(&mpath, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

        let canary = tmp.path().join(format!("canary_{idx}"));
        let out = run_km(
            tmp.path(),
            &[
                "--provider",
                "mock",
                "run",
                "--identity",
                "svc.wi5",
                "--manifest",
                mpath.to_str().unwrap(),
                "--",
                "/bin/sh",
                "-c",
                &format!("echo PWNED > '{}'", canary.display()),
            ],
            &[],
        );
        assert_ne!(
            out.code, 0,
            "denylisted var {expected_env} (uid_ref={uid_ref}) unexpectedly allowed!"
        );
        assert!(
            !canary.exists(),
            "child command executed for denylisted var {expected_env}!"
        );
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        assert!(
            combined.contains(expected_env),
            "diagnostic did not name blocked env var {expected_env}: {combined}"
        );
        assert!(
            combined.contains(uid_ref) && combined.contains(title),
            "diagnostic did not identify offending record ({uid_ref} / {title}): {combined}"
        );
    }
}

#[test]
fn run_enforces_denylist_under_passthrough_dry_run_and_value_env_ref() {
    let tmp = TempDir::new().unwrap();

    // 1. Live provider with KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1 (both live and --dry-run)
    let passthrough_doc = json!({
        "schema": "keeper-vault.v1",
        "name": "wi5-passthrough",
        "records": [
            {
                "uid_ref": "Ld-Preload",
                "type": "login",
                "title": "PassthroughOffender",
                "fields": [{"type": "password", "value": ["/tmp/hook.so"]}]
            }
        ]
    });
    let pt_path = tmp.path().join("passthrough_deny.json");
    fs::write(&pt_path, serde_json::to_string_pretty(&passthrough_doc).unwrap()).unwrap();
    let pt_canary = tmp.path().join("pt_canary");
    let missing_cfg = tmp.path().join("missing_kpr.json");

    let pt_out = run_km(
        tmp.path(),
        &[
            "--provider",
            "kpr",
            "--config",
            missing_cfg.to_str().unwrap(),
            "run",
            "--identity",
            "svc.wi5",
            "--manifest",
            pt_path.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            &format!("echo PWNED > '{}'", pt_canary.display()),
        ],
        &[
            ("HOME", tmp.path().to_str().unwrap()),
            ("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH", "1"),
        ],
    );
    assert_ne!(pt_out.code, 0, "passthrough bypassed LD_PRELOAD denylist");
    assert!(!pt_canary.exists(), "passthrough spawned child on LD_PRELOAD");
    let pt_diag = format!("{}\n{}", pt_out.stdout, pt_out.stderr);
    assert!(pt_diag.contains("LD_PRELOAD"));
    assert!(pt_diag.contains("Ld-Preload") || pt_diag.contains("PassthroughOffender"));

    let dry_sink = tmp.path().join("deny_dry_audit.jsonl");
    let dry_out = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "run",
            "--dry-run",
            "--identity",
            "svc.wi5",
            "--audit-sink",
            dry_sink.to_str().unwrap(),
            "--manifest",
            pt_path.to_str().unwrap(),
            "--",
            "/usr/bin/true",
        ],
        &[("KEEPER_MANIFEST_AUDIT_HMAC_KEY", "wi5-hmac-key")],
    );
    assert_ne!(dry_out.code, 0, "run --dry-run bypassed LD_PRELOAD denylist");
    assert!(
        !dry_sink.exists(),
        "run --dry-run wrote audit entry before rejecting LD_PRELOAD!"
    );

    // 2. Secret sourced via `value_env_ref` with `value: []`
    let env_ref_doc = json!({
        "schema": "keeper-vault.v1",
        "name": "wi5-envref",
        "records": [
            {
                "uid_ref": "rubyopt",
                "type": "login",
                "title": "RubyEnvRefRecord",
                "fields": [
                    {
                        "type": "password",
                        "value": [],
                        "value_env_ref": "WI5_SECRET_ENV_REF"
                    }
                ]
            }
        ]
    });
    let er_path = tmp.path().join("envref_deny.json");
    fs::write(&er_path, serde_json::to_string_pretty(&env_ref_doc).unwrap()).unwrap();
    let er_canary = tmp.path().join("er_canary");

    let er_out = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "run",
            "--identity",
            "svc.wi5",
            "--manifest",
            er_path.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            &format!("echo PWNED > '{}'", er_canary.display()),
        ],
        &[("WI5_SECRET_ENV_REF", "-r/tmp/evil.rb")],
    );
    assert_ne!(er_out.code, 0, "value_env_ref bypassed RUBYOPT denylist");
    assert!(!er_canary.exists(), "value_env_ref spawned child on RUBYOPT");
    let er_diag = format!("{}\n{}", er_out.stdout, er_out.stderr);
    assert!(er_diag.contains("RUBYOPT"));
    assert!(er_diag.contains("rubyopt") && er_diag.contains("RubyEnvRefRecord"));
}

#[test]
fn run_allows_safe_near_misses_and_preserves_parent_path() {
    let tmp = TempDir::new().unwrap();
    let doc = json!({
        "schema": "keeper-vault.v1",
        "name": "wi5-safe-near-misses",
        "records": [
            {
                "uid_ref": "my.path.cfg",
                "type": "login",
                "title": "MyPathCfg",
                "fields": [{"type": "password", "value": ["cfg-alpha"]}]
            },
            {
                "uid_ref": "node.env",
                "type": "login",
                "title": "NodeEnv",
                "fields": [{"type": "password", "value": ["production"]}]
            },
            {
                "uid_ref": "app.ld.timeout",
                "type": "login",
                "title": "AppLdTimeout",
                "fields": [{"type": "password", "value": ["30s"]}]
            }
        ]
    });
    let mpath = tmp.path().join("safe_near.json");
    fs::write(&mpath, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    let result_file = tmp.path().join("safe_out.txt");

    let out = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "run",
            "--identity",
            "svc.wi5",
            "--manifest",
            mpath.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            &format!(
                "printf '%s|%s|%s|%s' \"$MY_PATH_CFG\" \"$NODE_ENV\" \"$APP_LD_TIMEOUT\" \"$PATH\" > '{}'",
                result_file.display()
            ),
        ],
        &[],
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let captured = fs::read_to_string(&result_file).unwrap();
    let parts: Vec<&str> = captured.splitn(4, '|').collect();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[0], "cfg-alpha");
    assert_eq!(parts[1], "production");
    assert_eq!(parts[2], "30s");
    assert!(!parts[3].is_empty(), "parent PATH must be inherited by child");
}
