#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use std::fs;
use std::path::Path;
use std::process::Command;

use km_core::{CredentialRef, parse_credential_ref};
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
fn env_export_posix_single_quotes_values_and_empty_secret_while_plain_env_stays_unquoted() {
    let tmp = TempDir::new().unwrap();
    let canary = tmp.path().join("pwned_canary");
    let tricky_secret = format!(
        "it's a 'tricky' $({} '{}') `id` $HOME \\ \" \n second\tline  ",
        "/usr/bin/touch",
        canary.display()
    );
    let utf8_secret = "密碼-🔐-üñîçødé-'quote'";

    let manifest = json!({
        "schema": "keeper-vault.v1",
        "manifest_name": "wi4-quotes",
        "records": [
            {
                "uid_ref": "app.quote.secret",
                "type": "login",
                "title": "Quote Secret",
                "fields": [{"type": "password", "value": [&tricky_secret]}]
            },
            {
                "uid_ref": "app.utf8.secret",
                "type": "login",
                "title": "UTF8 Secret",
                "fields": [{"type": "password", "value": [utf8_secret]}]
            },
            {
                "uid_ref": "empty.key",
                "type": "login",
                "title": "Empty Secret",
                "fields": [{"type": "password", "value": [""]}]
            }
        ]
    });
    let mpath = tmp.path().join("quotes.json");
    fs::write(&mpath, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();

    let exported = run_km(
        tmp.path(),
        &["env", "--manifest", mpath.to_str().unwrap(), "--export", "--reveal"],
        &[],
    );
    assert_eq!(exported.code, 0, "stderr: {}", exported.stderr);
    assert!(
        exported.stdout.contains("export EMPTY_KEY=''\n"),
        "expected explicit empty secret to render as export EMPTY_KEY='', got:\n{}",
        exported.stdout
    );

    let sh_script = format!(
        "{}\nprintf '%s\\037%s\\037%s' \"$APP_QUOTE_SECRET\" \"$APP_UTF8_SECRET\" \"${{EMPTY_KEY+SET}}:$EMPTY_KEY\"",
        exported.stdout
    );
    let sh_out = Command::new("/bin/sh")
        .arg("-c")
        .arg(&sh_script)
        .output()
        .expect("spawn /bin/sh");
    assert!(
        sh_out.status.success(),
        "/bin/sh rejected exported script: stderr={}\nscript:\n{}",
        String::from_utf8_lossy(&sh_out.stderr),
        exported.stdout
    );
    assert!(
        !canary.exists(),
        "command substitution inside secret was executed by /bin/sh!"
    );
    let roundtripped = String::from_utf8(sh_out.stdout).unwrap();
    let parts: Vec<&str> = roundtripped.split('\x1f').collect();
    assert_eq!(parts.len(), 3, "unexpected /bin/sh output: {roundtripped:?}");
    assert_eq!(parts[0], tricky_secret);
    assert_eq!(parts[1], utf8_secret);
    assert_eq!(parts[2], "SET:");

    // Redacted `--export` (without `--reveal`) single-quotes sentinel without leaking raw secret
    let redacted_export = run_km(
        tmp.path(),
        &["env", "--manifest", mpath.to_str().unwrap(), "--export"],
        &[],
    );
    assert_eq!(redacted_export.code, 0, "stderr: {}", redacted_export.stderr);
    assert!(redacted_export.stdout.contains("export APP_QUOTE_SECRET='***redacted***'"));
    assert!(!redacted_export.stdout.contains("tricky"));

    // Plain `env --reveal` (without `--export`) remains unquoted KEY=VAL
    let simple_manifest = json!({
        "schema": "keeper-vault.v1",
        "manifest_name": "wi4-plain",
        "records": [
            {
                "uid_ref": "rec.db.pw",
                "type": "login",
                "title": "Plain Secret",
                "fields": [{"type": "password", "value": ["PlainSecretValue123"]}]
            }
        ]
    });
    let simple_path = tmp.path().join("simple.json");
    fs::write(&simple_path, serde_json::to_string_pretty(&simple_manifest).unwrap()).unwrap();
    let plain_out = run_km(
        tmp.path(),
        &["env", "--manifest", simple_path.to_str().unwrap(), "--reveal"],
        &[],
    );
    assert_eq!(plain_out.code, 0, "stderr: {}", plain_out.stderr);
    assert_eq!(plain_out.stdout.trim(), "REC_DB_PW=PlainSecretValue123");
}

#[test]
fn embedded_nul_byte_in_secret_fails_closed_atomically_across_all_env_and_run_modes() {
    let tmp = TempDir::new().unwrap();
    let manifest = json!({
        "schema": "keeper-vault.v1",
        "name": "wi4-nul",
        "records": [
            {
                "uid_ref": "aaa.safe.first",
                "type": "login",
                "title": "Safe First",
                "fields": [{"type": "password", "value": ["safe-value"]}]
            },
            {
                "uid_ref": "zzz.nul.secret",
                "type": "login",
                "title": "Nul Secret",
                "fields": [{"type": "password", "value": ["before\u{0000}after"]}]
            }
        ]
    });
    let mpath = tmp.path().join("nul.json");
    fs::write(&mpath, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();

    // Must fail closed in ALL `env` modes: `--export --reveal`, `--reveal`, `--export` (unrevealed), and plain `env`
    for extra_flag in [
        &["--export", "--reveal"][..],
        &["--reveal"][..],
        &["--export"][..],
        &[][..],
    ] {
        let mut args = vec!["env", "--manifest", mpath.to_str().unwrap()];
        args.extend_from_slice(extra_flag);
        let out = run_km(tmp.path(), &args, &[]);
        assert_ne!(
            out.code, 0,
            "env {:?} unexpectedly succeeded on NUL secret",
            extra_flag
        );
        assert!(
            !out.stdout.contains('\0'),
            "stdout must never contain NUL byte"
        );
        assert!(
            out.stdout.trim().is_empty(),
            "NUL rejection must be atomic with zero partial stdout, got: {:?}",
            out.stdout
        );
    }

    // Live `run` (mock) must fail closed without spawning child
    let canary = tmp.path().join("nul_run_canary");
    let run_out = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "run",
            "--identity",
            "svc.wi4",
            "--manifest",
            mpath.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            &format!("echo RAN > '{}'", canary.display()),
        ],
        &[],
    );
    assert_ne!(
        run_out.code, 0,
        "mock run unexpectedly succeeded when secret contained NUL"
    );
    assert!(
        !canary.exists(),
        "child process must not spawn when secret contains NUL"
    );

    // `run --dry-run --audit-sink` (both mock and kpr+passthrough) must fail closed BEFORE writing any audit entry!
    let mock_dry_sink = tmp.path().join("mock_dry_audit.jsonl");
    let mock_dry = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "run",
            "--dry-run",
            "--identity",
            "svc.wi4",
            "--audit-sink",
            mock_dry_sink.to_str().unwrap(),
            "--manifest",
            mpath.to_str().unwrap(),
            "--",
            "/usr/bin/true",
        ],
        &[("KEEPER_MANIFEST_AUDIT_HMAC_KEY", "wi4-hmac-key")],
    );
    assert_ne!(
        mock_dry.code, 0,
        "mock run --dry-run unexpectedly succeeded on embedded NUL: {}",
        mock_dry.stdout
    );
    assert!(
        mock_dry.stdout.trim().is_empty(),
        "mock run --dry-run emitted stdout on embedded NUL: {:?}",
        mock_dry.stdout
    );
    assert!(
        !mock_dry_sink.exists(),
        "mock run --dry-run wrote audit entry before rejecting embedded NUL!"
    );

    let kpr_dry_sink = tmp.path().join("kpr_dry_audit.jsonl");
    let missing_cfg = tmp.path().join("missing_kpr.json");
    let kpr_dry = run_km(
        tmp.path(),
        &[
            "--provider",
            "kpr",
            "--config",
            missing_cfg.to_str().unwrap(),
            "run",
            "--dry-run",
            "--identity",
            "svc.wi4",
            "--audit-sink",
            kpr_dry_sink.to_str().unwrap(),
            "--manifest",
            mpath.to_str().unwrap(),
            "--",
            "/usr/bin/true",
        ],
        &[
            ("HOME", tmp.path().to_str().unwrap()),
            ("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH", "1"),
            ("KEEPER_MANIFEST_AUDIT_HMAC_KEY", "wi4-hmac-key"),
        ],
    );
    assert_ne!(
        kpr_dry.code, 0,
        "kpr passthrough run --dry-run unexpectedly succeeded on embedded NUL: {}",
        kpr_dry.stdout
    );
    assert!(
        !kpr_dry_sink.exists(),
        "kpr passthrough run --dry-run wrote audit entry before rejecting embedded NUL!"
    );

    // Valid NUL-free manifest with ksm_ref / unset env_ref continues succeeding in unrevealed `env --export` and `run --dry-run`
    let clean_ref_doc = json!({
        "schema": "keeper-vault.v1",
        "name": "wi4-clean-dry",
        "records": [
            {
                "uid_ref": "clean.ksm.rec",
                "type": "login",
                "title": "Clean KSM Rec",
                "fields": [{"type": "password", "value_ksm_ref": "CleanUid123:password"}]
            }
        ]
    });
    let clean_path = tmp.path().join("clean_ref.json");
    fs::write(&clean_path, serde_json::to_string_pretty(&clean_ref_doc).unwrap()).unwrap();

    let clean_env = run_km(
        tmp.path(),
        &["env", "--manifest", clean_path.to_str().unwrap(), "--export"],
        &[],
    );
    assert_eq!(clean_env.code, 0, "stderr: {}", clean_env.stderr);
    assert!(clean_env.stdout.contains("export CLEAN_KSM_REC='***redacted***'"));

    let clean_dry = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "run",
            "--dry-run",
            "--identity",
            "svc.wi4",
            "--manifest",
            clean_path.to_str().unwrap(),
            "--",
            "/usr/bin/true",
        ],
        &[],
    );
    assert_eq!(clean_dry.code, 0, "stderr: {}", clean_dry.stderr);
}

#[test]
fn invalid_posix_env_keys_fail_closed_across_env_and_run_including_passthrough() {
    let tmp = TempDir::new().unwrap();
    let cases = [
        ("digit_prefix", json!({"uid_ref": "9bad.key", "type": "login", "title": "ValidTitle", "fields": [{"type": "password", "value": ["val"]}]})),
        ("empty_uid_ref_with_title", json!({"uid_ref": "", "type": "login", "title": "Rec ", "fields": [{"type": "password", "value": ["val"]}]})),
        ("digit_dashes", json!({"uid_ref": "0---", "type": "login", "title": "ValidTitle", "fields": [{"type": "password", "value": ["val"]}]})),
        ("semicolon_key", json!({"uid_ref": "bad;key", "type": "login", "title": "ValidTitle", "fields": [{"type": "password", "value": ["val"]}]})),
    ];

    for (name, rec) in cases {
        let doc = json!({
            "schema": "keeper-vault.v1",
            "manifest_name": format!("wi4-bad-{name}"),
            "records": [rec]
        });
        let mpath = tmp.path().join(format!("{name}.json"));
        fs::write(&mpath, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        let m_str = mpath.to_str().unwrap();

        for mode in [
            &["env", "--manifest", m_str, "--export", "--reveal"][..],
            &["env", "--manifest", m_str, "--export"][..],
            &["env", "--manifest", m_str][..],
        ] {
            let out = run_km(tmp.path(), mode, &[]);
            assert_ne!(
                out.code, 0,
                "case {name} unexpectedly succeeded in {:?}; stdout={:?}",
                mode, out.stdout
            );
            assert!(
                out.stdout.trim().is_empty(),
                "case {name} emitted stdout on invalid key: {:?}",
                out.stdout
            );
        }

        let canary = tmp.path().join(format!("canary_{name}"));
        let mock_run = run_km(
            tmp.path(),
            &[
                "--provider",
                "mock",
                "run",
                "--identity",
                "svc.wi4",
                "--manifest",
                m_str,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo RAN > '{}'", canary.display()),
            ],
            &[],
        );
        assert_ne!(
            mock_run.code, 0,
            "case {name} unexpectedly succeeded in --provider mock run"
        );
        assert!(
            !canary.exists(),
            "case {name} spawned child in --provider mock run"
        );

        let missing_cfg = tmp.path().join("missing_kpr_cfg.json");
        let passthrough_run = run_km(
            tmp.path(),
            &[
                "--provider",
                "kpr",
                "--config",
                missing_cfg.to_str().unwrap(),
                "run",
                "--identity",
                "svc.wi4",
                "--manifest",
                m_str,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo RAN > '{}'", canary.display()),
            ],
            &[
                ("HOME", tmp.path().to_str().unwrap()),
                ("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH", "1"),
            ],
        );
        assert_ne!(
            passthrough_run.code, 0,
            "case {name} unexpectedly succeeded in kpr passthrough run"
        );
        assert!(
            !canary.exists(),
            "case {name} spawned child in kpr passthrough run"
        );
    }
}

#[test]
fn multibyte_utf8_straddling_byte_index_4_in_credential_ref_never_panics() {
    let tmp = TempDir::new().unwrap();

    // Direct core API check: `env:` case-insensitive prefix still parses cleanly
    assert_eq!(
        parse_credential_ref("ENV:MY_VAR_1").unwrap(),
        CredentialRef::Env("MY_VAR_1".to_string())
    );

    let utf8_refs = [
        "aaaäz9",
        "aa器z9",
        "aaa器z9",
        "a🔒z9",
        "aa🔒z9",
        "aaa🔒z9",
    ];

    for (idx, uref) in utf8_refs.iter().enumerate() {
        let parsed = parse_credential_ref(uref).expect("parse_credential_ref returned Err");
        assert_eq!(
            parsed,
            CredentialRef::Ksm {
                uid: (*uref).to_string(),
                field_type: "password".to_string(),
                label: None,
            }
        );

        let doc = json!({
            "schema": "keeper-vault.v1",
            "name": format!("wi4-utf8-{idx}"),
            "records": [
                {
                    "uid_ref": "utf8.ksm.rec",
                    "type": "login",
                    "title": "UTF8 KSM Ref",
                    "fields": [{"type": "password", "value_ksm_ref": uref}]
                }
            ]
        });
        let mpath = tmp.path().join(format!("utf8_ref_{idx}.json"));
        fs::write(&mpath, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        let m_str = mpath.to_str().unwrap();

        let env_out = run_km(
            tmp.path(),
            &["--provider", "mock", "env", "--manifest", m_str, "--export", "--reveal"],
            &[],
        );
        assert_ne!(
            env_out.code, 101,
            "env --export --reveal panicked on {uref}: {}",
            env_out.stderr
        );
        assert!(!env_out.stderr.contains("panicked at"));

        let run_out = run_km(
            tmp.path(),
            &[
                "--provider",
                "mock",
                "run",
                "--identity",
                uref,
                "--manifest",
                m_str,
                "--",
                "/usr/bin/true",
            ],
            &[],
        );
        assert_ne!(
            run_out.code, 101,
            "run panicked on {uref}: {}",
            run_out.stderr
        );
        assert!(!run_out.stderr.contains("panicked at"));

        let scan_out = run_km(tmp.path(), &["ksm-ref", "scan", m_str], &[]);
        assert_ne!(
            scan_out.code, 101,
            "ksm-ref scan panicked on {uref}: {}",
            scan_out.stderr
        );
        assert!(!scan_out.stderr.contains("panicked at"));

        let inject_out = run_km(
            tmp.path(),
            &[
                "ksm-ref",
                "inject",
                m_str,
                "--uid-ref",
                "utf8.ksm.rec",
                "--ksm-uid",
                uref,
                "--dry-run",
            ],
            &[],
        );
        assert_ne!(
            inject_out.code, 101,
            "ksm-ref inject panicked on {uref}: {}",
            inject_out.stderr
        );
        assert!(!inject_out.stderr.contains("panicked at"));
    }
}
