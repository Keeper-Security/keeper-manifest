#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use std::fs;
use std::path::Path;
use std::process::Command;

use km_core::migrate_and_gen::{
    create_manifest_bundle, generate_bundle_signing_keypair, verify_bundle_directory,
    verify_manifest_bundle,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

struct CliOut {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_km(cwd: &Path, args: &[&str]) -> CliOut {
    let out = Command::new(env!("CARGO_BIN_EXE_keeper-manifest"))
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("spawn keeper-manifest binary");
    CliOut {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[test]
fn removed_signature_pubkey_keeper_record_flag_is_rejected_by_verify_and_adopt() {
    let tmp = TempDir::new().unwrap();

    let verify_help = run_km(tmp.path(), &["verify", "--help"]);
    assert_eq!(verify_help.code, 0, "stderr: {}", verify_help.stderr);
    assert!(
        !verify_help.stdout.contains("--signature-pubkey-keeper-record"),
        "verify --help still advertises dead flag:\n{}",
        verify_help.stdout
    );

    let adopt_help = run_km(tmp.path(), &["adopt", "--help"]);
    assert_eq!(adopt_help.code, 0, "stderr: {}", adopt_help.stderr);
    assert!(
        !adopt_help.stdout.contains("--signature-pubkey-keeper-record"),
        "adopt --help still advertises dead flag:\n{}",
        adopt_help.stdout
    );

    let dir_str = tmp.path().to_str().unwrap();
    let verify_bad = run_km(
        tmp.path(),
        &["verify", dir_str, "--signature-pubkey-keeper-record", "RecUid123"],
    );
    assert_eq!(
        verify_bad.code, 2,
        "verify accepted removed flag; code={} stdout={} stderr={}",
        verify_bad.code, verify_bad.stdout, verify_bad.stderr
    );

    let adopt_bad = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "adopt",
            dir_str,
            "--signature-pubkey-keeper-record",
            "RecUid123",
            "--dry-run",
        ],
    );
    assert_eq!(
        adopt_bad.code, 2,
        "adopt accepted removed flag; code={} stdout={} stderr={}",
        adopt_bad.code, adopt_bad.stdout, adopt_bad.stderr
    );
}

#[test]
fn self_signed_bundle_json_requires_out_of_band_pubkey_in_strict_mode() {
    let tmp = TempDir::new().unwrap();
    let (sk_b64, pub_b64, _mini_pub) = generate_bundle_signing_keypair().unwrap();

    let manifest_bytes = b"schema: keeper-vault.v1\nmanifest_name: wi3-demo\nrecords: []\n".to_vec();
    let bundle = create_manifest_bundle(
        "wi3-self-signed",
        &[("vault.yaml".to_string(), manifest_bytes)],
        Some(&sk_b64),
    )
    .unwrap();
    assert!(
        bundle["public_key_b64"].as_str().is_some_and(|s| !s.is_empty()),
        "expected embedded public_key_b64 in signed bundle"
    );

    let bundle_dir = tmp.path().join("bundle_dir");
    fs::create_dir_all(&bundle_dir).unwrap();
    let bundle_json_path = bundle_dir.join("bundle.json");
    fs::write(
        &bundle_json_path,
        serde_json::to_string_pretty(&bundle).unwrap(),
    )
    .unwrap();

    let pub_path = tmp.path().join("trusted.pub");
    fs::write(&pub_path, format!("{pub_b64}\n")).unwrap();

    // Direct core API: strict mode without out-of-band pubkey MUST fail even with embedded key
    assert!(
        verify_manifest_bundle(&bundle, None, true).is_err(),
        "verify_manifest_bundle in strict mode accepted embedded public_key_b64 without out-of-band key"
    );
    assert!(
        verify_bundle_directory(&bundle_dir, None, true, false).is_err(),
        "verify_bundle_directory in strict mode accepted self-signed bundle.json without out-of-band key"
    );

    // CLI strict mode on directory without --signature-pubkey MUST fail
    let strict_no_pk = run_km(
        tmp.path(),
        &["verify", bundle_dir.to_str().unwrap(), "--strict", "--json"],
    );
    assert_ne!(
        strict_no_pk.code, 0,
        "verify <dir> --strict unexpectedly succeeded without --signature-pubkey: {}",
        strict_no_pk.stdout
    );

    // CLI non-strict mode without --signature-pubkey MUST succeed with signature_verified: false
    let non_strict = run_km(
        tmp.path(),
        &["verify", bundle_dir.to_str().unwrap(), "--json"],
    );
    assert_eq!(non_strict.code, 0, "stderr: {}", non_strict.stderr);
    let non_strict_json: Value = serde_json::from_str(&non_strict.stdout).unwrap();
    assert_eq!(non_strict_json["valid"], Value::Bool(true));
    assert_eq!(
        non_strict_json["signature_verified"],
        Value::Bool(false),
        "non-strict verify without out-of-band key must report signature_verified=false"
    );

    // CLI strict mode WITH --signature-pubkey MUST succeed with signature_verified: true
    let strict_with_pk = run_km(
        tmp.path(),
        &[
            "verify",
            bundle_dir.to_str().unwrap(),
            "--strict",
            "--signature-pubkey",
            pub_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(strict_with_pk.code, 0, "stderr: {}", strict_with_pk.stderr);
    let strict_json: Value = serde_json::from_str(&strict_with_pk.stdout).unwrap();
    assert_eq!(strict_json["valid"], Value::Bool(true));
    assert_eq!(strict_json["signature_verified"], Value::Bool(true));
}

#[test]
fn dummy_sha256sums_sig_in_directory_fails_strict_verify_and_adopt_without_pubkey() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("raw_sums_dir");
    fs::create_dir_all(&dir).unwrap();

    let payload = b"schema: keeper-vault.v1\nmanifest_name: wi3-sums\nrecords: []\n";
    fs::write(dir.join("vault.yaml"), payload).unwrap();
    let digest = hex::encode(Sha256::digest(payload));
    fs::write(dir.join("SHA256SUMS.txt"), format!("{digest}  vault.yaml\n")).unwrap();
    fs::write(dir.join("SHA256SUMS.txt.sig"), "AAAA\n").unwrap();

    assert!(
        verify_bundle_directory(&dir, None, true, false).is_err(),
        "verify_bundle_directory strict mode accepted dummy SHA256SUMS.txt.sig without pubkey"
    );

    let cli_strict = run_km(
        tmp.path(),
        &["verify", dir.to_str().unwrap(), "--strict", "--json"],
    );
    assert_ne!(
        cli_strict.code, 0,
        "CLI verify --strict accepted dummy SHA256SUMS.txt.sig without --signature-pubkey: {}",
        cli_strict.stdout
    );

    let cli_adopt = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "adopt",
            dir.to_str().unwrap(),
            "--require-output-signature",
            "--dry-run",
        ],
    );
    assert_ne!(
        cli_adopt.code, 0,
        "CLI adopt --require-output-signature succeeded without --signature-pubkey: {}",
        cli_adopt.stdout
    );

    let cli_non_strict = run_km(tmp.path(), &["verify", dir.to_str().unwrap(), "--json"]);
    assert_eq!(cli_non_strict.code, 0, "stderr: {}", cli_non_strict.stderr);
    let parsed: Value = serde_json::from_str(&cli_non_strict.stdout).unwrap();
    assert_eq!(parsed["valid"], Value::Bool(true));
    assert_eq!(parsed["signature_verified"], Value::Bool(false));
}

#[cfg(unix)]
#[test]
fn verify_and_adopt_reject_symlinked_pubkey_bundle_dir_and_inner_bundle_files() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let (sk_b64, pub_b64, _mini_pub) = generate_bundle_signing_keypair().unwrap();

    let payload = b"schema: keeper-vault.v1\nmanifest_name: wi3-sym\nrecords: []\n";
    let signed_bundle = create_manifest_bundle(
        "wi3-sym-bundle",
        &[("vault.yaml".to_string(), payload.to_vec())],
        Some(&sk_b64),
    )
    .unwrap();
    let sums_text = signed_bundle["sha256sums"].as_str().unwrap();
    let sig_b64 = signed_bundle["signature_b64"].as_str().unwrap();

    let real_pub = tmp.path().join("trusted.pub");
    fs::write(&real_pub, format!("{pub_b64}\n")).unwrap();
    let symlink_pub = tmp.path().join("symlink_trusted.pub");
    symlink(&real_pub, &symlink_pub).unwrap();

    let real_bundle_json = tmp.path().join("real_bundle.json");
    fs::write(
        &real_bundle_json,
        serde_json::to_string_pretty(&signed_bundle).unwrap(),
    )
    .unwrap();

    let real_sums_dir = tmp.path().join("real_sums_dir");
    fs::create_dir_all(&real_sums_dir).unwrap();
    fs::write(real_sums_dir.join("vault.yaml"), payload).unwrap();
    fs::write(real_sums_dir.join("SHA256SUMS.txt"), sums_text).unwrap();
    fs::write(real_sums_dir.join("SHA256SUMS.txt.sig"), format!("{sig_b64}\n")).unwrap();

    // Baseline sanity: real directory & real pubkey inside OS temp dir MUST pass
    let ok_verify = run_km(
        tmp.path(),
        &[
            "verify",
            real_sums_dir.to_str().unwrap(),
            "--strict",
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(ok_verify.code, 0, "stderr: {}", ok_verify.stderr);

    // 1. Symlinked --signature-pubkey in `verify`
    let v_sym_pk = run_km(
        tmp.path(),
        &[
            "verify",
            real_bundle_json.to_str().unwrap(),
            "--strict",
            "--signature-pubkey",
            symlink_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert_ne!(
        v_sym_pk.code, 0,
        "verify accepted symlinked --signature-pubkey: {}",
        v_sym_pk.stdout
    );

    // 2. Symlinked --signature-pubkey in `adopt`
    let a_sym_pk = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "adopt",
            real_sums_dir.to_str().unwrap(),
            "--require-output-signature",
            "--signature-pubkey",
            symlink_pub.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert_ne!(
        a_sym_pk.code, 0,
        "adopt accepted symlinked --signature-pubkey: {}",
        a_sym_pk.stdout
    );

    // 3 & 4. Symlinked bundle directory in `verify` (incl. trailing slash + core API) and `adopt`
    let symlink_sums_dir = tmp.path().join("symlink_sums_dir");
    symlink(&real_sums_dir, &symlink_sums_dir).unwrap();

    assert!(
        verify_bundle_directory(&symlink_sums_dir, Some(&pub_b64), true, true).is_err(),
        "verify_bundle_directory accepted symlinked bundle_dir"
    );

    let v_sym_dir = run_km(
        tmp.path(),
        &[
            "verify",
            symlink_sums_dir.to_str().unwrap(),
            "--strict",
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert_ne!(
        v_sym_dir.code, 0,
        "verify accepted symlinked bundle directory: {}",
        v_sym_dir.stdout
    );

    let sym_dir_slash = format!("{}/", symlink_sums_dir.display());
    let v_sym_dir_slash = run_km(
        tmp.path(),
        &[
            "verify",
            &sym_dir_slash,
            "--strict",
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert_ne!(
        v_sym_dir_slash.code, 0,
        "verify accepted trailing-slash symlinked bundle directory: {}",
        v_sym_dir_slash.stdout
    );

    let a_sym_dir = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "adopt",
            symlink_sums_dir.to_str().unwrap(),
            "--require-output-signature",
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert_ne!(
        a_sym_dir.code, 0,
        "adopt accepted symlinked bundle directory: {}",
        a_sym_dir.stdout
    );

    // 5. Real directory containing symlinked `bundle.json`
    let bdir_with_sym_bjson = tmp.path().join("bdir_with_sym_bjson");
    fs::create_dir_all(&bdir_with_sym_bjson).unwrap();
    symlink(&real_bundle_json, bdir_with_sym_bjson.join("bundle.json")).unwrap();

    assert!(
        verify_bundle_directory(&bdir_with_sym_bjson, Some(&pub_b64), true, true).is_err(),
        "verify_bundle_directory accepted inner symlinked bundle.json"
    );
    let v_sym_bjson = run_km(
        tmp.path(),
        &[
            "verify",
            bdir_with_sym_bjson.to_str().unwrap(),
            "--strict",
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert_ne!(
        v_sym_bjson.code, 0,
        "verify accepted inner symlinked bundle.json: {}",
        v_sym_bjson.stdout
    );

    // 6. Real directory where hashed target in `SHA256SUMS.txt` is a symlink to outside file
    let outside_vault = tmp.path().join("outside_vault.yaml");
    fs::write(&outside_vault, payload).unwrap();
    let sums_dir_with_sym_target = tmp.path().join("sums_dir_with_sym_target");
    fs::create_dir_all(&sums_dir_with_sym_target).unwrap();
    symlink(&outside_vault, sums_dir_with_sym_target.join("vault.yaml")).unwrap();
    fs::write(sums_dir_with_sym_target.join("SHA256SUMS.txt"), sums_text).unwrap();
    fs::write(
        sums_dir_with_sym_target.join("SHA256SUMS.txt.sig"),
        format!("{sig_b64}\n"),
    )
    .unwrap();

    assert!(
        verify_bundle_directory(&sums_dir_with_sym_target, Some(&pub_b64), true, true).is_err(),
        "verify_bundle_directory accepted symlinked target file in SHA256SUMS.txt"
    );
    let v_sym_target = run_km(
        tmp.path(),
        &[
            "verify",
            sums_dir_with_sym_target.to_str().unwrap(),
            "--strict",
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert_ne!(
        v_sym_target.code, 0,
        "verify accepted symlinked target file in SHA256SUMS.txt: {}",
        v_sym_target.stdout
    );

    // 7. Real directory where `SHA256SUMS.txt.sig` is a symlink to outside signature
    let outside_sig = tmp.path().join("outside.sig");
    fs::write(&outside_sig, format!("{sig_b64}\n")).unwrap();
    let sums_dir_with_sym_sig = tmp.path().join("sums_dir_with_sym_sig");
    fs::create_dir_all(&sums_dir_with_sym_sig).unwrap();
    fs::write(sums_dir_with_sym_sig.join("vault.yaml"), payload).unwrap();
    fs::write(sums_dir_with_sym_sig.join("SHA256SUMS.txt"), sums_text).unwrap();
    symlink(&outside_sig, sums_dir_with_sym_sig.join("SHA256SUMS.txt.sig")).unwrap();

    assert!(
        verify_bundle_directory(&sums_dir_with_sym_sig, Some(&pub_b64), true, true).is_err(),
        "verify_bundle_directory accepted symlinked SHA256SUMS.txt.sig"
    );
    let v_sym_sig = run_km(
        tmp.path(),
        &[
            "verify",
            sums_dir_with_sym_sig.to_str().unwrap(),
            "--strict",
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert_ne!(
        v_sym_sig.code, 0,
        "verify accepted symlinked SHA256SUMS.txt.sig: {}",
        v_sym_sig.stdout
    );
}

#[test]
fn signed_bundle_rejects_unlisted_extra_files_dirs_symlinks_and_duplicates() {
    let tmp = TempDir::new().unwrap();
    let (sk_b64, pub_b64, _mini_pub) = generate_bundle_signing_keypair().unwrap();

    let real_pub = tmp.path().join("trusted.pub");
    fs::write(&real_pub, format!("{pub_b64}\n")).unwrap();

    let valid_payload = b"schema: keeper-vault.v1\nmanifest_name: leg-vault\nrecords:\n  - uid_ref: leg.rec\n    type: login\n    title: Legit\n";
    let extra_payload = b"schema: keeper-vault.v1\nmanifest_name: attacker-vault\nrecords:\n  - uid_ref: atk.rec\n    keeper_uid: UNINTENDED_UID_123\n    type: login\n    title: Attacker\n";

    let signed_bundle = create_manifest_bundle(
        "extra-files-bundle",
        &[("vault.yaml".to_string(), valid_payload.to_vec())],
        Some(&sk_b64),
    )
    .unwrap();
    let sums_text = signed_bundle["sha256sums"].as_str().unwrap();
    let sig_b64 = signed_bundle["signature_b64"].as_str().unwrap();

    // Baseline: clean signed SHA256SUMS.txt directory MUST pass verify & adopt
    let clean_dir = tmp.path().join("clean_sums_dir");
    fs::create_dir_all(&clean_dir).unwrap();
    fs::write(clean_dir.join("vault.yaml"), valid_payload).unwrap();
    fs::write(clean_dir.join("SHA256SUMS.txt"), sums_text).unwrap();
    fs::write(clean_dir.join("SHA256SUMS.txt.sig"), format!("{sig_b64}\n")).unwrap();

    assert!(
        verify_bundle_directory(&clean_dir, Some(&pub_b64), true, true).is_ok(),
        "clean signed SHA256SUMS bundle must verify"
    );
    let clean_out = tmp.path().join("clean_adopted.yaml");
    let clean_adopt = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "adopt",
            clean_dir.to_str().unwrap(),
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--output",
            clean_out.to_str().unwrap(),
        ],
    );
    assert_eq!(clean_adopt.code, 0, "stderr: {}", clean_adopt.stderr);
    let clean_adopted_yaml = fs::read_to_string(&clean_out).expect("clean adopted output");
    assert!(
        clean_adopted_yaml.contains("leg.rec"),
        "expected leg.rec in clean adopt output:\n{clean_adopted_yaml}"
    );

    // 1. Clean signed nested SHA256SUMS.txt bundle (manifests/vault.yaml) MUST pass
    let nested_bundle = create_manifest_bundle(
        "extra-files-nested",
        &[("manifests/vault.yaml".to_string(), valid_payload.to_vec())],
        Some(&sk_b64),
    )
    .unwrap();
    let nested_dir = tmp.path().join("nested_sums_dir");
    fs::create_dir_all(nested_dir.join("manifests")).unwrap();
    fs::write(nested_dir.join("manifests/vault.yaml"), valid_payload).unwrap();
    fs::write(
        nested_dir.join("SHA256SUMS.txt"),
        nested_bundle["sha256sums"].as_str().unwrap(),
    )
    .unwrap();
    fs::write(
        nested_dir.join("SHA256SUMS.txt.sig"),
        format!("{}\n", nested_bundle["signature_b64"].as_str().unwrap()),
    )
    .unwrap();
    assert!(
        verify_bundle_directory(&nested_dir, Some(&pub_b64), true, true).is_ok(),
        "clean nested signed SHA256SUMS bundle must verify"
    );

    // 2. Unlisted lexically-first 00-extra.yaml in SHA256SUMS.txt bundle MUST fail
    //    verify AND adopt (before any provider call).
    let extra_dir = tmp.path().join("extra_yaml_dir");
    fs::create_dir_all(&extra_dir).unwrap();
    fs::write(extra_dir.join("vault.yaml"), valid_payload).unwrap();
    fs::write(extra_dir.join("00-extra.yaml"), extra_payload).unwrap();
    fs::write(extra_dir.join("SHA256SUMS.txt"), sums_text).unwrap();
    fs::write(extra_dir.join("SHA256SUMS.txt.sig"), format!("{sig_b64}\n")).unwrap();

    assert!(
        verify_bundle_directory(&extra_dir, Some(&pub_b64), true, true).is_err(),
        "verify_bundle_directory strict accepted unlisted 00-extra.yaml"
    );
    assert!(
        verify_bundle_directory(&extra_dir, None, false, false).is_err(),
        "verify_bundle_directory non-strict accepted unlisted 00-extra.yaml"
    );
    let v_extra = run_km(
        tmp.path(),
        &[
            "verify",
            extra_dir.to_str().unwrap(),
            "--strict",
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert_ne!(
        v_extra.code, 0,
        "CLI verify --strict accepted unlisted 00-extra.yaml: {}",
        v_extra.stdout
    );
    let a_extra_mock = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "adopt",
            extra_dir.to_str().unwrap(),
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert_ne!(
        a_extra_mock.code, 0,
        "CLI adopt (mock) accepted unlisted 00-extra.yaml: {}",
        a_extra_mock.stdout
    );
    let a_extra_kpr = run_km(
        tmp.path(),
        &[
            "--provider",
            "kpr",
            "adopt",
            extra_dir.to_str().unwrap(),
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--auto-approve",
        ],
    );
    assert_ne!(
        a_extra_kpr.code, 0,
        "CLI adopt (kpr) accepted unlisted 00-extra.yaml: {}",
        a_extra_kpr.stdout
    );
    assert!(
        a_extra_kpr.stderr.to_ascii_lowercase().contains("extra")
            || a_extra_kpr.stderr.to_ascii_lowercase().contains("unlisted"),
        "expected adopt (kpr) to fail on extra file before provider connect, got: {}",
        a_extra_kpr.stderr
    );

    // 3. Unexpected empty subdirectory in SHA256SUMS.txt bundle MUST fail
    let subdir_dir = tmp.path().join("extra_subdir_dir");
    fs::create_dir_all(subdir_dir.join("unexpected_sub")).unwrap();
    fs::write(subdir_dir.join("vault.yaml"), valid_payload).unwrap();
    fs::write(subdir_dir.join("SHA256SUMS.txt"), sums_text).unwrap();
    fs::write(subdir_dir.join("SHA256SUMS.txt.sig"), format!("{sig_b64}\n")).unwrap();
    assert!(
        verify_bundle_directory(&subdir_dir, Some(&pub_b64), true, true).is_err(),
        "verify_bundle_directory accepted unexpected subdirectory"
    );

    // 4. Unexpected file inside allowed nested subdir MUST fail
    let nested_extra_dir = tmp.path().join("nested_extra_dir");
    fs::create_dir_all(nested_extra_dir.join("manifests")).unwrap();
    fs::write(nested_extra_dir.join("manifests/vault.yaml"), valid_payload).unwrap();
    fs::write(nested_extra_dir.join("manifests/00-extra.yaml"), extra_payload).unwrap();
    fs::write(
        nested_extra_dir.join("SHA256SUMS.txt"),
        nested_bundle["sha256sums"].as_str().unwrap(),
    )
    .unwrap();
    fs::write(
        nested_extra_dir.join("SHA256SUMS.txt.sig"),
        format!("{}\n", nested_bundle["signature_b64"].as_str().unwrap()),
    )
    .unwrap();
    assert!(
        verify_bundle_directory(&nested_extra_dir, Some(&pub_b64), true, true).is_err(),
        "verify_bundle_directory accepted nested unlisted 00-extra.yaml"
    );

    // 5. Unexpected extra symlink inside SHA256SUMS.txt bundle MUST fail
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_extra_dir = tmp.path().join("sym_extra_dir");
        fs::create_dir_all(&sym_extra_dir).unwrap();
        let outside = tmp.path().join("outside_extra.yaml");
        fs::write(&outside, extra_payload).unwrap();
        fs::write(sym_extra_dir.join("vault.yaml"), valid_payload).unwrap();
        symlink(&outside, sym_extra_dir.join("00-extra.yaml")).unwrap();
        fs::write(sym_extra_dir.join("SHA256SUMS.txt"), sums_text).unwrap();
        fs::write(
            sym_extra_dir.join("SHA256SUMS.txt.sig"),
            format!("{sig_b64}\n"),
        )
        .unwrap();
        assert!(
            verify_bundle_directory(&sym_extra_dir, Some(&pub_b64), true, true).is_err(),
            "verify_bundle_directory accepted unlisted symlink"
        );
    }

    // 6. Both SHA256SUMS.txt.sig and SHA256SUMS.txt.minisig present MUST fail
    let dual_sig_dir = tmp.path().join("dual_sig_dir");
    fs::create_dir_all(&dual_sig_dir).unwrap();
    fs::write(dual_sig_dir.join("vault.yaml"), valid_payload).unwrap();
    fs::write(dual_sig_dir.join("SHA256SUMS.txt"), sums_text).unwrap();
    fs::write(
        dual_sig_dir.join("SHA256SUMS.txt.sig"),
        format!("{sig_b64}\n"),
    )
    .unwrap();
    fs::write(dual_sig_dir.join("SHA256SUMS.txt.minisig"), "bogus\n").unwrap();
    assert!(
        verify_bundle_directory(&dual_sig_dir, Some(&pub_b64), true, true).is_err(),
        "verify_bundle_directory accepted dual signature sidecars"
    );

    // 7. Duplicate and case-alias entries in SHA256SUMS.txt MUST fail
    let dup_sums_dir = tmp.path().join("dup_sums_dir");
    fs::create_dir_all(&dup_sums_dir).unwrap();
    fs::write(dup_sums_dir.join("vault.yaml"), valid_payload).unwrap();
    let dup_sums = format!("{sums_text}{sums_text}");
    fs::write(dup_sums_dir.join("SHA256SUMS.txt"), &dup_sums).unwrap();
    assert!(
        verify_bundle_directory(&dup_sums_dir, None, false, false).is_err(),
        "verify_bundle_directory accepted duplicate SHA256SUMS.txt entries"
    );

    let alias_sums_dir = tmp.path().join("alias_sums_dir");
    fs::create_dir_all(&alias_sums_dir).unwrap();
    fs::write(alias_sums_dir.join("vault.yaml"), valid_payload).unwrap();
    let digest = hex::encode(Sha256::digest(valid_payload));
    fs::write(
        alias_sums_dir.join("SHA256SUMS.txt"),
        format!("{digest}  vault.yaml\n{digest}  Vault.yaml\n"),
    )
    .unwrap();
    assert!(
        verify_bundle_directory(&alias_sums_dir, None, false, false).is_err(),
        "verify_bundle_directory accepted case-colliding SHA256SUMS.txt entries"
    );

    // 8. Signed bundle.json directory with unlisted 00-extra.yaml MUST fail
    let bjson_extra_dir = tmp.path().join("bjson_extra_dir");
    fs::create_dir_all(&bjson_extra_dir).unwrap();
    fs::write(
        bjson_extra_dir.join("bundle.json"),
        serde_json::to_string_pretty(&signed_bundle).unwrap(),
    )
    .unwrap();
    fs::write(bjson_extra_dir.join("00-extra.yaml"), extra_payload).unwrap();
    assert!(
        verify_bundle_directory(&bjson_extra_dir, Some(&pub_b64), true, true).is_err(),
        "verify_bundle_directory accepted unlisted 00-extra.yaml next to bundle.json"
    );
    let a_bjson_extra = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "adopt",
            bjson_extra_dir.to_str().unwrap(),
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert_ne!(
        a_bjson_extra.code, 0,
        "CLI adopt accepted unlisted 00-extra.yaml next to bundle.json: {}",
        a_bjson_extra.stdout
    );

    // 9. Clean signed bundle.json directory MUST still pass verify & adopt
    let bjson_clean_dir = tmp.path().join("bjson_clean_dir");
    fs::create_dir_all(&bjson_clean_dir).unwrap();
    fs::write(
        bjson_clean_dir.join("bundle.json"),
        serde_json::to_string_pretty(&signed_bundle).unwrap(),
    )
    .unwrap();
    assert!(
        verify_bundle_directory(&bjson_clean_dir, Some(&pub_b64), true, true).is_ok(),
        "clean signed bundle.json directory must verify"
    );
    let bjson_out = tmp.path().join("bjson_adopted.yaml");
    let a_bjson_clean = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "adopt",
            bjson_clean_dir.to_str().unwrap(),
            "--signature-pubkey",
            real_pub.to_str().unwrap(),
            "--output",
            bjson_out.to_str().unwrap(),
        ],
    );
    assert_eq!(a_bjson_clean.code, 0, "stderr: {}", a_bjson_clean.stderr);
    let bjson_adopted_yaml = fs::read_to_string(&bjson_out).expect("bjson adopted output");
    assert!(
        bjson_adopted_yaml.contains("leg.rec"),
        "expected leg.rec in bundle.json adopt output:\n{bjson_adopted_yaml}"
    );
}
