//! Security sweep regression tests for `km-core` and `km-schema` hardening.

use km_core::governance::{append_audit_chain_entry, validate_webhook_url};
use km_core::{
    compute_any_family_plan, compute_vault_diff, encode_marker, redact_str, ApplyCheckpoint,
    ChangeKind, LiveRecord,
};
use km_schema::VaultManifestV1;
use serde_json::{json, Map};

#[test]
fn k8s_eso_requires_allowed_namespaces_or_explicit_cluster_wide_opt_in() {
    let base_es = json!([{
        "name": "app-db",
        "store_ref": "ksm-store",
        "target_k8s_secret": "app-db", // pragma: allowlist secret
        "data": [{ "remote_key": "DB_PASS", "keeper_uid_ref": "UID1" }]
    }]);

    // 1. Neither allowed_namespaces nor allow_cluster_wide -> rejected
    let unrestricted = json!({
        "schema": "keeper-k8s-eso.v1",
        "eso_stores": [{ "name": "ksm-store", "ks_uid": "ksm-sec", "namespace": "external-secrets" }],
        "external_secrets": base_es
    });
    assert!(compute_any_family_plan(
        "keeper-k8s-eso.v1",
        &unrestricted,
        &json!({}),
        "eso",
        false,
        false
    )
    .is_err());

    // 2. Both allowed_namespaces and allow_cluster_wide: true -> rejected
    let both = json!({
        "schema": "keeper-k8s-eso.v1",
        "eso_stores": [{
            "name": "ksm-store",
            "ks_uid": "ksm-sec",
            "namespace": "external-secrets",
            "allowed_namespaces": ["prod"],
            "allow_cluster_wide": true
        }],
        "external_secrets": base_es
    });
    assert!(compute_any_family_plan("keeper-k8s-eso.v1", &both, &json!({}), "eso", false, false)
        .is_err());

    // 3. Scoped allowed_namespaces emits spec.conditions
    let scoped = json!({
        "schema": "keeper-k8s-eso.v1",
        "eso_stores": [{
            "name": "ksm-store",
            "ks_uid": "ksm-sec",
            "namespace": "external-secrets",
            "allowed_namespaces": ["prod", "staging"]
        }],
        "external_secrets": base_es
    });
    let plan = compute_any_family_plan("keeper-k8s-eso.v1", &scoped, &json!({}), "eso", false, false)
        .expect("scoped ESO store should plan");
    let store_change = plan
        .changes
        .iter()
        .find(|c| c.resource_type == "ClusterSecretStore")
        .expect("ClusterSecretStore change");
    assert_eq!(
        store_change.after["spec"]["conditions"],
        json!([{ "namespaces": ["prod", "staging"] }])
    );

    // 4. Explicit allow_cluster_wide: true omits conditions
    let wide = json!({
        "schema": "keeper-k8s-eso.v1",
        "eso_stores": [{
            "name": "ksm-store",
            "ks_uid": "ksm-sec",
            "namespace": "external-secrets",
            "allow_cluster_wide": true
        }],
        "external_secrets": base_es
    });
    let wide_plan =
        compute_any_family_plan("keeper-k8s-eso.v1", &wide, &json!({}), "eso", false, false)
            .expect("explicit cluster-wide ESO store should plan");
    let wide_store = wide_plan
        .changes
        .iter()
        .find(|c| c.resource_type == "ClusterSecretStore")
        .unwrap();
    assert!(wide_store.after["spec"].get("conditions").is_none());
}

#[test]
fn automator_diff_refuses_duplicate_name_adoption_and_honors_explicit_id() {
    let doc = json!({
        "schema": "keeper-automator.v1",
        "automators": [{
            "uid_ref": "auto.main",
            "name": "Prod Automator",
            "enabled": true,
            "skills": ["device_approval"]
        }]
    });
    let dup_live = json!({
        "automators": [
            { "automator_id": "101", "name": "Prod Automator", "enabled": true, "skills": ["device_approval"] },
            { "automator_id": "202", "name": "Prod Automator", "enabled": true, "skills": ["device_approval"] }
        ]
    });
    let dup_plan = compute_any_family_plan(
        "keeper-automator.v1",
        &doc,
        &dup_live,
        "auto",
        false,
        false,
    )
    .expect("plan");
    let first = dup_plan
        .changes
        .iter()
        .find(|c| c.uid_ref.as_deref() == Some("auto.main"))
        .unwrap();
    assert_eq!(first.kind, ChangeKind::Conflict);
    assert!(first.reason.as_deref().unwrap_or("").contains("ambiguous"));

    // Explicit missing automator_id must NOT fall back to matching by name.
    let explicit_doc = json!({
        "schema": "keeper-automator.v1",
        "automators": [{
            "uid_ref": "auto.main",
            "automator_id": "999",
            "name": "Prod Automator",
            "enabled": true,
            "skills": ["device_approval"]
        }]
    });
    let explicit_plan = compute_any_family_plan(
        "keeper-automator.v1",
        &explicit_doc,
        &dup_live,
        "auto",
        false,
        false,
    )
    .expect("plan");
    let exp_ch = explicit_plan
        .changes
        .iter()
        .find(|c| c.uid_ref.as_deref() == Some("auto.main"))
        .unwrap();
    assert_eq!(exp_ch.kind, ChangeKind::Conflict);
    assert!(exp_ch.reason.as_deref().unwrap_or("").contains("999"));
}

#[test]
fn vault_orphan_diff_blocks_delete_when_owned_is_explicitly_false() {
    let empty_manifest = VaultManifestV1::from_document(&json!({
        "schema": "keeper-vault.v1",
        "records": []
    }))
    .unwrap();
    let foreign_live = vec![LiveRecord {
        keeper_uid: "FOREIGN_REC_1".to_string(),
        title: "Forged Marker Rec".to_string(),
        resource_type: "login".to_string(),
        folder_uid: None,
        payload: Map::new(),
        marker: Some(encode_marker("rec.forged", "acme-vault", "login", None)),
        owned: Some(false),
    }];
    let changes = compute_vault_diff(&empty_manifest, &foreign_live, "acme-vault", false, true)
        .expect("diff should succeed with conflict");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, ChangeKind::Conflict);
    assert!(changes[0]
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("owned=false"));
}

#[test]
fn webhook_url_rejects_embedded_userinfo_and_redact_str_masks_all_formats() {
    assert!(validate_webhook_url("https://user:pass@hooks.slack.com/services/T/B/X").is_err()); // pragma: allowlist secret

    let inputs = [
        ("{\"password\": \"s3cr3tVal\"}", "s3cr3tVal"),
        ("password=\"quotedSecret99\"", "quotedSecret99"),
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc123def456.sig999", "abc123def456"), // pragma: allowlist secret
        ("https://alice:hunter2@example.com/hook", "hunter2"), // pragma: allowlist secret
        ("aws key AKIAIOSFODNN7EXAMPLE leaked", "AKIAIOSFODNN7EXAMPLE"), // pragma: allowlist secret
        ("token ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"), // pragma: allowlist secret
        ("-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBgkqhkiG9w0BAQ\n-----END PRIVATE KEY-----", "MIIBVgIBADANBgkqhkiG9w0BAQ"), // pragma: allowlist secret
    ];
    for (raw, leak) in inputs {
        let out = redact_str(raw);
        assert!(!out.contains(leak), "redact_str leaked '{leak}' in: {out}");
    }
}

#[cfg(unix)]
#[test]
fn checkpoint_and_audit_log_reject_symlinks_and_set_0600() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let tmp = tempfile::tempdir().unwrap();
    let victim = tmp.path().join("victim.txt");
    std::fs::write(&victim, b"ORIGINAL").unwrap();

    // Symlinked checkpoint sidecar must not overwrite victim.
    let manifest = tmp.path().join("m.yaml");
    std::fs::write(&manifest, b"schema: keeper-vault.v1\n").unwrap();
    let cp_link = ApplyCheckpoint::sidecar_path(&manifest);
    symlink(&victim, &cp_link).unwrap();
    let mut cp = ApplyCheckpoint::load_or_new(&manifest, "m");
    cp.record_applied("rec.1");
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "ORIGINAL");

    // Symlinked audit log must fail closed.
    let audit_link = tmp.path().join("audit.jsonl");
    symlink(&victim, &audit_link).unwrap();
    assert!(append_audit_chain_entry(&audit_link, &json!({"action": "test"}), b"k").is_err());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "ORIGINAL");

    // Regular audit log gets mode 0600.
    let real_audit = tmp.path().join("real-audit.jsonl");
    append_audit_chain_entry(&real_audit, &json!({"action": "test"}), b"k").unwrap();
    let mode = std::fs::metadata(&real_audit).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn carbon_findings_secret_key_names_ots_fragment_and_flow_yaml_aliases() {
    use km_core::is_secret_key_name;
    for key in [
        "gcp_service_account_key",
        "ssh_key",
        "encryption_key",
        "hmac_key",
        "tree_key",
        "record_key",
        "authorization",
        "auth_header",
        "http_body",
        "cookie",
        "set_cookie",
    ] {
        assert!(is_secret_key_name(key), "expected '{key}' to be treated as secret");
    }

    // OTS `#fragment` key redacted
    let ots = "https://keepersecurity.com/vault/share#AbCdEfGhIjKlMnOpQrStUvWxYz012345";
    let redacted = redact_str(ots);
    assert!(
        !redacted.contains("AbCdEfGhIjKlMnOpQrStUvWxYz012345"),
        "OTS fragment leaked: {redacted}"
    );

    // Flow-mapping YAML alias immediately after ':' is counted against alias budget
    let mut bomb = String::from("a: &x 1\n");
    for i in 0..70 {
        bomb.push_str(&format!("k{i}: {{\"v\":*x}}\n"));
    }
    assert!(
        km_schema::parse_raw_manifest_text(&bomb, false).is_err(),
        "flow-mapping ': *x' aliases must trigger YAML alias budget"
    );
}
