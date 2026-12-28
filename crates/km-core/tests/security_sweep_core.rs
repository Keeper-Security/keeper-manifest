//! Security sweep regression tests for `km-core` and `km-schema` hardening.
#![allow(clippy::disallowed_methods)]

use km_core::governance::{append_audit_chain_entry, validate_webhook_url};
use km_core::{
    compute_any_family_plan, compute_vault_diff, encode_marker, holds_secret, redact_str,
    ApplyCheckpoint,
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
        "data": [{ "remote_key": "DB_PASS", "keeper_uid_ref": "AAAAAAAAAAAAAAAAAAAAAQ" }]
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
        owned: false,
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

#[test]
fn secret_scan_rejects_inline_ref_and_pragma_bypasses() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bypass_file = dir.path().join("bypass.yaml");
    std::fs::write(
        &bypass_file,
        concat!(
            "AWS_KEY=AKIAIOSFODNN7EXAMPLE # _ksm_ref\n",
            "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789 # pragma: allowlist secret\n",
            "{\"secret_ksm_ref\": \"UID:password\", \"AWS_KEY\": \"AKIAIOSFODNN7EXAMPLE\"}\n",
            "password_ksm_ref: \"keeper://abc123/field/password\"\n",
            "  value_env_ref: OPS_PASSWORD\n",
        ),
    )
    .expect("write bypass.yaml");

    let scan = km_core::governance::scan_for_plaintext_secrets(dir.path()).expect("scan");
    let findings = scan["findings"].as_array().expect("findings array");
    let lines: Vec<u64> = findings
        .iter()
        .filter_map(|f| f.get("line").and_then(serde_json::Value::as_u64))
        .collect();
    assert!(lines.contains(&1), "inline '# _ksm_ref' bypass must be flagged: {findings:?}");
    assert!(
        lines.contains(&2),
        "inline '# pragma: allowlist secret' bypass must be flagged: {findings:?}"
    );
    assert!(
        lines.contains(&3),
        "sibling JSON '_ksm_ref' bypass must be flagged: {findings:?}"
    );
    assert!(!lines.contains(&4), "standalone password_ksm_ref must be skipped: {findings:?}");
    assert!(!lines.contains(&5), "standalone value_env_ref must be skipped: {findings:?}");
}

#[test]
fn webhook_url_rejects_fragment_and_fails_closed_on_dns_error() {
    assert!(validate_webhook_url("https://hooks.slack.com/services/T/B/X#frag").is_err());
    assert!(validate_webhook_url("https://nonexistent.invalid.example-km-test.local/hook").is_err());
}

#[test]
fn sharing_diff_fails_closed_on_duplicate_live_shared_folder_names() {
    let doc = serde_json::json!({
        "schema": "keeper-vault-sharing.v1",
        "name": "test-sharing",
        "shared_folders": [
            { "uid_ref": "sf.ops", "name": "Ops Shared" }
        ]
    });
    let live = serde_json::json!({
        "shared_folders": [
            { "shared_folder_uid": "UID_A", "name": "Ops Shared" },
            { "shared_folder_uid": "UID_B", "name": "Ops Shared" }
        ]
    });
    let plan = km_core::domains_vault_sharing_drive::compute_slice1_family_plan(
        "keeper-vault-sharing.v1",
        &doc,
        &live,
        "test-sharing",
        false,
        false,
    )
    .expect("plan should succeed with conflict")
    .expect("family should match");
    let conflicts = plan.conflicts();
    assert!(
        conflicts
            .iter()
            .any(|c| c.kind == ChangeKind::Conflict && c.resource_type == "sharing_shared_folder"),
        "duplicate live shared_folder names must produce Conflict, got: {:?}",
        conflicts
    );
}

#[test]
fn k8s_eso_c321_c331_c315_core_security_parity() {
    use km_core::domains_remaining::{
        is_canonical_keeper_uid, k8s_eso_bridge_name, verify_k8s_eso_retarget_allowed,
        verify_k8s_eso_target_secret_safe, K8S_ESO_MANAGED_BY_VALUE,
        K8S_ESO_OWNERSHIP_LABEL_KEY, K8S_ESO_TARGET_SECRET_ANNOTATION,
    };

    // C321: reject non-canonical keeper_uid_ref
    assert!(is_canonical_keeper_uid("AAAAAAAAAAAAAAAAAAAAAQ"));
    assert!(!is_canonical_keeper_uid("UID1"));
    assert!(!is_canonical_keeper_uid("keeper-vault:records:rec.acme.db"));
    assert!(!is_canonical_keeper_uid("AAAAAAAAAAAAAAAAAAAAAB")); // invalid last base64url char

    let bad_uid_doc = json!({
        "schema": "keeper-k8s-eso.v1",
        "eso_stores": [{
            "name": "ksm-store",
            "ks_uid": "ksm-sec",
            "namespace": "external-secrets",
            "allowed_namespaces": ["prod"]
        }],
        "external_secrets": [{
            "name": "app-db",
            "store_ref": "ksm-store",
            "namespace": "prod",
            "target_k8s_secret": "app-db",
            "data": [{ "remote_key": "DB_PASS", "keeper_uid_ref": "not-a-22-char-uid" }]
        }]
    });
    assert!(compute_any_family_plan("keeper-k8s-eso.v1", &bad_uid_doc, &json!({}), "eso", false, false).is_err());

    // C331/C369: deterministic 96-bit (24-hex) SHA-256 bridge name prevents punctuation,
    // truncation, and 32-bit birthday collisions while staying <= 63 DNS label chars.
    let n_dot = k8s_eso_bridge_name("app.db");
    let n_dash = k8s_eso_bridge_name("app-db");
    assert_ne!(n_dot, n_dash);
    assert_eq!(n_dot, k8s_eso_bridge_name("app.db"));
    assert!(n_dot.len() <= 63 && n_dash.len() <= 63);
    assert!(n_dot.ends_with("-ksm") && n_dash.ends_with("-ksm"));

    let assert_24hex_suffix = |name: &str| {
        let stem = name.strip_suffix("-ksm").expect("must end with -ksm");
        let suffix = stem.rsplit('-').next().expect("must contain hex suffix");
        assert_eq!(suffix.len(), 24, "expected 24-hex suffix in {name}");
        assert!(
            suffix.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "suffix must be lowercase hex in {name}"
        );
    };
    assert_24hex_suffix(&n_dot);
    assert_24hex_suffix(&n_dash);

    let long_a = format!("{}a", "x".repeat(65));
    let long_b = format!("{}b", "x".repeat(65));
    let bridge_a = k8s_eso_bridge_name(&long_a);
    let bridge_b = k8s_eso_bridge_name(&long_b);
    assert_ne!(bridge_a, bridge_b);
    assert!(bridge_a.len() <= 63 && bridge_b.len() <= 63);
    assert_24hex_suffix(&bridge_a);
    assert_24hex_suffix(&bridge_b);

    // C369 holdout: pair that collided under legacy 8-hex SHA-256 suffix.
    let pair_a = format!("{}-20506", "a".repeat(48));
    let pair_b = format!("{}-108645", "a".repeat(48));
    let bridge_pair_a = k8s_eso_bridge_name(&pair_a);
    let bridge_pair_b = k8s_eso_bridge_name(&pair_b);
    assert_ne!(bridge_pair_a, bridge_pair_b);
    assert!(bridge_pair_a.len() <= 63 && bridge_pair_b.len() <= 63);
    assert_24hex_suffix(&bridge_pair_a);
    assert_24hex_suffix(&bridge_pair_b);

    // C331: adopt_existing_secret=true does NOT permit retargeting an already-managed ExternalSecret
    let retarget_doc = json!({
        "schema": "keeper-k8s-eso.v1",
        "eso_stores": [{
            "name": "ksm-store",
            "ks_uid": "ksm-sec",
            "namespace": "external-secrets",
            "allowed_namespaces": ["prod"]
        }],
        "external_secrets": [{
            "name": "app-db",
            "store_ref": "ksm-store",
            "namespace": "prod",
            "target_k8s_secret": "different-target",
            "adopt_existing_secret": true,
            "data": [{ "remote_key": "DB_PASS", "keeper_uid_ref": "AAAAAAAAAAAAAAAAAAAAAQ" }]
        }]
    });
    let live_es = json!({
        "items": [{
            "apiVersion": "external-secrets.io/v1",
            "kind": "ExternalSecret",
            "metadata": {
                "name": "app-db",
                "namespace": "prod",
                "uid": "es-uid-1",
                "labels": { K8S_ESO_OWNERSHIP_LABEL_KEY: K8S_ESO_MANAGED_BY_VALUE },
                "annotations": { K8S_ESO_TARGET_SECRET_ANNOTATION: "original-target" }
            },
            "spec": {
                "secretStoreRef": { "name": "ksm-store", "kind": "ClusterSecretStore" },
                "target": { "name": "original-target", "creationPolicy": "Owner" },
                "data": [{ "secretKey": "DB_PASS", "remoteRef": { "key": "AAAAAAAAAAAAAAAAAAAAAQ" } }]
            }
        }]
    });
    assert!(compute_any_family_plan("keeper-k8s-eso.v1", &retarget_doc, &live_es, "eso", false, false).is_err());
    assert!(verify_k8s_eso_retarget_allowed(live_es["items"][0].as_object().unwrap(), "different-target").is_err());
    assert!(verify_k8s_eso_retarget_allowed(live_es["items"][0].as_object().unwrap(), "original-target").is_ok());

    // C315: forged label on Secret rejected on CREATE (unless adopt_existing_secret=true) and on UPDATE
    let forged_secret = json!({
        "kind": "Secret",
        "metadata": {
            "name": "app-db",
            "namespace": "prod",
            "labels": { K8S_ESO_OWNERSHIP_LABEL_KEY: K8S_ESO_MANAGED_BY_VALUE }
        }
    });
    assert!(verify_k8s_eso_target_secret_safe(true, "app-db", "prod", "app-db", false, None, Some(&forged_secret)).is_err());
    assert!(verify_k8s_eso_target_secret_safe(true, "app-db", "prod", "app-db", true, None, Some(&forged_secret)).is_ok());
    assert!(verify_k8s_eso_target_secret_safe(false, "app-db", "prod", "app-db", false, Some("es-uid-1"), Some(&forged_secret)).is_err());

    let wrong_owner_secret = json!({
        "kind": "Secret",
        "metadata": {
            "name": "app-db",
            "namespace": "prod",
            "ownerReferences": [{ "kind": "ExternalSecret", "name": "app-db", "uid": "other-uid" }]
        }
    });
    assert!(verify_k8s_eso_target_secret_safe(false, "app-db", "prod", "app-db", true, Some("es-uid-1"), Some(&wrong_owner_secret)).is_err());

    let valid_owner_secret = json!({
        "kind": "Secret",
        "metadata": {
            "name": "app-db",
            "namespace": "prod",
            "ownerReferences": [{ "kind": "ExternalSecret", "name": "app-db", "uid": "es-uid-1" }]
        }
    });
    assert!(verify_k8s_eso_target_secret_safe(false, "app-db", "prod", "app-db", false, Some("es-uid-1"), Some(&valid_owner_secret)).is_ok());
}

#[test]
fn scim_c328_structural_parity_and_no_blind_update() {
    let doc = json!({
        "schema": "keeper-scim.v1",
        "name": "acme-scim",
        "nodes": [
            { "uid_ref": "node.eng", "name": "Engineering", "parent_uid_ref": "100" }
        ],
        "roles": [
            { "uid_ref": "role.dev", "name": "Developers", "node_uid_ref": "node.eng" }
        ],
        "users": [
            { "uid_ref": "user.alice", "email": "alice@acme.example", "node_uid_ref": "node.eng" }
        ],
        "endpoints": [
            { "uid_ref": "scim.push.eng", "node_id": "200", "source": "record", "prefix": "eng" }
        ]
    });

    // 1. Missing live node / missing endpoint -> Create, NEVER blind Update
    let empty_plan =
        compute_any_family_plan("keeper-scim.v1", &doc, &json!({}), "acme-scim", false, false)
            .unwrap();
    let push_ch = empty_plan
        .changes
        .iter()
        .find(|c| c.resource_type == "scim_push")
        .unwrap();
    assert_eq!(push_ch.kind, ChangeKind::Create);
    assert!(empty_plan
        .changes
        .iter()
        .filter(|c| c.resource_type != "scim_push")
        .all(|c| c.kind == ChangeKind::Create));

    // 2. Unrelated same-name node with right parent but no uid_ref -> Conflict (no silent adoption)
    let unbound_live = json!({
        "nodes": [
            { "node_id": "100", "name": "Root", "is_root": true },
            { "node_id": "200", "name": "Engineering", "parent_id": "100" }
        ],
        "roles": [],
        "users": []
    });
    let unbound_plan =
        compute_any_family_plan("keeper-scim.v1", &doc, &unbound_live, "acme-scim", false, false)
            .unwrap();
    let node_ch = unbound_plan
        .changes
        .iter()
        .find(|c| c.uid_ref.as_deref() == Some("node.eng"))
        .unwrap();
    assert_eq!(node_ch.kind, ChangeKind::Conflict);

    // 3. Same-name node with wrong parent -> Conflict
    let wrong_parent_live = json!({
        "nodes": [
            { "node_id": "100", "name": "Root", "is_root": true },
            { "node_id": "999", "name": "Other", "parent_id": "100" },
            { "node_id": "200", "name": "Engineering", "parent_id": "999", "uid_ref": "node.eng" }
        ]
    });
    let wp_plan = compute_any_family_plan(
        "keeper-scim.v1",
        &doc,
        &wrong_parent_live,
        "acme-scim",
        false,
        false,
    )
    .unwrap();
    let wp_node = wp_plan
        .changes
        .iter()
        .find(|c| c.uid_ref.as_deref() == Some("node.eng"))
        .unwrap();
    assert_eq!(wp_node.kind, ChangeKind::Conflict);

    // 4. Exact bound ID + matching uid_ref + matching parent -> Noop
    let bound_live = json!({
        "nodes": [
            { "node_id": "100", "name": "Root", "is_root": true },
            { "node_id": "200", "name": "Engineering", "parent_id": "100", "uid_ref": "node.eng" }
        ],
        "roles": [
            { "role_id": "300", "name": "Developers", "node_id": "200", "uid_ref": "role.dev" }
        ],
        "users": [
            { "enterprise_user_id": "400", "email": "alice@acme.example", "node_id": "200", "uid_ref": "user.alice" }
        ],
        "endpoints": {
            "500": { "node_id": "200", "prefix": "eng", "active": true, "uid_ref": "scim.push.eng" }
        }
    });
    let bound_plan =
        compute_any_family_plan("keeper-scim.v1", &doc, &bound_live, "acme-scim", false, false)
            .unwrap();
    assert!(
        bound_plan.changes.iter().all(|c| c.kind == ChangeKind::Noop),
        "expected all Noop for exact bound live state, got: {:?}",
        bound_plan.changes
    );
}

#[test]
fn redact_str_and_format_url_origin_scrub_spiffe_and_url_bearer_tokens() {
    use km_core::format_url_origin;

    assert_eq!(
        format_url_origin("https://user:pass@hooks.example.com:8443/services/T1/B2/SECRET?token=abc#frag"),
        "https://hooks.example.com:8443"
    );
    assert_eq!(
        format_url_origin("spiffe://user:pass@acme.internal/ns/prod/token/superSecret123?k=v#h"),
        "spiffe://acme.internal"
    );

    let spiffe_cases = [
        ("spiffe://alice:s3cr3tPass@acme.internal/ns/prod/sa/app", "s3cr3tPass"),
        ("spiffe://acme.internal/ns/prod/sa/app?token=spiffeTok999", "spiffeTok999"),
        ("spiffe://acme.internal/ns/prod/sa/app#fragSecret888", "fragSecret888"),
        ("spiffe://acme.internal/token/bearerPathSecret777", "bearerPathSecret777"),
        ("spiffe://acme.internal/ns/prod/0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"),
    ];
    for (raw, leak) in spiffe_cases {
        let out = redact_str(raw);
        assert!(!out.contains(leak), "redact_str leaked '{leak}' in spiffe URI: {out}");
        assert!(out.contains("spiffe://acme.internal"), "origin should be preserved in: {out}");
    }
    // Safe SPIFFE IDs remain readable.
    assert_eq!(
        redact_str("spiffe://acme.internal/ns/prod/sa/payments"),
        "spiffe://acme.internal/ns/prod/sa/payments"
    );

    // Generic URL query and path-bearer tokens
    let url_cases = [
        ("https://api.example.com/v1/items?access_token=myAccessTok123&page=2", "myAccessTok123"),
        ("https://api.example.com/v1/items?x-amz-signature=sigHexValue999", "sigHexValue999"),
        ("https://hooks.slack.com/services/T01/B02/SECRETWEBHOOKVALUE", "SECRETWEBHOOKVALUE"),
        ("https://example.com/webhooks/myWebhookPathBearer", "myWebhookPathBearer"),
        ("https://example.com/api/token/pathTokenValue456", "pathTokenValue456"),
    ];
    for (raw, leak) in url_cases {
        let out = redact_str(raw);
        assert!(!out.contains(leak), "redact_str leaked '{leak}' in URL: {out}");
    }
}

#[test]
fn ots_re_case_insensitive_and_holds_secret_parity() {
    let key = "share_key_example_01";
    assert!(key.len() >= 16);

    for url in [
        format!("https://keepersecurity.com#{key}"),
        format!("https://keepersecurity.com/#{key}"),
        format!("HTTPS://KEEPERSECURITY.EU/vault/share#{key}"),
        format!("Http://Share.KeeperSecurity.Com#{key}"),
    ] {
        let out = redact_str(&url);
        assert!(!out.contains(key), "share-link fragment leaked in: {out}");
        assert!(holds_secret(&json!(url)), "expected holds_secret=true for: {url}");
    }

    // Short fragment (<16 chars) and unrelated host remain untouched.
    assert!(!holds_secret(&json!("https://keepersecurity.com#short")));
    assert!(!holds_secret(&json!(format!("https://example.invalid/path#{key}"))));

    // URL userinfo, otpauth:// secret, PEM private key, and token formats.
    let gh_tok = format!("ghp_{}", "a".repeat(36));
    let aws_tok = format!("AKIA{}", "0".repeat(16));
    let k_tok = format!("US:{}", "A".repeat(22));
    for s in [
        "https://demo_user:demo_pass@example.invalid/app".to_string(),
        "otpauth://totp/Example:user?secret=AAAAAAAAAAAAAAAA&issuer=Example".to_string(),
        "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----".to_string(),
        gh_tok,
        aws_tok,
        k_tok,
    ] {
        assert!(holds_secret(&json!(s)), "expected holds_secret=true for synthetic secret sample");
    }

    // Bare 22-char Keeper UID must NOT be treated as a secret.
    let uid = "uid_example_0123456789";
    assert_eq!(uid.len(), 22);
    assert!(!holds_secret(&json!(uid)));
    assert!(!holds_secret(&json!({"uid": uid, "url": "https://example.invalid/safe"})));

    // Nested objects and arrays propagate holds_secret.
    assert!(holds_secret(&json!({"nested": [{"url": format!("https://keepersecurity.com#{key}")}]})));
    assert!(!holds_secret(&json!(null)));
    assert!(!holds_secret(&json!(true)));
    assert!(!holds_secret(&json!(42)));
}

#[test]
fn redaction_covers_db_urls_pgp_blocks_encoded_ots_query_keys_and_marker() {
    // (a) Non-HTTP userinfo schemes
    for (raw, leak) in [
        ("postgres://app_user:db_pass_1@db.example.invalid/prod", "db_pass_1"),
        ("mysql://admin:my_pass_2@db.example.invalid/app", "my_pass_2"),
        ("mongodb+srv://svc:mongo_pw_3@cluster.example.invalid/x", "mongo_pw_3"),
        ("redis://default:redis_pw_4@cache.example.invalid:6379", "redis_pw_4"),
        ("amqp://mq:amqp_pw_5@broker.example.invalid/%2f", "amqp_pw_5"),
        ("sftp://u:sftp_pw_6@files.example.invalid/in", "sftp_pw_6"),
        ("ssh://ops:ssh_pw_7@host.example.invalid", "ssh_pw_7"),
        ("ldap://cn=admin:ldap_pw_8@dir.example.invalid", "ldap_pw_8"),
    ] {
        let out = redact_str(raw);
        assert!(!out.contains(leak), "userinfo leaked for {raw}: {out}");
        assert!(holds_secret(&json!(raw)), "expected holds_secret=true for {raw}");
    }

    // (b) PGP private key block
    let pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic-pgp-body\n-----END PGP PRIVATE KEY BLOCK-----";
    assert!(!redact_str(pgp).contains("synthetic-pgp-body"));
    assert!(holds_secret(&json!(pgp)));

    // (c) Encoded `+`/`/`/`%` OTS fragment + custom-host high-entropy fragment
    let enc_ots = "https://keepersecurity.com/share#abc+def/123456%2B7890";
    assert!(!redact_str(enc_ots).contains("123456%2B7890"));
    assert!(holds_secret(&json!(enc_ots)));
    let custom_frag = "https://vault.example.invalid/share#AbCdEfGhIjKl+12/34=56";
    assert!(holds_secret(&json!(custom_frag)));
    assert!(!holds_secret(&json!("https://docs.example.invalid/guide#getting-started-overview")));

    // (d) Expanded query secret keys
    for (raw, leak) in [
        ("https://example.invalid/cb?private_key=pk_val_123", "pk_val_123"),
        ("https://example.invalid/cb?totp=123456", "123456"),
        ("https://example.invalid/cb?otp=654321", "654321"),
        ("https://example.invalid/cb?session_token=sess_val_abc", "sess_val_abc"),
        ("https://example.invalid/cb?ksm_token=ksm_val_xyz", "ksm_val_xyz"),
    ] {
        let out = redact_str(raw);
        assert!(!out.contains(leak), "query secret leaked for {raw}: {out}");
    }

    // (e) `keeper_declarative_manager` scrubbed for embedded secrets and ANSI/BiDi
    let val = json!({
        "keeper_declarative_manager": {
            "manifest": "ok\u{202E}\u{1b}[31m",
            "note": "postgres://u:secret_in_marker@db.example.invalid/x"
        }
    });
    let redacted = km_core::redact_value(&val);
    let marker = &redacted["keeper_declarative_manager"];
    assert!(!marker["note"].as_str().unwrap().contains("secret_in_marker"));
    assert!(!marker["manifest"].as_str().unwrap().contains('\u{202E}'));
    assert!(!marker["manifest"].as_str().unwrap().contains('\u{1b}'));

    // Bare 22-char Keeper UID remains non-secret.
    let uid = "AbCdEf0123456789_-xyZw";
    assert_eq!(uid.len(), 22);
    assert!(!holds_secret(&json!(uid)));
}

#[test]
fn vault_trash_conflict_and_no_cross_ref_title_fallback() {
    let manifest_doc = json!({
        "schema": "keeper-vault.v1",
        "name": "m-trash",
        "records": [
            { "uid_ref": "app_rec", "type": "login", "title": "Prod App" }
        ]
    });
    let vm = km_schema::VaultManifestV1::from_document(&manifest_doc).expect("parse vm");

    // 1. Live record has same title but different marker uid_ref -> MUST NOT fall back by title.
    let other_live = vec![LiveRecord {
        keeper_uid: "LIVE_OTHER_1".to_string(),
        title: "Prod App".to_string(),
        resource_type: "login".to_string(),
        marker: Some(
            json!({
                "manager": "keeper-manifest",
                "version": "1",
                "manifest": "other-manifest",
                "uid_ref": "different_ref"
            })
            .as_object()
            .unwrap()
            .clone(),
        ),
        payload: json!({ "title": "Prod App", "type": "login" })
            .as_object()
            .unwrap()
            .clone(),
        folder_uid: None,
        owned: true,
    }];
    let mut changes =
        km_core::compute_vault_diff(&vm, &other_live, "m-trash", false, false).expect("diff");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, ChangeKind::Create);

    // 2. Trashed record matching desired uid_ref / title -> Conflict (exit 4) with restore hint.
    let trashed = vec![(
        "TRASH_UID_99".to_string(),
        "login".to_string(),
        "Prod App".to_string(),
        Some("app_rec".to_string()),
    )];
    km_core::apply_vault_trash_conflicts(
        &vm,
        &km_core::TrashObservation::Verified(trashed),
        &mut changes,
    );
    assert_eq!(changes[0].kind, ChangeKind::Conflict);
    let reason = changes[0].reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("trash restore TRASH_UID_99"),
        "expected trash restore hint, got: {reason}"
    );
    let plan = km_core::Plan::new("m-trash", changes, vec![]);
    assert_eq!(plan.exit_code(), 4);

    // 2b. Unavailable Trash observation fails closed for CREATE (exit 4) with redacted reason.
    let mut unavail_changes =
        km_core::compute_vault_diff(&vm, &other_live, "m-trash", false, false).expect("diff");
    assert_eq!(unavail_changes[0].kind, ChangeKind::Create);
    km_core::apply_vault_trash_conflicts(
        &vm,
        &km_core::TrashObservation::Unavailable(
            "api_denied token=SYNTHETIC_SECRET_TOKEN_XYZ".to_string(),
        ),
        &mut unavail_changes,
    );
    let unavail_plan = km_core::Plan::new("m-trash", unavail_changes, vec![]);
    assert_eq!(unavail_plan.creates().len(), 0);
    assert_eq!(unavail_plan.conflicts().len(), 1);
    assert_eq!(unavail_plan.exit_code(), 4);
    let unavail_reason = unavail_plan.conflicts()[0].reason.as_deref().unwrap_or("");
    assert!(
        unavail_reason.contains("cannot verify Keeper Trash:"),
        "expected cannot verify message, got: {unavail_reason}"
    );
    assert!(
        unavail_reason.contains("refusing to CREATE without verified Trash observation"),
        "expected fail-closed refusal message, got: {unavail_reason}"
    );
    assert!(
        !unavail_reason.contains("SYNTHETIC_SECRET_TOKEN_XYZ"),
        "secret token must be redacted from Trash unavailable reason, got: {unavail_reason}"
    );

    // 2c. Verified empty Trash allows CREATE without false conflict.
    let mut empty_verified_changes =
        km_core::compute_vault_diff(&vm, &other_live, "m-trash", false, false).expect("diff");
    km_core::apply_vault_trash_conflicts(
        &vm,
        &km_core::TrashObservation::Verified(Vec::new()),
        &mut empty_verified_changes,
    );
    let empty_verified_plan = km_core::Plan::new("m-trash", empty_verified_changes, vec![]);
    assert_eq!(empty_verified_plan.creates().len(), 1);
    assert_eq!(empty_verified_plan.conflicts().len(), 0);
    assert_eq!(empty_verified_plan.exit_code(), 2);

    // 2d. Zero-CREATE plans (Noop / Update / Delete) are NOT falsely blocked by Unavailable Trash.
    let mut no_create_changes = vec![
        km_core::Change::new(ChangeKind::Noop, Some("r_noop".into()), "login", "Noop"),
        km_core::Change::new(ChangeKind::Update, Some("r_upd".into()), "login", "Upd"),
        km_core::Change::new(ChangeKind::Delete, Some("r_del".into()), "login", "Del"),
    ];
    km_core::apply_vault_trash_conflicts(
        &vm,
        &km_core::TrashObservation::Unavailable("HTTP 503".to_string()),
        &mut no_create_changes,
    );
    let no_create_plan = km_core::Plan::new("m-trash", no_create_changes, vec![]);
    assert_eq!(no_create_plan.conflicts().len(), 0);
    assert_eq!(no_create_plan.updates().len(), 1);
    assert_eq!(no_create_plan.deletes().len(), 1);
    assert_eq!(no_create_plan.noops().len(), 1);
    assert_eq!(no_create_plan.exit_code(), 2);

    let mut noop_only = vec![km_core::Change::new(
        ChangeKind::Noop,
        Some("r_noop".into()),
        "login",
        "Noop",
    )];
    km_core::apply_vault_trash_conflicts(
        &vm,
        &km_core::TrashObservation::Unavailable("HTTP 503".to_string()),
        &mut noop_only,
    );
    let noop_plan = km_core::Plan::new("m-trash", noop_only, vec![]);
    assert_eq!(noop_plan.conflicts().len(), 0);
    assert_eq!(noop_plan.exit_code(), 0);

    // 3. `_native_owner_verified=false` blocks update.
    let unv_live = vec![LiveRecord {
        keeper_uid: "LIVE_UNV_1".to_string(),
        title: "Prod App".to_string(),
        resource_type: "login".to_string(),
        marker: Some(
            json!({
                "manager": "keeper-manifest",
                "version": "1",
                "manifest": "m-trash",
                "uid_ref": "app_rec",
                "_native_owner_verified": false
            })
            .as_object()
            .unwrap()
            .clone(),
        ),
        payload: json!({ "title": "Prod App", "type": "login" })
            .as_object()
            .unwrap()
            .clone(),
        folder_uid: None,
        owned: true,
    }];
    let unv_changes =
        km_core::compute_vault_diff(&vm, &unv_live, "m-trash", true, false).expect("unv diff");
    assert_eq!(unv_changes[0].kind, ChangeKind::Conflict);
    assert!(unv_changes[0]
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("_native_owner_verified=false"));
}
