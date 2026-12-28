//! Positive and negative tests for recursive unknown-field rejection,
//! typed-struct `deny_unknown_fields`, tightened schemas, and non-PAM field parity.

use km_core::compute_any_family_plan;
use km_schema::{
    KsmManifestV1, VaultManifestV1, reject_unknown_fields_recursive, validate_manifest_document,
};
use serde_json::{Value, json};

#[test]
fn typed_vault_and_ksm_structs_deny_unknown_fields() {
    let bad_vault = json!({
        "schema": "keeper-vault.v1",
        "unexpected_top": true,
        "records": []
    });
    assert!(VaultManifestV1::from_document(&bad_vault).is_err());

    let bad_vault_nested = json!({
        "schema": "keeper-vault.v1",
        "records": [{
            "uid_ref": "rec.1",
            "type": "login",
            "title": "Test",
            "fields": [{ "type": "password", "value": ["x"], "bogus_field_prop": 1 }]
        }]
    });
    assert!(VaultManifestV1::from_document(&bad_vault_nested).is_err());

    let bad_vault_record_extra = json!({
        "schema": "keeper-vault.v1",
        "records": [{
            "uid_ref": "rec.1",
            "type": "login",
            "title": "Test",
            "unplanned_record_key": "value"
        }]
    });
    let err = VaultManifestV1::from_document(&bad_vault_record_extra).unwrap_err();
    assert!(err.to_string().contains("records[0].unplanned_record_key"), "{err}");

    let bad_ksm = json!({
        "schema": "keeper-ksm.v1",
        "unexpected_ksm": 42
    });
    assert!(KsmManifestV1::from_document(&bad_ksm).is_err());

    let bad_ksm_app = json!({
        "schema": "keeper-ksm.v1",
        "apps": [{ "uid_ref": "app.1", "name": "Demo", "extra_app_key": "no" }]
    });
    assert!(KsmManifestV1::from_document(&bad_ksm_app).is_err());
}

#[test]
fn vault_shared_folders_and_keeper_fill_fail_closed_at_plan() {
    let with_sf = json!({
        "schema": "keeper-vault.v1",
        "name": "vault-sf",
        "records": [],
        "shared_folders": [{ "uid_ref": "sf.1", "name": "Shared" }]
    });
    // Offline mock still plans shared_folders[].
    let mock_plan =
        compute_any_family_plan("keeper-vault.v1", &with_sf, &Value::Null, "vault-sf", false, false)
            .expect("mock plan allows shared_folders");
    assert!(!mock_plan.changes.is_empty());

    // Live provider must fail closed at plan time (never deferred to apply).
    let live_err =
        compute_any_family_plan("keeper-vault.v1", &with_sf, &Value::Null, "vault-sf", false, true)
            .unwrap_err();
    assert_eq!(live_err.exit_code(), 5, "expected capability exit code: {live_err}");
    assert!(live_err.to_string().contains("shared_folders"), "{live_err}");

    let with_fill = json!({
        "schema": "keeper-vault.v1",
        "name": "vault-fill",
        "records": [],
        "keeper_fill": { "settings": [{ "record_uid_ref": "rec.1" }] }
    });
    for is_live in [false, true] {
        let err = compute_any_family_plan(
            "keeper-vault.v1",
            &with_fill,
            &Value::Null,
            "vault-fill",
            false,
            is_live,
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 5, "{err}");
        assert!(err.to_string().contains("keeper_fill"), "{err}");
    }
}

#[test]
fn enterprise_pam_extended_and_workflow_unimplemented_fields_fail_at_plan() {
    let ent_ok = json!({
        "schema": "keeper-enterprise.v1",
        "enterprise_pushes": []
    });
    assert!(
        compute_any_family_plan("keeper-enterprise.v1", &ent_ok, &Value::Null, "ent", false, false)
            .is_ok()
    );
    let ent_bad = json!({
        "schema": "keeper-enterprise.v1",
        "enterprise_pushes": [{ "target": "x" }]
    });
    let err = compute_any_family_plan(
        "keeper-enterprise.v1",
        &ent_bad,
        &Value::Null,
        "ent",
        false,
        false,
    )
    .unwrap_err();
    assert!(err.to_string().contains("enterprise_pushes"), "{err}");

    let pam_bad = json!({
        "schema": "keeper-pam-extended.v1",
        "saas_mappings": [{ "name": "s1" }]
    });
    let err = compute_any_family_plan(
        "keeper-pam-extended.v1",
        &pam_bad,
        &Value::Null,
        "pam-ext",
        false,
        false,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("saas_mappings"),
        "expected saas_mappings refusal: {err}"
    );

    let wf_ok = json!({
        "schema": "keeper-workflow.v1",
        "workflows": [],
        "states": []
    });
    assert!(
        compute_any_family_plan("keeper-workflow.v1", &wf_ok, &Value::Null, "wf", false, false)
            .is_ok()
    );
    let wf_bad = json!({
        "schema": "keeper-workflow.v1",
        "workflows": [],
        "states": [{ "uid_ref": "state.1", "workflow_uid_ref": "wf.1", "status": "pending" }]
    });
    let err = compute_any_family_plan(
        "keeper-workflow.v1",
        &wf_bad,
        &Value::Null,
        "wf",
        false,
        false,
    )
    .unwrap_err();
    assert!(err.to_string().contains("states"), "{err}");
}

#[test]
fn dora_secret_scanner_and_spiffe_documented_fields_plan_and_fail_closed() {
    // DORA positive: documented metadata fields propagate into planned payload.
    let dora_ok = json!({
        "schema": "dora-profile.v1",
        "name": "dora-test",
        "entity_name": "Example Bank",
        "lei_code": "213800EXAMPLE0000001",
        "reviewed_by": "Risk Team",
        "review_date": "2026-01-15",
        "mapping_report_only": true,
        "reporting": { "output_dir": "out/" },
        "controls": [{
            "article": "art-9",
            "control_description": "ICT access",
            "status": "satisfied"
        }]
    });
    validate_manifest_document(&dora_ok).expect("valid dora profile");
    let dora_plan =
        compute_any_family_plan("dora-profile.v1", &dora_ok, &Value::Null, "dora", false, false)
            .expect("dora plan");
    let after = &dora_plan.changes[0].after;
    assert_eq!(after.get("entity_name"), Some(&json!("Example Bank")));
    assert_eq!(after.get("lei_code"), Some(&json!("213800EXAMPLE0000001")));
    assert_eq!(after.get("reviewed_by"), Some(&json!("Risk Team")));
    assert_eq!(after.get("review_date"), Some(&json!("2026-01-15")));
    assert_eq!(after.get("mapping_report_only"), Some(&json!(true)));

    // DORA negative: mapping_report_only=false rejected at plan time.
    let mut dora_bad = dora_ok.clone();
    dora_bad["mapping_report_only"] = json!(false);
    assert!(
        compute_any_family_plan("dora-profile.v1", &dora_bad, &Value::Null, "dora", false, false)
            .is_err()
    );

    // DORA negative: nested unknown key rejected by validate and plan.
    let mut dora_nested = dora_ok;
    dora_nested["controls"][0]["bogus_nested"] = json!(1);
    assert!(validate_manifest_document(&dora_nested).is_err());
    let err = compute_any_family_plan(
        "dora-profile.v1",
        &dora_nested,
        &Value::Null,
        "dora",
        false,
        false,
    )
    .unwrap_err();
    assert!(err.to_string().contains("controls[0].bogus_nested"), "{err}");

    // Secret scanner bridge positive: ai_triage_min_confidence and dry_run_mode propagate.
    let ss_ok = json!({
        "schema": "secret-scanner-bridge.v1",
        "name": "ss-test",
        "ai_triage_min_confidence": 0.85,
        "dry_run_mode": true,
        "repos": ["org/repo"],
        "mappings": [{ "secret_type": "aws_access_key_id", "keeper_uid_ref": "res.aws" }]
    });
    let ss_plan = compute_any_family_plan(
        "secret-scanner-bridge.v1",
        &ss_ok,
        &Value::Null,
        "ss-test",
        false,
        false,
    )
    .expect("ss plan");
    let repo_ch = ss_plan
        .changes
        .iter()
        .find(|c| c.resource_type == "secret_scanner_repo")
        .expect("repo change");
    assert_eq!(repo_ch.after.get("dry_run_mode"), Some(&json!(true)));
    let map_ch = ss_plan
        .changes
        .iter()
        .find(|c| c.resource_type == "secret_scanner_mapping")
        .expect("mapping change");
    assert_eq!(map_ch.after.get("ai_triage_min_confidence"), Some(&json!(0.85)));
    assert_eq!(map_ch.after.get("dry_run_mode"), Some(&json!(true)));

    // Secret scanner negative: out-of-range confidence rejected at plan.
    let mut ss_bad = ss_ok;
    ss_bad["ai_triage_min_confidence"] = json!(1.5);
    assert!(compute_any_family_plan(
        "secret-scanner-bridge.v1",
        &ss_bad,
        &Value::Null,
        "ss-test",
        false,
        false
    )
    .is_err());

    // SPIFFE positive: top-level trust_domain and allowed_audiences propagate.
    let spiffe_ok = json!({
        "schema": "spiffe-binding.v1",
        "name": "spiffe-test",
        "trust_domain": "example.internal",
        "allowed_audiences": ["keeper-manifest"],
        "rules": [{
            "spiffe_id": "spiffe://example.internal/ns/prod/sa/app",
            "match": "exact",
            "resources": [{ "uid_ref": "res.db" }]
        }]
    });
    let spiffe_plan = compute_any_family_plan(
        "spiffe-binding.v1",
        &spiffe_ok,
        &Value::Null,
        "spiffe-test",
        false,
        false,
    )
    .expect("spiffe plan");
    let rule_after = &spiffe_plan.changes[0].after;
    assert_eq!(rule_after.get("trust_domain"), Some(&json!("example.internal")));
    assert_eq!(
        rule_after.get("allowed_audiences"),
        Some(&json!(["keeper-manifest"]))
    );

    // SPIFFE negative: conflicting trust_domain rejected at plan.
    let mut spiffe_conflict = spiffe_ok.clone();
    spiffe_conflict["rules"][0]["trust_domain"] = json!("other.internal");
    assert!(compute_any_family_plan(
        "spiffe-binding.v1",
        &spiffe_conflict,
        &Value::Null,
        "spiffe-test",
        false,
        false
    )
    .is_err());

    // SPIFFE negative: empty allowed_audiences rejected at plan.
    let mut spiffe_empty_aud = spiffe_ok;
    spiffe_empty_aud["allowed_audiences"] = json!([]);
    assert!(compute_any_family_plan(
        "spiffe-binding.v1",
        &spiffe_empty_aud,
        &Value::Null,
        "spiffe-test",
        false,
        false
    )
    .is_err());
}

#[test]
fn tightened_non_stub_schemas_reject_nested_unknown_keys() {
    let cases = [
        (
            "cmmc-profile.v1",
            json!({
                "schema": "cmmc-profile.v1",
                "name": "cmmc",
                "controls": [{ "practice_id": "3.1.1", "domain": "AC", "description": "d", "status": "met", "bogus": 1 }]
            }),
            "controls[0].bogus",
        ),
        (
            "compliance-bundle.v1",
            json!({
                "schema": "compliance-bundle.v1",
                "name": "bundle",
                "scope": { "manifest_paths": [], "bogus_scope": true }
            }),
            "scope.bogus_scope",
        ),
        (
            "continuous-evidence-stream.v1",
            json!({
                "schema": "continuous-evidence-stream.v1",
                "name": "ces",
                "storage": { "backend": "local", "bogus_storage": "x" }
            }),
            "storage.bogus_storage",
        ),
        (
            "gateway-ha.v1",
            json!({
                "schema": "gateway-ha.v1",
                "name": "gw",
                "clusters": [{ "name": "c1", "health_check": { "interval_seconds": 30, "bogus_hc": 1 } }]
            }),
            "clusters[0].health_check.bogus_hc",
        ),
        (
            "mcp-secrets-binding.v1",
            json!({
                "schema": "mcp-secrets-binding.v1",
                "name": "mcp",
                "servers": [],
                "bogus_top": true
            }),
            "bogus_top",
        ),
    ];

    for (family, doc, expected_path) in cases {
        let err = reject_unknown_fields_recursive(family, &doc).unwrap_err();
        assert!(
            err.to_string().contains(expected_path),
            "[{family}] expected '{expected_path}' in error: {err}"
        );
    }

    // CES webhook fields remain accepted.
    let ces_webhook = json!({
        "schema": "continuous-evidence-stream.v1",
        "name": "ces-wh",
        "webhook": { "url": "https://hooks.example.com/ces" }
    });
    assert!(validate_manifest_document(&ces_webhook).is_ok());
}

#[test]
fn nullable_nested_defs_objects_reject_unknown_keys() {
    // Regression test: Pydantic exports nullable sub-objects as
    // `anyOf: [{"$ref": "#/$defs/..."}, {"type": "null"}]`.
    // Unknown keys inside non-null objects MUST NOT silently pass via the `{"type": "null"}` branch.
    let cases = [
        (
            "cloud-jit.v1",
            json!({
                "schema": "cloud-jit.v1",
                "name": "cj",
                "policies": [{
                    "name": "p-aws",
                    "provider": "aws",
                    "keeper_pam_uid_ref": "pam.1",
                    "aws": {
                        "account_id": "123456789012",
                        "permission_set_arn": "arn:aws:sso:::permissionSet/ssoins-1/ps-1",
                        "identity_store_id": "d-1234567890",
                        "bogus_aws": true
                    }
                }]
            }),
            "policies[0].aws.bogus_aws",
        ),
        (
            "cloud-jit.v1",
            json!({
                "schema": "cloud-jit.v1",
                "name": "cj",
                "policies": [{
                    "name": "p-az",
                    "provider": "azure",
                    "keeper_pam_uid_ref": "pam.1",
                    "azure": {
                        "subscription_id": "00000000-0000-0000-0000-000000000001",
                        "role_definition_id": "00000000-0000-0000-0000-000000000002",
                        "tenant_id": "00000000-0000-0000-0000-000000000003",
                        "bogus_azure": 1
                    }
                }]
            }),
            "policies[0].azure.bogus_azure",
        ),
        (
            "cloud-jit.v1",
            json!({
                "schema": "cloud-jit.v1",
                "name": "cj",
                "policies": [{
                    "name": "p-gcp",
                    "provider": "gcp",
                    "keeper_pam_uid_ref": "pam.1",
                    "gcp": {
                        "project_id": "proj-1",
                        "role": "roles/viewer",
                        "bogus_gcp": "x"
                    }
                }]
            }),
            "policies[0].gcp.bogus_gcp",
        ),
        (
            "keeper-epm.v1",
            json!({
                "schema": "keeper-epm.v1",
                "audit_config": {
                    "retention_days": 30,
                    "alert_on_denied": true,
                    "export_format": "json",
                    "bogus_audit": 1
                }
            }),
            "audit_config.bogus_audit",
        ),
        (
            "keeper-agent-kit.v1",
            json!({
                "schema": "keeper-agent-kit.v1",
                "name": "kit",
                "policies": [{
                    "uid_ref": "pol.1",
                    "ksm_binding": { "ksm_app_uid_ref": "app.1", "bogus_ksm": true }
                }]
            }),
            "policies[0].ksm_binding.bogus_ksm",
        ),
        (
            "keeper-agent-kit.v1",
            json!({
                "schema": "keeper-agent-kit.v1",
                "name": "kit",
                "policies": [{
                    "uid_ref": "pol.1",
                    "commander_binding": { "config_uid_ref": "cfg.1", "bogus_cmd": "nope" }
                }]
            }),
            "policies[0].commander_binding.bogus_cmd",
        ),
    ];

    for (family, doc, expected_path) in cases {
        let err = reject_unknown_fields_recursive(family, &doc).unwrap_err();
        assert!(
            err.to_string().contains(expected_path),
            "[{family}] expected '{expected_path}' in recursive error: {err}"
        );
        let plan_err =
            compute_any_family_plan(family, &doc, &Value::Null, "nullable-neg", false, false)
                .unwrap_err();
        assert!(
            plan_err.to_string().contains(expected_path),
            "[{family}] expected '{expected_path}' in plan error: {plan_err}"
        );
        let val_err = validate_manifest_document(&doc).unwrap_err();
        assert!(
            val_err.to_string().contains("Additional properties")
                || val_err.to_string().contains("additional")
                || val_err.to_string().contains("anyOf"),
            "[{family}] expected schema error in validate: {val_err}"
        );
    }

    // Explicit null values for nullable sub-objects must still be allowed.
    let epm_null = json!({
        "schema": "keeper-epm.v1",
        "audit_config": null
    });
    assert!(reject_unknown_fields_recursive("keeper-epm.v1", &epm_null).is_ok());
    assert!(validate_manifest_document(&epm_null).is_ok());
}

#[test]
fn all_14_synced_stub_families_reject_top_level_and_nested_unknown_keys() {
    let cases = [
        (
            "agent-memory-policy.v1",
            json!({ "schema": "agent-memory-policy.v1", "name": "mem", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "agent-memory-policy.v1",
                "name": "mem",
                "policies": [{ "uid_ref": "p.1", "name": "p1", "bogus_nested": true }]
            }),
            "policies[0].bogus_nested",
        ),
        (
            "ai-act-profile.v1",
            json!({ "schema": "ai-act-profile.v1", "name": "act", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "ai-act-profile.v1",
                "name": "act",
                "controls": [{ "article": "art-12", "obligation": "logs", "bogus_nested": 1 }]
            }),
            "controls[0].bogus_nested",
        ),
        (
            "ai-agent-trust-chain.v1",
            json!({ "schema": "ai-agent-trust-chain.v1", "name": "tc", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "ai-agent-trust-chain.v1",
                "name": "tc",
                "rules": [{ "name": "r1", "bogus_nested": 1 }]
            }),
            "rules[0].bogus_nested",
        ),
        (
            "ai-agent.v1",
            json!({ "schema": "ai-agent.v1", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "ai-agent.v1",
                "resources": [{ "uid_ref": "ag.1", "name": "a1", "bogus_nested": 1 }]
            }),
            "resources[0].bogus_nested",
        ),
        (
            "cloud-jit.v1",
            json!({ "schema": "cloud-jit.v1", "name": "cj", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "cloud-jit.v1",
                "name": "cj",
                "policies": [{ "name": "p1", "provider": "aws", "bogus_nested": 1 }]
            }),
            "policies[0].bogus_nested",
        ),
        (
            "db-access-policy.v1",
            json!({ "schema": "db-access-policy.v1", "name": "db", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "db-access-policy.v1",
                "name": "db",
                "rules": [{ "uid_ref": "r.1", "db_engine": "postgres", "bogus_nested": 1 }]
            }),
            "rules[0].bogus_nested",
        ),
        (
            "keeper-epm.v1",
            json!({ "schema": "keeper-epm.v1", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "keeper-epm.v1",
                "watchlists": [{ "uid_ref": "wl.1", "name": "w1", "policy_type": "allowlist", "kind": "command" }]
            }),
            "watchlists[0].kind",
        ),
        (
            "itsm-approval-gate.v1",
            json!({ "schema": "itsm-approval-gate.v1", "name": "itsm", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "itsm-approval-gate.v1",
                "name": "itsm",
                "gates": [{ "name": "g1", "platform": "servicenow", "bogus_nested": 1 }]
            }),
            "gates[0].bogus_nested",
        ),
        (
            "keeper-agent-kit.v1",
            json!({ "schema": "keeper-agent-kit.v1", "name": "kit", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "keeper-agent-kit.v1",
                "name": "kit",
                "policies": [{ "uid_ref": "p.1", "bogus_nested": 1 }]
            }),
            "policies[0].bogus_nested",
        ),
        (
            "keeper-ai-policy.v1",
            json!({ "schema": "keeper-ai-policy.v1", "name": "aip", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "keeper-ai-policy.v1",
                "name": "aip",
                "policies": [{ "name": "p1", "anomaly_rules": [{ "name": "a1", "bogus_deep": 1 }] }]
            }),
            "policies[0].anomaly_rules[0].bogus_deep",
        ),
        (
            "keeper-tunnel.v1",
            json!({ "schema": "keeper-tunnel.v1", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "keeper-tunnel.v1",
                "tunnels": [{ "uid_ref": "t.1", "name": "tun1", "bogus_nested": 1 }]
            }),
            "tunnels[0].bogus_nested",
        ),
        (
            "pipeline-ephemeral-environment.v1",
            json!({ "schema": "pipeline-ephemeral-environment.v1", "name": "pipe", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "pipeline-ephemeral-environment.v1",
                "name": "pipe",
                "environments": [{ "name": "env1", "resources": [{ "uid_ref": "r.1", "bogus_deep": 1 }] }]
            }),
            "environments[0].resources[0].bogus_deep",
        ),
        (
            "pqc-policy.v1",
            json!({ "schema": "pqc-policy.v1", "name": "pqc", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "pqc-policy.v1",
                "name": "pqc",
                "requirements": [{ "uid_ref": "req.1", "bogus_nested": 1 }]
            }),
            "requirements[0].bogus_nested",
        ),
        (
            "slack-approval-gate.v1",
            json!({ "schema": "slack-approval-gate.v1", "name": "slack", "bogus_top": 1 }),
            "bogus_top",
            json!({
                "schema": "slack-approval-gate.v1",
                "name": "slack",
                "gates": [{ "name": "g1", "channel": "#ops", "approvers": [{ "slack_user_id": "U123", "bogus_deep": 1 }] }]
            }),
            "gates[0].approvers[0].bogus_deep",
        ),
    ];

    for (family, top_doc, top_path, nested_doc, nested_path) in &cases {
        for (label, doc, expected_path) in [
            ("top", top_doc, *top_path),
            ("nested", nested_doc, *nested_path),
        ] {
            let val_err = validate_manifest_document(doc).unwrap_err();
            assert!(
                val_err.to_string().contains("Additional properties")
                    || val_err.to_string().contains("additional")
                    || val_err.to_string().contains("anyOf"),
                "[{family}/{label}] validate must fail closed on unknown field: {val_err}"
            );
            let rec_err = reject_unknown_fields_recursive(family, doc).unwrap_err();
            assert!(
                rec_err.to_string().contains(expected_path),
                "[{family}/{label}] expected '{expected_path}' in recursive error: {rec_err}"
            );
            let plan_err =
                compute_any_family_plan(family, doc, &Value::Null, "closure-neg", false, false)
                    .unwrap_err();
            assert!(
                plan_err.to_string().contains(expected_path),
                "[{family}/{label}] expected '{expected_path}' in plan error: {plan_err}"
            );
        }
    }

    // Legitimate Rust EPM policy fields (`policy_type`, `status`, `control`/`controls`,
    // `enable`/`enabled`) remain explicitly accepted when declared with `elevation_type`.
    let epm_rust_policy = json!({
        "schema": "keeper-epm.v1",
        "policies": [{
            "uid_ref": "pol.1",
            "name": "Base Policy",
            "elevation_type": "approval",
            "policy_type": "CommandLine",
            "status": "enforce",
            "controls": ["JUSTIFY"],
            "enabled": true
        }]
    });
    assert!(validate_manifest_document(&epm_rust_policy).is_ok());
    assert!(reject_unknown_fields_recursive("keeper-epm.v1", &epm_rust_policy).is_ok());
    assert!(
        compute_any_family_plan(
            "keeper-epm.v1",
            &epm_rust_policy,
            &Value::Null,
            "epm-ok",
            false,
            false
        )
        .is_ok()
    );

    // Every packaged example belonging to the 14 families must validate and pass recursive check.
    let examples_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let target_families: std::collections::BTreeSet<&str> =
        cases.iter().map(|(f, _, _, _, _)| *f).collect();
    let mut verified_examples = 0usize;
    let mut stack = vec![examples_dir];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read examples dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
            if !matches!(ext, "yaml" | "yml" | "json") {
                continue;
            }
            let raw = km_schema::read_manifest_text_safe(&path).expect("read example");
            let parsed: Value = if ext == "json" {
                match serde_json::from_str(&raw) {
                    Ok(v) => v,
                    Err(_) => continue,
                }
            } else {
                match serde_yaml::from_str(&raw) {
                    Ok(v) => v,
                    Err(_) => continue,
                }
            };
            let Some(fam) = parsed.get("schema").and_then(Value::as_str) else {
                continue;
            };
            if !target_families.contains(fam) {
                continue;
            }
            let doc = km_schema::canonicalize_document(&parsed).expect("canonicalize example");
            validate_manifest_document(&doc)
                .unwrap_or_else(|e| panic!("example {} ({fam}) failed validate: {e}", path.display()));
            reject_unknown_fields_recursive(fam, &doc).unwrap_or_else(|e| {
                panic!("example {} ({fam}) failed recursive check: {e}", path.display())
            });
            verified_examples += 1;
        }
    }
    assert!(
        verified_examples >= 14,
        "expected >=14 examples across the 14 families, got {verified_examples}"
    );
}
