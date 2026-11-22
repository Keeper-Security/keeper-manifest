//! WI-1 Regression Suite: No `ChangeKind::Delete` without verified current-manifest ownership.

use km_core::{ChangeKind, MANAGER_NAME, Plan, compute_any_family_plan, compute_ksm_diff, encode_marker};
use km_schema::KsmManifestV1;
use serde_json::{Map, Value, json};

fn make_marker_val(uid_ref: &str, manifest: &str, resource_type: &str, manager: &str) -> Value {
    let mut m = encode_marker(uid_ref, manifest, resource_type, Some("2026-11-19T00:00:00Z"));
    m.insert("manager".to_string(), Value::String(manager.to_string()));
    Value::Object(m)
}

fn assert_zero_delete_with_unmanaged_skip(plan: &Plan, context: &str) {
    assert_eq!(
        plan.deletes().len(),
        0,
        "[{context}] expected 0 Delete changes, got: {:?}",
        plan.changes
    );
    let skips = plan.skips();
    assert!(
        !skips.is_empty(),
        "[{context}] expected >=1 Skip change, got: {:?}",
        plan.changes
    );
    let has_unmanaged = skips.iter().any(|c| {
        c.reason
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("unmanaged")
    });
    assert!(
        has_unmanaged,
        "[{context}] expected Skip reason containing 'unmanaged', got: {:?}",
        skips
    );
}

#[test]
fn wi1_ksm_diff_requires_verified_ownership_and_ignores_marker_drift() {
    let empty_manifest = KsmManifestV1::from_document(&json!({
        "schema": "keeper-ksm.v1",
        "apps": []
    }))
    .expect("valid empty KSM manifest");

    // 1. Unmarked live app, client, and record_share with allow_delete=true -> 0 Delete, >=3 Skip ("unmanaged")
    let unmarked_live = json!({
        "apps": [{ "uid_ref": "app.unmarked", "keeper_uid": "KsmAppUnm1", "name": "Unmarked App" }],
        "clients": [{ "uid_ref": "cli.unmarked", "app_uid_ref": "app.unmarked", "keeper_uid": "KsmCliUnm1", "name": "Unmarked Client" }],
        "record_shares": [{ "app_uid_ref": "app.unmarked", "record_uid_ref": "rec.1", "editable": false }]
    });
    let changes = compute_ksm_diff(&empty_manifest, &unmarked_live, "acme-ksm", true);
    let plan = Plan::new("acme-ksm", changes, Vec::new());
    assert_zero_delete_with_unmanaged_skip(&plan, "ksm unmarked allow_delete=true");
    assert_eq!(plan.skips().len(), 3);

    // 2. Rejected marker states: foreign_manifest, foreign_manager, case_mismatched, blank_manifest, malformed string
    let bad_markers: Vec<(&str, Value)> = vec![
        (
            "foreign_manifest",
            make_marker_val("app.bad", "other-manifest", "ksm_app", MANAGER_NAME),
        ),
        (
            "foreign_manager",
            make_marker_val("app.bad", "acme-ksm", "ksm_app", "foreign-iac-tool"),
        ),
        (
            "case_mismatched_manifest",
            make_marker_val("app.bad", "ACME-KSM", "ksm_app", MANAGER_NAME),
        ),
        (
            "blank_manifest",
            make_marker_val("app.bad", "", "ksm_app", MANAGER_NAME),
        ),
        (
            "malformed_string_marker",
            Value::String("not-json".to_string()),
        ),
    ];
    for (label, marker_val) in bad_markers {
        let live = json!({
            "apps": [{
                "uid_ref": "app.bad",
                "keeper_uid": "KsmAppBad1",
                "name": "Bad Marker App",
                "manager": MANAGER_NAME,
                "marker": marker_val
            }]
        });
        let chs = compute_ksm_diff(&empty_manifest, &live, "acme-ksm", true);
        let p = Plan::new("acme-ksm", chs, Vec::new());
        assert_zero_delete_with_unmanaged_skip(&p, label);
    }

    // Blank expected manifest_name must also never delete
    let valid_live = json!({
        "apps": [{
            "uid_ref": "app.owned",
            "keeper_uid": "KsmAppOwn1",
            "name": "Owned App",
            "marker": make_marker_val("app.owned", "acme-ksm", "ksm_app", MANAGER_NAME)
        }]
    });
    let blank_exp = Plan::new(
        "keeper-ksm",
        compute_ksm_diff(&empty_manifest, &valid_live, "   ", true),
        Vec::new(),
    );
    assert_zero_delete_with_unmanaged_skip(&blank_exp, "ksm blank expected manifest_name");

    // 3. Matching marker (both keeper-pam-declarative and keeper-manifest) -> Delete iff allow_delete=true
    for mgr in [MANAGER_NAME, "keeper-manifest"] {
        let owned_live = json!({
            "apps": [{
                "uid_ref": "app.owned",
                "keeper_uid": "KsmAppOwn1",
                "name": "Owned App",
                "manager": mgr,
                "marker": make_marker_val("app.owned", "acme-ksm", "ksm_app", mgr)
            }]
        });
        let del_chs = compute_ksm_diff(&empty_manifest, &owned_live, "acme-ksm", true);
        assert_eq!(del_chs.len(), 1);
        assert_eq!(del_chs[0].kind, ChangeKind::Delete);

        let skip_chs = compute_ksm_diff(&empty_manifest, &owned_live, "acme-ksm", false);
        assert_eq!(skip_chs.len(), 1);
        assert_eq!(skip_chs[0].kind, ChangeKind::Skip);
    }

    // 4. Matched desired + live KSM app carrying "marker" + "manager" -> Noop (0 Update drift!)
    let desired_ksm = KsmManifestV1::from_document(&json!({
        "schema": "keeper-ksm.v1",
        "apps": [{ "uid_ref": "app.ci", "name": "CI Secrets App" }]
    }))
    .expect("valid KSM manifest");
    let matched_live = json!({
        "apps": [{
            "uid_ref": "app.ci",
            "keeper_uid": "KsmAppCi01",
            "name": "CI Secrets App",
            "manager": MANAGER_NAME,
            "marker": make_marker_val("app.ci", "acme-ksm", "ksm_app", MANAGER_NAME)
        }]
    });
    let noop_chs = compute_ksm_diff(&desired_ksm, &matched_live, "acme-ksm", true);
    assert_eq!(noop_chs.len(), 1);
    assert_eq!(
        noop_chs[0].kind,
        ChangeKind::Noop,
        "marker/manager on live KSM row must not cause false Update drift: {noop_chs:?}"
    );
}

#[test]
fn wi1_privileged_access_protects_unmarked_idp_principals_and_deletes_owned() {
    let doc = json!({
        "schema": "keeper-privileged-access.v1",
        "name": "acme-pa",
        "users": [],
        "groups": [],
        "group_memberships": []
    });
    let unmarked_idp_live = json!({
        "users": [{ "uid_ref": "u.corp", "keeper_uid": "IdpUser1", "principal": "ceo@acme.com", "provider": "okta", "enabled": true }],
        "groups": [{ "uid_ref": "g.admins", "keeper_uid": "IdpGrp1", "name": "Domain Admins" }],
        "group_memberships": [{ "uid_ref": "gm.1", "group": "g.admins", "user": "u.corp" }]
    });
    let p_unmarked = compute_any_family_plan(
        "keeper-privileged-access.v1",
        &doc,
        &unmarked_idp_live,
        "acme-pa",
        true,
        false,
    )
    .expect("privileged access plan");
    assert_zero_delete_with_unmanaged_skip(&p_unmarked, "privileged_access unmarked IdP");
    assert_eq!(p_unmarked.skips().len(), 3);

    let owned_user_live = json!({
        "users": [{
            "uid_ref": "u.managed",
            "keeper_uid": "IdpUserManaged1",
            "principal": "svc-jit@acme.com",
            "provider": "generic",
            "enabled": true,
            "marker": make_marker_val("u.managed", "acme-pa", "privileged_user", MANAGER_NAME)
        }]
    });
    let p_del = compute_any_family_plan(
        "keeper-privileged-access.v1",
        &doc,
        &owned_user_live,
        "acme-pa",
        true,
        false,
    )
    .expect("privileged access owned delete");
    assert_eq!(p_del.deletes().len(), 1);
    assert_eq!(p_del.deletes()[0].uid_ref.as_deref(), Some("u.managed"));

    let p_no_del = compute_any_family_plan(
        "keeper-privileged-access.v1",
        &doc,
        &owned_user_live,
        "acme-pa",
        false,
        false,
    )
    .expect("privileged access owned allow_delete=false");
    assert_eq!(p_no_del.deletes().len(), 0);
    assert_eq!(p_no_del.skips().len(), 1);
}

#[test]
fn wi1_cross_family_sweep_enforces_marker_ownership_before_delete() {
    struct Case {
        family: &'static str,
        stem: &'static str,
        expected_manifest: &'static str,
        doc: Value,
        section: Option<&'static str>,
        keyed_id: Option<&'static str>,
        orphan_row: Value,
    }

    let cases = vec![
        Case {
            family: "keeper-manifest-spec.v1",
            stem: "current-spec",
            expected_manifest: "current-spec",
            doc: json!({
                "schema": "keeper-manifest-spec.v1",
                "name": "current-spec",
                "specs": [{ "uid_ref": "spec.keep", "title": "Keep", "manifest_yaml": "schema: keeper-vault.v1\nrecords: []\n" }]
            }),
            section: Some("specs"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "spec.orphan", "keeper_uid": "SpecOrp1", "title": "Orphan Spec", "manifest_yaml": "schema: keeper-vault.v1\nrecords: []\n" }),
        },
        Case {
            family: "msp-environment.v1",
            stem: "current-msp",
            expected_manifest: "current-msp",
            doc: json!({ "schema": "msp-environment.v1", "name": "current-msp", "manager": MANAGER_NAME, "managed_companies": [] }),
            section: Some("managed_companies"),
            keyed_id: None,
            orphan_row: json!({ "name": "Orphan Tenant MC", "mc_enterprise_id": 9901, "plan": "enterprise", "seats": 25, "manager": MANAGER_NAME }),
        },
        Case {
            family: "keeper-enterprise.v1",
            stem: "current-ent",
            expected_manifest: "current-ent",
            doc: json!({ "schema": "keeper-enterprise.v1", "users": [] }),
            section: Some("users"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "user.orphan", "keeper_uid": "20001", "email": "orphan@example.com", "status": "active", "manager": MANAGER_NAME }),
        },
        Case {
            family: "keeper-enterprise-api-key.v1",
            stem: "current-apikey",
            expected_manifest: "current-apikey",
            doc: json!({ "schema": "keeper-enterprise-api-key.v1", "api_keys": [] }),
            section: Some("api_keys"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "ak.orphan", "keeper_uid": "tok-1", "token_id": "tok-1", "name": "Orphan Key", "status": "ACTIVE" }),
        },
        Case {
            family: "keeper-policy.v1",
            stem: "current-policy",
            expected_manifest: "current-policy",
            doc: json!({ "schema": "keeper-policy.v1", "name": "current-policy", "password_policies": [] }),
            section: Some("password_policies"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "pw.orphan", "keeper_uid": "Pol1", "name": "Orphan Pol", "policy_type": "password-policy", "min_length": 14 }),
        },
        Case {
            family: "keeper-siem.v1",
            stem: "current-siem",
            expected_manifest: "current-siem",
            doc: json!({ "schema": "keeper-siem.v1", "name": "current-siem", "alerts": [] }),
            section: Some("alerts"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "al.orphan", "keeper_uid": "42", "name": "Orphan Alert", "active": true }),
        },
        Case {
            family: "keeper-integrations-events.v1",
            stem: "current-events",
            expected_manifest: "current-events",
            doc: json!({ "schema": "keeper-integrations-events.v1", "name": "current-events", "event_routes": [] }),
            section: Some("event_routes"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "rt.orphan", "keeper_uid": "Ev1", "name": "Orphan Route", "event_types": ["login"], "webhook_url": "https://events.example.com/h" }),
        },
        Case {
            family: "keeper-integrations-identity.v1",
            stem: "keeper-integrations-identity.v1",
            expected_manifest: "keeper-integrations-identity.v1",
            doc: json!({ "schema": "keeper-integrations-identity.v1", "domains": [] }),
            section: Some("domains"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "orphan.example.com", "keeper_uid": "Dom1", "name": "orphan.example.com", "verified": true }),
        },
        Case {
            family: "nhi-agent.v1",
            stem: "current-nhi",
            expected_manifest: "current-nhi",
            doc: json!({ "schema": "nhi-agent.v1", "resources": [] }),
            section: Some("resources"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "nhi.orphan", "keeper_uid": "Nhi1", "name": "Orphan NHI", "type": "service_account" }),
        },
        Case {
            family: "keeper-pam-extended.v1",
            stem: "keeper-pam-extended.v1",
            expected_manifest: "keeper-pam-extended.v1",
            doc: json!({ "schema": "keeper-pam-extended.v1", "rotation_schedules": [] }),
            section: Some("rotation_schedules"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "sc.orphan", "keeper_uid": "Sc1", "name": "Orphan Sched", "cron_expr": "0 0 * * *" }),
        },
        Case {
            family: "gateway-ha.v1",
            stem: "current-gw-ha",
            expected_manifest: "current-gw-ha",
            doc: json!({ "schema": "gateway-ha.v1", "name": "current-gw-ha", "clusters": [] }),
            section: None,
            keyed_id: Some("gw.orphan"),
            orphan_row: json!({ "uid_ref": "gw.orphan", "uid": "Gw1", "name": "Orphan GW", "max_instances": 2 }),
        },
        Case {
            family: "rotation-policy.v1",
            stem: "rotation-policy",
            expected_manifest: "rotation-policy",
            doc: json!({ "schema": "rotation-policy.v1", "name": "rotation-policy", "policies": [] }),
            section: Some("policies"),
            keyed_id: None,
            orphan_row: json!({ "record_uid_ref": "rot.orphan", "uid_ref": "rot.orphan", "keeper_uid": "Rot1", "policy_name": "Orphan Rot", "enabled": true, "schedule_type": "interval" }),
        },
        Case {
            family: "keeper-secrets-sync.v1",
            stem: "keeper-secrets-sync",
            expected_manifest: "keeper-secrets-sync",
            doc: json!({ "schema": "keeper-secrets-sync.v1", "name": "keeper-secrets-sync", "sync_configs": [] }),
            section: Some("sync_configs"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "sync.orphan", "keeper_uid": "Sync1", "network": "aws-orphan", "provider": "aws_secrets_manager" }),
        },
        Case {
            family: "cspm-remediation.v1",
            stem: "current-cspm",
            expected_manifest: "current-cspm",
            doc: json!({ "schema": "cspm-remediation.v1", "name": "current-cspm", "cnapp": { "uid_ref": "cn.keep", "provider": "wiz", "network_uid": "net-1" } }),
            section: Some("webhook"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "wh.orphan", "keeper_uid": "Wh1", "name": "Orphan Webhook", "source": "wiz" }),
        },
        Case {
            family: "keeper-workflow.v1",
            stem: "keeper-workflow",
            expected_manifest: "keeper-workflow",
            doc: json!({ "schema": "keeper-workflow.v1", "workflows": [] }),
            section: Some("workflows"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "wf.orphan", "keeper_uid": "Wf1", "name": "Orphan WF" }),
        },
        Case {
            family: "keeper-automator.v1",
            stem: "current-automator",
            expected_manifest: "current-automator",
            doc: json!({ "schema": "keeper-automator.v1", "automators": [] }),
            section: Some("automators"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "au.orphan", "automator_id": "901", "name": "Orphan Auto", "node_id": 100, "url": "https://auto.example.com", "enabled": true, "skills": ["device"] }),
        },
        Case {
            family: "epm-policy.v1",
            stem: "epm-policy.v1",
            expected_manifest: "epm-policy.v1",
            doc: json!({ "schema": "epm-policy.v1", "name": "epm-policy.v1", "policies": [] }),
            section: Some("policies"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "ep.orphan", "policy_id": "Pedm1", "keeper_uid": "Pedm1", "name": "Orphan PEDM", "policy_type": "elevation", "default_effect": "audit" }),
        },
        Case {
            family: "keeper-epm.v1",
            stem: "keeper-epm.v1",
            expected_manifest: "keeper-epm.v1",
            doc: json!({ "schema": "keeper-epm.v1", "name": "keeper-epm.v1", "policies": [] }),
            section: Some("policies"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "kepm.orphan", "keeper_uid": "Kepm1", "name": "Orphan KEPM", "effect": "allow" }),
        },
        Case {
            family: "mcp-secrets-binding.v1",
            stem: "current-mcp-bind",
            expected_manifest: "current-mcp-bind",
            doc: json!({ "schema": "mcp-secrets-binding.v1", "name": "current-mcp-bind", "servers": [] }),
            section: Some("servers"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "mcp.orphan", "keeper_uid": "Mcp1", "name": "Orphan MCP", "mcp_server_id": "openai" }),
        },
        Case {
            family: "keeper-email.v1",
            stem: "acme-email",
            expected_manifest: "acme-email",
            doc: json!({ "schema": "keeper-email.v1", "name": "acme-email", "configs": [] }),
            section: Some("configs"),
            keyed_id: None,
            orphan_row: json!({ "uid_ref": "em.orphan", "name": "Orphan SMTP", "provider": "smtp", "sender": "ops@acme.test" }),
        },
        Case {
            family: "keeper-k8s-eso.v1",
            stem: "keeper-k8s-eso.v1",
            expected_manifest: "keeper-k8s-eso.v1",
            doc: json!({ "schema": "keeper-k8s-eso.v1", "eso_stores": [], "external_secrets": [] }),
            section: Some("items"),
            keyed_id: None,
            orphan_row: json!({ "apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret", "metadata": { "name": "orphan-sec", "namespace": "eso" }, "spec": {} }),
        },
    ];

    let build_live = |c: &Case, marker: Option<Value>| -> Value {
        let mut row = c.orphan_row.as_object().expect("row obj").clone();
        if let Some(mk) = marker {
            row.insert("marker".to_string(), mk);
        }
        if let Some(sec) = c.section {
            let mut rows = Vec::new();
            if c.family == "keeper-manifest-spec.v1" {
                rows.push(json!({
                    "uid_ref": "spec.keep",
                    "keeper_uid": "SpecKeep1",
                    "title": "Keep",
                    "manifest_yaml": "schema: keeper-vault.v1\nrecords: []\n",
                    "marker": make_marker_val("spec.keep", c.expected_manifest, "keeper_manifest_spec", MANAGER_NAME)
                }));
            }
            rows.push(Value::Object(row));
            let mut top = Map::new();
            top.insert(sec.to_string(), Value::Array(rows));
            Value::Object(top)
        } else {
            let mut top = Map::new();
            top.insert(c.keyed_id.unwrap().to_string(), Value::Object(row));
            Value::Object(top)
        }
    };

    for c in &cases {
        let bad_states: Vec<(&str, Option<Value>)> = vec![
            ("unmarked", None),
            (
                "foreign_manifest",
                Some(make_marker_val("orphan", "other-manifest", "res", MANAGER_NAME)),
            ),
            (
                "foreign_manager",
                Some(make_marker_val("orphan", c.expected_manifest, "res", "foreign-iac-tool")),
            ),
            (
                "case_mismatched",
                Some(make_marker_val("orphan", &c.expected_manifest.to_ascii_uppercase(), "res", MANAGER_NAME)),
            ),
            (
                "blank_manifest",
                Some(make_marker_val("orphan", "", "res", MANAGER_NAME)),
            ),
        ];
        for (state_lbl, mk) in bad_states {
            let live = build_live(c, mk);
            let plan = compute_any_family_plan(c.family, &c.doc, &live, c.stem, true, false)
                .unwrap_or_else(|e| panic!("[{}:{state_lbl}] plan failed: {e}", c.family));
            assert_zero_delete_with_unmanaged_skip(&plan, &format!("{}:{state_lbl}", c.family));
        }

        let matching_live = build_live(
            c,
            Some(make_marker_val("orphan", c.expected_manifest, "res", MANAGER_NAME)),
        );
        let del_plan =
            compute_any_family_plan(c.family, &c.doc, &matching_live, c.stem, true, false)
                .unwrap_or_else(|e| panic!("[{}:matching] plan failed: {e}", c.family));
        assert_eq!(
            del_plan.deletes().len(),
            1,
            "[{}:matching] expected 1 Delete, got: {:?}",
            c.family,
            del_plan.changes
        );

        let no_del_plan =
            compute_any_family_plan(c.family, &c.doc, &matching_live, c.stem, false, false)
                .unwrap_or_else(|e| panic!("[{}:allow_delete=false] plan failed: {e}", c.family));
        assert_eq!(
            no_del_plan.deletes().len(),
            0,
            "[{}:allow_delete=false] expected 0 Delete, got: {:?}",
            c.family,
            no_del_plan.changes
        );
    }
}
