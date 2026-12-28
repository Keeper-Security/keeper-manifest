//! TF-NEW-02 regression tests: cross-runtime ownership marker interoperability
//! between Python `keeper-manifest` (writes `"keeper-manifest"`) and Rust
//! `keeper-manifest-rs` (accepts both `"keeper-manifest"` and legacy
//! `"keeper-pam-declarative"`, writes canonical `"keeper-manifest"`, and
//! rejects unrelated managers).

use std::collections::BTreeMap;

use km_core::{
    ChangeKind, LEGACY_MANAGER_NAME, LiveRecord, MANAGER_NAME, Plan, compute_any_family_plan,
    compute_vault_diff, encode_marker, is_supported_marker_manager_name,
};
use km_schema::VaultManifestV1;
use serde_json::{Map, Value, json};

fn make_marker(uid_ref: &str, manifest: &str, rtype: &str, mgr: &str) -> Map<String, Value> {
    let mut m = encode_marker(uid_ref, manifest, rtype, Some("2026-11-22T00:00:00Z"));
    m.insert("manager".to_string(), Value::String(mgr.to_string()));
    m
}

#[test]
fn canonical_manager_name_is_keeper_manifest_and_dual_accept_works() {
    assert_eq!(MANAGER_NAME, "keeper-manifest");
    assert_eq!(LEGACY_MANAGER_NAME, "keeper-pam-declarative");
    assert!(is_supported_marker_manager_name("keeper-manifest"));
    assert!(is_supported_marker_manager_name("keeper-pam-declarative"));
    assert!(!is_supported_marker_manager_name("other-tool"));
    assert!(!is_supported_marker_manager_name(""));
}

#[test]
fn vault_diff_accepts_python_and_legacy_markers_and_rejects_foreign() {
    let manifest = VaultManifestV1::from_document(&json!({
        "schema": "keeper-vault.v1",
        "name": "km-coexist",
        "records": [
            {
                "uid_ref": "login.app",
                "type": "login",
                "title": "App Login",
                "fields": [
                    { "type": "login", "value": ["svc-app"] },
                    { "type": "url", "value": ["https://app.example.com"] }
                ]
            }
        ]
    }))
    .expect("valid vault manifest");

    for mgr in ["keeper-manifest", "keeper-pam-declarative"] {
        let mut payload = Map::new();
        payload.insert("title".to_string(), json!("App Login"));
        payload.insert(
            "fields".to_string(),
            json!([
                { "type": "login", "value": ["svc-app"] },
                { "type": "url", "value": ["https://app.example.com"] }
            ]),
        );
        let live = vec![LiveRecord {
            keeper_uid: "REC_PY_001".to_string(),
            resource_type: "login".to_string(),
            title: "App Login".to_string(),
            folder_uid: None,
            payload,
            marker: Some(make_marker("login.app", "km-coexist", "login", mgr)),
            owned: true,
        }];
        let changes = compute_vault_diff(&manifest, &live, "km-coexist", true, false).unwrap();
        let plan = Plan::new("km-coexist", changes, Vec::new());
        assert_eq!(
            plan.conflicts().len(),
            0,
            "manager={mgr} must not conflict: {:?}",
            plan.changes
        );
        assert_eq!(
            plan.changes.iter().filter(|c| c.kind == ChangeKind::Noop).count(),
            1,
            "manager={mgr} should converge to noop: {:?}",
            plan.changes
        );
    }

    // Foreign manager must still produce CONFLICT (fail-closed)
    let mut payload = Map::new();
    payload.insert("title".to_string(), json!("App Login"));
    let foreign_live = vec![LiveRecord {
        keeper_uid: "REC_FOREIGN_001".to_string(),
        resource_type: "login".to_string(),
        title: "App Login".to_string(),
        folder_uid: None,
        payload,
        marker: Some(make_marker("login.app", "km-coexist", "login", "terraform")),
        owned: false,
    }];
    let changes = compute_vault_diff(&manifest, &foreign_live, "km-coexist", false, false).unwrap();
    let plan = Plan::new("km-coexist", changes, Vec::new());
    assert_eq!(plan.conflicts().len(), 1);
    assert!(
        plan.changes[0]
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("terraform")
    );
}

#[test]
fn vault_shared_folders_accepts_python_and_legacy_markers_and_rejects_foreign() {
    let doc = json!({
        "schema": "keeper-vault.v1",
        "name": "share-interop",
        "records": [],
        "shared_folders": [
            {
                "uid_ref": "sf.eng",
                "title": "Engineering",
                "members": [
                    { "email": "alice@acme.com", "role": "read" }
                ],
                "permissions": { "manage_records": false, "manage_users": false }
            }
        ]
    });

    for mgr in ["keeper-manifest", "keeper-pam-declarative"] {
        let snap = json!({
            "records": [],
            "shared_folders": [
                {
                    "uid_ref": "sf.eng",
                    "keeper_uid": "SF_UID_001",
                    "title": "Engineering",
                    "members": [
                        { "email": "alice@acme.com", "role": "read" }
                    ],
                    "permissions": { "manage_records": false, "manage_users": false },
                    "marker": make_marker("sf.eng", "share-interop", "shared_folder", mgr)
                }
            ]
        });
        let plan = compute_any_family_plan(
            "keeper-vault.v1",
            &doc,
            &snap,
            "share-interop",
            true,
            false,
        )
        .unwrap();
        assert_eq!(
            plan.conflicts().len(),
            0,
            "shared_folder manager={mgr} must not conflict: {:?}",
            plan.changes
        );
        assert!(
            plan.changes
                .iter()
                .any(|c| c.kind == ChangeKind::Noop && c.uid_ref.as_deref() == Some("sf.eng")),
            "shared_folder manager={mgr} should converge: {:?}",
            plan.changes
        );
    }

    let foreign_snap = json!({
        "records": [],
        "shared_folders": [
            {
                "uid_ref": "sf.eng",
                "keeper_uid": "SF_UID_001",
                "title": "Engineering",
                "marker": make_marker("sf.eng", "share-interop", "shared_folder", "other-tool")
            }
        ]
    });
    let foreign_plan = compute_any_family_plan(
        "keeper-vault.v1",
        &doc,
        &foreign_snap,
        "share-interop",
        false,
        false,
    )
    .unwrap();
    assert_eq!(foreign_plan.conflicts().len(), 1);
}

#[test]
fn pam_environment_accepts_python_and_legacy_markers_and_rejects_foreign() {
    let doc = json!({
        "schema": "pam-environment.v1",
        "name": "pam-interop",
        "users": [
            {
                "uid_ref": "user.ops",
                "title": "Ops Admin",
                "login": "ops",
                "password_env_ref": "OPS_PASSWORD"
            }
        ]
    });

    for mgr in ["keeper-manifest", "keeper-pam-declarative"] {
        let snap = json!({
            "records": [
                {
                    "keeper_uid": "PAM_USR_001",
                    "resource_type": "pamUser",
                    "title": "Ops Admin",
                    "payload": {
                        "title": "Ops Admin",
                        "login": "ops"
                    },
                    "marker": make_marker("user.ops", "pam-interop", "pamUser", mgr)
                }
            ]
        });
        let plan = compute_any_family_plan(
            "pam-environment.v1",
            &doc,
            &snap,
            "pam-interop",
            true,
            false,
        )
        .unwrap();
        assert_eq!(
            plan.conflicts().len(),
            0,
            "pam manager={mgr} must not conflict: {:?}",
            plan.changes
        );
        let user_change = plan
            .changes
            .iter()
            .find(|c| c.uid_ref.as_deref() == Some("user.ops"))
            .expect("user.ops change present");
        assert_eq!(
            user_change.kind,
            ChangeKind::Noop,
            "pam manager={mgr} secret-omitted live record must converge to noop: {:?}",
            user_change
        );
    }

    let foreign_snap = json!({
        "records": [
            {
                "keeper_uid": "PAM_USR_001",
                "resource_type": "pamUser",
                "title": "Ops Admin",
                "payload": { "title": "Ops Admin", "login": "ops" },
                "marker": make_marker("user.ops", "pam-interop", "pamUser", "external-mgr")
            }
        ]
    });
    let foreign_plan = compute_any_family_plan(
        "pam-environment.v1",
        &doc,
        &foreign_snap,
        "pam-interop",
        false,
        false,
    )
    .unwrap();
    assert_eq!(foreign_plan.conflicts().len(), 1);
}

#[test]
fn enterprise_diff_accepts_python_and_legacy_markers_and_rejects_foreign() {
    let doc = json!({
        "schema": "keeper-enterprise.v1",
        "nodes": [
            {
                "uid_ref": "node.eng",
                "name": "Engineering"
            }
        ]
    });

    for mgr in ["keeper-manifest", "keeper-pam-declarative"] {
        let snap = json!({
            "nodes": [
                {
                    "uid_ref": "node.eng",
                    "keeper_uid": "1002",
                    "name": "Engineering",
                    "manager": mgr,
                    "marker": make_marker("node.eng", "ent-interop", "enterprise_node", mgr)
                }
            ],
            "roles": [],
            "teams": [],
            "users": []
        });
        let plan = compute_any_family_plan(
            "keeper-enterprise.v1",
            &doc,
            &snap,
            "ent-interop",
            true,
            false,
        )
        .unwrap();
        assert_eq!(plan.conflicts().len(), 0);
        let kinds: BTreeMap<&str, ChangeKind> = plan
            .changes
            .iter()
            .filter_map(|c| c.uid_ref.as_deref().map(|u| (u, c.kind)))
            .collect();
        assert_eq!(kinds.get("node.eng"), Some(&ChangeKind::Noop));
    }

    let foreign_snap = json!({
        "nodes": [
            {
                "uid_ref": "node.eng",
                "keeper_uid": "1002",
                "name": "Engineering",
                "manager": "foreign-mgr"
            }
        ],
        "roles": [],
        "teams": [],
        "users": []
    });
    let foreign_plan = compute_any_family_plan(
        "keeper-enterprise.v1",
        &doc,
        &foreign_snap,
        "ent-interop",
        false,
        false,
    )
    .unwrap();
    assert_eq!(foreign_plan.conflicts().len(), 1);
}
