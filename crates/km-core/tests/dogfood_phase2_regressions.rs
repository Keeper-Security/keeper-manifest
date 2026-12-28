//! Regression tests for Phase 1 live dogfood findings (`+lab` and `+msplab`) across `km-schema` and `km-core`.
#![allow(clippy::disallowed_methods)]

use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use km_core::domains_enterprise_msp::{normalise_msp_file_plan, ordered_envelope_contexts};
use km_core::governance::{
    build_receipt, canonical_sha256, orphan_detect, rotation_coverage_report, staleness_report,
};
use km_core::migrate_and_gen::{
    create_manifest_bundle, generate_bundle_signing_keypair, generate_k8s_externalsecret,
    verify_bundle_directory, verify_manifest_bundle,
};
use km_core::{
    compute_any_family_plan, compute_vault_diff, encode_marker, redact_value, ChangeKind,
    LiveRecord, MANAGER_NAME, MARKER_FIELD_LABEL,
};
use km_schema::{validate_manifest_document, VaultManifestV1};
use serde_json::{json, Map, Value};

#[test]
fn keeper_drive_allow_delete_scopes_strictly_to_manifest_owned_items_and_orders_dag() {
    let doc = json!({
        "schema": "keeper-drive.v1",
        "name": "my-drive-manifest",
        "folders": [
            { "uid_ref": "drv.root", "name": "Managed Root" },
            { "uid_ref": "drv.child", "name": "Managed Child", "parent_folder_uid_ref": "keeper-drive:folders:drv.root" }
        ]
    });
    assert_eq!(validate_manifest_document(&doc).unwrap(), "keeper-drive.v1");

    // 1. Live create plan must populate topological `plan.order` (parent before child)
    let create_plan =
        compute_any_family_plan("keeper-drive.v1", &doc, &json!({ "folders": [], "files": [] }), "my-drive-manifest", false, true)
            .expect("drive create plan");
    assert_eq!(
        create_plan.order,
        vec!["drv.root".to_string(), "drv.child".to_string()]
    );

    // 2. Empty manifest with `--allow-delete` must ONLY delete rows owned by `my-drive-manifest`
    // and emit `Skip` (never `Delete`) for unmanaged brownfield T13 folders/files!
    let empty_doc = json!({
        "schema": "keeper-drive.v1",
        "name": "my-drive-manifest",
        "folders": [],
        "files": []
    });
    let live_state = json!({
        "folders": [
            {
                "uid_ref": "drv.root",
                "folder_uid": "F_MANAGED_ROOT",
                "name": "Managed Root",
                "managed_by": MANAGER_NAME,
                "manifest": "my-drive-manifest"
            },
            {
                "uid_ref": "drv.child",
                "folder_uid": "F_MANAGED_CHILD",
                "name": "Managed Child",
                "parent_folder_uid_ref": "keeper-drive:folders:drv.root",
                "managed_by": MANAGER_NAME,
                "manifest": "my-drive-manifest"
            },
            {
                "folder_uid": "F_UNMANAGED_T13",
                "name": "KM T13 Drive 20260517085646",
                "unmanaged_live": true
            }
        ],
        "files": [
            {
                "record_uid": "R_UNMANAGED_T13_FILE",
                "title": "KM T13 Placeholder 20260517085646.txt",
                "unmanaged_live": true
            }
        ]
    });
    let del_plan = compute_any_family_plan(
        "keeper-drive.v1",
        &empty_doc,
        &live_state,
        "my-drive-manifest",
        true,
        true,
    )
    .expect("drive delete plan");

    let del_refs: Vec<&str> = del_plan
        .deletes()
        .into_iter()
        .filter_map(|c| c.uid_ref.as_deref())
        .collect();
    assert_eq!(del_refs.len(), 2, "only the 2 managed folders may be deleted");
    assert!(del_refs.contains(&"drv.root") && del_refs.contains(&"drv.child"));
    assert_eq!(
        del_plan.skips().len(),
        2,
        "unmanaged Drive folder and file must be skipped, never trashed"
    );
    // Child folder deleted before parent folder
    assert_eq!(
        del_plan.order,
        vec!["drv.child".to_string(), "drv.root".to_string()]
    );
}

#[test]
fn apply_envelope_supports_non_msp_depends_on_multi_mc_and_rejects_bad_semantics() {
    // 1. Standard non-MSP 2-context envelope (`ctx-mcp` depends_on `ctx-vault`, declared in reverse order)
    let non_msp_env = json!({
        "schema": "keeper-manifest-apply-envelope.v1",
        "name": "lab-two-stage",
        "contexts": [
            {
                "name": "ctx-mcp",
                "depends_on": ["ctx-vault"],
                "manifest": {
                    "schema": "mcp-server-allowlist.v1",
                    "name": "local-mcp-allowlist",
                    "servers": [
                        {
                            "uid_ref": "mcp.srv.1",
                            "name": "Keeper Local MCP",
                            "server_uri": "stdio://keeper-manifest-mcp",
                            "transport": "stdio",
                            "allowed_tools": ["keeper-manifest.list_records"]
                        }
                    ]
                }
            },
            {
                "name": "ctx-vault",
                "folder_uid": "FldUidExample000000001",
                "manifest": {
                    "schema": "keeper-vault.v1",
                    "name": "env-vault-stage",
                    "records": [
                        {
                            "uid_ref": "rec.stage1",
                            "type": "login",
                            "title": "Stage 1 Vault Cred",
                            "fields": [{ "type": "password", "generate": true }]
                        }
                    ]
                }
            }
        ]
    });
    assert_eq!(
        validate_manifest_document(&non_msp_env).unwrap(),
        "keeper-manifest-apply-envelope.v1"
    );
    let ordered = ordered_envelope_contexts(&non_msp_env).expect("topological order");
    let ordered_names: Vec<&str> = ordered
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert_eq!(ordered_names, vec!["ctx-vault", "ctx-mcp"]);

    let plan = compute_any_family_plan(
        "keeper-manifest-apply-envelope.v1",
        &non_msp_env,
        &Value::Null,
        "lab-two-stage",
        false,
        false,
    )
    .expect("envelope plan");
    assert_eq!(plan.creates().len(), 2);
    assert_eq!(plan.changes[0].context.as_deref(), Some("ctx-vault"));
    assert_eq!(plan.changes[1].context.as_deref(), Some("ctx-mcp"));

    // 2. Multi-MC envelope with two `keeper-enterprise.v1` contexts + outer `target_mc`
    let multi_mc = json!({
        "schema": "keeper-manifest-apply-envelope.v1",
        "contexts": [
            {
                "name": "mc-corp",
                "target_mc": "acme-corp",
                "manifest": { "schema": "keeper-enterprise.v1", "nodes": [] }
            },
            {
                "name": "mc-pam",
                "target_mc": "acme-pam",
                "depends_on": ["mc-corp"],
                "manifest": { "schema": "keeper-enterprise.v1", "nodes": [] }
            }
        ]
    });
    assert_eq!(
        validate_manifest_document(&multi_mc).unwrap(),
        "keeper-manifest-apply-envelope.v1"
    );
    let mc_ordered = ordered_envelope_contexts(&multi_mc).unwrap();
    assert_eq!(mc_ordered[0]["manifest"]["target_mc"], "acme-corp");
    assert_eq!(mc_ordered[1]["manifest"]["target_mc"], "acme-pam");

    // 3. `msp` context embedding `keeper-enterprise.v1` MUST be caught during `validate_manifest_document`!
    let bad_msp_ctx = json!({
        "schema": "keeper-manifest-apply-envelope.v1",
        "contexts": [
            {
                "name": "msp",
                "manifest": { "schema": "keeper-enterprise.v1", "nodes": [] }
            }
        ]
    });
    assert!(
        validate_manifest_document(&bad_msp_ctx).is_err(),
        "validate must reject non-MSP family inside context 'msp'"
    );

    // 4. Cyclic `depends_on` MUST be caught during `validate_manifest_document`!
    let cyclic = json!({
        "schema": "keeper-manifest-apply-envelope.v1",
        "contexts": [
            {
                "name": "a",
                "depends_on": ["b"],
                "manifest": { "schema": "keeper-vault.v1", "records": [] }
            },
            {
                "name": "b",
                "depends_on": ["a"],
                "manifest": { "schema": "keeper-vault.v1", "records": [] }
            }
        ]
    });
    assert!(validate_manifest_document(&cyclic).is_err());
}

#[test]
fn enterprise_allow_delete_protects_root_system_current_user_and_omitted_optionals() {
    // 1. Empty manifest with `--allow-delete` against live tenant objects -> 0 deletes, all skipped!
    let empty_ent = json!({
        "schema": "keeper-enterprise.v1",
        "target_mc": "acme-corp",
        "nodes": [],
        "roles": [],
        "users": []
    });
    let live_ent = json!({
        "nodes": [{
            "keeper_uid": "1000000000000001",
            "uid_ref": "node.root",
            "name": "acme-corp",
            "is_root": true,
            "restrict_visibility": false,
            "unmanaged_live": true
        }],
        "roles": [{
            "keeper_uid": "1000000000000002",
            "uid_ref": "role.admin",
            "name": "Keeper Administrator",
            "node_uid_ref": "keeper-enterprise:nodes:node.root",
            "is_system_role": true,
            "unmanaged_live": true
        }],
        "users": [{
            "keeper_uid": "1000000000000003",
            "uid_ref": "usr.admin",
            "email": "msp-admin@example.com",
            "status": "active",
            "full_name": "Acme Corp Lab Admin",
            "node_uid_ref": "keeper-enterprise:nodes:node.root",
            "is_current_user": true,
            "unmanaged_live": true
        }]
    });
    let del_plan = compute_any_family_plan(
        "keeper-enterprise.v1",
        &empty_ent,
        &live_ent,
        "acme-corp-ent",
        true,
        true,
    )
    .expect("enterprise allow-delete plan");
    assert_eq!(
        del_plan.deletes().len(),
        0,
        "root node, system role, current admin user, and unmanaged objects must NEVER be deleted"
    );
    assert_eq!(del_plan.skips().len(), 3);

    // 2. Omitting optional `restrict_visibility` on nodes and `full_name` on users -> 0 spurious updates!
    let minimal_ent = json!({
        "schema": "keeper-enterprise.v1",
        "nodes": [{ "uid_ref": "node.root", "name": "acme-corp" }],
        "users": [{
            "uid_ref": "usr.admin",
            "email": "msp-admin@example.com",
            "node_uid_ref": "keeper-enterprise:nodes:node.root"
        }]
    });
    let managed_live_ent = json!({
        "nodes": [{
            "keeper_uid": "1000000000000001",
            "uid_ref": "node.root",
            "name": "acme-corp",
            "is_root": true,
            "restrict_visibility": false,
            "manager": MANAGER_NAME
        }],
        "users": [{
            "keeper_uid": "1000000000000003",
            "uid_ref": "usr.admin",
            "email": "msp-admin@example.com",
            "status": "active",
            "full_name": "Acme Corp Lab Admin",
            "node_uid_ref": "keeper-enterprise:nodes:node.root",
            "is_current_user": true,
            "manager": MANAGER_NAME
        }]
    });
    let noop_plan = compute_any_family_plan(
        "keeper-enterprise.v1",
        &minimal_ent,
        &managed_live_ent,
        "acme-corp-ent",
        false,
        true,
    )
    .expect("enterprise minimal plan");
    assert_eq!(
        noop_plan.updates().len(),
        0,
        "omitted optional restrict_visibility and full_name must not trigger spurious updates"
    );
    assert_eq!(noop_plan.noops().len(), 2);
}

#[test]
fn msp_environment_optional_name_and_file_plan_normalisation() {
    assert_eq!(
        normalise_msp_file_plan(Some(&json!("1TB"))),
        json!("STORAGE_1TB")
    );
    assert_eq!(
        normalise_msp_file_plan(Some(&json!("100gb"))),
        json!("STORAGE_100GB")
    );
    assert_eq!(
        normalise_msp_file_plan(Some(&json!(4))),
        json!("STORAGE_100GB")
    );
    assert_eq!(
        normalise_msp_file_plan(Some(&json!(7))),
        json!("STORAGE_1TB")
    );

    // Minimal `msp-environment.v1` without top-level `name`, using `"1TB"` slug and omitted `file_plan`
    let msp_doc = json!({
        "schema": "msp-environment.v1",
        "managed_companies": [
            {
                "name": "acme-corp",
                "plan": "enterprisePlus",
                "seats": 10,
                "file_plan": "1TB"
            },
            {
                "name": "acme-pam",
                "plan": "enterprisePlus",
                "seats": 2147483647
            }
        ]
    });
    assert_eq!(
        validate_manifest_document(&msp_doc).unwrap(),
        "msp-environment.v1"
    );
    // Parity with Python `test_msp_negative_seats_rejected`: MC-level seats < 0 is rejected
    let bad_mc_seats = json!({
        "schema": "msp-environment.v1",
        "managed_companies": [
            { "name": "bad-mc", "plan": "business", "seats": -1 }
        ]
    });
    assert!(validate_manifest_document(&bad_mc_seats).is_err());

    let live_msp = json!({
        "managed_companies": [
            {
                "mc_enterprise_id": 329108,
                "name": "acme-corp",
                "plan": "enterprisePlus",
                "seats": 10,
                "file_plan": "STORAGE_1TB",
                "addons": []
            },
            {
                "mc_enterprise_id": 329110,
                "name": "acme-pam",
                "plan": "enterprisePlus",
                "seats": 2147483647,
                "file_plan": "STORAGE_1TB",
                "addons": []
            }
        ]
    });
    let plan = compute_any_family_plan(
        "msp-environment.v1",
        &msp_doc,
        &live_msp,
        "msplab-5mcs",
        false,
        true,
    )
    .expect("msp plan");
    assert_eq!(plan.updates().len(), 0);
    assert_eq!(plan.noops().len(), 2);
}

#[test]
fn orphan_detect_sidecar_filtering_redaction_and_crypto_codegen_fixes() {
    // 1. Orphan detection: excludes sidecars, counts referenced_count accurately, protects brownfield + PAM
    let mut rbi_payload = Map::new();
    rbi_payload.insert("snapshot_path".to_string(), json!("/var/pam/rbi-snap"));
    let live = vec![
        LiveRecord {
            keeper_uid: "3jfpMBcD2oLugt35qPEgpQ".to_string(),
            title: "Lab Dashboard RBI".to_string(),
            resource_type: "pamRemoteBrowser".to_string(),
            folder_uid: None,
            payload: rbi_payload,
            marker: None,
            owned: false,
        },
        LiveRecord {
            keeper_uid: "SIDECAR_UID_1".to_string(),
            title: "Keeper Manifest sharing marker: test".to_string(),
            resource_type: "encryptedNotes".to_string(),
            folder_uid: None,
            payload: Map::new(),
            marker: None,
            owned: false,
        },
        LiveRecord {
            keeper_uid: "MANAGED_OLD_1".to_string(),
            title: "Decommissioned Managed Rec".to_string(),
            resource_type: "login".to_string(),
            folder_uid: None,
            payload: Map::new(),
            marker: Some(encode_marker("rec.old", "old-manifest", "login", None)),
            owned: true,
        },
        LiveRecord {
            keeper_uid: "MANAGED_ACTIVE_1".to_string(),
            title: "Active Managed Rec".to_string(),
            resource_type: "login".to_string(),
            folder_uid: None,
            payload: Map::new(),
            marker: Some(encode_marker("rec.active", "cur", "login", None)),
            owned: true,
        },
    ];
    let local_docs = vec![(
        "cur.yaml".to_string(),
        json!({
            "schema": "keeper-vault.v1",
            "records": [{ "uid_ref": "rec.active", "type": "login", "title": "Active Managed Rec" }]
        }),
    )];
    let orphans = orphan_detect(&live, &local_docs);
    assert_eq!(orphans["referenced_count"], 1);
    assert_eq!(orphans["count"], 2, "sidecar must be excluded; 2 orphans remain");
    let items = orphans["items"].as_array().unwrap();
    let rbi_item = items
        .iter()
        .find(|i| i["uid"] == "3jfpMBcD2oLugt35qPEgpQ")
        .unwrap();
    assert_eq!(rbi_item["safe_to_delete"], "NO");
    let old_managed = items
        .iter()
        .find(|i| i["uid"] == "MANAGED_OLD_1")
        .unwrap();
    assert_eq!(old_managed["safe_to_delete"], "YES");

    // Sidecar excluded from staleness & rotation coverage; coverage_percent & deduplication work
    let stale = staleness_report(&live, 90);
    assert_eq!(stale["summary"]["total"], 3);
    let rot = rotation_coverage_report(&live, &[local_docs[0].1.clone()]);
    assert_eq!(rot["summary"]["total"], 3, "rec.active must not be double-counted");
    assert!(rot["coverage_percent"].is_number());

    // Explicit `keeper_uid` pin on discovered brownfield record yields Update (0 conflict)
    let disc_doc = json!({
        "schema": "keeper-vault.v1",
        "records": [{
            "uid_ref": "discovered.brownfield.1",
            "keeper_uid": "BROWN_UID_99",
            "type": "login",
            "title": "Brownfield Portal",
            "fields": [{ "type": "password", "generate": true }]
        }]
    });
    let disc_vm = VaultManifestV1::from_document(&disc_doc).unwrap();
    let brown_live = vec![LiveRecord {
        keeper_uid: "BROWN_UID_99".to_string(),
        title: "Brownfield Portal".to_string(),
        resource_type: "login".to_string(),
        folder_uid: None,
        payload: Map::new(),
        marker: None,
        owned: false,
    }];
    let vchanges = compute_vault_diff(&disc_vm, &brown_live, "disc", false, false).unwrap();
    assert_eq!(vchanges.len(), 1);
    assert_eq!(vchanges[0].kind, ChangeKind::Update);

    // 2. Redaction preserves integer counters (`scim_and_api_keys`, `token_count`), `totp_issuer`, and `snapshot_path`
    let redacted = redact_value(&json!({
        "scim_and_api_keys": 0,
        "token_count": 3,
        "totp_issuer": "Keeper Manifest",
        "snapshot_path": "/var/pam/rbi-snap",
        "api_key": "sk-live-super-secret",
        "custom": [{ "label": MARKER_FIELD_LABEL, "value": ["meta"] }]
    }));
    assert_eq!(redacted["scim_and_api_keys"], json!(0));
    assert_eq!(redacted["token_count"], json!(3));
    assert_eq!(redacted["totp_issuer"], json!("Keeper Manifest"));
    assert_eq!(redacted["snapshot_path"], json!("/var/pam/rbi-snap"));
    assert_eq!(redacted["api_key"], json!("***redacted***"));

    // Compact `build_receipt` replaces array payloads with `{ count, sha256 }` digest metadata
    let big_res = json!({ "items": vec![json!({"id": 1}); 50], "count": 50 });
    let rcpt = build_receipt("test.op", &json!({}), &big_res);
    assert!(!rcpt["result_summary"]["items"].is_array());
    assert_eq!(rcpt["result_summary"]["items"]["count"], 50);
    assert_eq!(
        rcpt["result_sha256"].as_str().unwrap(),
        canonical_sha256(&rcpt["result_summary"])
    );

    // 3. OpenSSL PKCS#8 v1 48-byte Ed25519 DER key + `generate_bundle_signing_keypair` + strict unsigned rejection
    let seed32 = [0x42_u8; 32];
    let mut openssl_pkcs8_v1 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    openssl_pkcs8_v1.extend_from_slice(&seed32);
    let v1_b64 = B64_STD.encode(&openssl_pkcs8_v1);
    let signed_v1 =
        create_manifest_bundle("v1-test", &[("m.yaml".to_string(), b"schema: keeper-vault.v1\n".to_vec())], Some(&v1_b64))
            .expect("OpenSSL PKCS#8 v1 48-byte Ed25519 key must sign cleanly");
    assert_eq!(signed_v1["signed"], true);

    let (gen_sk, gen_pk, _gen_ms) = generate_bundle_signing_keypair().unwrap();
    let signed_gen = create_manifest_bundle(
        "gen-test",
        &[("m.yaml".to_string(), b"schema: keeper-vault.v1\n".to_vec())],
        Some(&gen_sk),
    )
    .unwrap();
    let ver_gen = verify_manifest_bundle(&signed_gen, Some(&gen_pk), true).unwrap();
    assert_eq!(ver_gen["signature_verified"], true);

    let tmp = tempfile::tempdir().unwrap();
    let unsigned = create_manifest_bundle(
        "unsigned-test",
        &[("m.yaml".to_string(), b"schema: keeper-vault.v1\n".to_vec())],
        None,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("bundle.json"),
        serde_json::to_string_pretty(&unsigned).unwrap(),
    )
    .unwrap();
    assert!(
        verify_bundle_directory(tmp.path(), None, true, false).is_err(),
        "verify --strict must reject unsigned bundles"
    );

    // 4. `generate-k8s-externalsecret`: uses `doc.name`, `keeper_uid`, and `custom_field.<label>`
    let eso_manifest = json!({
        "schema": "keeper-vault.v1",
        "name": "dogfood-app-secrets",
        "records": [{
            "uid_ref": "rec.dogfood.primary",
            "keeper_uid": "7_VRceLyn1LGNJGjz_3w2w",
            "type": "login",
            "title": "Dogfood Primary",
            "fields": [
                { "type": "login", "value": ["svc_user"] },
                { "type": "password", "generate": true }
            ],
            "custom": [
                { "type": "text", "label": "db_host", "value": ["pg.internal"] },
                { "type": "text", "label": "env_tier", "value": ["lab"] }
            ]
        }]
    });
    let eso_yaml = generate_k8s_externalsecret(&eso_manifest, "keeper-store", "prod").unwrap();
    assert!(eso_yaml.contains("name: dogfood-app-secrets"));
    assert!(eso_yaml.contains("key: 7_VRceLyn1LGNJGjz_3w2w"));
    assert!(eso_yaml.contains("property: custom_field.db_host"));
    assert!(eso_yaml.contains("property: custom_field.env_tier"));
    assert!(!eso_yaml.contains("property: text\n"));
}
