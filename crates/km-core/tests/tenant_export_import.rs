//! Export must never write a secret, and import must claim only what is safely identified.

use std::collections::BTreeMap;

use km_core::tenant::{
    check_families, declared_records, export_enterprise, export_ksm, export_msp, export_records,
    exported_record_refs, handle, match_named, match_records, uid_in_handle, TenantExport,
    ENTERPRISE, MSP, PAM, VAULT,
};
use km_core::{compute_vault_diff, encode_marker, keep_live_custom_secrets, LiveRecord};
use km_schema::{validate_manifest_document, VaultManifestV1};
use serde_json::{json, Value};

const SECRET: &str = "correct-horse-battery"; // pragma: allowlist secret

// The part after "#" opens the record, so the link is as secret as a password.
const SHARE_KEY: &str = "Zk3vQw8LpT5nXy2BdR7mHc4JsF6gUa9E"; // pragma: allowlist secret

fn uid(n: u32) -> String {
    format!("AAAAAAAAAAAAAAAAAA{n:04}")
}

fn record(n: u32, kind: &str, title: &str, folder: Option<&str>, payload: Value) -> LiveRecord {
    let mut payload = payload.as_object().cloned().unwrap_or_default();
    payload.insert("type".into(), json!(kind));
    payload.insert("title".into(), json!(title));
    LiveRecord {
        keeper_uid: uid(n),
        title: title.into(),
        resource_type: kind.into(),
        folder_uid: folder.map(Into::into),
        payload,
        marker: None,
        owned: true,
    }
}

fn login(n: u32, title: &str, folder: Option<&str>) -> LiveRecord {
    record(n, "login", title, folder, json!({
        "notes": SECRET,
        "fields": [
            {"type": "login", "value": ["svc"]},
            {"type": "password", "value": [SECRET]},
            {"type": "oneTimeCode", "value": [format!("otpauth://totp/x?secret={SECRET}")]},
        ],
        "custom": [
            {"type": "text", "label": "env", "value": ["prod"]},
            {"type": "secret", "label": "API token", "value": [SECRET]},
            {"type": "text", "label": "client secret", "value": [SECRET]},
            {"type": "url", "label": "One-Time Share",
             "value": [format!("https://keepersecurity.com/vault/share/#{SHARE_KEY}")]},
            {"type": "date", "label": "expires", "value": [1]},
            {"type": "text", "label": "empty", "value": []},
        ],
    }))
}

fn export(live: &[LiveRecord], family: &str) -> TenantExport {
    let mut out = TenantExport::default();
    let folders = BTreeMap::from([("FOLDER".to_string(), "/Shared/Eng".to_string())]);
    export_records(&mut out, family, live, &folders, false);
    out
}

#[test]
fn vault_export_is_valid_holds_no_secret_and_matches_live() {
    let live = [login(1, "DB admin", Some("FOLDER")), login(2, "Loose", None)];
    let out = export(&live, VAULT);
    assert_eq!(out.files.len(), 2, "{:?}", out.skipped);
    let homes: Vec<_> = out.files.iter().filter_map(|f| f.folder_uid.as_deref()).collect();
    assert_eq!(homes, ["/", "FOLDER"]);
    for file in &out.files {
        validate_manifest_document(&file.document).unwrap();
        let text = file.document.to_string();
        assert!(!text.contains(SECRET) && !text.contains(SHARE_KEY), "{text}");
        let name = file.path.trim_end_matches(".yaml");
        let plan = match_records(&declared_records(&file.document), &live, name);
        assert_eq!((plan.claims.len(), plan.conflicts.len(), plan.missing.len()), (1, 0, 0));

        // Once claimed, a plan must be clean.
        let claim = &plan.claims[0];
        let mut owned = live.to_vec();
        for row in owned.iter_mut().filter(|r| r.keeper_uid == claim.keeper_uid) {
            row.marker = Some(encode_marker(&claim.uid_ref, name, "login", None));
        }
        let typed = VaultManifestV1::from_document(&file.document).unwrap();
        let changes = compute_vault_diff(&typed, &owned, name, false, false).unwrap();
        assert!(changes.iter().all(|c| c.kind == km_core::ChangeKind::Noop), "{changes:?}");
    }
}

#[test]
fn records_that_cannot_be_exported_are_listed_with_a_reason() {
    let mut other = login(1, "Theirs", None);
    other.owned = false;
    let mut managed = login(2, "Managed", None);
    managed.marker = Some(encode_marker("rec.x", "team-a", "login", None));
    let out = export(&[other, managed], VAULT);
    assert!(out.files.is_empty());
    let reasons: Vec<_> = out.skipped.iter().map(|s| s["reason"].as_str().unwrap()).collect();
    assert!(reasons[0].contains("another account"));
    assert!(reasons[1].contains("team-a"));
}

#[test]
fn pam_export_keeps_settings_and_drops_secrets() {
    let machine = record(5, "pamMachine", "web", Some("FOLDER"), json!({
        "host": "web.example.com", "port": "22", "operating_system": "Linux",
        "private_pem_key": SECRET, "password": SECRET, "not_in_schema": {"x": 1},
    }));
    let user = record(6, "pamUser", "root", Some("FOLDER"), json!({"login": "root", "password": SECRET}));
    let live = [machine, user, record(7, "pamMachine", "loose", None, json!({}))];
    let out = export(&live, PAM);
    assert_eq!(out.files.len(), 1, "{:?}", out.skipped);
    let doc = &out.files[0].document;
    assert!(!doc.to_string().contains(SECRET));
    assert_eq!(doc["resources"][0]["host"], "web.example.com");
    assert!(out.skipped.iter().any(|s| s["reason"].as_str().unwrap().contains("in a folder")));
    let name = out.files[0].path.trim_end_matches(".yaml");
    assert_eq!(match_records(&declared_records(doc), &live, name).claims.len(), 2);
}

#[test]
fn import_never_guesses_and_never_takes_over() {
    let live = [login(1, "Same", None), login(2, "Same", None), login(3, "Taken", None)];
    let want = |uid_ref: &str, title: &str| {
        (uid_ref.to_string(), "login".to_string(), title.to_string(), None)
    };
    let plan = match_records(&[want("rec.a", "Same")], &live, "m");
    assert!(plan.conflicts[0].1.contains("2 live records"));
    // A handle that ends with the Keeper UID tells the two apart.
    let exact = handle("rec", "Same", &uid(2));
    assert_eq!(uid_in_handle(&exact), Some(uid(2).as_str()));
    assert_eq!(match_records(&[want(&exact, "Same")], &live, "m").claims[0].keeper_uid, uid(2));

    let mut taken = live.to_vec();
    taken[2].marker = Some(encode_marker("rec.t", "other", "login", None));
    let plan = match_records(&[want("rec.t", "Taken")], &taken, "m");
    assert!(plan.claims.is_empty() && plan.conflicts[0].1.contains("'other'"));
    let plan = match_records(&[want("rec.n", "Nope")], &live, "m");
    assert_eq!(plan.missing, ["Nope"]);
}

#[test]
fn enterprise_and_companies_round_trip() {
    let live = json!({
        "nodes": [
            {"keeper_uid": "1", "uid_ref": "node.1", "name": "Acme", "is_root": true},
            {"keeper_uid": "2", "uid_ref": "node.2", "name": "Ops", "parent_uid_ref": "keeper-enterprise:nodes:node.1"},
        ],
        "roles": [
            {"keeper_uid": "3", "uid_ref": "role.3", "name": "Keeper Administrator", "is_system_role": true, "node_uid_ref": "keeper-enterprise:nodes:node.1"},
            {"keeper_uid": "4", "uid_ref": "role.4", "name": "Dup", "node_uid_ref": "keeper-enterprise:nodes:node.1"},
            {"keeper_uid": "5", "uid_ref": "role.5", "name": "dup", "node_uid_ref": "keeper-enterprise:nodes:node.2"},
        ],
        "users": [{"keeper_uid": "6", "uid_ref": "user.6", "email": "a@example.com", "status": "active", "node_uid_ref": "keeper-enterprise:nodes:node.2"}],
    });
    let mut out = TenantExport::default();
    export_enterprise(&mut out, &live, &BTreeMap::new());
    assert_eq!(out.files.len(), 1, "{:?}", out.skipped);
    assert_eq!(out.skipped.len(), 2, "both roles named dup are listed");
    let doc = &out.files[0].document;
    let plan = match_named(ENTERPRISE, doc, &live, "enterprise", &BTreeMap::new());
    assert_eq!((plan.claims.len(), plan.references, plan.conflicts.len()), (2, 2, 0));
    let owners = BTreeMap::from([("node:2".to_string(), "hq".to_string())]);
    let plan = match_named(ENTERPRISE, doc, &live, "enterprise", &owners);
    assert!(plan.conflicts[0].1.contains("'hq'"));

    let live = json!({"managed_companies": [
        {"mc_enterprise_id": 42, "name": "Globex", "plan": "business", "seats": -1, "file_plan": null,
         "status": "active", "addons": [{"name": "compliance_report", "seats": 5}]},
    ]});
    let mut out = TenantExport::default();
    export_msp(&mut out, &live);
    assert_eq!(out.files.len(), 1, "{:?}", out.skipped);
    let plan = match_named(MSP, &out.files[0].document, &live, "msp", &BTreeMap::new());
    assert_eq!(plan.claims[0].keeper_uid, "42");
}

#[test]
fn applications_point_at_the_exported_records() {
    let records = export(&[login(1, "DB admin", Some("FOLDER"))], VAULT);
    let refs = exported_record_refs(&records);
    let live = json!({
        "apps": [{"keeper_uid": uid(9), "uid_ref": uid(9), "name": "CI"}],
        "record_shares": [{
            "app_uid_ref": format!("keeper-ksm:apps:{}", uid(9)), "editable": false,
            "record_uid_ref": format!("keeper-vault:records:{}", uid(1)),
        }],
    });
    let mut out = TenantExport::default();
    export_ksm(&mut out, &live, &refs);
    assert_eq!(out.files.len(), 1, "{:?}", out.skipped);
    let share = &out.files[0].document["record_shares"][0]["record_uid_ref"];
    assert_eq!(share, &json!(format!("keeper-vault:records:{}", refs[&uid(1)])));
}

#[test]
fn updates_keep_credentials_that_the_manifest_does_not_set() {
    let live = login(1, "DB admin", None);
    let diff = |fields: Value, custom: Value| {
        let doc = json!({"schema": VAULT, "records": [{
            "uid_ref": "rec.a", "type": "login", "title": "DB admin", "fields": fields, "custom": custom,
        }]});
        let typed = VaultManifestV1::from_document(&doc).unwrap();
        let mut row = live.clone();
        row.marker = Some(encode_marker("rec.a", "m", "login", None));
        let changes = compute_vault_diff(&typed, &[row], "m", false, false).unwrap();
        changes[0].after.keys().cloned().collect::<Vec<_>>()
    };
    let user = json!({"type": "login", "value": ["svc"]});
    let customs = json!([
        {"type": "text", "label": "env", "value": ["prod"]},
        {"type": "secret", "label": "API token", "value": []},
        {"type": "text", "label": "client secret", "value": []},
        {"type": "url", "label": "One-Time Share", "value": []},
        {"type": "text", "label": "empty", "value": []},
    ]);
    // Undeclared password and one-time code are not drift; a changed login still is.
    assert!(diff(json!([user]), customs.clone()).is_empty());
    assert_eq!(diff(json!([{"type": "login", "value": ["other"]}]), customs.clone()), ["fields"]);
    // A secret named without a value keeps the live one; a removed plain field is still drift.
    let kept = keep_live_custom_secrets(
        customs.as_array().unwrap(),
        live.payload["custom"].as_array().unwrap(),
    );
    assert_eq!(kept[1]["value"][0], SECRET);
    assert_eq!(kept[2]["value"][0], SECRET);
    assert!(kept[3]["value"][0].as_str().unwrap().ends_with(SHARE_KEY));
    assert_eq!(diff(json!([user]), json!([])), ["custom"]);
}

#[test]
fn only_covered_families_can_be_exported() {
    assert_eq!(check_families(&[]).unwrap().len(), 6);
    assert!(check_families(&["keeper-policy.v1".to_string()]).unwrap_err().contains("choose from"));
}

#[test]
fn record_types_show_in_the_plan() {
    use km_core::{ChangeKind, LiveRecord, compute_vault_diff};
    let doc = serde_json::json!({
        "schema": "keeper-vault.v1",
        "record_types": [{"uid_ref": "rt.sa", "scope": "enterprise", "content": {
            "$id": "serviceAccount", "description": "Service account", "categories": ["login"],
            "fields": [{"$ref": "login", "label": "Username", "required": true}, {"$ref": "password"}]}}],
        "records": []
    });
    let vm = km_schema::VaultManifestV1::from_document(&doc).unwrap();
    let live = |description: &str| LiveRecord {
        keeper_uid: "7".into(),
        title: "serviceAccount".into(),
        resource_type: "record_type".into(),
        folder_uid: None,
        payload: serde_json::json!({"content": {
            "$id": "serviceAccount", "description": description, "categories": ["login"],
            "fields": [{"$ref": "login", "label": "Username", "required": true},
                       {"$ref": "password", "label": null, "required": false}]}})
        .as_object()
        .cloned()
        .unwrap(),
        marker: None,
        owned: false,
    };
    for (rows, want) in [
        (vec![], ChangeKind::Create),
        (vec![live("Service account")], ChangeKind::Noop),
        (vec![live("Something else")], ChangeKind::Update),
    ] {
        let got = compute_vault_diff(&vm, &rows, "m", true, false).unwrap();
        assert_eq!(got.len(), 1, "{want:?}");
        assert_eq!((got[0].kind, got[0].resource_type.as_str()), (want, "record_type"));
    }
    // Adoption writes no record types, and undeclared ones are never listed.
    assert!(compute_vault_diff(&vm, &[], "m", false, true).unwrap().is_empty());
    let empty = km_schema::VaultManifestV1::from_document(
        &serde_json::json!({"schema": "keeper-vault.v1", "records": []}),
    )
    .unwrap();
    assert!(compute_vault_diff(&empty, &[live("x")], "m", true, false).unwrap().is_empty());
}

#[test]
fn members_wait_for_a_group_the_gateway_knows() {
    let doc = serde_json::json!({
        "schema": "keeper-privileged-access.v1", "name": "cloud", "pam_configuration_uid_ref": "CFG",
        "users": [{"uid_ref": "u.a", "principal": "a@example.com", "provider": "aws"}],
        "groups": [{"uid_ref": "g.a", "name": "Admins", "provider": "aws"}],
        "group_memberships": [{"uid_ref": "m.a",
            "user_uid_ref": "keeper-privileged-access:users:u.a",
            "group_uid_ref": "keeper-privileged-access:groups:g.a"}]
    });
    let kind = |live: serde_json::Value| {
        km_core::compute_any_family_plan("keeper-privileged-access.v1", &doc, &live, "cloud", false, false)
            .unwrap()
            .changes
            .iter()
            .find(|c| c.resource_type == "privileged_group_membership")
            .map(|c| (c.kind, c.after.get("_resolved_group_id").cloned()))
            .unwrap()
    };
    assert_eq!(kind(serde_json::json!({})), (km_core::ChangeKind::Conflict, None));
    let live = serde_json::json!({"users": [], "group_memberships": [],
        "groups": [{"uid_ref": "g.a", "name": "Admins", "group_id": "native-1"}]});
    assert_eq!(kind(live), (km_core::ChangeKind::Create, Some("native-1".into())));
}
