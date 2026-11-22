use km_core::{ChangeKind, MANAGER_NAME, compute_any_family_plan, encode_marker};
use serde_json::json;

#[test]
fn rs02_top_level_node_omitting_parent_uid_ref_has_zero_drift() {
    let doc = json!({
        "schema": "keeper-enterprise.v1",
        "name": "ent-rs02",
        "nodes": [
            { "uid_ref": "node.eng", "name": "Engineering", "restrict_visibility": false }
        ]
    });
    // Live discovery omits implicit root `parent_uid_ref` when desired omits it
    let live = json!({
        "nodes": [
            { "keeper_uid": "100", "uid_ref": "100", "name": "Root", "is_root": true, "unmanaged_live": true },
            {
                "keeper_uid": "200",
                "uid_ref": "node.eng",
                "name": "Engineering",
                "restrict_visibility": false,
                "manager": MANAGER_NAME,
                "marker": encode_marker("node.eng", "ent-rs02", "enterprise_node", None)
            }
        ],
        "users": [],
        "roles": [],
        "teams": [],
        "enforcements": [],
        "aliases": []
    });
    let plan = compute_any_family_plan("keeper-enterprise.v1", &doc, &live, "ent-rs02", false, true)
        .expect("plan");
    assert_eq!(plan.creates().len(), 0);
    assert_eq!(plan.updates().len(), 0, "top-level node must not drift on implicit root parent");
    assert_eq!(plan.noops().len(), 1);
}

#[test]
fn rs03_enterprise_sidecar_markers_allow_delete_of_managed_and_protect_unmanaged() {
    // Manifest emptied to trigger deletion of previously self-created objects
    let empty_doc = json!({
        "schema": "keeper-enterprise.v1",
        "name": "ent-rs03",
        "nodes": [],
        "roles": [],
        "teams": []
    });
    // Live state reconstructed with persisted EnterpriseSidecarIndex markers on self-created objects,
    // while pre-existing tenant objects remain `unmanaged_live: true`.
    let live = json!({
        "nodes": [
            { "keeper_uid": "100", "uid_ref": "100", "name": "Root", "is_root": true, "unmanaged_live": true },
            { "keeper_uid": "150", "uid_ref": "150", "name": "PreExisting", "unmanaged_live": true },
            {
                "keeper_uid": "200",
                "uid_ref": "node.eng",
                "name": "Engineering",
                "manager": MANAGER_NAME,
                "marker": encode_marker("node.eng", "ent-rs03", "enterprise_node", None)
            }
        ],
        "users": [],
        "roles": [
            { "keeper_uid": "300", "uid_ref": "300", "name": "Keeper Administrator", "is_system_role": true, "unmanaged_live": true },
            {
                "keeper_uid": "301",
                "uid_ref": "role.ops",
                "name": "Ops Role",
                "manager": MANAGER_NAME,
                "marker": encode_marker("role.ops", "ent-rs03", "enterprise_role", None)
            }
        ],
        "teams": [
            {
                "keeper_uid": "tm_1",
                "uid_ref": "team.plat",
                "name": "Platform",
                "manager": MANAGER_NAME,
                "marker": encode_marker("team.plat", "ent-rs03", "enterprise_team", None)
            }
        ],
        "enforcements": [],
        "aliases": []
    });

    let plan = compute_any_family_plan(
        "keeper-enterprise.v1",
        &empty_doc,
        &live,
        "ent-rs03",
        true,
        true,
    )
    .expect("plan allow_delete");

    let deletes: Vec<&str> = plan
        .changes
        .iter()
        .filter(|c| c.kind == ChangeKind::Delete)
        .filter_map(|c| c.uid_ref.as_deref())
        .collect();
    assert!(deletes.contains(&"node.eng"), "managed node must be scheduled for delete: {deletes:?}");
    assert!(deletes.contains(&"role.ops"), "managed role must be scheduled for delete: {deletes:?}");
    assert!(deletes.contains(&"team.plat"), "managed team must be scheduled for delete: {deletes:?}");
    assert!(!deletes.contains(&"100"), "root node must never be deleted");
    assert!(!deletes.contains(&"150"), "unmanaged node must never be deleted");
    assert!(!deletes.contains(&"300"), "system role must never be deleted");
}
