//! Differential 58-family mock plan verification against Python `keeper-manifest` ground truth.
#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use km_core::{
    ChangeKind, LiveRecord, compute_any_family_plan,
    domains_enterprise_msp::{APPLY_ENVELOPE_FAMILY, render_apply_envelope_plan_json},
    encode_marker,
};
use km_schema::{
    FAMILY_DESCRIPTORS, KSM_FAMILY, KmError, VAULT_FAMILY, load_and_validate_manifest_paths,
    packaged_schema_families,
};
use serde_json::{Map, Value, json};

const GROUND_TRUTH_PATH: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/python_58_mock_plans_full.json");

fn resolve_example_path(raw: &str) -> PathBuf {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if let Some(rel) = raw.strip_prefix("examples/") {
        if let Ok(override_dir) = std::env::var("KEEPER_MANIFEST_EXAMPLES_DIR") {
            let trimmed = override_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join(rel);
            }
        }
        let candidate = repo_root.join("examples").join(rel);
        if candidate.exists() {
            return candidate;
        }
    }
    let repo_rel = repo_root.join(raw);
    if repo_rel.exists() {
        return repo_rel;
    }
    PathBuf::from(raw)
}

#[test]
fn all_58_canonical_families_match_python_mock_plans() {
    let raw_gt = std::fs::read_to_string(GROUND_TRUTH_PATH)
        .unwrap_or_else(|e| panic!("failed reading {GROUND_TRUTH_PATH}: {e}"));
    let gt_map: BTreeMap<String, Value> =
        serde_json::from_str(&raw_gt).expect("ground truth JSON must be a family -> entry map");

    let packaged: BTreeSet<String> = packaged_schema_families()
        .into_iter()
        .map(str::to_string)
        .collect();
    let gt_families: BTreeSet<String> = gt_map.keys().cloned().collect();
    assert_eq!(packaged.len(), 58, "expected 58 canonical packaged families");
    assert_eq!(
        gt_families, packaged,
        "ground truth families must match all 58 packaged schema families"
    );

    let mut mismatches: Vec<String> = Vec::new();

    for (family, entry) in &gt_map {
        let example_str = entry["example"]
            .as_str()
            .unwrap_or_else(|| panic!("missing example path for {family}"));
        let example_buf = resolve_example_path(example_str);
        let example_path = example_buf.as_path();
        let file_stem = example_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        let expected_validate_rc = entry["validate_rc"]
            .as_i64()
            .unwrap_or_else(|| panic!("missing validate_rc for {family}"))
            as i32;
        let expected_plan_rc = entry["plan_rc"]
            .as_i64()
            .unwrap_or_else(|| panic!("missing plan_rc for {family}"))
            as i32;

        let loaded = match load_and_validate_manifest_paths(&[example_path]) {
            Ok(doc) => doc,
            Err(err) => {
                if err.exit_code() != expected_validate_rc {
                    mismatches.push(format!(
                        "[{family}] validate error exit_code={} != expected {expected_validate_rc}: {err}",
                        err.exit_code()
                    ));
                }
                continue;
            }
        };
        assert_eq!(expected_validate_rc, 0, "[{family}] expected validate failure");
        assert_eq!(
            &loaded.family, family,
            "[{family}] resolved family mismatch on {}",
            example_path.display()
        );

        let plan = match compute_any_family_plan(
            family,
            &loaded.document,
            &Value::Null,
            file_stem,
            false,
            false,
        ) {
            Ok(p) => p,
            Err(err) => {
                if err.exit_code() != expected_plan_rc {
                    mismatches.push(format!(
                        "[{family}] plan error exit_code={} != expected {expected_plan_rc}: {err}",
                        err.exit_code()
                    ));
                }
                continue;
            }
        };

        if plan.exit_code() != expected_plan_rc {
            mismatches.push(format!(
                "[{family}] plan.exit_code()={} != expected_plan_rc={expected_plan_rc}",
                plan.exit_code()
            ));
        }

        let expected_plan = &entry["plan"];
        let rendered = plan.to_json_value(false);

        if let Some(exp_name) = expected_plan.get("manifest_name") {
            if &rendered["manifest_name"] != exp_name {
                mismatches.push(format!(
                    "[{family}] manifest_name actual={} != expected={exp_name}",
                    rendered["manifest_name"]
                ));
            }
        }

        if family == APPLY_ENVELOPE_FAMILY {
            let env_json = render_apply_envelope_plan_json(
                &loaded.document,
                &Value::Null,
                file_stem,
                false,
                false,
                false,
            )
            .expect("render_apply_envelope_plan_json");

            if env_json["manifest_name"] != expected_plan["manifest_name"] {
                mismatches.push(format!(
                    "[{family}] envelope manifest_name actual={} != expected={}",
                    env_json["manifest_name"], expected_plan["manifest_name"]
                ));
            }
            if env_json["context_order"] != expected_plan["context_order"] {
                mismatches.push(format!(
                    "[{family}] context_order actual={} != expected={}",
                    env_json["context_order"], expected_plan["context_order"]
                ));
            }
            if env_json["summary_by_context"] != expected_plan["summary_by_context"] {
                mismatches.push(format!(
                    "[{family}] summary_by_context actual={} != expected={}",
                    env_json["summary_by_context"], expected_plan["summary_by_context"]
                ));
            }

            let mut combined_expected_order: Vec<String> = Vec::new();
            let mut combined_expected_changes: Vec<(String, String)> = Vec::new();
            for ctx in expected_plan["context_order"]
                .as_array()
                .expect("context_order array")
            {
                let ctx_str = ctx.as_str().expect("context string");
                let act_sub = &env_json["plans"][ctx_str];
                let exp_sub = &expected_plan["plans"][ctx_str];
                if act_sub["manifest_name"] != exp_sub["manifest_name"] {
                    mismatches.push(format!(
                        "[{family}:{ctx_str}] sub manifest_name actual={} != expected={}",
                        act_sub["manifest_name"], exp_sub["manifest_name"]
                    ));
                }
                if act_sub["summary"] != exp_sub["summary"] {
                    mismatches.push(format!(
                        "[{family}:{ctx_str}] sub summary actual={} != expected={}",
                        act_sub["summary"], exp_sub["summary"]
                    ));
                }
                if act_sub["order"] != exp_sub["order"] {
                    mismatches.push(format!(
                        "[{family}:{ctx_str}] sub order actual={} != expected={}",
                        act_sub["order"], exp_sub["order"]
                    ));
                }
                for o in exp_sub["order"].as_array().expect("sub order") {
                    combined_expected_order.push(o.as_str().unwrap_or_default().to_string());
                }
                for ch in exp_sub["changes"].as_array().expect("sub changes") {
                    combined_expected_changes.push((
                        ch["kind"].as_str().unwrap_or_default().to_string(),
                        ch["resource_type"].as_str().unwrap_or_default().to_string(),
                    ));
                }
            }

            if plan.order != combined_expected_order {
                mismatches.push(format!(
                    "[{family}] merged order actual={:?} != expected={:?}",
                    plan.order, combined_expected_order
                ));
            }
            let actual_pairs: Vec<(String, String)> = plan
                .changes
                .iter()
                .map(|c| (c.kind.as_str().to_string(), c.resource_type.clone()))
                .collect();
            if actual_pairs != combined_expected_changes {
                mismatches.push(format!(
                    "[{family}] merged changes (kind, resource_type) actual={actual_pairs:?} != expected={combined_expected_changes:?}"
                ));
            }
            continue;
        }

        if rendered["summary"] != expected_plan["summary"] {
            mismatches.push(format!(
                "[{family}] summary actual={} != expected={}",
                rendered["summary"], expected_plan["summary"]
            ));
        }

        if json!(plan.order) != expected_plan["order"] {
            mismatches.push(format!(
                "[{family}] order actual={:?} != expected={}",
                plan.order, expected_plan["order"]
            ));
        }

        let exp_changes = expected_plan["changes"]
            .as_array()
            .unwrap_or_else(|| panic!("[{family}] expected changes array"));
        let act_changes = rendered["changes"]
            .as_array()
            .expect("rendered changes array");

        if act_changes.len() != exp_changes.len() {
            mismatches.push(format!(
                "[{family}] changes.len() actual={} != expected={}",
                act_changes.len(),
                exp_changes.len()
            ));
        } else {
            for (idx, (act, exp)) in act_changes.iter().zip(exp_changes.iter()).enumerate() {
                if act["kind"] != exp["kind"] || act["resource_type"] != exp["resource_type"] {
                    mismatches.push(format!(
                        "[{family}] change[{idx}] actual=({}, {}, {:?}) != expected=({}, {}, {:?})",
                        act["kind"],
                        act["resource_type"],
                        act["uid_ref"],
                        exp["kind"],
                        exp["resource_type"],
                        exp["uid_ref"]
                    ));
                }
            }
        }
    }

    if !mismatches.is_empty() {
        panic!(
            "{} mismatch(es) across 58 canonical families:\n{}",
            mismatches.len(),
            mismatches.join("\n")
        );
    }
}

#[test]
fn compute_any_family_plan_live_gate_and_vault_ksm_state_roundtrip() {
    for desc in FAMILY_DESCRIPTORS {
        if !desc.live_plan_apply_supported {
            let err = compute_any_family_plan(
                desc.family_id,
                &json!({"schema": desc.family_id}),
                &Value::Null,
                "live-gate",
                false,
                true,
            )
            .expect_err("unsupported live family must fail closed");
            assert!(matches!(err, KmError::Capability { .. }));
            assert_eq!(err.exit_code(), 5);
        }
    }

    let vault_doc = json!({
        "schema": VAULT_FAMILY,
        "records": [
            {
                "uid_ref": "rec.alpha",
                "type": "login",
                "title": "Alpha Login",
                "fields": [{ "type": "login", "value": ["alice"] }]
            }
        ],
        "shared_folders": [
            {
                "uid_ref": "sf.ops",
                "title": "Ops Shared",
                "members": [{ "email": "alice@example.com", "role": "read" }]
            }
        ]
    });
    let create_plan =
        compute_any_family_plan(VAULT_FAMILY, &vault_doc, &Value::Null, "vault-demo", false, false)
            .expect("vault mock plan");
    assert_eq!(create_plan.creates().len(), 2);
    assert_eq!(create_plan.order, vec!["sf.ops", "rec.alpha"]);

    let marker = encode_marker("rec.alpha", "vault-demo", "login", Some("2026-01-01T00:00:00Z"));
    let live_rec = LiveRecord {
        keeper_uid: "UID_ALPHA_123456789012".to_string(),
        title: "Alpha Login".to_string(),
        resource_type: "login".to_string(),
        folder_uid: None,
        payload: serde_json::from_value(json!({
            "type": "login",
            "title": "Alpha Login",
            "fields": [{ "type": "login", "value": ["alice"] }]
        }))
        .unwrap(),
        marker: Some(marker),
        owned: true,
    };
    let live_vault_json = serde_json::to_value(vec![live_rec]).unwrap();
    let live_err = compute_any_family_plan(
        VAULT_FAMILY,
        &vault_doc,
        &live_vault_json,
        "vault-demo",
        false,
        true,
    )
    .expect_err("vault live plan must fail closed on unsupported shared_folders");
    assert_eq!(live_err.exit_code(), 5);

    let mut live_vault_doc = vault_doc.clone();
    live_vault_doc.as_object_mut().unwrap().remove("shared_folders");
    let live_plan = compute_any_family_plan(
        VAULT_FAMILY,
        &live_vault_doc,
        &live_vault_json,
        "vault-demo",
        false,
        true,
    )
    .expect("vault live plan without shared_folders succeeds");
    assert_eq!(live_plan.noops().len(), 1);
    assert_eq!(live_plan.exit_code(), 0);

    let ksm_doc = json!({
        "schema": KSM_FAMILY,
        "apps": [{ "uid_ref": "app.ci", "name": "CI App" }]
    });
    let mut ksm_live: BTreeMap<String, Vec<Map<String, Value>>> = BTreeMap::new();
    let mut app_row = Map::new();
    app_row.insert("uid_ref".to_string(), json!("app.ci"));
    app_row.insert("name".to_string(), json!("CI App"));
    app_row.insert("keeper_uid".to_string(), json!("KSM_APP_UID_01"));
    ksm_live.insert("apps".to_string(), vec![app_row]);
    let ksm_live_val = serde_json::to_value(&ksm_live).unwrap();

    let ksm_plan =
        compute_any_family_plan(KSM_FAMILY, &ksm_doc, &ksm_live_val, "ksm-demo", false, true)
            .expect("ksm noop plan");
    assert_eq!(ksm_plan.changes.len(), 1);
    assert_eq!(ksm_plan.changes[0].kind, ChangeKind::Noop);
    assert_eq!(ksm_plan.exit_code(), 0);
}
