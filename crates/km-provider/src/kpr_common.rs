//! Exact duplicate helpers shared across `km-provider` domain modules.

use std::collections::{BTreeMap, HashSet};

use keeper_sdk::Record;
use serde_json::{Map, Value};

use km_core::{ApplyOutcome, Change, Plan};

pub(crate) fn ordered_plan_changes(plan: &Plan) -> Vec<Change> {
    let ordered = plan.ordered();
    let mut seen = HashSet::new();
    for c in &ordered {
        seen.insert((
            c.kind.as_str(),
            c.uid_ref.clone(),
            c.resource_type.clone(),
            c.title.clone(),
        ));
    }
    let mut out = ordered;
    for c in &plan.changes {
        let sig = (
            c.kind.as_str(),
            c.uid_ref.clone(),
            c.resource_type.clone(),
            c.title.clone(),
        );
        if seen.insert(sig) {
            out.push(c.clone());
        }
    }
    out
}

pub(crate) fn make_outcome(
    change: &Change,
    keeper_uid: String,
    action: &str,
    dry_run: bool,
) -> ApplyOutcome {
    let mut details = Map::new();
    if matches!(action, "create" | "update" | "delete") {
        details.insert("dry_run".to_string(), Value::Bool(dry_run));
    }
    if action == "conflict" {
        details.insert(
            "reason".to_string(),
            Value::String(
                change
                    .reason
                    .clone()
                    .unwrap_or_else(|| "blocked".to_string()),
            ),
        );
    }
    ApplyOutcome {
        uid_ref: change.uid_ref.clone().unwrap_or_default(),
        keeper_uid,
        action: action.to_string(),
        details,
    }
}

pub(crate) fn record_in_scope(rec: &Record, folder_uid: Option<&str>) -> bool {
    match folder_uid {
        None => true,
        Some(target) => {
            rec.folder_uid.as_deref() == Some(target)
                || rec.folder_uids.iter().any(|u| u == target)
        }
    }
}

pub(crate) fn sidecar_get_marker(
    entries: &BTreeMap<String, Map<String, Value>>,
    key: &str,
) -> Option<(String, Map<String, Value>)> {
    let m = entries.get(key)?.clone();
    let uid_ref = m
        .get("uid_ref")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if uid_ref.is_empty() {
        None
    } else {
        Some((uid_ref, m))
    }
}

#[cfg(test)]
mod tests {
    use super::record_in_scope;
    use keeper_sdk::Record;
    use serde_json::json;

    #[test]
    fn record_in_scope_rejects_out_of_scope_records() {
        let rec: Record = serde_json::from_value(json!({
            "uid": "REC_1",
            "title": "scoped",
            "record_type": "login",
            "login": null,
            "password": null,
            "url": null,
            "notes": null,
            "folder_uid": "FLD_A",
            "folder_uids": ["FLD_A", "FLD_B"],
            "fields": [],
            "custom_fields": [],
            "version": 3,
            "revision": 1,
            "shared": false,
            "owner": true,
            "can_edit": true,
            "can_share": true
        }))
        .expect("deserialize record");
        assert!(record_in_scope(&rec, None));
        assert!(record_in_scope(&rec, Some("FLD_A")));
        assert!(record_in_scope(&rec, Some("FLD_B")));
        assert!(!record_in_scope(&rec, Some("FLD_OTHER")));
    }
}
