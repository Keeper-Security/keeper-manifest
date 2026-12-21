//! Deterministic in-memory `MockProvider` for offline planning, `--state-from`
//! snapshot seeding, `keeper-vault.v1`, `keeper-ksm.v1`, and checkpoint tests.

use std::collections::{BTreeMap, HashSet};

use serde_json::{json, Map, Value};

use km_core::{
    ApplyCheckpoint, ApplyOutcome, Change, ChangeKind, LiveRecord,
    MARKER_FIELD_LABEL, Plan, encode_marker, serialize_marker, stable_uid, utc_timestamp,
};
use km_schema::{KSM_FAMILY, KmError, VAULT_FAMILY, normalize_vault_record_type};

use crate::mock_families::MockFamilyStore;

const KSM_BLOCKS: &[&str] = &[
    "apps",
    "tokens",
    "clients",
    "record_shares",
    "config_outputs",
];

#[derive(Debug, Clone)]
pub struct MockProvider {
    pub manifest_name: String,
    pub records: BTreeMap<String, LiveRecord>,
    pub ksm_state: BTreeMap<String, BTreeMap<String, Map<String, Value>>>,
    pub ksm_markers: BTreeMap<String, Map<String, Value>>,
    /// Stateful 58-family in-memory store for all packaged Keeper Manifest families.
    pub family_store: MockFamilyStore,
    /// Optional deterministic failure-injection threshold for partial-failure tests
    /// (also configurable via `KM_MOCK_FAIL_AFTER` in subprocess CLI tests).
    pub fail_after_mutations: Option<usize>,
}

impl Default for MockProvider {
    fn default() -> Self {
        Self::new(None)
    }
}

impl MockProvider {
    pub fn new(manifest_name: Option<&str>) -> Self {
        let mut ksm_state = BTreeMap::new();
        for &b in KSM_BLOCKS {
            ksm_state.insert(b.to_string(), BTreeMap::new());
        }
        let fail_after_mutations = std::env::var("KM_MOCK_FAIL_AFTER")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok());
        Self {
            manifest_name: manifest_name.unwrap_or("keeper-manifest").to_string(),
            records: BTreeMap::new(),
            ksm_state,
            ksm_markers: BTreeMap::new(),
            family_store: MockFamilyStore::new(),
            fail_after_mutations,
        }
    }

    /// Snapshot live mock state for any of the 58 packaged manifest families.
    pub fn snapshot_for_any_family(
        &self,
        family: &str,
        doc: &Value,
        manifest_name: &str,
    ) -> Value {
        if family == KSM_FAMILY && self.ksm_state.values().any(|m| !m.is_empty()) {
            return serde_json::to_value(self.discover_ksm_state()).unwrap_or_else(|_| json!({}));
        }
        self.family_store
            .snapshot_for_family(family, doc, manifest_name, &self.records)
    }

    /// Apply a computed [`Plan`] across any of the 58 packaged manifest families.
    pub fn apply_any_family(
        &mut self,
        family: &str,
        doc: &Value,
        plan: &Plan,
        dry_run: bool,
        checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        let has_vault_sf = doc
            .get("shared_folders")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        if family == VAULT_FAMILY && !has_vault_sf {
            return self.apply_vault_plan(plan, dry_run, checkpoint);
        }
        if family == KSM_FAMILY && self.family_store.is_empty() {
            return self.apply_ksm_plan(plan, dry_run, checkpoint);
        }
        self.family_store.apply_family_plan(
            family,
            doc,
            plan,
            dry_run,
            &mut self.records,
            self.fail_after_mutations,
            checkpoint,
        )
    }

    pub fn discover(&self) -> Vec<LiveRecord> {
        self.records.values().cloned().collect()
    }

    pub fn unsupported_capabilities(&self) -> Vec<String> {
        Vec::new()
    }

    /// Rewrite `manifest` in ownership markers on all managed vault rows after
    /// `--state-from` seeding so missing desired rows classify as `DELETE`
    /// rather than foreign-manifest orphans.
    pub fn restamp_managed_manifest_name(&mut self, manifest_name: &str) {
        let now = utc_timestamp();
        for live in self.records.values_mut() {
            let Some(existing_marker) = live.marker.as_ref() else {
                continue;
            };
            if !existing_marker
                .get("manager")
                .and_then(Value::as_str)
                .is_some_and(km_core::is_supported_marker_manager_name)
            {
                continue;
            }
            let mut merged = existing_marker.clone();
            merged.insert(
                "manifest".to_string(),
                Value::String(manifest_name.to_string()),
            );
            merged.insert("last_applied_at".to_string(), Value::String(now.clone()));
            let mut cf = live
                .payload
                .get("custom_fields")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            cf.insert(
                MARKER_FIELD_LABEL.to_string(),
                Value::String(serialize_marker(&merged)),
            );
            live.payload
                .insert("custom_fields".to_string(), Value::Object(cf));
            live.marker = Some(merged);
        }
        for (_, marker) in self.ksm_markers.iter_mut() {
            if !marker
                .get("manager")
                .and_then(Value::as_str)
                .is_some_and(km_core::is_supported_marker_manager_name)
            {
                continue;
            }
            marker.insert("manifest".to_string(), Value::String(manifest_name.to_string()));
            marker.insert("last_applied_at".to_string(), Value::String(now.clone()));
        }
        self.family_store.restamp_managed_manifest_name(manifest_name, &now);
    }

    pub fn apply_vault_plan(
        &mut self,
        plan: &Plan,
        dry_run: bool,
        mut checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        let mut outcomes = Vec::new();
        let mut mutations_done = 0usize;

        for change in plan.ordered() {
            if !dry_run {
                if let (Some(cp), Some(uref)) = (checkpoint.as_deref(), change.uid_ref.as_deref()) {
                    if matches!(
                        change.kind,
                        ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete
                    ) && cp.is_applied(uref)
                    {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(false));
                        details.insert(
                            "skipped".to_string(),
                            Value::String("checkpoint_resumed".to_string()),
                        );
                        outcomes.push(ApplyOutcome {
                            uid_ref: uref.to_string(),
                            keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                            action: "noop".to_string(),
                            details,
                        });
                        continue;
                    }
                }
            }

            if !dry_run
                && matches!(
                    change.kind,
                    ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete
                )
            {
                if let Some(limit) = self.fail_after_mutations {
                    if mutations_done >= limit {
                        return Err(KmError::Capability {
                            reason: format!(
                                "provider failed after {mutations_done} applied mutation(s) while processing '{}'",
                                change.uid_ref.as_deref().unwrap_or(&change.title)
                            ),
                            uid_ref: change.uid_ref.clone(),
                            resource_type: Some(change.resource_type.clone()),
                            next_action: Some(
                                "re-run `keeper-manifest apply` to resume from checkpoint"
                                    .to_string(),
                            ),
                        });
                    }
                }
            }

            if change.resource_type == "attachment" {
                match change.kind {
                    ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete => {
                        let (att_uid, mut details, did_mutate) =
                            apply_mock_vault_attachment_mutation(
                                &change,
                                &plan.manifest_name,
                                dry_run,
                                &mut self.records,
                            );
                        details.insert("dry_run".to_string(), Value::Bool(dry_run));
                        if !dry_run && did_mutate {
                            mutations_done += 1;
                            if let (Some(cp), Some(uref)) =
                                (checkpoint.as_deref_mut(), change.uid_ref.as_deref())
                            {
                                cp.record_applied(uref);
                            }
                        }
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid: att_uid,
                            action: change.kind.as_str().to_string(),
                            details,
                        });
                    }
                    ChangeKind::Conflict => {
                        let mut details = Map::new();
                        details.insert(
                            "reason".to_string(),
                            Value::String(
                                change
                                    .reason
                                    .clone()
                                    .unwrap_or_else(|| "blocked".to_string()),
                            ),
                        );
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                            action: "conflict".to_string(),
                            details,
                        });
                    }
                    ChangeKind::Noop | ChangeKind::Skip => {
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                            action: "noop".to_string(),
                            details: Map::new(),
                        });
                    }
                }
                continue;
            }

            match change.kind {
                ChangeKind::Create => {
                    let uid_seed_key = change.uid_ref.as_deref().unwrap_or(&change.title);
                    let keeper_uid = stable_uid(&format!("{}:{uid_seed_key}", plan.manifest_name));
                    let marker = encode_marker(
                        uid_seed_key,
                        &plan.manifest_name,
                        &change.resource_type,
                        None,
                    );
                    let mut payload =
                        normalise_mock_payload(&change.resource_type, change.after.clone());
                    let mut cf = payload
                        .get("custom_fields")
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    cf.insert(
                        MARKER_FIELD_LABEL.to_string(),
                        Value::String(serialize_marker(&marker)),
                    );
                    payload.insert("custom_fields".to_string(), Value::Object(cf));

                    if !dry_run {
                        self.records.insert(
                            keeper_uid.clone(),
                            LiveRecord {
                                keeper_uid: keeper_uid.clone(),
                                title: change.title.clone(),
                                resource_type: change.resource_type.clone(),
                                folder_uid: None,
                                payload,
                                marker: Some(marker),
                                owned: None,
                            },
                        );
                        mutations_done += 1;
                        if let (Some(cp), Some(uref)) =
                            (checkpoint.as_deref_mut(), change.uid_ref.as_deref())
                        {
                            cp.record_applied(uref);
                        }
                    }

                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid,
                        action: "create".to_string(),
                        details,
                    });
                }
                ChangeKind::Update => {
                    let keeper_uid = change.keeper_uid.clone().unwrap_or_default();
                    let Some(existing) = self.records.get(&keeper_uid).cloned() else {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(dry_run));
                        details.insert(
                            "skipped".to_string(),
                            Value::String("record_missing".to_string()),
                        );
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid,
                            action: "update".to_string(),
                            details,
                        });
                        continue;
                    };

                    let mut merged_payload = existing.payload.clone();
                    for (k, v) in &change.after {
                        merged_payload.insert(k.clone(), v.clone());
                    }
                    let mut new_payload =
                        normalise_mock_payload(&change.resource_type, merged_payload);
                    let mut marker = existing.marker.unwrap_or_else(|| {
                        encode_marker(
                            change.uid_ref.as_deref().unwrap_or(&change.title),
                            &plan.manifest_name,
                            &change.resource_type,
                            None,
                        )
                    });
                    marker.insert(
                        "manifest".to_string(),
                        Value::String(plan.manifest_name.clone()),
                    );
                    marker.insert(
                        "resource_type".to_string(),
                        Value::String(change.resource_type.clone()),
                    );
                    marker.insert("last_applied_at".to_string(), Value::String(utc_timestamp()));
                    let mut cf = new_payload
                        .get("custom_fields")
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    cf.insert(
                        MARKER_FIELD_LABEL.to_string(),
                        Value::String(serialize_marker(&marker)),
                    );
                    new_payload.insert("custom_fields".to_string(), Value::Object(cf));

                    if !dry_run {
                        self.records.insert(
                            keeper_uid.clone(),
                            LiveRecord {
                                keeper_uid: keeper_uid.clone(),
                                title: change.title.clone(),
                                resource_type: change.resource_type.clone(),
                                folder_uid: existing.folder_uid,
                                payload: new_payload,
                                marker: Some(marker),
                                owned: None,
                            },
                        );
                        mutations_done += 1;
                        if let (Some(cp), Some(uref)) =
                            (checkpoint.as_deref_mut(), change.uid_ref.as_deref())
                        {
                            cp.record_applied(uref);
                        }
                    }

                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid,
                        action: "update".to_string(),
                        details,
                    });
                }
                ChangeKind::Delete => {
                    let keeper_uid = change.keeper_uid.clone().unwrap_or_default();
                    if !dry_run {
                        self.records.remove(&keeper_uid);
                        mutations_done += 1;
                        if let (Some(cp), Some(uref)) =
                            (checkpoint.as_deref_mut(), change.uid_ref.as_deref())
                        {
                            cp.record_applied(uref);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid,
                        action: "delete".to_string(),
                        details,
                    });
                }
                ChangeKind::Conflict => {
                    let mut details = Map::new();
                    details.insert(
                        "reason".to_string(),
                        Value::String(
                            change
                                .reason
                                .clone()
                                .unwrap_or_else(|| "blocked".to_string()),
                        ),
                    );
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                        action: "conflict".to_string(),
                        details,
                    });
                }
                ChangeKind::Noop | ChangeKind::Skip => {
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                        action: "noop".to_string(),
                        details: Map::new(),
                    });
                }
            }
        }

        if !dry_run {
            if let Some(cp) = checkpoint {
                cp.clear();
            }
        }
        Ok(outcomes)
    }
}

pub(crate) fn apply_mock_vault_attachment_mutation(
    change: &Change,
    manifest_name: &str,
    dry_run: bool,
    records: &mut BTreeMap<String, LiveRecord>,
) -> (String, Map<String, Value>, bool) {
    let mut details = Map::new();
    let uid_seed = change.uid_ref.as_deref().unwrap_or(&change.title);

    let find_parent_key = |records: &BTreeMap<String, LiveRecord>| -> Option<String> {
        if let Some(rkuid) = change
            .after
            .get("record_uid")
            .or_else(|| change.before.get("record_uid"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if records.contains_key(rkuid) {
                return Some(rkuid.to_string());
            }
        }
        if let Some(raw_ref) = change
            .after
            .get("record_uid_ref")
            .and_then(Value::as_str)
            .map(|s| s.strip_prefix("keeper-vault:records:").unwrap_or(s).trim())
            .filter(|s| !s.is_empty())
        {
            if records.contains_key(raw_ref) {
                return Some(raw_ref.to_string());
            }
            for (k, r) in records {
                let m_uid = r
                    .marker
                    .as_ref()
                    .and_then(|m| m.get("uid_ref"))
                    .and_then(Value::as_str);
                if m_uid == Some(raw_ref) {
                    return Some(k.clone());
                }
            }
        }
        None
    };

    match change.kind {
        ChangeKind::Create | ChangeKind::Update => {
            let att_uid = change
                .keeper_uid
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| stable_uid(&format!("{manifest_name}:attachment:{uid_seed}")));
            let att_name = change
                .after
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&change.title)
                .to_string();
            let att_title = change
                .after
                .get("title")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let att_mime = change
                .after
                .get("mime_type")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let att_size = change.after.get("size").and_then(Value::as_u64);

            details.insert("name".to_string(), Value::String(att_name.clone()));
            let Some(parent_kuid) = find_parent_key(records) else {
                details.insert(
                    "skipped".to_string(),
                    Value::String("parent_record_missing".to_string()),
                );
                return (att_uid, details, false);
            };
            details.insert("record_uid".to_string(), Value::String(parent_kuid.clone()));

            if !dry_run {
                if let Some(rec) = records.get_mut(&parent_kuid) {
                    let mut arr = rec
                        .payload
                        .get("attachments")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    arr.retain(|f| f.get("name").and_then(Value::as_str) != Some(att_name.as_str()));
                    let mut entry = Map::new();
                    entry.insert("uid".to_string(), Value::String(att_uid.clone()));
                    entry.insert("name".to_string(), Value::String(att_name));
                    if let Some(t) = att_title {
                        entry.insert("title".to_string(), Value::String(t));
                    }
                    if let Some(mt) = att_mime {
                        entry.insert("mime_type".to_string(), Value::String(mt));
                    }
                    if let Some(sz) = att_size {
                        entry.insert("size".to_string(), json!(sz));
                    }
                    arr.push(Value::Object(entry));
                    rec.payload
                        .insert("attachments".to_string(), Value::Array(arr));
                }
            }
            (att_uid, details, true)
        }
        ChangeKind::Delete => {
            let att_uid = change.keeper_uid.clone().unwrap_or_default();
            if let Some(parent_kuid) = find_parent_key(records) {
                details.insert("record_uid".to_string(), Value::String(parent_kuid.clone()));
                if !dry_run {
                    if let Some(rec) = records.get_mut(&parent_kuid) {
                        if let Some(arr) = rec
                            .payload
                            .get("attachments")
                            .and_then(Value::as_array)
                            .cloned()
                        {
                            let filtered: Vec<Value> = arr
                                .into_iter()
                                .filter(|f| {
                                    if !att_uid.is_empty() {
                                        f.get("uid").and_then(Value::as_str)
                                            != Some(att_uid.as_str())
                                    } else {
                                        f.get("name").and_then(Value::as_str)
                                            != Some(change.title.as_str())
                                    }
                                })
                                .collect();
                            if filtered.is_empty() {
                                rec.payload.remove("attachments");
                            } else {
                                rec.payload
                                    .insert("attachments".to_string(), Value::Array(filtered));
                            }
                        }
                    }
                }
            }
            (att_uid, details, true)
        }
        _ => (String::new(), details, false),
    }
}

impl MockProvider {

    pub fn discover_ksm_state(&self) -> BTreeMap<String, Vec<Map<String, Value>>> {
        let mut out = BTreeMap::new();
        for &b in KSM_BLOCKS {
            let mut rows: Vec<Map<String, Value>> = self
                .ksm_state
                .get(b)
                .map(|m| m.values().cloned().collect())
                .unwrap_or_default();
            for r in &mut rows {
                if let Some(uid) = r.get("keeper_uid").and_then(serde_json::Value::as_str) {
                    if let Some(m) = self.ksm_markers.get(uid) {
                        r.insert("marker".to_string(), serde_json::Value::Object(m.clone()));
                    }
                }
            }
            out.insert(b.to_string(), rows);
        }
        out
    }

    pub fn apply_ksm_plan(
        &mut self,
        plan: &Plan,
        dry_run: bool,
        mut checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        let mut outcomes = Vec::new();
        let mut mutations_done = 0usize;

        for change in all_plan_changes(plan) {
            let ck_key = change
                .uid_ref
                .clone()
                .unwrap_or_else(|| format!("{}:{}", change.resource_type, change.title));

            if !dry_run {
                if let Some(cp) = checkpoint.as_deref() {
                    if matches!(
                        change.kind,
                        ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete
                    ) && cp.is_applied(&ck_key)
                    {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(false));
                        details.insert(
                            "skipped".to_string(),
                            Value::String("checkpoint_resumed".to_string()),
                        );
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                            action: "noop".to_string(),
                            details,
                        });
                        continue;
                    }
                }
            }

            if change.kind == ChangeKind::Conflict {
                let mut details = Map::new();
                details.insert(
                    "reason".to_string(),
                    Value::String(
                        change
                            .reason
                            .clone()
                            .unwrap_or_else(|| "blocked".to_string()),
                    ),
                );
                outcomes.push(ApplyOutcome {
                    uid_ref: change.uid_ref.clone().unwrap_or_default(),
                    keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                    action: "conflict".to_string(),
                    details,
                });
                continue;
            }

            let Some(block) = ksm_block_by_resource(&change.resource_type) else {
                let mut details = Map::new();
                details.insert(
                    "reason".to_string(),
                    Value::String(
                        change
                            .reason
                            .clone()
                            .unwrap_or_else(|| "non-ksm-plan-row".to_string()),
                    ),
                );
                outcomes.push(ApplyOutcome {
                    uid_ref: change.uid_ref.clone().unwrap_or_default(),
                    keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                    action: "noop".to_string(),
                    details,
                });
                continue;
            };

            if !dry_run
                && matches!(
                    change.kind,
                    ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete
                )
            {
                if let Some(limit) = self.fail_after_mutations {
                    if mutations_done >= limit {
                        return Err(KmError::Capability {
                            reason: format!(
                                "provider failed after {mutations_done} applied KSM mutation(s) while processing '{ck_key}'"
                            ),
                            uid_ref: change.uid_ref.clone(),
                            resource_type: Some(change.resource_type.clone()),
                            next_action: Some(
                                "re-run `keeper-manifest apply` to resume from checkpoint"
                                    .to_string(),
                            ),
                        });
                    }
                }
            }

            match change.kind {
                ChangeKind::Create => {
                    let seed_id = change.uid_ref.as_deref().unwrap_or(&change.title);
                    let keeper_uid = stable_uid(&format!(
                        "ksm:{}:{}:{seed_id}",
                        plan.manifest_name, change.resource_type
                    ));
                    let mut payload = change.after.clone();
                    payload.insert("keeper_uid".to_string(), Value::String(keeper_uid.clone()));
                    let marker = encode_marker(
                        seed_id,
                        &plan.manifest_name,
                        &change.resource_type,
                        None,
                    );
                    if !dry_run {
                        let key = ksm_key_for_payload(block, &payload);
                        self.ksm_state
                            .entry(block.to_string())
                            .or_default()
                            .insert(key, payload);
                        self.ksm_markers.insert(keeper_uid.clone(), marker);
                        mutations_done += 1;
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(&ck_key);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    details.insert("marker_written".to_string(), Value::Bool(!dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid,
                        action: "create".to_string(),
                        details,
                    });
                }
                ChangeKind::Update => {
                    let keeper_uid = change.keeper_uid.clone().unwrap_or_default();
                    let block_map = self.ksm_state.entry(block.to_string()).or_default();
                    let existing_key = block_map
                        .iter()
                        .find(|(_, r)| r.get("keeper_uid").and_then(Value::as_str) == Some(&keeper_uid))
                        .map(|(k, _)| k.clone());
                    let Some(existing_key) = existing_key else {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(dry_run));
                        details.insert(
                            "skipped".to_string(),
                            Value::String("record_missing".to_string()),
                        );
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid,
                            action: "update".to_string(),
                            details,
                        });
                        continue;
                    };
                    let mut payload = block_map.get(&existing_key).cloned().unwrap_or_default();
                    for (k, v) in &change.after {
                        payload.insert(k.clone(), v.clone());
                    }
                    payload.insert("keeper_uid".to_string(), Value::String(keeper_uid.clone()));
                    let mut marker = self.ksm_markers.get(&keeper_uid).cloned().unwrap_or_else(|| {
                        encode_marker(
                            change.uid_ref.as_deref().unwrap_or(&change.title),
                            &plan.manifest_name,
                            &change.resource_type,
                            None,
                        )
                    });
                    marker.insert(
                        "manifest".to_string(),
                        Value::String(plan.manifest_name.clone()),
                    );
                    marker.insert(
                        "resource_type".to_string(),
                        Value::String(change.resource_type.clone()),
                    );
                    marker.insert("last_applied_at".to_string(), Value::String(utc_timestamp()));
                    if !dry_run {
                        block_map.remove(&existing_key);
                        let new_key = ksm_key_for_payload(block, &payload);
                        block_map.insert(new_key, payload);
                        self.ksm_markers.insert(keeper_uid.clone(), marker);
                        mutations_done += 1;
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(&ck_key);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    details.insert("marker_written".to_string(), Value::Bool(!dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid,
                        action: "update".to_string(),
                        details,
                    });
                }
                ChangeKind::Delete => {
                    let keeper_uid = change.keeper_uid.clone().unwrap_or_default();
                    let block_map = self.ksm_state.entry(block.to_string()).or_default();
                    let existing_key = block_map
                        .iter()
                        .find(|(_, r)| r.get("keeper_uid").and_then(Value::as_str) == Some(&keeper_uid))
                        .map(|(k, _)| k.clone());
                    let Some(existing_key) = existing_key else {
                        let mut details = Map::new();
                        details.insert("dry_run".to_string(), Value::Bool(dry_run));
                        details.insert(
                            "skipped".to_string(),
                            Value::String("record_missing".to_string()),
                        );
                        outcomes.push(ApplyOutcome {
                            uid_ref: change.uid_ref.clone().unwrap_or_default(),
                            keeper_uid,
                            action: "delete".to_string(),
                            details,
                        });
                        continue;
                    };
                    if !dry_run {
                        block_map.remove(&existing_key);
                        self.ksm_markers.remove(&keeper_uid);
                        mutations_done += 1;
                        if let Some(cp) = checkpoint.as_deref_mut() {
                            cp.record_applied(&ck_key);
                        }
                    }
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid,
                        action: "delete".to_string(),
                        details,
                    });
                }
                ChangeKind::Noop | ChangeKind::Skip | ChangeKind::Conflict => {
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    if let Some(r) = &change.reason {
                        details.insert("reason".to_string(), Value::String(r.clone()));
                    }
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                        action: "noop".to_string(),
                        details,
                    });
                }
            }
        }

        if !dry_run {
            if let Some(cp) = checkpoint {
                cp.clear();
            }
        }
        Ok(outcomes)
    }
}

/// Build generic mock CREATE rows for schema-valid non-Vault/non-KSM manifests
/// (such as `jit-access.v1` or `ai-agent.v1`) when `--provider mock` is selected.
pub fn plan_generic_mock_document(doc: &Value, family: &str) -> (Vec<Change>, Vec<String>) {
    let mut changes = Vec::new();
    let mut order = Vec::new();
    let Some(obj) = doc.as_object() else {
        return (changes, order);
    };
    for (block_key, block_val) in obj {
        if matches!(
            block_key.as_str(),
            "schema" | "metadata" | "name" | "sealed" | "target_mc"
        ) {
            continue;
        }
        if let Value::Array(items) = block_val {
            for item in items {
                if let Value::Object(item_map) = item {
                    let uid_ref = item_map
                        .get("uid_ref")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    let title = item_map
                        .get("name")
                        .or_else(|| item_map.get("title"))
                        .or_else(|| item_map.get("uid_ref"))
                        .and_then(Value::as_str)
                        .unwrap_or(block_key)
                        .to_string();
                    if let Some(ref u) = uid_ref {
                        order.push(u.clone());
                    }
                    let mut c = Change::new(
                        ChangeKind::Create,
                        uid_ref,
                        format!("{family}:{block_key}"),
                        title,
                    );
                    c.after = item_map.clone();
                    changes.push(c);
                }
            }
        }
    }
    if changes.is_empty() {
        let mut c = Change::new(
            ChangeKind::Noop,
            None,
            family.to_string(),
            family.to_string(),
        );
        c.after.insert("schema".to_string(), json!(family));
        changes.push(c);
    }
    (changes, order)
}

fn normalise_mock_payload(resource_type: &str, mut payload: Map<String, Value>) -> Map<String, Value> {
    let raw_type = payload
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or(resource_type)
        .to_string();
    let normalized = normalize_vault_record_type(&raw_type);
    payload.insert("type".to_string(), Value::String(normalized));
    payload
}

fn ksm_block_by_resource(resource_type: &str) -> Option<&'static str> {
    match resource_type {
        "ksm_app" => Some("apps"),
        "ksm_token" => Some("tokens"),
        "ksm_client" => Some("clients"),
        "ksm_record_share" => Some("record_shares"),
        "ksm_config_output" => Some("config_outputs"),
        _ => None,
    }
}

fn ksm_key_for_payload(block: &str, payload: &Map<String, Value>) -> String {
    match block {
        "apps" | "tokens" | "clients" => format!(
            "{block}:{}",
            payload
                .get("uid_ref")
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
        "record_shares" => {
            let app = payload
                .get("app_uid_ref")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let sec = payload
                .get("record_uid_ref")
                .or_else(|| payload.get("secret_uid_ref"))
                .or_else(|| payload.get("shared_folder_uid_ref"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            format!("{block}:{app}|{sec}")
        }
        "config_outputs" => format!(
            "{block}:{}|{}",
            payload
                .get("app_uid_ref")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            payload
                .get("output_path")
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
        _ => block.to_string(),
    }
}

fn all_plan_changes(plan: &Plan) -> Vec<Change> {
    let ordered = plan.ordered();
    let mut seen_ptrs = HashSet::new();
    for c in &ordered {
        seen_ptrs.insert((c.kind.as_str(), c.uid_ref.clone(), c.resource_type.clone(), c.title.clone()));
    }
    let mut out = ordered;
    for c in &plan.changes {
        let sig = (c.kind.as_str(), c.uid_ref.clone(), c.resource_type.clone(), c.title.clone());
        if seen_ptrs.insert(sig) {
            out.push(c.clone());
        }
    }
    out
}
