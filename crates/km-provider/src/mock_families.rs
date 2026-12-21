//! Stateful 58-family in-memory `MockFamilyStore` backing offline planning,
//! multi-step apply lifecycles (`Create` -> `Noop` -> `Update` -> `Noop` -> `Delete`),
//! `--fail-after` injection, and `ApplyCheckpoint` resumption across every
//! packaged Keeper Manifest family.

use std::collections::{BTreeMap, HashSet};

use serde_json::{json, Map, Value};

use km_core::domains_enterprise_msp::ordered_envelope_contexts;
use km_core::{
    encode_marker, serialize_marker, stable_uid, utc_timestamp, ApplyCheckpoint, ApplyOutcome,
    Change, ChangeKind, LiveRecord, Plan, MANAGER_NAME, MARKER_FIELD_LABEL,
};
use km_schema::{
    normalize_vault_record_type, validate_manifest_document, KmError, KSM_FAMILY, VAULT_FAMILY,
};

const KSM_BLOCKS: &[&str] = &[
    "apps",
    "tokens",
    "clients",
    "record_shares",
    "config_outputs",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FamilyLayout {
    SharedRecords,
    ApplyEnvelope,
    MspEnvironment,
    Ksm,
    KeyedMap,
    Sectioned,
}

#[derive(Debug, Clone, Default)]
struct FamilyBucket {
    /// Ordered row lists keyed by live snapshot section name (e.g. `"nodes"`, `"policies"`).
    sections: BTreeMap<String, Vec<Map<String, Value>>>,
    /// Optional singleton object sections (e.g. `audit_config`, `outbound_email`).
    singletons: BTreeMap<String, Map<String, Value>>,
    /// Keyed object map used by `KeyedMap` and `MspEnvironment` layouts.
    keyed: BTreeMap<String, Map<String, Value>>,
}

impl FamilyBucket {
    fn is_empty(&self) -> bool {
        self.sections.values().all(Vec::is_empty)
            && self.singletons.is_empty()
            && self.keyed.is_empty()
    }
}

/// Deterministic, stateful in-memory store for all 58 packaged manifest families.
#[derive(Debug, Clone)]
pub struct MockFamilyStore {
    /// Keyed by `(family, target_mc_key)` so multi-tenant MSP contexts stay isolated.
    buckets: BTreeMap<(String, String), FamilyBucket>,
    /// Embedded KSM state (`section -> key -> payload`) for standalone or envelope KSM plans.
    ksm_state: BTreeMap<String, BTreeMap<String, Map<String, Value>>>,
    /// Ownership markers keyed by `keeper_uid` for embedded KSM state.
    ksm_markers: BTreeMap<String, Map<String, Value>>,
}

impl Default for MockFamilyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MockFamilyStore {
    pub fn new() -> Self {
        let mut ksm_state = BTreeMap::new();
        for &b in KSM_BLOCKS {
            ksm_state.insert(b.to_string(), BTreeMap::new());
        }
        Self {
            buckets: BTreeMap::new(),
            ksm_state,
            ksm_markers: BTreeMap::new(),
        }
    }

    pub fn clear(&mut self) {
        self.buckets.clear();
        for map in self.ksm_state.values_mut() {
            map.clear();
        }
        self.ksm_markers.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.values().all(FamilyBucket::is_empty)
            && self.ksm_state.values().all(BTreeMap::is_empty)
    }

    /// Build the exact `live_state` JSON value consumed by `km_core::compute_any_family_plan`
    /// for `family`, reading shared Vault/PAM/Sharing rows from `records` when applicable.
    pub fn snapshot_for_family(
        &self,
        family: &str,
        doc: &Value,
        manifest_name: &str,
        records: &BTreeMap<String, LiveRecord>,
    ) -> Value {
        let layout = family_layout(family);
        let key = bucket_key(family, doc);

        match layout {
            FamilyLayout::SharedRecords => snapshot_shared_records(family, records),
            FamilyLayout::ApplyEnvelope => {
                self.snapshot_apply_envelope(doc, manifest_name, records)
            }
            FamilyLayout::MspEnvironment => {
                let Some(bucket) = self.buckets.get(&key) else {
                    return json!({});
                };
                if bucket.keyed.is_empty() {
                    json!({})
                } else {
                    let rows: Vec<Value> = bucket
                        .keyed
                        .values()
                        .cloned()
                        .map(Value::Object)
                        .collect();
                    json!({ "managed_companies": rows })
                }
            }
            FamilyLayout::Ksm => self.snapshot_ksm(),
            FamilyLayout::KeyedMap => {
                let Some(bucket) = self.buckets.get(&key) else {
                    return json!({});
                };
                if bucket.keyed.is_empty() {
                    return json!({});
                }
                if family == "gateway-ha.v1" && !gateway_ha_doc_supports_live_snapshot(doc) {
                    return json!({});
                }
                let mut out = Map::new();
                for (k, v) in &bucket.keyed {
                    out.insert(k.clone(), Value::Object(v.clone()));
                }
                Value::Object(out)
            }
            FamilyLayout::Sectioned => {
                let bucket_opt = self.buckets.get(&key).filter(|b| !b.is_empty());
                if family == "rotation-policy.v1" && bucket_opt.is_none() {
                    let vault_rows: Vec<LiveRecord> = records
                        .values()
                        .filter(|r| !r.resource_type.starts_with("sharing_"))
                        .cloned()
                        .collect();
                    if !vault_rows.is_empty() {
                        return serde_json::to_value(vault_rows).unwrap_or_else(|_| json!([]));
                    }
                    return json!({});
                }
                let Some(bucket) = bucket_opt else {
                    return json!({});
                };
                let mut out = Map::new();
                for (sec, rows) in &bucket.sections {
                    if !rows.is_empty() {
                        let arr: Vec<Value> =
                            rows.iter().cloned().map(Value::Object).collect();
                        out.insert(sec.clone(), Value::Array(arr));
                    }
                }
                for (sec, obj) in &bucket.singletons {
                    out.insert(sec.clone(), Value::Object(obj.clone()));
                }
                Value::Object(out)
            }
        }
    }

    fn snapshot_apply_envelope(
        &self,
        doc: &Value,
        manifest_name: &str,
        records: &BTreeMap<String, LiveRecord>,
    ) -> Value {
        let base_stem = if manifest_name.trim().is_empty() {
            "apply-envelope"
        } else {
            manifest_name.trim()
        };
        let mut envelope_live = Map::new();
        if let Ok(ordered) = ordered_envelope_contexts(doc) {
            for ctx_val in &ordered {
                let ctx_name = ctx_val
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("vault");
                let sub_doc = ctx_val.get("manifest").unwrap_or(&Value::Null);
                let sub_family = validate_manifest_document(sub_doc)
                    .ok()
                    .or_else(|| {
                        sub_doc
                            .get("schema")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_default();
                if !sub_family.is_empty() {
                    let sub_stem = format!("{base_stem}-{ctx_name}");
                    let sub_live =
                        self.snapshot_for_family(&sub_family, sub_doc, &sub_stem, records);
                    envelope_live.insert(ctx_name.to_string(), sub_live);
                }
            }
        }
        Value::Object(envelope_live)
    }

    fn snapshot_ksm(&self) -> Value {
        let mut out = Map::new();
        for &b in KSM_BLOCKS {
            let mut rows: Vec<Map<String, Value>> = self
                .ksm_state
                .get(b)
                .map(|m| m.values().cloned().collect())
                .unwrap_or_default();
            for r in &mut rows {
                if let Some(uid) = r.get("keeper_uid").and_then(Value::as_str) {
                    if let Some(m) = self.ksm_markers.get(uid) {
                        r.insert("marker".to_string(), Value::Object(m.clone()));
                    }
                }
            }
            out.insert(b.to_string(), Value::Array(rows.into_iter().map(Value::Object).collect()));
        }
        Value::Object(out)
    }
}

fn family_layout(family: &str) -> FamilyLayout {
    match family {
        VAULT_FAMILY | "pam-environment.v1" | "keeper-vault-sharing.v1" => {
            FamilyLayout::SharedRecords
        }
        "keeper-manifest-apply-envelope.v1" => FamilyLayout::ApplyEnvelope,
        "msp-environment.v1" => FamilyLayout::MspEnvironment,
        KSM_FAMILY => FamilyLayout::Ksm,
        "jit-access.v1" | "device-approval.v1" | "keeper-scim.v1" | "gateway-ha.v1" => {
            FamilyLayout::KeyedMap
        }
        _ => FamilyLayout::Sectioned,
    }
}

fn is_delta_update_family(family: &str) -> bool {
    matches!(
        family,
        "keeper-enterprise.v1"
            | "keeper-siem.v1"
            | "keeper-integrations-events.v1"
            | "keeper-pam-extended.v1"
            | "keeper-epm.v1"
            | "keeper-integrations-identity.v1"
    )
}

/// Map `(family, resource_type)` to `(section_key, is_singleton_object, is_policy_artifact)`.
fn section_for_resource(
    family: &str,
    resource_type: &str,
) -> (&'static str, bool, bool) {
    match (family, resource_type) {
        // Slice 1
        ("keeper-drive.v1", "keeper_drive_folder") => ("folders", false, false),
        ("keeper-drive.v1", "keeper_drive_file") => ("files", false, false),
        ("keeper-drive.v1", "keeper_drive_share") => ("shares", false, false),
        ("keeper-manifest-spec.v1", _) => ("specs", false, false),
        ("agentic-skill-policy.v1", "agentic_skill") => ("skills", false, true),
        ("agentic-skill-policy.v1", "agentic_skill_role_policy") => ("role_policies", false, true),
        ("mcp-server-allowlist.v1", _) => ("servers", false, true),
        ("secret-scanner-bridge.v1", "secret_scanner_repo") => ("repos", false, true),
        ("secret-scanner-bridge.v1", "secret_scanner_mapping") => ("mappings", false, true),
        ("mcp-secrets-binding.v1", _) => ("servers", false, true),

        // Slice 2
        ("keeper-enterprise.v1", "enterprise_node") => ("nodes", false, false),
        ("keeper-enterprise.v1", "enterprise_user") => ("users", false, false),
        ("keeper-enterprise.v1", "enterprise_role") => ("roles", false, false),
        ("keeper-enterprise.v1", "enterprise_team") => ("teams", false, false),
        ("keeper-enterprise.v1", "enterprise_enforcement") => ("enforcements", false, false),
        ("keeper-enterprise.v1", "enterprise_alias") => ("aliases", false, false),
        ("keeper-enterprise-api-key.v1", _) => ("api_keys", false, false),
        ("keeper-policy.v1", _) => ("policies", false, false),
        ("msp-target-admin-bootstrap.v1", _) => ("users", false, false),
        ("keeper-siem.v1", "siem_sink") => ("sinks", false, false),
        ("keeper-siem.v1", "siem_route") => ("routes", false, false),
        ("keeper-siem.v1", "siem_alert") => ("alerts", false, false),
        ("keeper-integrations-events.v1", "events_automation_rule") => {
            ("automation_rules", false, false)
        }
        ("keeper-integrations-events.v1", "events_audit_alert") => ("audit_alerts", false, false),
        ("keeper-integrations-events.v1", "events_api_key") => ("api_keys", false, false),
        ("keeper-integrations-events.v1", "events_event_route") => ("event_routes", false, false),
        ("nhi-agent.v1", _) => ("resources", false, false),

        // Slice 3
        ("keeper-pam-extended.v1", "pam_extended_resource") => ("resources", false, false),
        ("keeper-pam-extended.v1", "pam_extended_gateway_config") => {
            ("gateway_configs", false, false)
        }
        ("keeper-pam-extended.v1", "pam_extended_rotation_schedule") => {
            ("rotation_schedules", false, false)
        }
        ("keeper-pam-extended.v1", "pam_extended_discovery_rule") => {
            ("discovery_rules", false, false)
        }
        ("keeper-pam-extended.v1", "pam_extended_service_mapping") => {
            ("service_mappings", false, false)
        }
        ("pam-connection-profile.v1", _) => ("profiles", false, false),
        ("keeper-tunnel.v1", "tunnel_config") => ("tunnels", false, false),
        ("keeper-tunnel.v1", "tunnel_gateway_binding") => ("gateway_bindings", false, false),
        ("keeper-tunnel.v1", "tunnel_host_mapping") => ("host_mappings", false, false),
        ("db-access-policy.v1", _) => ("rules", false, false),
        ("rotation-policy.v1", _) => ("policies", false, false),
        ("keeper-secrets-sync.v1", _) => ("sync_configs", false, false),
        ("cspm-remediation.v1", "cspm_cnapp_config") => ("cnapp", false, false),
        ("cspm-remediation.v1", "cspm_cnapp_queue_item") => ("cnapp_queue", false, false),
        ("cspm-remediation.v1", "cspm_webhook") => ("webhook", false, false),
        ("keeper-workflow.v1", "workflow_approver") => ("approvers", false, false),
        ("keeper-workflow.v1", "workflow_config") => ("workflows", false, false),
        ("keeper-workflow.v1", "workflow_request") => ("requests", false, false),
        ("workflow-gate.v1", _) => ("workflows", false, false),
        ("itsm-approval-gate.v1", _) => ("gates", false, false),
        ("slack-approval-gate.v1", _) => ("gates", false, false),

        // Slice 4
        ("cloud-jit.v1", _) => ("policies", false, false),
        ("keeper-epm.v1", "epm_watchlist") => ("watchlists", false, false),
        ("keeper-epm.v1", "epm_policy") => ("policies", false, false),
        ("keeper-epm.v1", "epm_approver") => ("approvers", false, false),
        ("keeper-epm.v1", "epm_audit_config") => ("audit_config", true, false),
        ("keeper-epm.v1", "epm_deployment") => ("deployments", false, false),
        ("keeper-epm.v1", "epm_agent") => ("agents", false, false),
        ("keeper-epm.v1", "epm_approval") => ("approvals", false, false),
        ("keeper-epm.v1", "epm_collection_link") => ("collection_links", false, false),
        ("epm-policy.v1", _) => ("policies", false, false),
        ("keeper-privileged-access.v1", "privileged_user") => ("users", false, false),
        ("keeper-privileged-access.v1", "privileged_group") => ("groups", false, false),
        ("keeper-privileged-access.v1", "privileged_group_membership") => {
            ("group_memberships", false, false)
        }
        ("keeper-saas-rotation.v1", "saas_rotation_config") => ("rotations", false, false),
        ("keeper-saas-rotation.v1", "saas_rotation_binding") => ("bindings", false, false),
        ("keeper-integrations-identity.v1", "identity_domain") => ("domains", false, false),
        ("keeper-integrations-identity.v1", "identity_scim") => ("scim", false, false),
        ("keeper-integrations-identity.v1", "identity_api_key") => ("api_keys", false, false),
        ("keeper-integrations-identity.v1", "identity_automator") => ("automators", false, false),
        ("keeper-integrations-identity.v1", "identity_sso_provider") => {
            ("sso_providers", false, false)
        }
        ("keeper-integrations-identity.v1", "identity_outbound_email") => {
            ("outbound_email", true, false)
        }
        ("keeper-email.v1", _) => ("configs", false, false),
        ("compliance-bundle.v1", "compliance_evidence_export") => ("controls", false, false),
        ("compliance-bundle.v1", "compliance_attestation_record") => {
            ("attestation_records", false, false)
        }
        ("compliance-bundle.v1", "compliance_framework") => ("frameworks", false, false),
        ("cmmc-profile.v1", _) => ("controls", false, false),
        ("dora-profile.v1", _) => ("controls", false, false),
        ("continuous-evidence-stream.v1", "evidence_export_schedule") => ("entries", false, false),
        ("continuous-evidence-stream.v1", "evidence_framework") => ("frameworks", false, false),
        ("ai-token.v1", _) => ("tokens", false, false),
        ("keeper-ai-policy.v1", _) => ("policies", false, false),
        ("keeper-k8s-eso.v1", _) => ("items", false, false),
        ("keeper-terraform.v1", _) => ("resource_mappings", false, false),
        ("pipeline-ephemeral-environment.v1", _) => ("environments", false, false),
        ("keeper-automator.v1", _) => ("automators", false, false),
        ("spiffe-binding.v1", _) => ("rules", false, false),
        ("ai-agent.v1", _) => ("resources", false, false),
        ("agent-memory-policy.v1", _) => ("policies", false, false),
        ("ai-act-profile.v1", "ai_act_logging_req") => ("logging_requirements", false, false),
        ("ai-act-profile.v1", "ai_act_oversight_gate") => ("oversight_gates", false, false),
        ("ai-act-profile.v1", "ai_act_control") => ("controls", false, false),
        ("ai-agent-trust-chain.v1", _) => ("rules", false, false),
        ("keeper-agent-kit.v1", _) => ("policies", false, false),
        ("pqc-policy.v1", _) => ("requirements", false, false),
        _ => ("resources", false, false),
    }
}

fn bucket_key(family: &str, doc: &Value) -> (String, String) {
    let target_mc = doc
        .get("target_mc")
        .and_then(|v| match v {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .unwrap_or_default();
    (family.to_string(), target_mc)
}

fn snapshot_shared_records(family: &str, records: &BTreeMap<String, LiveRecord>) -> Value {
    let filtered: Vec<LiveRecord> = match family {
        "keeper-vault-sharing.v1" => records
            .values()
            .filter(|r| r.resource_type.starts_with("sharing_"))
            .cloned()
            .collect(),
        _ => records
            .values()
            .filter(|r| !r.resource_type.starts_with("sharing_"))
            .cloned()
            .collect(),
    };
    serde_json::to_value(filtered).unwrap_or_else(|_| json!([]))
}

fn gateway_ha_doc_supports_live_snapshot(doc: &Value) -> bool {
    const SUPPORTED: &[&str] = &[
        "uid_ref",
        "gateway",
        "gateway_uid",
        "gateway_uid_ref",
        "max_instances",
        "name",
    ];
    let Some(clusters) = doc.get("clusters").and_then(Value::as_array) else {
        return true;
    };
    clusters.iter().all(|item| {
        let Some(obj) = item.as_object() else {
            return false;
        };
        let has_max = obj
            .get("max_instances")
            .and_then(Value::as_i64)
            .is_some_and(|n| n >= 1);
        let supported_keys = obj
            .keys()
            .all(|k| SUPPORTED.contains(&k.as_str()) || obj.get(k).is_some_and(Value::is_null));
        has_max && supported_keys
    })
}

impl MockFamilyStore {
    /// Apply `plan` mutations for `family` into in-memory state (and `records` for
    /// Vault/PAM/Sharing families), honoring `dry_run`, `fail_after`, and `checkpoint`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_family_plan(
        &mut self,
        family: &str,
        doc: &Value,
        plan: &Plan,
        dry_run: bool,
        records: &mut BTreeMap<String, LiveRecord>,
        fail_after: Option<usize>,
        mut checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        let mut mutations_done = 0usize;
        let outcomes = self.apply_family_plan_inner(
            family,
            doc,
            plan,
            dry_run,
            records,
            fail_after,
            &mut mutations_done,
            checkpoint.as_deref_mut(),
        )?;
        if !dry_run {
            if let Some(cp) = checkpoint {
                cp.clear();
            }
        }
        Ok(outcomes)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_family_plan_inner(
        &mut self,
        family: &str,
        doc: &Value,
        plan: &Plan,
        dry_run: bool,
        records: &mut BTreeMap<String, LiveRecord>,
        fail_after: Option<usize>,
        mutations_done: &mut usize,
        mut checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        if family == "keeper-manifest-apply-envelope.v1" {
            return self.apply_envelope_inner(
                doc,
                plan,
                dry_run,
                records,
                fail_after,
                mutations_done,
                checkpoint,
            );
        }

        if family == "keeper-vault-sharing.v1" && !dry_run && !plan.allow_delete {
            if let Some(del) = plan
                .deletes()
                .into_iter()
                .find(|c| c.resource_type.starts_with("sharing_"))
            {
                return Err(KmError::Capability {
                    reason: "keeper-vault-sharing delete requires --allow-delete".to_string(),
                    uid_ref: del.uid_ref.clone(),
                    resource_type: Some(del.resource_type.clone()),
                    next_action: Some(
                        "rerun plan/apply with --allow-delete before deleting sharing rows"
                            .to_string(),
                    ),
                });
            }
        }

        let layout = family_layout(family);
        let bkey = bucket_key(family, doc);
        let mut outcomes = Vec::new();

        for change in all_plan_changes(plan) {
            let ck_key = checkpoint_key_for_change(&change);
            let is_mutation = matches!(
                change.kind,
                ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete
            );

            if !dry_run && is_mutation {
                if checkpoint.as_deref().is_some_and(|cp| cp.is_applied(&ck_key)) {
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
                if let Some(limit) = fail_after {
                    if *mutations_done >= limit {
                        return Err(KmError::Capability {
                            reason: format!(
                                "provider failed after {} applied mutation(s) while processing '{ck_key}'",
                                *mutations_done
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
                    continue;
                }
                ChangeKind::Noop | ChangeKind::Skip => {
                    let mut details = Map::new();
                    details.insert("dry_run".to_string(), Value::Bool(dry_run));
                    if let Some(reason) = &change.reason {
                        details.insert("reason".to_string(), Value::String(reason.clone()));
                    }
                    outcomes.push(ApplyOutcome {
                        uid_ref: change.uid_ref.clone().unwrap_or_default(),
                        keeper_uid: change.keeper_uid.clone().unwrap_or_default(),
                        action: "noop".to_string(),
                        details,
                    });
                    continue;
                }
                ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete => {}
            }

            if family == "keeper-scim.v1" && !dry_run {
                validate_scim_push_change(&change)?;
            }

            let eff_manifest = change
                .manifest_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&plan.manifest_name);

            let (keeper_uid, mut details, did_mutate) = match layout {
                FamilyLayout::SharedRecords => {
                    apply_shared_record_mutation(family, &change, eff_manifest, dry_run, records)
                }
                FamilyLayout::MspEnvironment => {
                    let bucket = self.buckets.entry(bkey.clone()).or_default();
                    apply_msp_mutation(doc, &change, eff_manifest, dry_run, bucket)
                }
                FamilyLayout::Ksm => {
                    self.apply_ksm_mutation(&change, eff_manifest, dry_run)
                }
                FamilyLayout::KeyedMap => {
                    let bucket = self.buckets.entry(bkey.clone()).or_default();
                    apply_keyed_mutation(family, &change, eff_manifest, dry_run, bucket)
                }
                FamilyLayout::Sectioned => {
                    let bucket = self.buckets.entry(bkey.clone()).or_default();
                    apply_sectioned_mutation(family, &change, eff_manifest, dry_run, bucket)
                }
                FamilyLayout::ApplyEnvelope => unreachable!(),
            };

            if !dry_run && did_mutate {
                *mutations_done += 1;
                if let Some(cp) = checkpoint.as_deref_mut() {
                    cp.record_applied(&ck_key);
                }
            }

            details.insert("dry_run".to_string(), Value::Bool(dry_run));
            outcomes.push(ApplyOutcome {
                uid_ref: change.uid_ref.clone().unwrap_or_default(),
                keeper_uid,
                action: change.kind.as_str().to_string(),
                details,
            });
        }

        Ok(outcomes)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_envelope_inner(
        &mut self,
        doc: &Value,
        plan: &Plan,
        dry_run: bool,
        records: &mut BTreeMap<String, LiveRecord>,
        fail_after: Option<usize>,
        mutations_done: &mut usize,
        mut checkpoint: Option<&mut ApplyCheckpoint>,
    ) -> Result<Vec<ApplyOutcome>, KmError> {
        let ordered_ctxs = ordered_envelope_contexts(doc)?;
        let mut outcomes = Vec::new();

        for ctx_val in &ordered_ctxs {
            let ctx_name = ctx_val
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("vault");
            let sub_doc = ctx_val.get("manifest").unwrap_or(&Value::Null);
            let sub_family = validate_manifest_document(sub_doc)?;

            let is_msp_change = |c: &Change| {
                matches!(
                    c.resource_type.as_str(),
                    "managed_company" | "msp_target_admin_bootstrap"
                )
            };
            let sub_changes: Vec<Change> = plan
                .changes
                .iter()
                .filter(|c| {
                    if ctx_name == "msp" {
                        is_msp_change(c)
                    } else {
                        !is_msp_change(c)
                    }
                })
                .cloned()
                .collect();
            if sub_changes.is_empty() {
                continue;
            }
            let sub_uids: HashSet<&str> = sub_changes
                .iter()
                .filter_map(|c| c.uid_ref.as_deref())
                .collect();
            let sub_order: Vec<String> = plan
                .order
                .iter()
                .filter(|u| sub_uids.contains(u.as_str()))
                .cloned()
                .collect();
            let sub_manifest_name = sub_changes
                .iter()
                .find_map(|c| c.manifest_name.clone())
                .or_else(|| {
                    sub_doc
                        .get("name")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| format!("{}-{ctx_name}", plan.manifest_name));

            let mut sub_plan = Plan::new(sub_manifest_name, sub_changes, sub_order);
            sub_plan.allow_delete = plan.allow_delete;

            let mut sub_outcomes = self.apply_family_plan_inner(
                &sub_family,
                sub_doc,
                &sub_plan,
                dry_run,
                records,
                fail_after,
                mutations_done,
                checkpoint.as_deref_mut(),
            )?;
            for outcome in &mut sub_outcomes {
                outcome
                    .details
                    .entry("context".to_string())
                    .or_insert_with(|| Value::String(ctx_name.to_string()));
            }
            outcomes.extend(sub_outcomes);
        }

        Ok(outcomes)
    }

    fn apply_ksm_mutation(
        &mut self,
        change: &Change,
        manifest_name: &str,
        dry_run: bool,
    ) -> (String, Map<String, Value>, bool) {
        let mut details = Map::new();
        let Some(block) = ksm_block_for_resource(&change.resource_type) else {
            details.insert(
                "skipped".to_string(),
                Value::String("non_ksm_resource".to_string()),
            );
            return (
                change.keeper_uid.clone().unwrap_or_default(),
                details,
                false,
            );
        };
        let seed_id = change.uid_ref.as_deref().unwrap_or(&change.title);
        match change.kind {
            ChangeKind::Create => {
                let kuid = change.keeper_uid.clone().unwrap_or_else(|| {
                    stable_uid(&format!(
                        "ksm:{manifest_name}:{}:{seed_id}",
                        change.resource_type
                    ))
                });
                let mut payload = change.after.clone();
                payload.insert("keeper_uid".to_string(), Value::String(kuid.clone()));
                if !dry_run {
                    let key = ksm_payload_key(block, &payload);
                    self.ksm_state
                        .entry(block.to_string())
                        .or_default()
                        .insert(key, payload);
                    self.ksm_markers.insert(
                        kuid.clone(),
                        encode_marker(seed_id, manifest_name, &change.resource_type, None),
                    );
                }
                details.insert("marker_written".to_string(), Value::Bool(!dry_run));
                (kuid, details, true)
            }
            ChangeKind::Update => {
                let kuid = change.keeper_uid.clone().unwrap_or_else(|| {
                    stable_uid(&format!(
                        "ksm:{manifest_name}:{}:{seed_id}",
                        change.resource_type
                    ))
                });
                let block_map = self.ksm_state.entry(block.to_string()).or_default();
                let existing_key = block_map
                    .iter()
                    .find(|(_, r)| r.get("keeper_uid").and_then(Value::as_str) == Some(&kuid))
                    .map(|(k, _)| k.clone());
                let mut payload = existing_key
                    .as_ref()
                    .and_then(|k| block_map.get(k).cloned())
                    .unwrap_or_default();
                for (k, v) in &change.after {
                    payload.insert(k.clone(), v.clone());
                }
                payload.insert("keeper_uid".to_string(), Value::String(kuid.clone()));
                if !dry_run {
                    if let Some(old_k) = existing_key {
                        block_map.remove(&old_k);
                    }
                    let new_k = ksm_payload_key(block, &payload);
                    block_map.insert(new_k, payload);
                    let mut m = self.ksm_markers.get(&kuid).cloned().unwrap_or_else(|| {
                        encode_marker(seed_id, manifest_name, &change.resource_type, None)
                    });
                    m.insert("manifest".to_string(), Value::String(manifest_name.to_string()));
                    m.insert("last_applied_at".to_string(), Value::String(utc_timestamp()));
                    self.ksm_markers.insert(kuid.clone(), m);
                }
                details.insert("marker_written".to_string(), Value::Bool(!dry_run));
                (kuid, details, true)
            }
            ChangeKind::Delete => {
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                let block_map = self.ksm_state.entry(block.to_string()).or_default();
                let existing_key = block_map
                    .iter()
                    .find(|(_, r)| r.get("keeper_uid").and_then(Value::as_str) == Some(&kuid))
                    .map(|(k, _)| k.clone());
                if !dry_run {
                    if let Some(old_k) = existing_key {
                        block_map.remove(&old_k);
                    }
                    self.ksm_markers.remove(&kuid);
                }
                (kuid, details, true)
            }
            _ => unreachable!(),
        }
    }
}

// ============================================================================
// Per-Layout Mutation Helpers
// ============================================================================

fn validate_scim_push_change(change: &Change) -> Result<(), KmError> {
    if change.resource_type != "scim_push"
        || !matches!(change.kind, ChangeKind::Create | ChangeKind::Update)
    {
        return Ok(());
    }
    let source = change
        .after
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let has_creds = change
        .after
        .get("creds_record_uid")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());

    match source {
        "google" if !has_creds => Err(KmError::Capability {
            reason: "mock apply: source=google requires creds_record_uid - vault record with Google SCIM config (login + credentials.json)".to_string(),
            uid_ref: change.uid_ref.clone(),
            resource_type: Some("scim_push".to_string()),
            next_action: Some("set endpoints[].creds_record_uid on the manifest".to_string()),
        }),
        "ad" if !has_creds => Err(KmError::Capability {
            reason: "mock apply: source=ad requires creds_record_uid - vault record with AD SCIM configuration for Commander scim push".to_string(),
            uid_ref: change.uid_ref.clone(),
            resource_type: Some("scim_push".to_string()),
            next_action: Some("set endpoints[].creds_record_uid on the manifest".to_string()),
        }),
        _ => Ok(()),
    }
}

fn apply_shared_record_mutation(
    family: &str,
    change: &Change,
    manifest_name: &str,
    dry_run: bool,
    records: &mut BTreeMap<String, LiveRecord>,
) -> (String, Map<String, Value>, bool) {
    if family == VAULT_FAMILY && change.resource_type == "attachment" {
        return crate::mock::apply_mock_vault_attachment_mutation(
            change,
            manifest_name,
            dry_run,
            records,
        );
    }
    let mut details = Map::new();
    let uid_seed = change.uid_ref.as_deref().unwrap_or(&change.title);
    let is_sharing = family == "keeper-vault-sharing.v1"
        || change.resource_type.starts_with("sharing_")
        || change.resource_type == "shared_folder";
    let is_pam = family == "pam-environment.v1";

    match change.kind {
        ChangeKind::Create => {
            let kuid = change.keeper_uid.clone().unwrap_or_else(|| {
                stable_uid(&format!("{manifest_name}:{}:{uid_seed}", change.resource_type))
            });
            let rtype = if is_sharing || is_pam {
                change.resource_type.clone()
            } else {
                normalize_vault_record_type(&change.resource_type)
            };
            let mut marker = change
                .after
                .get("marker")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_else(|| encode_marker(uid_seed, manifest_name, &rtype, None));
            marker.insert("manifest".to_string(), Value::String(manifest_name.to_string()));
            marker.insert("resource_type".to_string(), Value::String(rtype.clone()));

            let mut payload = prepare_shared_record_payload(
                family,
                &rtype,
                None,
                &change.after,
                &marker,
            );
            attach_custom_fields_marker(&mut payload, &marker);

            if !dry_run {
                records.insert(
                    kuid.clone(),
                    LiveRecord {
                        keeper_uid: kuid.clone(),
                        title: change.title.clone(),
                        resource_type: rtype,
                        folder_uid: None,
                        payload,
                        marker: Some(marker),
                        owned: None,
                    },
                );
            }
            (kuid, details, true)
        }
        ChangeKind::Update => {
            let kuid = change.keeper_uid.clone().unwrap_or_else(|| {
                stable_uid(&format!("{manifest_name}:{}:{uid_seed}", change.resource_type))
            });
            let Some(existing) = records.get(&kuid).cloned() else {
                details.insert(
                    "skipped".to_string(),
                    Value::String("record_missing".to_string()),
                );
                return (kuid, details, false);
            };
            let rtype = if is_sharing || is_pam {
                change.resource_type.clone()
            } else {
                normalize_vault_record_type(&change.resource_type)
            };
            let mut marker = existing
                .marker
                .unwrap_or_else(|| encode_marker(uid_seed, manifest_name, &rtype, None));
            marker.insert("manifest".to_string(), Value::String(manifest_name.to_string()));
            marker.insert("resource_type".to_string(), Value::String(rtype.clone()));
            marker.insert("last_applied_at".to_string(), Value::String(utc_timestamp()));

            let mut payload = prepare_shared_record_payload(
                family,
                &rtype,
                Some(&existing.payload),
                &change.after,
                &marker,
            );
            attach_custom_fields_marker(&mut payload, &marker);

            if !dry_run {
                records.insert(
                    kuid.clone(),
                    LiveRecord {
                        keeper_uid: kuid.clone(),
                        title: change.title.clone(),
                        resource_type: rtype,
                        folder_uid: existing.folder_uid,
                        payload,
                        marker: Some(marker),
                        owned: None,
                    },
                );
            }
            (kuid, details, true)
        }
        ChangeKind::Delete => {
            let kuid = change.keeper_uid.clone().unwrap_or_default();
            if !dry_run {
                if !kuid.is_empty() && records.remove(&kuid).is_none() {
                    if let Some(u) = change.uid_ref.as_deref() {
                        records.retain(|_, r| {
                            r.marker
                                .as_ref()
                                .and_then(|m| m.get("uid_ref"))
                                .and_then(Value::as_str)
                                != Some(u)
                        });
                    }
                }
            }
            (kuid, details, true)
        }
        _ => unreachable!(),
    }
}

fn prepare_shared_record_payload(
    family: &str,
    rtype: &str,
    existing: Option<&Map<String, Value>>,
    after: &Map<String, Value>,
    marker: &Map<String, Value>,
) -> Map<String, Value> {
    let mut out = existing.cloned().unwrap_or_default();
    for (k, v) in after {
        if v.is_null() && family == "pam-environment.v1" {
            out.remove(k);
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    if family == VAULT_FAMILY && rtype != "shared_folder" {
        let raw_t = out
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or(rtype)
            .to_string();
        out.insert(
            "type".to_string(),
            Value::String(normalize_vault_record_type(&raw_t)),
        );
    }
    if rtype.starts_with("sharing_") {
        out.insert("marker".to_string(), Value::Object(marker.clone()));
        if matches!(rtype, "sharing_record_share" | "sharing_share_folder") {
            let mut user_email_lc = out
                .get("user_email")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty());
            if let Some(Value::Object(gm)) = out.get_mut("grantee") {
                if gm.get("kind").and_then(Value::as_str) == Some("user") {
                    if let Some(em) = gm
                        .get("user_email")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_lowercase())
                        .filter(|s| !s.is_empty())
                    {
                        gm.insert("user_email".to_string(), Value::String(em.clone()));
                        user_email_lc = Some(em);
                    }
                }
            }
            if let Some(em) = user_email_lc {
                out.insert("user_email".to_string(), Value::String(em));
            }
        }
        if rtype == "sharing_share_folder" {
            if let Some(Value::Object(mut pm)) = out.get("permissions").cloned() {
                for f in ["manage_records", "manage_users", "can_edit", "can_share", "expires_at"] {
                    if let Some(v) = after.get(f) {
                        pm.insert(f.to_string(), v.clone());
                    }
                }
                out.insert("permissions".to_string(), Value::Object(pm));
            }
        }
    }
    out
}

fn attach_custom_fields_marker(payload: &mut Map<String, Value>, marker: &Map<String, Value>) {
    let mut cf = payload
        .get("custom_fields")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    cf.insert(
        MARKER_FIELD_LABEL.to_string(),
        Value::String(serialize_marker(marker)),
    );
    payload.insert("custom_fields".to_string(), Value::Object(cf));
}

fn apply_msp_mutation(
    doc: &Value,
    change: &Change,
    manifest_name: &str,
    dry_run: bool,
    bucket: &mut FamilyBucket,
) -> (String, Map<String, Value>, bool) {
    let details = Map::new();
    let raw_name = change
        .after
        .get("name")
        .or_else(|| change.before.get("name"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| change.uid_ref.as_deref().unwrap_or(&change.title));
    let mc_key = raw_name.trim().to_lowercase();
    let mc_id = change
        .keeper_uid
        .as_deref()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or_else(|| deterministic_mc_id(&mc_key));
    let kuid = mc_id.to_string();
    let manager = doc
        .get("manager")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(manifest_name);

    match change.kind {
        ChangeKind::Create | ChangeKind::Update => {
            if !dry_run {
                let mut row = bucket.keyed.get(&mc_key).cloned().unwrap_or_default();
                for (k, v) in &change.after {
                    row.insert(k.clone(), v.clone());
                }
                row.insert("mc_enterprise_id".to_string(), json!(mc_id));
                row.insert("manager".to_string(), Value::String(manager.to_string()));
                row.insert(
                    "marker".to_string(),
                    serde_json::Value::Object(encode_marker(
                        change.uid_ref.as_deref().unwrap_or(&change.title),
                        manifest_name,
                        &change.resource_type,
                        None,
                    )),
                );
                bucket.keyed.insert(mc_key, row);
            }
            (kuid, details, true)
        }
        ChangeKind::Delete => {
            if !dry_run {
                bucket.keyed.remove(&mc_key);
            }
            (kuid, details, true)
        }
        _ => unreachable!(),
    }
}

fn deterministic_mc_id(seed: &str) -> i64 {
    let hex = stable_uid(&format!("msp:mc:{seed}"));
    let prefix = &hex[..8.min(hex.len())];
    let n = u32::from_str_radix(prefix, 16).unwrap_or(42_000) as i64;
    10_000 + (n % 900_000)
}

fn apply_keyed_mutation(
    family: &str,
    change: &Change,
    manifest_name: &str,
    dry_run: bool,
    bucket: &mut FamilyBucket,
) -> (String, Map<String, Value>, bool) {
    let details = Map::new();
    let uid_seed = change.uid_ref.as_deref().unwrap_or(&change.title);
    let kuid = change
        .keeper_uid
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| stable_uid(&format!("{family}:{manifest_name}:{uid_seed}")));

    match change.kind {
        ChangeKind::Create | ChangeKind::Update => {
            if !dry_run {
                match family {
                    "jit-access.v1" => {
                        bucket.keyed.insert(uid_seed.to_string(), change.after.clone());
                    }
                    "device-approval.v1" => {
                        let mut row = bucket.keyed.get(uid_seed).cloned().unwrap_or_default();
                        for (k, v) in &change.after {
                            row.insert(k.clone(), v.clone());
                        }
                        row.insert("uid_ref".to_string(), Value::String(uid_seed.to_string()));
                        row.insert("keeper_uid".to_string(), Value::String(kuid.clone()));
                        row.insert("approved".to_string(), Value::Bool(true));
                        bucket.keyed.insert(uid_seed.to_string(), row);
                    }
                    "keeper-scim.v1" => {
                        if change.resource_type == "scim_push" {
                            let node_str = scalar_to_string(change.after.get("node"))
                                .unwrap_or_else(|| uid_seed.to_string());
                            bucket.keyed.retain(|_, v| {
                                scalar_to_string(v.get("node_id")).as_deref()
                                    != Some(node_str.as_str())
                            });
                            let prefix = change
                                .after
                                .get("prefix")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let mut row = Map::new();
                            row.insert("node_id".to_string(), Value::String(node_str));
                            row.insert("prefix".to_string(), Value::String(prefix));
                            row.insert("active".to_string(), Value::Bool(true));
                            bucket.keyed.insert(kuid.clone(), row);
                        }
                    }
                    "gateway-ha.v1" => {
                        if change.resource_type == "gateway_ha_cluster" {
                            let mut row = Map::new();
                            row.insert("uid".to_string(), Value::String(kuid.clone()));
                            row.insert("uid_ref".to_string(), Value::String(uid_seed.to_string()));
                            row.insert("name".to_string(), Value::String(change.title.clone()));
                            if let Some(gw) = change
                                .after
                                .get("gateway_uid_ref")
                                .or_else(|| change.after.get("gateway"))
                                .or_else(|| change.after.get("gateway_uid"))
                                .filter(|v| !v.is_null())
                            {
                                row.insert("gateway_uid_ref".to_string(), gw.clone());
                            }
                            if let Some(max_i) =
                                change.after.get("max_instances").filter(|v| !v.is_null())
                            {
                                row.insert("max_instances".to_string(), max_i.clone());
                            }
                            bucket.keyed.insert(uid_seed.to_string(), row);
                        }
                    }
                    _ => {
                        bucket.keyed.insert(uid_seed.to_string(), change.after.clone());
                    }
                }
                let marker = serde_json::Value::Object(encode_marker(
                    uid_seed,
                    manifest_name,
                    &change.resource_type,
                    None,
                ));
                if let Some(r) = bucket.keyed.get_mut(uid_seed) {
                    r.insert("marker".to_string(), marker.clone());
                } else if let Some(r) = bucket.keyed.get_mut(&kuid) {
                    r.insert("marker".to_string(), marker.clone());
                }
            }
            (kuid, details, true)
        }
        ChangeKind::Delete => {
            if !dry_run {
                if bucket.keyed.remove(uid_seed).is_none() {
                    bucket.keyed.remove(&kuid);
                    bucket.keyed.retain(|_, r| !row_matches_change(family, r, change, &kuid));
                }
            }
            (kuid, details, true)
        }
        _ => unreachable!(),
    }
}

fn apply_sectioned_mutation(
    family: &str,
    change: &Change,
    manifest_name: &str,
    dry_run: bool,
    bucket: &mut FamilyBucket,
) -> (String, Map<String, Value>, bool) {
    let details = Map::new();
    let uid_seed = change.uid_ref.as_deref().unwrap_or(&change.title);
    let kuid = change
        .keeper_uid
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if family == "keeper-k8s-eso.v1" {
                k8s_keeper_uid(&change.after, &change.title)
            } else {
                stable_uid(&format!("{family}:{manifest_name}:{}:{uid_seed}", change.resource_type))
            }
        });

    let (sec_key, is_singleton, is_policy_artifact) =
        section_for_resource(family, &change.resource_type);

    match change.kind {
        ChangeKind::Create | ChangeKind::Update => {
            if !dry_run {
                if is_singleton {
                    let base = bucket.singletons.get(sec_key).cloned().unwrap_or_default();
                    let mut row = if change.kind == ChangeKind::Update
                        && is_delta_update_family(family)
                    {
                        merge_delta_row(&base, &change.after)
                    } else {
                        change.after.clone()
                    };
                    row.insert("keeper_uid".to_string(), Value::String(kuid.clone()));
                    row.insert(
                        "marker".to_string(),
                        serde_json::Value::Object(encode_marker(
                            uid_seed,
                            manifest_name,
                            &change.resource_type,
                            None,
                        )),
                    );
                    bucket.singletons.insert(sec_key.to_string(), row);
                } else {
                    let rows = bucket.sections.entry(sec_key.to_string()).or_default();
                    let found_idx = rows
                        .iter()
                        .position(|r| row_matches_change(family, r, change, &kuid));
                    let mut row = match found_idx {
                        Some(idx)
                            if change.kind == ChangeKind::Update
                                && is_delta_update_family(family) =>
                        {
                            merge_delta_row(&rows[idx], &change.after)
                        }
                        _ => change.after.clone(),
                    };
                    stamp_section_row(
                        family,
                        &change.resource_type,
                        change.uid_ref.as_deref(),
                        uid_seed,
                        &kuid,
                        manifest_name,
                        is_policy_artifact,
                        &mut row,
                    );
                    if let Some(idx) = found_idx {
                        rows[idx] = row;
                    } else {
                        rows.push(row);
                    }
                }
            }
            (kuid, details, true)
        }
        ChangeKind::Delete => {
            if !dry_run {
                if is_singleton {
                    bucket.singletons.remove(sec_key);
                } else {
                    let mut removed_any = false;
                    if let Some(rows) = bucket.sections.get_mut(sec_key) {
                        let before_len = rows.len();
                        rows.retain(|r| !row_matches_change(family, r, change, &kuid));
                        removed_any = rows.len() < before_len;
                    }
                    if !removed_any {
                        for rows in bucket.sections.values_mut() {
                            rows.retain(|r| !row_matches_change(family, r, change, &kuid));
                        }
                    }
                }
            }
            (kuid, details, true)
        }
        _ => unreachable!(),
    }
}

#[allow(clippy::too_many_arguments)]
fn stamp_section_row(
    family: &str,
    resource_type: &str,
    uid_ref: Option<&str>,
    uid_seed: &str,
    kuid: &str,
    manifest_name: &str,
    is_policy_artifact: bool,
    row: &mut Map<String, Value>,
) {
    let clean_uid = uid_ref.map(str::trim).filter(|s| !s.is_empty());

    match family {
        "keeper-k8s-eso.v1" => {
            row.insert(
                "marker".to_string(),
                Value::Object(encode_marker(uid_seed, manifest_name, resource_type, None)),
            );
        }
        "keeper-policy.v1" => {
            row.insert("keeper_uid".to_string(), Value::String(kuid.to_string()));
            row.insert(
                "resource_type".to_string(),
                Value::String(resource_type.to_string()),
            );
            if let Some(u) = clean_uid {
                row.entry("uid_ref".to_string())
                    .or_insert_with(|| Value::String(u.to_string()));
            }
        }
        "keeper-enterprise.v1" => {
            row.insert("keeper_uid".to_string(), Value::String(kuid.to_string()));
            if let Some(u) = clean_uid {
                row.insert("uid_ref".to_string(), Value::String(u.to_string()));
            }
            row.insert(
                "manager".to_string(),
                Value::String(MANAGER_NAME.to_string()),
            );
            row.insert(
                "marker".to_string(),
                Value::Object(encode_marker(uid_seed, manifest_name, resource_type, None)),
            );
        }
        f if is_delta_update_family(f) => {
            row.insert("keeper_uid".to_string(), Value::String(kuid.to_string()));
            row.insert(
                "marker".to_string(),
                Value::Object(encode_marker(uid_seed, manifest_name, resource_type, None)),
            );
            let skip_uid =
                f == "keeper-integrations-identity.v1" && resource_type == "identity_domain";
            if !skip_uid {
                if let Some(u) = clean_uid {
                    row.entry("uid_ref".to_string())
                        .or_insert_with(|| Value::String(u.to_string()));
                }
            }
        }
        "keeper-email.v1" => {
            let u = clean_uid.unwrap_or(uid_seed);
            row.insert("uid_ref".to_string(), Value::String(u.to_string()));
            row.insert("record_uid".to_string(), Value::String(kuid.to_string()));
            row.insert("_current_owner".to_string(), Value::Bool(true));
            row.insert(
                "marker".to_string(),
                Value::Object(encode_marker(uid_seed, manifest_name, resource_type, None)),
            );
        }
        "keeper-automator.v1" => {
            row.insert("automator_id".to_string(), Value::String(kuid.to_string()));
            if let Some(u) = clean_uid {
                row.insert("uid_ref".to_string(), Value::String(u.to_string()));
            }
        }
        "epm-policy.v1" => {
            row.insert("policy_id".to_string(), Value::String(kuid.to_string()));
            row.insert("keeper_uid".to_string(), Value::String(kuid.to_string()));
            if let Some(u) = clean_uid {
                row.insert("uid_ref".to_string(), Value::String(u.to_string()));
            }
        }
        "keeper-enterprise-api-key.v1" => {
            row.insert("keeper_uid".to_string(), Value::String(kuid.to_string()));
            row.insert("token_id".to_string(), Value::String(kuid.to_string()));
            if let Some(u) = clean_uid {
                row.insert("uid_ref".to_string(), Value::String(u.to_string()));
            }
        }
        "msp-target-admin-bootstrap.v1" => {
            row.insert("keeper_uid".to_string(), Value::String(kuid.to_string()));
            row.insert("status".to_string(), Value::String("active".to_string()));
        }
        "rotation-policy.v1" => {
            row.insert("keeper_uid".to_string(), Value::String(kuid.to_string()));
            if let Some(u) = clean_uid {
                row.insert("record_uid_ref".to_string(), Value::String(u.to_string()));
                row.insert("uid_ref".to_string(), Value::String(u.to_string()));
            }
        }
        _ => {
            row.insert("keeper_uid".to_string(), Value::String(kuid.to_string()));
            if let Some(u) = clean_uid {
                row.insert("uid_ref".to_string(), Value::String(u.to_string()));
            }
            row.insert(
                "_artifact_resource_type".to_string(),
                Value::String(resource_type.to_string()),
            );
            if is_policy_artifact {
                row.insert("_policy_artifact".to_string(), Value::Bool(true));
            }
            row.insert(
                "marker".to_string(),
                Value::Object(encode_marker(uid_seed, manifest_name, resource_type, None)),
            );
        }
    }
}

fn merge_delta_row(base: &Map<String, Value>, delta: &Map<String, Value>) -> Map<String, Value> {
    let mut out = base.clone();
    for (k, v) in delta {
        if v.is_null() {
            out.remove(k);
        } else if k == "enforcements" {
            if let (Some(Value::Object(existing_enf)), Value::Object(delta_enf)) =
                (out.get(k), v)
            {
                let mut merged_enf = existing_enf.clone();
                for (ek, ev) in delta_enf {
                    if ev.is_null() {
                        merged_enf.remove(ek);
                    } else {
                        merged_enf.insert(ek.clone(), ev.clone());
                    }
                }
                out.insert(k.clone(), Value::Object(merged_enf));
            } else {
                out.insert(k.clone(), v.clone());
            }
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

fn row_matches_change(
    family: &str,
    row: &Map<String, Value>,
    change: &Change,
    kuid: &str,
) -> bool {
    if family == "keeper-k8s-eso.v1" {
        if let Some(u) = change.uid_ref.as_deref().filter(|s| !s.is_empty()) {
            if k8s_row_uid_ref(row) == u {
                return true;
            }
        }
        return false;
    }

    if !kuid.is_empty() {
        for id_key in [
            "keeper_uid",
            "record_uid",
            "automator_id",
            "policy_id",
            "token_id",
            "uid",
        ] {
            if scalar_to_string(row.get(id_key)).as_deref() == Some(kuid) {
                return true;
            }
        }
    }

    if let Some(u) = change.uid_ref.as_deref().filter(|s| !s.is_empty()) {
        for u_key in ["uid_ref", "record_uid_ref", "domain", "practice_id"] {
            if let Some(rv) = scalar_to_string(row.get(u_key)) {
                if rv == u || rv.eq_ignore_ascii_case(u) {
                    return true;
                }
            }
        }
        if family == "keeper-terraform.v1" {
            let tf_uid = format!(
                "{}:{}",
                row.get("keeper_manifest_family")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                row.get("tf_resource_type")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            );
            if tf_uid == u {
                return true;
            }
        }
    }

    if !change.title.is_empty() {
        for t_key in ["name", "title", "email", "principal"] {
            if let Some(tv) = row.get(t_key).and_then(Value::as_str) {
                if tv.eq_ignore_ascii_case(&change.title) {
                    return true;
                }
            }
        }
    }
    false
}

fn k8s_keeper_uid(after: &Map<String, Value>, fallback_title: &str) -> String {
    let Some(meta) = after.get("metadata").and_then(Value::as_object) else {
        return fallback_title.to_string();
    };
    let name = meta
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(fallback_title);
    match meta
        .get("namespace")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ns) => format!("{ns}/{name}"),
        None => name.to_string(),
    }
}

fn k8s_row_uid_ref(row: &Map<String, Value>) -> String {
    let kind = row.get("kind").and_then(Value::as_str).unwrap_or("");
    let meta = row.get("metadata").and_then(Value::as_object);
    let name = meta
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let ns = meta
        .and_then(|m| m.get("namespace"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match ns {
        Some(n) => format!("{kind}:{n}/{name}"),
        None => format!("{kind}:{name}"),
    }
}

fn scalar_to_string(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn checkpoint_key_for_change(change: &Change) -> String {
    change
        .uid_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("{}:{}", change.resource_type, change.title))
}

fn ksm_block_for_resource(resource_type: &str) -> Option<&'static str> {
    match resource_type {
        "ksm_app" => Some("apps"),
        "ksm_token" => Some("tokens"),
        "ksm_client" => Some("clients"),
        "ksm_record_share" => Some("record_shares"),
        "ksm_config_output" => Some("config_outputs"),
        _ => None,
    }
}

fn ksm_payload_key(block: &str, payload: &Map<String, Value>) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use km_core::compute_any_family_plan;
    use km_schema::packaged_schema_families;

    fn assert_full_lifecycle(
        store: &mut MockFamilyStore,
        records: &mut BTreeMap<String, LiveRecord>,
        family: &str,
        stem: &str,
        doc_v1: &Value,
        doc_v2: &Value,
        doc_empty: &Value,
    ) {
        let live0 = store.snapshot_for_family(family, doc_v1, stem, records);
        let plan1 = compute_any_family_plan(family, doc_v1, &live0, stem, false, false).unwrap();
        assert!(
            !plan1.creates().is_empty() || !plan1.updates().is_empty(),
            "{family}: expected initial creates/updates"
        );

        // dry_run leaves state untouched
        store
            .apply_family_plan(family, doc_v1, &plan1, true, records, None, None)
            .unwrap();
        let live_after_dry = store.snapshot_for_family(family, doc_v1, stem, records);
        let plan_after_dry =
            compute_any_family_plan(family, doc_v1, &live_after_dry, stem, false, false).unwrap();
        assert!(!plan_after_dry.is_clean(), "{family}: dry_run must not mutate");

        // real create apply -> clean noop re-plan
        store
            .apply_family_plan(family, doc_v1, &plan1, false, records, None, None)
            .unwrap();
        let live1 = store.snapshot_for_family(family, doc_v1, stem, records);
        let noop1 = compute_any_family_plan(family, doc_v1, &live1, stem, false, false).unwrap();
        assert!(
            noop1.is_clean(),
            "{family}: expected clean noop after create, got {:?}",
            noop1.changes
        );

        // update apply -> clean noop re-plan
        let live_for_upd = store.snapshot_for_family(family, doc_v2, stem, records);
        let plan2 =
            compute_any_family_plan(family, doc_v2, &live_for_upd, stem, false, false).unwrap();
        assert!(
            !plan2.updates().is_empty(),
            "{family}: expected update changes on v2, got {:?}",
            plan2.changes
        );
        store
            .apply_family_plan(family, doc_v2, &plan2, false, records, None, None)
            .unwrap();
        let live2 = store.snapshot_for_family(family, doc_v2, stem, records);
        let noop2 = compute_any_family_plan(family, doc_v2, &live2, stem, false, false).unwrap();
        assert!(
            noop2.is_clean(),
            "{family}: expected clean noop after update, got {:?}",
            noop2.changes
        );

        // delete apply -> clean re-plan
        let live_for_del = store.snapshot_for_family(family, doc_empty, stem, records);
        let plan3 =
            compute_any_family_plan(family, doc_empty, &live_for_del, stem, true, false).unwrap();
        assert!(
            !plan3.deletes().is_empty(),
            "{family}: expected delete changes with allow_delete=true, got {:?}",
            plan3.changes
        );
        store
            .apply_family_plan(family, doc_empty, &plan3, false, records, None, None)
            .unwrap();
        let live3 = store.snapshot_for_family(family, doc_empty, stem, records);
        let noop3 = compute_any_family_plan(family, doc_empty, &live3, stem, true, false).unwrap();
        assert!(
            noop3.is_clean(),
            "{family}: expected clean state after delete, got {:?}",
            noop3.changes
        );
    }

    #[test]
    fn all_58_packaged_families_have_deterministic_empty_snapshots() {
        let families = packaged_schema_families();
        assert_eq!(families.len(), 58);
        let store = MockFamilyStore::new();
        let records = BTreeMap::new();
        for fam in &families {
            let snap = store.snapshot_for_family(fam, &json!({"schema": fam}), "test", &records);
            assert!(snap.is_array() || snap.is_object(), "invalid snapshot for {fam}");
        }
    }

    #[test]
    fn stateful_lifecycles_across_all_layouts() {
        let mut store = MockFamilyStore::new();
        let mut records = BTreeMap::new();

        // 1. SharedRecords: keeper-vault-sharing.v1
        assert_full_lifecycle(
            &mut store,
            &mut records,
            "keeper-vault-sharing.v1",
            "sharing-spec",
            &json!({
                "schema": "keeper-vault-sharing.v1",
                "name": "sharing-spec",
                "folders": [{"uid_ref": "fld.a", "path": "/eng", "color": "blue"}]
            }),
            &json!({
                "schema": "keeper-vault-sharing.v1",
                "name": "sharing-spec",
                "folders": [{"uid_ref": "fld.a", "path": "/eng", "color": "green"}]
            }),
            &json!({"schema": "keeper-vault-sharing.v1", "name": "sharing-spec", "folders": []}),
        );

        // 2. SharedRecords: pam-environment.v1
        assert_full_lifecycle(
            &mut store,
            &mut records,
            "pam-environment.v1",
            "pam-spec",
            &json!({
                "schema": "pam-environment.v1",
                "name": "pam-spec",
                "pam_configurations": [{"uid_ref": "cfg.local", "title": "Local PAM", "environment": "local"}]
            }),
            &json!({
                "schema": "pam-environment.v1",
                "name": "pam-spec",
                "pam_configurations": [{"uid_ref": "cfg.local", "title": "Local PAM", "environment": "aws"}]
            }),
            &json!({"schema": "pam-environment.v1", "name": "pam-spec", "pam_configurations": []}),
        );

        // 3. MspEnvironment: msp-environment.v1
        assert_full_lifecycle(
            &mut store,
            &mut records,
            "msp-environment.v1",
            "msp-spec",
            &json!({
                "schema": "msp-environment.v1",
                "name": "msp-spec",
                "managed_companies": [{"name": "Tenant Alpha", "plan": "enterprise", "seats": 25}]
            }),
            &json!({
                "schema": "msp-environment.v1",
                "name": "msp-spec",
                "managed_companies": [{"name": "Tenant Alpha", "plan": "enterprisePlus", "seats": 50}]
            }),
            &json!({"schema": "msp-environment.v1", "name": "msp-spec", "managed_companies": []}),
        );

        // 4. KeyedMap: jit-access.v1 & gateway-ha.v1
        assert_full_lifecycle(
            &mut store,
            &mut records,
            "jit-access.v1",
            "jit-spec",
            &json!({
                "schema": "jit-access.v1",
                "policies": [{
                    "name": "db-jit",
                    "window": {"duration_minutes": 30},
                    "resources": [{"uid_ref": "jit.db", "role": "read"}]
                }]
            }),
            &json!({
                "schema": "jit-access.v1",
                "policies": [{
                    "name": "db-jit",
                    "window": {"duration_minutes": 60},
                    "resources": [{"uid_ref": "jit.db", "role": "write"}]
                }]
            }),
            &json!({"schema": "jit-access.v1", "policies": []}),
        );

        assert_full_lifecycle(
            &mut store,
            &mut records,
            "gateway-ha.v1",
            "ha-spec",
            &json!({
                "schema": "gateway-ha.v1",
                "clusters": [{"uid_ref": "ha.1", "name": "Primary HA", "gateway": "gw-1", "max_instances": 2}]
            }),
            &json!({
                "schema": "gateway-ha.v1",
                "clusters": [{"uid_ref": "ha.1", "name": "Primary HA", "gateway": "gw-1", "max_instances": 4}]
            }),
            &json!({"schema": "gateway-ha.v1", "clusters": []}),
        );

        // 5. Delta Sectioned + Singleton: keeper-enterprise.v1 & keeper-epm.v1 & keeper-email.v1
        assert_full_lifecycle(
            &mut store,
            &mut records,
            "keeper-enterprise.v1",
            "ent-spec",
            &json!({
                "schema": "keeper-enterprise.v1",
                "nodes": [{"uid_ref": "node.eng", "name": "Engineering"}],
                "roles": [{"uid_ref": "role.dev", "name": "Dev", "node_uid_ref": "keeper-enterprise:nodes:node.eng", "enforcements": {"require_two_factor": true}}]
            }),
            &json!({
                "schema": "keeper-enterprise.v1",
                "nodes": [{"uid_ref": "node.eng", "name": "Engineering"}],
                "roles": [{"uid_ref": "role.dev", "name": "Dev", "node_uid_ref": "keeper-enterprise:nodes:node.eng", "enforcements": {"require_two_factor": false}}]
            }),
            &json!({"schema": "keeper-enterprise.v1", "nodes": [], "roles": []}),
        );

        assert_full_lifecycle(
            &mut store,
            &mut records,
            "keeper-epm.v1",
            "epm-spec",
            &json!({
                "schema": "keeper-epm.v1",
                "watchlists": [{"uid_ref": "wl.1", "name": "Core Watch", "kind": "command"}],
                "audit_config": {"retention_days": 30}
            }),
            &json!({
                "schema": "keeper-epm.v1",
                "watchlists": [{"uid_ref": "wl.1", "name": "Core Watch", "kind": "file"}],
                "audit_config": {"retention_days": 90}
            }),
            &json!({"schema": "keeper-epm.v1", "watchlists": []}),
        );

        assert_full_lifecycle(
            &mut store,
            &mut records,
            "keeper-email.v1",
            "email-spec",
            &json!({
                "schema": "keeper-email.v1",
                "name": "acme-email",
                "configs": [{"uid_ref": "em.1", "name": "Primary SMTP", "provider": "smtp", "sender": "ops@acme.test"}]
            }),
            &json!({
                "schema": "keeper-email.v1",
                "name": "acme-email",
                "configs": [{"uid_ref": "em.1", "name": "Primary SMTP", "provider": "smtp", "sender": "sec@acme.test"}]
            }),
            &json!({"schema": "keeper-email.v1", "name": "acme-email", "configs": []}),
        );

        assert_full_lifecycle(
            &mut store,
            &mut records,
            "keeper-k8s-eso.v1",
            "eso-spec",
            &json!({
                "schema": "keeper-k8s-eso.v1",
                "eso_stores": [{"name": "keeper-store", "ks_uid": "sec-1", "namespace": "eso", "allowed_namespaces": ["eso"]}],
                "external_secrets": [{"name": "app-sec", "store_ref": "keeper-store", "data": [{"remote_key": "DB_PASS", "keeper_uid_ref": "UID1"}]}]
            }),
            &json!({
                "schema": "keeper-k8s-eso.v1",
                "eso_stores": [{"name": "keeper-store", "ks_uid": "sec-2", "namespace": "eso", "allowed_namespaces": ["eso"]}],
                "external_secrets": [{"name": "app-sec", "store_ref": "keeper-store", "data": [{"remote_key": "DB_PASS", "keeper_uid_ref": "UID1"}]}]
            }),
            &json!({"schema": "keeper-k8s-eso.v1", "eso_stores": [], "external_secrets": []}),
        );
    }

    #[test]
    fn apply_envelope_and_checkpoint_resume_work_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("envelope.yaml");
        std::fs::write(&manifest_path, "schema: keeper-manifest-apply-envelope.v1\n").unwrap();

        let env_doc = json!({
            "schema": "keeper-manifest-apply-envelope.v1",
            "name": "acme-bootstrap",
            "contexts": [
                {
                    "name": "msp",
                    "manifest": {
                        "schema": "msp-environment.v1",
                        "name": "acme-msp",
                        "managed_companies": [{"name": "Acme Tenant", "plan": "enterprise", "seats": 20}]
                    }
                },
                {
                    "name": "vault",
                    "manifest": {
                        "schema": "keeper-vault.v1",
                        "records": [{"uid_ref": "rec.app", "type": "login", "title": "App Login", "fields": [{"type": "login", "value": ["svc"]}]}]
                    }
                }
            ]
        });

        let mut store = MockFamilyStore::new();
        let mut records = BTreeMap::new();
        let fam = "keeper-manifest-apply-envelope.v1";

        let snap0 = store.snapshot_for_family(fam, &env_doc, "envelope", &records);
        let plan = compute_any_family_plan(fam, &env_doc, &snap0, "envelope", false, false).unwrap();
        assert_eq!(plan.creates().len(), 2);

        let mut cp1 = ApplyCheckpoint::load_or_new(&manifest_path, &plan.manifest_name);
        let err = store
            .apply_family_plan(
                fam,
                &env_doc,
                &plan,
                false,
                &mut records,
                Some(1),
                Some(&mut cp1),
            )
            .unwrap_err();
        assert!(matches!(err, KmError::Capability { .. }));
        assert!(ApplyCheckpoint::sidecar_path(&manifest_path).exists());

        // Resume from checkpoint without fail_after -> first item skipped, second applied, checkpoint cleared
        let mut cp2 = ApplyCheckpoint::load_or_new(&manifest_path, &plan.manifest_name);
        let outcomes = store
            .apply_family_plan(fam, &env_doc, &plan, false, &mut records, None, Some(&mut cp2))
            .unwrap();
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].action, "noop");
        assert_eq!(outcomes[1].action, "create");
        assert!(!ApplyCheckpoint::sidecar_path(&manifest_path).exists());

        let snap1 = store.snapshot_for_family(fam, &env_doc, "envelope", &records);
        let replan = compute_any_family_plan(fam, &env_doc, &snap1, "envelope", false, false).unwrap();
        assert!(replan.is_clean(), "expected clean envelope replan, got {:?}", replan.changes);
    }
}

impl MockFamilyStore {
    pub fn restamp_managed_manifest_name(&mut self, manifest_name: &str, now: &str) {
        for (_, marker) in self.ksm_markers.iter_mut() {
            if !marker
                .get("manager")
                .and_then(Value::as_str)
                .is_some_and(km_core::is_supported_marker_manager_name)
            {
                continue;
            }
            marker.insert("manifest".to_string(), Value::String(manifest_name.to_string()));
            marker.insert("last_applied_at".to_string(), Value::String(now.to_string()));
        }
    }
}
