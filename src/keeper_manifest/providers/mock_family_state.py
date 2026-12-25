"""Observed in-memory state for capability-family mock lifecycle operations."""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from functools import wraps
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome

# Schema collection/method identifiers, independent of credential values.
_APPLICATION_GRANTS_BLOCK = "tokens"
_REPOSITORY_BLOCK = "repos"
_MAPPING_BLOCK = "mappings"

_BLOCK_BY_TYPE = {
    "nhi_agent": "resources",
    "ai_agent": "resources",
    "agentic_skill": "skills",
    "agentic_skill_role_policy": "role_policies",
    "agent_memory_policy": "policies",
    "mcp_server_allowlist": "servers",
    "ai_act_logging_req": "logging_requirements",
    "ai_act_oversight_gate": "oversight_gates",
    "ai_act_control": "controls",
    "ai_session_policy": "policies",
    "ai_capability_token": _APPLICATION_GRANTS_BLOCK,
    "cmmc_mapping_report": "controls",
    "dora_mapping_report": "controls",
    "pqc_requirement": "requirements",
    "itsm_gate": "gates",
    "slack_gate": "gates",
    "mcp_server_binding": "servers",
    "spiffe_rule": "rules",
    "trust_chain_rule": "rules",
    "db_access_rule": "rules",
    "pipeline_ephemeral_env": "environments",
    "cloud_jit_policy": "policies",
    "compliance_evidence_export": "controls",
    "compliance_attestation_record": "attestation_records",
    "compliance_framework": "frameworks",
    "cspm_cnapp_config": "cnapp",
    "cspm_cnapp_queue_item": "cnapp_queue",
    "cspm_webhook": "webhook",
    "cspm_remediation_policy": "policies",
    "evidence_export_schedule": "entries",
    "evidence_framework": "frameworks",
    "secret_scanner_repo": _REPOSITORY_BLOCK,
    "secret_scanner_mapping": _MAPPING_BLOCK,
    "agent_kit_policy": "policies",
    "automator": "automators",
    "device_approval": "approvals",
}


def retain_family_state(family: str) -> Callable[..., Any]:
    """Preserve each mock's existing outcome contract while recording successful writes."""

    def decorate(method: Callable[..., list[ApplyOutcome]]) -> Callable[..., list[ApplyOutcome]]:
        @wraps(method)
        def apply(self: Any, plan: Any, *args: Any, **kwargs: Any) -> list[ApplyOutcome]:
            outcomes = method(self, plan, *args, **kwargs)
            if kwargs.get("dry_run", False):
                return outcomes
            states = getattr(self, "_family_plan_states", None)
            if states is None:
                states = self._family_plan_states = {}
            context = getattr(plan, "_mock_target_mc", "")
            state = states.setdefault((family, plan.manifest_name, str(context)), {})
            by_ref = {row.uid_ref: row for row in outcomes}
            for change in plan.ordered():
                ref = change.uid_ref or change.title
                result = by_ref.get(ref)
                if result is None or result.action in {"failed", "conflict"}:
                    continue
                if change.kind is ChangeKind.DELETE:
                    state.pop(ref, None)
                    outcomes = [
                        replace(row, action="delete") if row is result else row for row in outcomes
                    ]
                elif change.kind in {ChangeKind.CREATE, ChangeKind.UPDATE}:
                    prior = state.get(ref, {}).get("payload", {})
                    state[ref] = {
                        "resource_type": change.resource_type,
                        "_policy_artifact": family
                        in {
                            "agentic-skill-policy.v1",
                            "mcp-server-allowlist.v1",
                            "secret-scanner-bridge.v1",
                        }
                        or (
                            family == "cspm-remediation.v1"
                            and change.resource_type == "cspm_webhook"
                        ),
                        "keeper_uid": result.keeper_uid,
                        "payload": {**deepcopy(prior), **deepcopy(change.after)},
                    }
            return outcomes

        return apply

    return decorate


def family_state_snapshot(provider: Any, manifest: Any, *, manifest_name: str) -> dict[str, Any]:
    source = manifest.model_dump(by_alias=True, exclude_none=True)
    family = source.get("schema", "")
    context = str(source.get("target_mc") or "")
    state = getattr(provider, "_family_plan_states", {}).get((family, manifest_name, context), {})
    snapshot: dict[str, Any] = {}
    for ref, record in state.items():
        resource_type = record["resource_type"]
        row = deepcopy(record["payload"])
        row.setdefault("uid_ref", ref)
        if record.get("_policy_artifact"):
            row["_policy_artifact"] = True
            row["_artifact_resource_type"] = resource_type
        if resource_type == "device_approval":
            snapshot[ref] = {**row, "approved": True}
            continue
        if resource_type not in {"ai_session_policy", "ai_capability_token"}:
            row["keeper_uid"] = record["keeper_uid"]
        if resource_type == "automator":
            row["automator_id"] = record["keeper_uid"]
        block = _BLOCK_BY_TYPE.get(resource_type)
        if block is not None:
            if block in {"cnapp", "webhook"}:
                snapshot[block] = row
            else:
                snapshot.setdefault(block, []).append(row)
    return snapshot
