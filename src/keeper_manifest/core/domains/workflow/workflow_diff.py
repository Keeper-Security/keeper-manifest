"""Desired-vs-live diff for ``keeper-workflow.v1``."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.canonical_ref import canonical_ref_key
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.workflow.models_workflow import WorkflowManifestV1


def _ref_leaf(ref: Any) -> str:
    return canonical_ref_key(str(ref))


def _workflow_record_uid(payload: Mapping[str, Any]) -> str | None:
    for key in (
        "pam_configuration_uid_ref",
        "pam_config_uid_ref",
        "record_uid_ref",
        "resource_uid_ref",
        "record",
        "record_uid",
    ):
        value = payload.get(key)
        if value not in (None, ""):
            return _ref_leaf(value)
    return None


def _workflow_missing(live_state: Any) -> bool:
    if not isinstance(live_state, Mapping):
        return True
    return live_state.get("status") == "no_workflow"


def _workflow_approver_value(item: Any) -> str:
    if isinstance(item, Mapping):
        for key in ("email", "name", "uid_ref"):
            value = item.get(key)
            if value not in (None, ""):
                return str(value)
        return ""
    return "" if item in (None, "") else str(item)


def _workflow_string_list(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if not isinstance(value, list):
        value = [value]
    out: list[str] = []
    for item in value:
        approver = _workflow_approver_value(item)
        if approver and approver not in out:
            out.append(approver)
    return out


def _approver_email_by_ref(manifest: WorkflowManifestV1) -> dict[str, str]:
    out: dict[str, str] = {}
    for approver in manifest.approvers:
        if not approver.email:
            continue
        value = str(approver.email)
        out[approver.uid_ref] = value
        out[f"keeper-workflow:approvers:{approver.uid_ref}"] = value
    return out


def _desired_workflow_approvers(
    payload: Mapping[str, Any],
    approver_index: Mapping[str, str],
) -> list[str]:
    out: list[str] = []
    for source in (payload.get("approvers"), payload.get("approver_uid_refs")):
        for item in _workflow_string_list(source):
            value = approver_index.get(item) or approver_index.get(_ref_leaf(item)) or item
            if value and value not in out:
                out.append(value)
    return sorted(out)


def _desired_workflow_parameters(
    payload: Mapping[str, Any],
    approvers: list[str],
) -> dict[str, Any]:
    params: dict[str, Any] = {}
    requires_approval = payload.get("requires_approval")
    if requires_approval is False:
        params["approvals_needed"] = 0
    elif approvers:
        params["approvals_needed"] = len(approvers)
    return params


def _live_workflow_state(live_state: Any) -> dict[str, Any]:
    if not isinstance(live_state, Mapping):
        return {"parameters": {}, "approvers": []}
    raw_params = live_state.get("parameters")
    params = dict(raw_params) if isinstance(raw_params, Mapping) else {}
    return {
        "record_uid": live_state.get("record_uid"),
        "parameters": params,
        "approvers": sorted(_workflow_string_list(live_state.get("approvers"))),
    }


def _workflow_matches(
    desired_payload: Mapping[str, Any],
    live_state: Any,
    approver_index: Mapping[str, str],
) -> bool:
    desired_approvers = _desired_workflow_approvers(desired_payload, approver_index)
    desired_parameters = _desired_workflow_parameters(desired_payload, desired_approvers)
    live = _live_workflow_state(live_state)
    for key, value in desired_parameters.items():
        if live["parameters"].get(key) != value:
            return False
    return live["approvers"] == desired_approvers


def _workflow_payload_with_readback_fields(
    payload: Mapping[str, Any],
    approver_index: Mapping[str, str],
) -> dict[str, Any]:
    out = dict(payload)
    approvers = _desired_workflow_approvers(out, approver_index)
    out["approvers"] = approvers
    out.update(_desired_workflow_parameters(out, approvers))
    return out


def compute_workflow_diff(
    manifest: WorkflowManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - discovery is manifest-scoped
) -> list[Change]:
    """Diff declared workflow configs against manifest-scoped live readback."""
    name = manifest_name or "keeper-workflow"
    live_by_record_uid = dict(live or {})
    changes: list[Change] = []
    fallback_workflow_uid_ref = manifest.workflows[0].uid_ref if manifest.workflows else ""
    workflow_uid_ref_by_approver: dict[str, str] = {}
    workflow_record_uid_by_ref: dict[str, str] = {}
    approver_index = _approver_email_by_ref(manifest)
    for workflow in manifest.workflows:
        workflow_payload = workflow.model_dump(mode="python", exclude_none=True)
        record_uid = _workflow_record_uid(workflow_payload)
        if record_uid:
            workflow_record_uid_by_ref[workflow.uid_ref] = record_uid
            workflow_record_uid_by_ref[f"keeper-workflow:workflows:{workflow.uid_ref}"] = record_uid
        for approver_ref in workflow.approver_uid_refs:
            workflow_uid_ref_by_approver.setdefault(_ref_leaf(approver_ref), workflow.uid_ref)

    for approver in manifest.approvers:
        payload = approver.model_dump(mode="python", exclude_none=True)
        workflow_uid_ref = (
            workflow_uid_ref_by_approver.get(approver.uid_ref) or fallback_workflow_uid_ref
        )
        if workflow_uid_ref:
            payload["workflow_uid_ref"] = workflow_uid_ref
        record_uid = workflow_record_uid_by_ref.get(workflow_uid_ref, "")
        live_state = live_by_record_uid.get(record_uid)
        live_approvers = _live_workflow_state(live_state)["approvers"]
        email = str(approver.email or "")
        kind = (
            ChangeKind.NOOP
            if record_uid and email and email in live_approvers
            else ChangeKind.CREATE
        )
        changes.append(
            Change(
                kind=kind,
                uid_ref=approver.uid_ref,
                resource_type="workflow_approver",
                title=str(approver.name),
                keeper_uid=record_uid or None,
                before=(
                    {"workflow_uid_ref": workflow_uid_ref, "email": email}
                    if kind is ChangeKind.NOOP
                    else {}
                ),
                after=payload,
                reason="no drift" if kind is ChangeKind.NOOP else None,
                manifest_name=name,
            ),
        )

    for workflow in manifest.workflows:
        base_payload = workflow.model_dump(mode="python", exclude_none=True)
        payload = _workflow_payload_with_readback_fields(base_payload, approver_index)
        record_uid = _workflow_record_uid(payload)
        live_state = live_by_record_uid.get(record_uid or "")
        if _workflow_missing(live_state):
            kind = ChangeKind.CREATE
            before: dict[str, Any] = {}
        else:
            before = _live_workflow_state(live_state)
            kind = (
                ChangeKind.NOOP
                if _workflow_matches(payload, live_state, approver_index)
                else ChangeKind.UPDATE
            )
        changes.append(
            Change(
                kind=kind,
                uid_ref=workflow.uid_ref,
                resource_type="workflow_config",
                title=str(workflow.name),
                keeper_uid=record_uid,
                before=before,
                after=payload,
                reason="no drift" if kind is ChangeKind.NOOP else None,
                manifest_name=name,
            ),
        )

    for request in manifest.requests:
        payload = request.model_dump(mode="python", exclude_none=True)
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=request.uid_ref,
                resource_type="workflow_request",
                title=str(request.uid_ref),
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    for state in manifest.states:
        payload = state.model_dump(mode="python", exclude_none=True)
        changes.append(
            Change(
                kind=ChangeKind.SKIP,
                uid_ref=state.uid_ref,
                resource_type="workflow_state",
                title=str(state.uid_ref),
                before={},
                after=payload,
                reason=(
                    "workflow_state is read-only expected metadata; "
                    "Commander has no workflow-state apply verb"
                ),
                manifest_name=name,
            ),
        )

    return changes


__all__ = ["compute_workflow_diff"]
