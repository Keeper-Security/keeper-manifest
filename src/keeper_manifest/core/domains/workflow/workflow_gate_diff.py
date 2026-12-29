"""Desired-vs-live diff for ``workflow-gate.v1``."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.canonical_ref import canonical_ref_key
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.workflow.models_workflow_gate import WorkflowGateManifestV1

_DURATION_MINUTES_RE = re.compile(
    r"^(\d+)\s*(m|min|minute|minutes|h|hr|hour|hours|d|day|days)?$",
    re.IGNORECASE,
)
_ALLOWED_LIVE_APPROVER_KEYS = frozenset({"email", "type", "escalation", "escalation_after", "name"})


def compute_workflow_gate_diff(
    manifest: WorkflowGateManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - discovery is manifest-scoped
) -> list[Change]:
    """Diff declared Keeper workflow gates against manifest-scoped live readback."""
    _ = allow_delete
    name = manifest_name or "workflow-gate"
    changes: list[Change] = []
    live_by_record_uid = dict(live or {})

    for idx, workflow in enumerate(manifest.workflows):
        payload = workflow.model_dump(mode="python", exclude_none=True)
        uid_ref = str(getattr(workflow, "uid_ref", None) or f"{name}.workflows.{idx}")
        title = str(getattr(workflow, "name", None) or uid_ref)
        record_uid = _workflow_gate_record_uid(payload)
        live_state = live_by_record_uid.get(record_uid or "")
        if _workflow_gate_missing(live_state):
            kind = ChangeKind.CREATE
            before: dict[str, Any] = {}
        elif _workflow_gate_matches(payload, live_state):
            continue
        else:
            kind = ChangeKind.UPDATE
            before = dict(live_state) if isinstance(live_state, Mapping) else {}
        changes.append(
            Change(
                kind=kind,
                uid_ref=uid_ref,
                resource_type="workflow_gate",
                title=title,
                keeper_uid=record_uid,
                before=before,
                after=payload,
                manifest_name=name,
            ),
        )

    return changes


def _ref_leaf(ref: Any) -> str:
    return canonical_ref_key(str(ref))


def _workflow_gate_record_uid(payload: Mapping[str, Any]) -> str | None:
    keys = (
        "pam_configuration_uid_ref",
        "pam_config_uid_ref",
        "record_uid_ref",
        "resource_uid_ref",
        "record",
        "record_uid",
    )
    trigger = payload.get("trigger")
    if isinstance(trigger, Mapping):
        for key in keys:
            value = trigger.get(key)
            if value not in (None, ""):
                return _ref_leaf(value)
    for key in keys:
        value = payload.get(key)
        if value not in (None, ""):
            return _ref_leaf(value)
    return None


def _workflow_gate_missing(live_state: Any) -> bool:
    if not isinstance(live_state, Mapping):
        return True
    return live_state.get("status") == "no_workflow"


def _is_verified_approver_email(value: str) -> bool:
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned) or cleaned.count("@") != 1:
        return False
    local, domain = cleaned.split("@", 1)
    return bool(local) and bool(domain)


def _parse_verified_live_approvers(live_state: Mapping[str, Any]) -> tuple[bool, list[str]]:
    if "approvers" not in live_state:
        return False, []
    raw = live_state.get("approvers")
    if not isinstance(raw, list):
        return False, []
    out: list[str] = []
    seen_lower: set[str] = set()
    for item in raw:
        if isinstance(item, str):
            email = item.strip()
            if not _is_verified_approver_email(email):
                return False, []
        elif isinstance(item, Mapping):
            if any(key not in _ALLOWED_LIVE_APPROVER_KEYS for key in item):
                return False, []
            if item.get("type") not in (None, "", "user"):
                return False, []
            if bool(item.get("escalation")) or item.get("escalation_after") not in (None, "", 0):
                return False, []
            raw_email = item.get("email")
            if not isinstance(raw_email, str) or not _is_verified_approver_email(raw_email):
                return False, []
            email = raw_email.strip()
        else:
            return False, []
        lowered = email.lower()
        if lowered not in seen_lower:
            seen_lower.add(lowered)
            out.append(email)
    return True, out


def _workflow_duration_minutes(value: Any) -> int | None:
    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    match = _DURATION_MINUTES_RE.match(str(value).strip())
    if not match:
        return None
    amount = int(match.group(1))
    if amount <= 0:
        return None
    unit = (match.group(2) or "m").lower()
    if unit.startswith("d"):
        return amount * 1440
    if unit.startswith("h"):
        return amount * 60
    return amount


def _workflow_duration_matches(desired_value: Any, live_value: Any) -> bool:
    desired_min = _workflow_duration_minutes(desired_value)
    live_min = _workflow_duration_minutes(live_value)
    if desired_min is not None and live_min is not None:
        return desired_min == live_min
    return live_value == desired_value


def _workflow_gate_matches(payload: Mapping[str, Any], live_state: Any) -> bool:
    if not isinstance(live_state, Mapping):
        return False
    verified_live, live_approvers = _parse_verified_live_approvers(live_state)
    if not verified_live:
        return False
    raw_params = live_state.get("parameters")
    if not isinstance(raw_params, Mapping):
        return False
    desired = _workflow_gate_desired_state(payload)
    if not desired["verified_approvers"]:
        return False
    live_params = dict(raw_params)
    for key, value in desired["parameters"].items():
        live_val = live_params.get(key)
        if key == "access_duration":
            if not _workflow_duration_matches(value, live_val):
                return False
        elif key == "approvals_needed":
            if isinstance(live_val, bool) or not isinstance(live_val, int) or live_val != value:
                return False
        elif live_val != value:
            return False
    if sorted(email.lower() for email in live_approvers) != sorted(
        email.lower() for email in desired["approvers"]
    ):
        return False
    return True


def _workflow_gate_desired_state(payload: Mapping[str, Any]) -> dict[str, Any]:
    row = dict(payload)
    trigger = payload.get("trigger")
    if isinstance(trigger, Mapping):
        if row.get("require_reason") is None and trigger.get("require_justification") is not None:
            row["require_reason"] = trigger["require_justification"]
        if all(row.get(key) in (None, "") for key in ("duration", "access_duration")):
            max_session = trigger.get("max_session_minutes")
            if max_session not in (None, ""):
                row["access_duration"] = _workflow_duration(max_session)

    steps = payload.get("steps")
    if isinstance(steps, list):
        approvers, approvals_needed = _workflow_gate_steps(steps)
        if row.get("approvals_needed") is None:
            row["approvals_needed"] = approvals_needed
        if approvers and not row.get("approvers"):
            row["approvers"] = approvers

    params: dict[str, Any] = {}
    valid_quorum = True
    raw_needed = row.get("approvals_needed")
    if raw_needed is not None:
        if isinstance(raw_needed, bool) or not isinstance(raw_needed, int) or raw_needed < 0:
            valid_quorum = False
        else:
            params["approvals_needed"] = raw_needed
    bool_keys = (
        "checkout_needed",
        "start_access_on_approval",
        "require_reason",
        "require_ticket",
        "require_mfa",
    )
    for key in bool_keys:
        if row.get(key) is not None:
            params[key] = bool(row[key])
    duration = row.get("access_duration", row.get("duration", row.get("access_length")))
    if duration not in (None, ""):
        params["access_duration"] = _workflow_duration(duration)
    desired_approvers = _workflow_gate_approver_list(row.get("approvers"))
    verified_desired = valid_quorum and all(
        _is_verified_approver_email(email) for email in desired_approvers
    )
    return {
        "parameters": params,
        "approvers": sorted(desired_approvers),
        "verified_approvers": verified_desired,
    }


def _workflow_duration(value: Any) -> str:
    if isinstance(value, int):
        return f"{value}m"
    return str(value)


def _workflow_gate_steps(steps: list[Any]) -> tuple[list[str], int]:
    approvers: list[str] = []
    approvals_needed = 0
    for step in steps:
        if not isinstance(step, Mapping):
            continue
        step_approvers = _workflow_gate_approver_list(step.get("approvers"))
        for approver in step_approvers:
            if approver not in approvers:
                approvers.append(approver)
        approvals_needed += _workflow_gate_required_approvals(
            str(step.get("approval_type") or "any_approver"),
            len(step_approvers),
        )
    return approvers, approvals_needed


def _workflow_gate_approver_list(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if not isinstance(value, list):
        value = [value]
    out: list[str] = []
    for item in value:
        approver = _workflow_gate_approver_value(item)
        if approver and approver not in out:
            out.append(approver)
    return out


def _workflow_gate_approver_value(item: Any) -> str:
    if isinstance(item, Mapping):
        for key in ("email", "name", "uid_ref"):
            value = item.get(key)
            if value not in (None, ""):
                return str(value)
        return ""
    return "" if item in (None, "") else str(item)


def _workflow_gate_required_approvals(approval_type: str, approver_count: int) -> int:
    if approver_count <= 0 or approval_type == "auto":
        return 0
    if approval_type == "all_approvers":
        return approver_count
    if approval_type == "majority":
        return (approver_count // 2) + 1
    return 1


__all__ = ["compute_workflow_gate_diff"]
