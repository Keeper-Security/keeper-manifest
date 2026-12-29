"""Family-specific apply helpers for ``MockProvider``.

The mock provider is intentionally broad; these helpers keep repeated
offline-family outcome logic out of the main provider class.
"""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from typing import Any

from keeper_manifest.core.canonical_ref import canonical_ref_key
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan

StableUid = Callable[[str], str]


def _ref_leaf(ref: Any) -> str:
    return canonical_ref_key(str(ref))


def _change_uid(change: Change) -> str:
    return change.uid_ref or ""


def _resource_keeper_uid(plan: Plan, change: Change, stable_uid: StableUid) -> str:
    uid = _change_uid(change)
    if not uid:
        return ""
    return stable_uid(f"{plan.manifest_name}:{change.resource_type}:{uid}")


def _conflict_outcome(change: Change) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid="",
        action="conflict",
        details={"reason": change.reason or "blocked"},
    )


def apply_simple_family_plan(
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
    family: str | None = None,
) -> list[ApplyOutcome]:
    """Return deterministic mock outcomes for create/update-only family stubs."""
    outcomes: list[ApplyOutcome] = []
    for change in plan.ordered():
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_conflict_outcome(change))
            continue
        uid = _change_uid(change)
        keeper_uid = _resource_keeper_uid(plan, change, stable_uid)
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            details: dict[str, Any] = {"dry_run": dry_run, "mock": True}
            if family is not None:
                details["family"] = family
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="create" if change.kind == ChangeKind.CREATE else "update",
                    details=details,
                )
            )
            continue
        outcomes.append(
            ApplyOutcome(
                uid_ref=uid,
                keeper_uid=keeper_uid,
                action="noop",
                details={"dry_run": dry_run, "skipped": change.kind.value},
            )
        )
    return outcomes


def apply_jit_plan(
    bindings: dict[str, dict[str, Any]],
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
) -> list[ApplyOutcome]:
    """Simulate ``jit-access.v1`` by recording desired bindings in memory."""
    outcomes: list[ApplyOutcome] = []
    manifest_name = plan.manifest_name
    for change in plan.ordered():
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_conflict_outcome(change))
            continue
        uid = _change_uid(change)
        keeper_uid = stable_uid(f"{manifest_name}:{uid}") if uid else ""
        if change.kind is ChangeKind.NOOP:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run},
                )
            )
            continue
        if change.kind is ChangeKind.CREATE:
            if not dry_run:
                bindings[uid] = deepcopy(dict(change.after))
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="create",
                    details={"dry_run": dry_run},
                )
            )
            continue
        if change.kind is ChangeKind.UPDATE:
            if not dry_run:
                bindings[uid] = deepcopy(dict(change.after))
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="update",
                    details={"dry_run": dry_run},
                )
            )
            continue
        outcomes.append(
            ApplyOutcome(
                uid_ref=uid,
                keeper_uid=keeper_uid,
                action="noop",
                details={"dry_run": dry_run, "skipped": change.kind.value},
            )
        )
    return outcomes


def apply_scim_plan(
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
) -> list[ApplyOutcome]:
    """Simulate ``keeper-scim.v1`` apply without live enterprise readback."""
    outcomes: list[ApplyOutcome] = []
    manifest_name = plan.manifest_name
    for change in plan.ordered():
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_conflict_outcome(change))
            continue
        uid = _change_uid(change)
        keeper_uid = stable_uid(f"{manifest_name}:{uid}") if uid else ""
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            if change.resource_type == "scim_push" and not dry_run:
                _validate_scim_push(change, uid)
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="create" if change.kind == ChangeKind.CREATE else "update",
                    details={"dry_run": dry_run, "mock": True},
                )
            )
            continue
        outcomes.append(
            ApplyOutcome(
                uid_ref=uid,
                keeper_uid=keeper_uid,
                action="noop",
                details={"dry_run": dry_run, "skipped": change.kind.value},
            )
        )
    return outcomes


def _validate_scim_push(change: Change, uid: str) -> None:
    after = change.after or {}
    source = after.get("source", "record")
    creds = after.get("creds_record_uid")
    if source == "google" and not creds:
        raise CapabilityError(
            reason=(
                "mock apply: source=google requires creds_record_uid - "
                "vault record with Google SCIM config (login + credentials.json)"
            ),
            uid_ref=uid,
            resource_type=change.resource_type,
            next_action="set endpoints[].creds_record_uid on the manifest",
        )
    if source == "ad" and not creds:
        raise CapabilityError(
            reason=(
                "mock apply: source=ad requires creds_record_uid - "
                "vault record with AD SCIM configuration for Commander scim push"
            ),
            uid_ref=uid,
            resource_type=change.resource_type,
            next_action="set endpoints[].creds_record_uid on the manifest",
        )


def apply_workflow_plan(
    workflow_state: dict[str, dict[str, Any]],
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
) -> list[ApplyOutcome]:
    """Simulate ``keeper-workflow.v1`` and keep mock readback state current."""
    outcomes: list[ApplyOutcome] = []
    for change in plan.ordered():
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_conflict_outcome(change))
            continue
        uid = _change_uid(change)
        keeper_uid = _resource_keeper_uid(plan, change, stable_uid)
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            if change.resource_type == "workflow_config" and not dry_run:
                record_uid = _workflow_record_uid(change.after) or change.keeper_uid or keeper_uid
                approvers = _workflow_approvers(change.after)
                workflow_state[record_uid] = {
                    "record_uid": record_uid,
                    "parameters": _workflow_parameters(change.after, approvers),
                    "approvers": approvers,
                }
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="create" if change.kind == ChangeKind.CREATE else "update",
                    details={"dry_run": dry_run, "mock": True, "family": "keeper-workflow.v1"},
                )
            )
            continue
        outcomes.append(
            ApplyOutcome(
                uid_ref=uid,
                keeper_uid=keeper_uid,
                action="noop",
                details={"dry_run": dry_run, "skipped": change.kind.value},
            )
        )
    return outcomes


def _workflow_record_uid(payload: dict[str, Any]) -> str | None:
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


def _workflow_approvers(payload: dict[str, Any]) -> list[str]:
    raw = payload.get("approvers") or []
    if not isinstance(raw, list):
        raw = [raw]
    out: list[str] = []
    for item in raw:
        if isinstance(item, dict):
            value = item.get("email") or item.get("name") or item.get("uid_ref")
        else:
            value = item
        if value not in (None, "") and str(value) not in out:
            out.append(str(value))
    return out


def _workflow_parameters(payload: dict[str, Any], approvers: list[str]) -> dict[str, Any]:
    if "approvals_needed" in payload:
        return {"approvals_needed": payload["approvals_needed"]}
    if payload.get("requires_approval") is False:
        return {"approvals_needed": 0}
    if approvers:
        return {"approvals_needed": len(approvers)}
    return {}
