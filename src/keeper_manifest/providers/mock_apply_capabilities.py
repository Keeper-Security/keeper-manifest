"""Capability-family apply helpers for ``MockProvider``."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.governance import (
    GOVERNANCE_TRANSFER_RESOURCE,
    governance_transfer_from_change,
)
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import mock_family_apply

StableUid = Callable[[str], str]


def apply_simple_family_plan(
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
    family: str,
) -> list[ApplyOutcome]:
    return mock_family_apply.apply_simple_family_plan(
        plan,
        dry_run=dry_run,
        stable_uid=stable_uid,
        family=family,
    )


def apply_mapping_report_plan(
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
    family: str,
) -> list[ApplyOutcome]:
    """Simulate mapping-report-only policy families."""
    outcomes: list[ApplyOutcome] = []
    manifest_name = plan.manifest_name
    for change in plan.ordered():
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_conflict_outcome(change))
            continue
        uid = change.uid_ref or ""
        keeper_uid = _resource_keeper_uid(manifest_name, change, uid, stable_uid)
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="create" if change.kind == ChangeKind.CREATE else "update",
                    details={
                        "dry_run": dry_run,
                        "mock": True,
                        "family": family,
                        "mode": "mapping-report-only",
                        "policy_apply_supported": False,
                    },
                )
            )
            continue
        outcomes.append(_noop_outcome(change, uid, keeper_uid, dry_run=dry_run))
    return outcomes


def apply_agent_policy_plan(
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
    family: str,
) -> list[ApplyOutcome]:
    """Preserve legacy agent-policy mock semantics, including conflicts as noop."""
    outcomes: list[ApplyOutcome] = []
    for change in plan.ordered():
        uid = change.uid_ref or ""
        keeper_uid = _resource_keeper_uid(plan.manifest_name, change, uid, stable_uid)
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="create" if change.kind == ChangeKind.CREATE else "update",
                    details={"dry_run": dry_run, "mock": True, "family": family},
                )
            )
        else:
            outcomes.append(_noop_outcome(change, uid, keeper_uid, dry_run=dry_run))
    return outcomes


def apply_siem_plan(
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
) -> list[ApplyOutcome]:
    """Simulate ``keeper-siem.v1`` audit-alert apply."""
    outcomes: list[ApplyOutcome] = []
    manifest_name = plan.manifest_name
    for change in plan.ordered():
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_conflict_outcome(change))
            continue
        if change.resource_type in ("siem_sink", "siem_route"):
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid="",
                    action="noop",
                    details={
                        "reason": "offline-declaration only; siem_alert rows are applied live"
                    },
                )
            )
            continue
        uid = change.uid_ref or ""
        keeper_uid = stable_uid(f"{manifest_name}:siem_alert:{uid}") if uid else ""
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="created" if change.kind == ChangeKind.CREATE else "updated",
                    details={"dry_run": dry_run, "mock": True, "family": "keeper-siem.v1"},
                )
            )
            continue
        if change.kind is ChangeKind.DELETE:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="deleted",
                    details={"dry_run": dry_run, "mock": True, "family": "keeper-siem.v1"},
                )
            )
            continue
        outcomes.append(_noop_outcome(change, uid, keeper_uid, dry_run=dry_run))
    return outcomes


def apply_compliance_plan(
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
) -> list[ApplyOutcome]:
    """Simulate ``compliance-bundle.v1`` apply."""
    outcomes: list[ApplyOutcome] = []
    manifest_name = plan.manifest_name
    for change in plan.ordered():
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_conflict_outcome(change))
            continue
        uid = change.uid_ref or ""
        keeper_uid = _resource_keeper_uid(manifest_name, change, uid, stable_uid)
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            details: dict[str, Any] = {
                "dry_run": dry_run,
                "mock": True,
                "family": "compliance-bundle.v1",
                "mode": change.after.get("mode", "evidence-generation-only"),
            }
            if change.resource_type == "compliance_evidence_export":
                details.update(
                    {
                        "report": str(change.after.get("report", "")),
                        "output_path": str(change.after.get("output_path", "")),
                    }
                )
            if change.resource_type == "compliance_attestation_record":
                details["vault_attestation_supported"] = False
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="create" if change.kind == ChangeKind.CREATE else "update",
                    details=details,
                )
            )
            continue
        outcomes.append(_noop_outcome(change, uid, keeper_uid, dry_run=dry_run))
    return outcomes


def apply_device_approval_plan(
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
) -> list[ApplyOutcome]:
    """Simulate ``device-approval.v1`` apply."""
    outcomes: list[ApplyOutcome] = []
    manifest_name = plan.manifest_name
    for change in plan.ordered():
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_conflict_outcome(change))
            continue
        uid = change.uid_ref or ""
        keeper_uid = _resource_keeper_uid(manifest_name, change, uid, stable_uid)
        if change.kind is ChangeKind.NOOP:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "reason": change.reason or "already approved"},
                )
            )
            continue
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="create" if change.kind == ChangeKind.CREATE else "update",
                    details={
                        "dry_run": dry_run,
                        "mock": True,
                        "family": "device-approval.v1",
                        "approved": not dry_run,
                    },
                )
            )
            continue
        outcomes.append(_noop_outcome(change, uid, keeper_uid, dry_run=dry_run))
    return outcomes


def apply_automator_plan(
    plan: Plan,
    *,
    dry_run: bool,
    stable_uid: StableUid,
) -> list[ApplyOutcome]:
    """Simulate keeper-automator.v1 apply."""
    outcomes: list[ApplyOutcome] = []
    manifest_name = plan.manifest_name
    for change in plan.ordered() or plan.noops:
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_conflict_outcome(change))
            continue
        uid = change.uid_ref or ""
        keeper_uid = _resource_keeper_uid(manifest_name, change, uid, stable_uid)
        if change.kind is ChangeKind.NOOP:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action="noop",
                    details={"dry_run": dry_run, "reason": change.reason or "already applied"},
                )
            )
            continue
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            action = change.kind.value
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid,
                    keeper_uid=keeper_uid,
                    action=action,
                    details={"dry_run": dry_run, "mock": True, "family": "keeper-automator.v1"},
                )
            )
            continue
        outcomes.append(_noop_outcome(change, uid, keeper_uid, dry_run=dry_run))
    return outcomes


def apply_msp_target_admin_bootstrap_plan(
    plan: Any,
    manifest: Any,
    *,
    dry_run: bool,
) -> list[ApplyOutcome]:
    """Mock apply for ``msp-target-admin-bootstrap.v1``."""
    outcomes: list[ApplyOutcome] = []
    row_by_uid_ref = {row.uid_ref: row for row in manifest.admin_bootstraps}
    for change in plan.changes:
        uid_ref = change.uid_ref or ""
        if change.kind.value == "noop":
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid_ref,
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={
                        "reason": change.reason or "email match",
                        "resource_type": "msp_target_admin_bootstrap",
                    },
                )
            )
            continue
        if change.kind.value == "conflict":
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid_ref,
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={
                        "reason": change.reason or "",
                        "resource_type": "msp_target_admin_bootstrap",
                    },
                )
            )
            continue
        row = row_by_uid_ref.get(uid_ref)
        if row is None:
            continue
        details: dict[str, Any] = {
            "dry_run": dry_run,
            "resource_type": "msp_target_admin_bootstrap",
            "email": row.email,
            "target_mc": manifest.target_mc,
        }
        if not dry_run:
            details["stashed_record_uid"] = f"mock-rec-{uid_ref}"
        outcomes.append(
            ApplyOutcome(
                uid_ref=uid_ref,
                keeper_uid=f"mock-uid-{uid_ref}" if not dry_run else "",
                action="create",
                details=details,
            )
        )
    return outcomes


def apply_governance_transfer_plan(
    governance_transfers: dict[str, dict[str, Any]],
    plan: Plan,
    *,
    dry_run: bool,
) -> list[ApplyOutcome]:
    """Apply governance transfer rows to an in-memory audit ledger."""
    outcomes: list[ApplyOutcome] = []
    for change in _all_plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
            )
            continue
        if change.resource_type != GOVERNANCE_TRANSFER_RESOURCE:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.resource_type},
                )
            )
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={"dry_run": dry_run, "skipped": change.kind.value},
                )
            )
            continue

        transfer = governance_transfer_from_change(change)
        keeper_uid = transfer.object_uid
        key = change.uid_ref or f"{transfer.object_type}:{transfer.object_uid}"
        payload = transfer.model_dump(mode="python", exclude_none=True)
        if not dry_run:
            governance_transfers[key] = payload
        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or key,
                keeper_uid=keeper_uid,
                action="update",
                details={
                    "dry_run": dry_run,
                    "object_type": transfer.object_type,
                    "target_user": transfer.target_user,
                },
            )
        )
    return outcomes


def _resource_keeper_uid(
    manifest_name: str,
    change: Change,
    uid: str,
    stable_uid: StableUid,
) -> str:
    return stable_uid(f"{manifest_name}:{change.resource_type}:{uid}") if uid else ""


def _conflict_outcome(change: Change) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid="",
        action="conflict",
        details={"reason": change.reason or "blocked"},
    )


def _noop_outcome(
    change: Change,
    uid: str,
    keeper_uid: str,
    *,
    dry_run: bool,
) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=uid,
        keeper_uid=keeper_uid,
        action="noop",
        details={"dry_run": dry_run, "skipped": change.kind.value},
    )


def _all_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]
