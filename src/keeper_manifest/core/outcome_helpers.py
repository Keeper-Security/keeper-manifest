"""Small helpers for building provider apply outcomes."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.interfaces import ApplyOutcome


def outcome(
    change: Change,
    action: str,
    details: dict[str, Any],
    *,
    keeper_uid: str | None = None,
    uid_ref: str | None = None,
) -> ApplyOutcome:
    """Build a generic apply outcome for a plan change."""
    return ApplyOutcome(
        uid_ref=uid_ref or change.uid_ref or "",
        keeper_uid=keeper_uid or change.keeper_uid or "",
        action=action,
        details=details,
    )


def noop_outcome(
    change: Change,
    details: dict[str, Any],
    *,
    keeper_uid: str | None = None,
    uid_ref: str | None = None,
) -> ApplyOutcome:
    """Build a noop outcome for a change that requires no provider call."""
    return outcome(change, "noop", details, keeper_uid=keeper_uid, uid_ref=uid_ref)


def conflict_outcome(
    change: Change,
    *,
    details: dict[str, Any] | None = None,
    keeper_uid: str | None = None,
    uid_ref: str | None = None,
) -> ApplyOutcome:
    """Build a conflict outcome for a blocked plan change."""
    return outcome(
        change,
        "conflict",
        details if details is not None else {"conflict": True},
        keeper_uid=keeper_uid,
        uid_ref=uid_ref,
    )


def skipped_kind_outcome(change: Change, dry_run: bool) -> ApplyOutcome:
    """Build a noop outcome for an unsupported change kind."""
    return noop_outcome(change, {"dry_run": dry_run, "skipped": change.kind.value})


def kind_noop_outcome(change: Change, *, family: str, dry_run: bool) -> ApplyOutcome:
    """Build the standard noop outcome for an unsupported family change kind."""
    return noop_outcome(
        change,
        {"dry_run": dry_run, "family": family, "skipped": change.kind.value},
    )


def reason_conflict_outcome(
    change: Change,
    *,
    default_reason: str = "blocked",
    keeper_uid: str | None = None,
) -> ApplyOutcome:
    """Build a conflict outcome whose details expose the planner reason.

    ``keeper_uid`` defaults to ``change.keeper_uid`` when not supplied,
    matching the behaviour of the other helpers in this module.
    """
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=keeper_uid if keeper_uid is not None else (change.keeper_uid or ""),
        action="conflict",
        details={"reason": change.reason or default_reason},
    )


def resource_noop_outcome(
    change: Change,
    *,
    uid_ref: str,
    resource_type: str,
    default_reason: str,
) -> ApplyOutcome:
    """Build a noop outcome tagged with a resource type."""
    return noop_outcome(
        change,
        {
            "reason": change.reason or default_reason,
            "resource_type": resource_type,
        },
        uid_ref=uid_ref,
    )


def resource_conflict_outcome(
    change: Change,
    *,
    uid_ref: str,
    resource_type: str,
    default_reason: str = "",
) -> ApplyOutcome:
    """Build a conflict outcome tagged with a resource type."""
    return conflict_outcome(
        change,
        details={
            "reason": change.reason or default_reason,
            "resource_type": resource_type,
        },
        uid_ref=uid_ref,
    )
