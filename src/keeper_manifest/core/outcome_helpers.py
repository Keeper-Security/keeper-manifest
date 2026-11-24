"""Small helpers for building provider apply outcomes."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, VerifiedOutcome


def is_outcome_checkpointable(outcome: ApplyOutcome) -> bool:
    """Only persist positively verified live mutations."""
    return (
        outcome.action in ("create", "update", "delete")
        and outcome.details.get("dry_run") is not True
        and outcome.details.get("verified") is not False
        and outcome.accepted is True
        and outcome.observed is True
        and outcome.verification_state == "verified"
        and (isinstance(outcome, VerifiedOutcome) or outcome.details.get("verified") is True)
    )


def verified_outcome(
    change: Change,
    action: str,
    details: dict[str, Any] | None = None,
    *,
    keeper_uid: str | None = None,
    uid_ref: str | None = None,
) -> VerifiedOutcome:
    """Build an accepted mutation with an observed matching postcondition."""
    return VerifiedOutcome(
        uid_ref=uid_ref or change.uid_ref or "",
        keeper_uid=keeper_uid if keeper_uid is not None else (change.keeper_uid or ""),
        action=action,
        details=dict(details) if details is not None else {"dry_run": False},
        accepted=True,
        observed=True,
        verification_state="verified",
    )


def accepted_unverified_outcome(
    change: Change,
    action: str,
    details: dict[str, Any] | None = None,
    *,
    keeper_uid: str | None = None,
    uid_ref: str | None = None,
) -> VerifiedOutcome:
    """Describe an accepted write whose postcondition could not be observed."""
    return VerifiedOutcome(
        uid_ref=uid_ref or change.uid_ref or "",
        keeper_uid=keeper_uid if keeper_uid is not None else (change.keeper_uid or ""),
        action=action,
        details=dict(details) if details is not None else {"dry_run": False},
        accepted=True,
        observed=False,
        verification_state="accepted_unverified",
    )


def mismatch_outcome(
    change: Change,
    action: str,
    details: dict[str, Any] | None = None,
    *,
    keeper_uid: str | None = None,
    uid_ref: str | None = None,
) -> VerifiedOutcome:
    """Describe an accepted write whose observed postcondition mismatched."""
    return VerifiedOutcome(
        uid_ref=uid_ref or change.uid_ref or "",
        keeper_uid=keeper_uid if keeper_uid is not None else (change.keeper_uid or ""),
        action=action,
        details=dict(details) if details is not None else {"dry_run": False},
        accepted=True,
        observed=True,
        verification_state="mismatch",
    )


def assert_outcomes_postconditions(
    outcomes: Sequence[ApplyOutcome], *, dry_run: bool = False
) -> None:
    """Refuse live success when any mutation lacks its postcondition."""
    if dry_run:
        return
    for result in outcomes:
        if (
            result.details.get("dry_run") is True
            or result.verification_state != "verified"
            or result.details.get("verified") is False
            or (
                result.action in ("create", "update", "delete")
                and (not result.accepted or not result.observed)
            )
        ):
            err = CapabilityError(
                reason=f"apply postcondition was not verified ({result.verification_state})",
                uid_ref=result.uid_ref or None,
            )
            err.outcomes = list(outcomes)  # type: ignore[attr-defined]
            raise err


def assert_plan_actionable_outcomes_complete(
    plan: Any,
    outcomes: Sequence[ApplyOutcome],
    *,
    dry_run: bool = False,
    pre_applied_uid_refs: frozenset[str] = frozenset(),
) -> None:
    """Require each live action to complete or have been checkpointed before execution."""
    if dry_run or plan is None:
        return
    ordered = getattr(plan, "ordered", None)
    changes = ordered() if callable(ordered) else getattr(plan, "steps", ())
    actionable = [
        change
        for change in changes
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE)
    ]
    if not actionable:
        return
    for result in outcomes:
        if result.action == "conflict":
            raise CapabilityError(
                reason="apply actionable outcomes contain a conflict",
                uid_ref=result.uid_ref or None,
            )
        if (
            result.uid_ref in pre_applied_uid_refs
            and result.action == "noop"
            and result.details.get("skipped") in ("skip", "conflict")
        ):
            raise CapabilityError(
                reason="apply checkpointed action was skipped adversely",
                uid_ref=result.uid_ref or None,
            )
    mutations = Counter(
        result.uid_ref
        for result in outcomes
        if result.action in ("create", "update", "delete")
        and result.uid_ref not in pre_applied_uid_refs
    )
    anonymous_actions = 0
    for change in actionable:
        if not change.uid_ref:
            anonymous_actions += 1
        elif change.uid_ref in pre_applied_uid_refs:
            continue
        elif mutations[change.uid_ref]:
            mutations[change.uid_ref] -= 1
        else:
            raise CapabilityError(
                reason="apply actionable outcome is missing",
                uid_ref=change.uid_ref,
            )
    if anonymous_actions > sum(mutations.values()):
        raise CapabilityError(reason="apply actionable outcomes are incomplete")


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
