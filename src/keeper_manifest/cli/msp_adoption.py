"""MSP adoption helpers shared by CLI apply paths and tests."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core import CapabilityError, Change, ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan

_MSP_COMMANDER_UNSUPPORTED_REASON = (
    "MSP import and adoption are not implemented on commander provider "
    "(no declarative ownership marker writer for managed companies; see docs/MSP_FAMILY_DESIGN.md)"
)
_ENTERPRISE_IMPORT_UNSUPPORTED_REASON = (
    "keeper-enterprise.v1 import is supported for the mock provider only "
    "(Commander enterprise ownership marker writes are not implemented)"
)
_MSP_MANAGED_COMPANY_RESOURCE = "managed_company"
_ENTERPRISE_COLLECTIONS = ("nodes", "users", "roles", "teams", "enforcements", "aliases")


def _enterprise_live_object_count(live: dict[str, Any]) -> int:
    return sum(len(live.get(collection) or []) for collection in _ENTERPRISE_COLLECTIONS)


def _mock_adopt_managed_companies(self: Any, plan: Plan) -> list[ApplyOutcome]:
    offenders = sorted(
        str(change.uid_ref or change.title or "<unknown>")
        for change in plan.changes
        if change.resource_type != _MSP_MANAGED_COMPANY_RESOURCE
    )
    if offenders:
        joined = ", ".join(offenders)
        raise ValueError(
            "MSP mock adoption only accepts managed_company rows; "
            f"offending uid_refs: {joined}; "
            "next_action: build an MSP-only adoption plan"
        )

    current = {str(row["name"]).casefold(): dict(row) for row in self.discover_managed_companies()}
    outcomes: list[ApplyOutcome] = []
    changed = False
    for change in _msp_plan_changes(plan):
        name = _msp_change_name(change)
        existing = current.get(name.casefold())

        if change.kind is ChangeKind.UPDATE:
            if existing is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=name,
                        keeper_uid=change.keeper_uid or "",
                        action="update",
                        details={"skipped": "record_missing"},
                    )
                )
                continue
            payload = {**existing, **change.after}
            payload["manager"] = str(change.after.get("manager") or plan.manifest_name)
            current[name.casefold()] = payload
            changed = True
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=str(payload.get("mc_enterprise_id") or change.keeper_uid or ""),
                    action="update",
                    details={"marker_written": True},
                )
            )
            continue

        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
            )
            continue

        details: dict[str, Any] = {}
        if change.reason is not None:
            details["reason"] = change.reason
        outcomes.append(
            ApplyOutcome(
                uid_ref=name,
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details=details,
            )
        )

    if changed:
        self.seed_managed_companies(list(current.values()))
    return outcomes


def _commander_adopt_managed_companies(
    self: Any,
    plan: Plan,
) -> list[ApplyOutcome]:
    raise CapabilityError(
        reason=_MSP_COMMANDER_UNSUPPORTED_REASON,
        next_action=(
            "use --provider mock for offline round-trips, or wait for Commander to expose "
            "a declarative ownership-marker writer for managed companies; "
            "see docs/MSP_FAMILY_DESIGN.md"
        ),
    )


def _msp_change_name(change: Change) -> str:
    for payload in (change.after, change.before):
        value = payload.get("name")
        if value is not None:
            return str(value)
    return str(change.uid_ref or change.title)


def _msp_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]
