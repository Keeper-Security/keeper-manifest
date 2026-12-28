"""MSP adoption helpers shared by CLI apply paths and tests."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core import Change, ChangeKind
from keeper_manifest.core.boundaries.identity import index_unique_by_key
from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan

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

    current = {
        k: dict(v)
        for k, v in index_unique_by_key(
            self.discover_managed_companies(),
            key=lambda row: str(row.get("name") or ""),
            entity_label="managed company",
            hint="deduplicate managed company names before apply",
            casefold=True,
            error_factory=lambda msg: OwnershipError(reason=msg),
        ).items()
    }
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
