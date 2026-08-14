"""UID continuity helpers for delete → recreate and apply reporting.

Manifest ``uid_ref`` values are stable logical handles. Keeper vault/PAM UIDs
are not: a delete followed by create mints a new Keeper UID. These helpers
surface that risk in plan/apply output so operators can update external
consumers.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan


def plan_recreate_warnings(plan: Plan) -> list[dict[str, Any]]:
    """Return warnings when the same ``uid_ref`` is both deleted and created."""
    deletes = {
        change.uid_ref: change
        for change in plan.deletes
        if change.uid_ref and change.kind is ChangeKind.DELETE
    }
    creates = {
        change.uid_ref: change
        for change in plan.creates
        if change.uid_ref and change.kind is ChangeKind.CREATE
    }
    warnings: list[dict[str, Any]] = []
    for uid_ref in sorted(set(deletes) & set(creates)):
        deleted = deletes[uid_ref]
        created = creates[uid_ref]
        warnings.append(
            {
                "code": "uid_recreate",
                "uid_ref": uid_ref,
                "resource_type": created.resource_type or deleted.resource_type,
                "previous_keeper_uid": deleted.keeper_uid or "",
                "message": (
                    f"uid_ref {uid_ref!r} is deleted and recreated in this plan; "
                    "the Keeper record UID will change. Update shares, Secrets Manager "
                    "clients, and any scripts that bake the old Keeper UID."
                ),
            }
        )
    return warnings


def apply_uid_continuity(
    plan: Plan,
    outcomes: Sequence[ApplyOutcome],
) -> dict[str, Any]:
    """Build a continuity report from plan deletes and apply outcomes."""
    previous_by_ref: dict[str, str] = {}
    for change in plan.changes:
        if change.kind is ChangeKind.DELETE and change.uid_ref:
            previous_by_ref[change.uid_ref] = change.keeper_uid or ""

    rows: list[dict[str, Any]] = []
    for outcome in outcomes:
        uid_ref = outcome.uid_ref or ""
        if not uid_ref:
            continue
        previous = previous_by_ref.get(uid_ref, "")
        new_uid = outcome.keeper_uid or ""
        if outcome.action == "create" and (previous or uid_ref in previous_by_ref):
            rows.append(
                {
                    "uid_ref": uid_ref,
                    "action": "recreate",
                    "previous_keeper_uid": previous,
                    "new_keeper_uid": new_uid,
                }
            )
        elif outcome.action in {"create", "update", "delete"} and new_uid:
            rows.append(
                {
                    "uid_ref": uid_ref,
                    "action": outcome.action,
                    "previous_keeper_uid": previous if outcome.action == "delete" else "",
                    "new_keeper_uid": "" if outcome.action == "delete" else new_uid,
                }
            )

    recreates = [row for row in rows if row.get("action") == "recreate"]
    return {
        "schema": "keeper-manifest.uid-continuity.v1",
        "recreate_count": len(recreates),
        "rows": rows,
        "warnings": plan_recreate_warnings(plan),
    }


def format_uid_continuity_human(report: Mapping[str, Any]) -> str:
    """Render a short human summary for CLI stdout."""
    lines: list[str] = []
    for warning in report.get("warnings") or []:
        if isinstance(warning, Mapping) and warning.get("message"):
            lines.append(f"warning: {warning['message']}")
    recreates = [
        row
        for row in (report.get("rows") or [])
        if isinstance(row, Mapping) and row.get("action") == "recreate"
    ]
    if recreates:
        lines.append("uid continuity (recreate):")
        for row in recreates:
            lines.append(
                "  - {uid_ref}: {prev} -> {new}".format(
                    uid_ref=row.get("uid_ref") or "",
                    prev=row.get("previous_keeper_uid") or "(unknown)",
                    new=row.get("new_keeper_uid") or "(pending)",
                )
            )
    return "\n".join(lines)


def live_consumers_for_keeper_uid(
    keeper_uid: str,
    *,
    live_records: Iterable[Mapping[str, Any]] | None = None,
    ksm_apps: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Best-effort live consumers of a Keeper UID (shares / KSM apps)."""
    uid = str(keeper_uid or "")
    share_hits: list[dict[str, Any]] = []
    app_hits: list[dict[str, Any]] = []
    if uid and live_records is not None:
        for row in live_records:
            if not isinstance(row, Mapping):
                continue
            payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else row
            blob = str(payload)
            if uid in blob or row.get("keeper_uid") == uid:
                if row.get("keeper_uid") == uid:
                    continue
                share_hits.append(
                    {
                        "keeper_uid": str(row.get("keeper_uid") or ""),
                        "title": str(row.get("title") or row.get("uid_ref") or ""),
                        "resource_type": str(row.get("resource_type") or ""),
                    }
                )
    if uid and ksm_apps is not None:
        for app in ksm_apps:
            if not isinstance(app, Mapping):
                continue
            records = app.get("records") or app.get("record_uids") or []
            if isinstance(records, list) and uid in {str(r) for r in records}:
                app_hits.append(
                    {
                        "app_uid": str(app.get("app_uid") or app.get("uid") or ""),
                        "title": str(app.get("title") or app.get("name") or ""),
                    }
                )
            elif uid in str(app):
                app_hits.append(
                    {
                        "app_uid": str(app.get("app_uid") or app.get("uid") or ""),
                        "title": str(app.get("title") or app.get("name") or ""),
                    }
                )
    return {
        "keeper_uid": uid,
        "share_or_record_refs": share_hits,
        "ksm_apps": app_hits,
        "consumer_count": len(share_hits) + len(app_hits),
    }


__all__ = [
    "apply_uid_continuity",
    "format_uid_continuity_human",
    "live_consumers_for_keeper_uid",
    "plan_recreate_warnings",
]
