"""Human-readable explanations for plan diff rows."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact


def explain(row: Change | Mapping[str, Any], *, allow_delete: bool = False) -> str:
    """Explain why a plan row exists."""
    kind = _kind(row)
    resource_type = _resource_type(row)
    title = str(redact(_value(row, "title") or _value(row, "uid_ref") or "resource"))
    before = _mapping_value(row, "before")
    after = _mapping_value(row, "after")

    if kind == ChangeKind.CREATE.value:
        if _is_enterprise_user(resource_type):
            return (
                f"{title} will be ADDED because she appears in enterprise.users "
                "but has no live Keeper account"
            )
        return (
            f"{_label(resource_type)} '{title}' will be ADDED because it appears "
            "in the manifest but is missing from live Keeper state"
        )

    if kind == ChangeKind.UPDATE.value:
        field, old, new = _first_changed_field(before, after)
        if _is_role(resource_type):
            return (
                f"role '{title}' will be UPDATED because {field} changed from "
                f"{_format_value(old)} to {_format_value(new)} in the manifest"
            )
        return (
            f"{_label(resource_type)} '{title}' will be UPDATED because {field} changed "
            f"from {_format_value(old)} to {_format_value(new)} in the manifest"
        )

    if kind == ChangeKind.DELETE.value:
        suffix = " and --allow-delete is set" if allow_delete else ""
        if _is_vault_record(resource_type):
            return (
                f"vault record '{title}' will be REMOVED because it is not in the manifest{suffix}"
            )
        return f"{_label(resource_type)} '{title}' will be REMOVED because it is not in the manifest{suffix}"

    if kind == ChangeKind.NOOP.value:
        return f"{_label(resource_type)} {title} is unchanged - live state matches manifest"

    if kind == ChangeKind.CONFLICT.value:
        reason = _value(row, "reason") or "the live Keeper state conflicts with the manifest"
        return f"{_label(resource_type)} '{title}' is BLOCKED because {redact(reason)}"

    reason = _value(row, "reason") or "no action is required"
    return f"{_label(resource_type)} '{title}' is unchanged because {redact(reason)}"


def render_explained_plan(plan: Plan, *, allow_delete: bool = False) -> str:
    """Render a compact text plan with one explanation below each row."""
    rows = [*plan.ordered(), *plan.conflicts, *plan.noops]
    lines = [f"Plan: {redact(plan.manifest_name)}"]
    if not rows:
        lines.append("NOOP  -  -  No changes")
    for change in rows:
        lines.append(
            (
                f"{change.kind.value.upper():<8} {redact(change.resource_type):<24} "
                f"{redact(change.uid_ref) or '-':<24} {redact(change.title)}"
            ).rstrip()
        )
        lines.append(f"  why: {explain(change, allow_delete=allow_delete)}")
    lines.append(
        f"+{len(plan.creates)} create, ~{len(plan.updates)} update, "
        f"-{len(plan.deletes)} delete, !{len(plan.conflicts)} conflict, "
        f".{len(plan.noops)} noop"
    )
    return "\n".join(lines)


def _kind(row: Change | Mapping[str, Any]) -> str:
    value = _value(row, "kind")
    if isinstance(value, ChangeKind):
        return value.value
    return str(value or "").lower()


def _resource_type(row: Change | Mapping[str, Any]) -> str:
    return str(_value(row, "resource_type") or "")


def _value(row: Change | Mapping[str, Any], key: str) -> Any:
    if isinstance(row, Mapping):
        return row.get(key)
    return getattr(row, key)


def _mapping_value(row: Change | Mapping[str, Any], key: str) -> dict[str, Any]:
    value = _value(row, key)
    return dict(value) if isinstance(value, Mapping) else {}


def _first_changed_field(
    before: Mapping[str, Any], after: Mapping[str, Any]
) -> tuple[str, Any, Any]:
    redacted_before = redact(dict(before))
    redacted_after = redact(dict(after))
    keys = sorted(set(before) | set(after))
    for key in keys:
        if before.get(key) != after.get(key):
            old_val = (
                redacted_before.get(key)
                if isinstance(redacted_before, Mapping)
                else before.get(key)
            )
            new_val = (
                redacted_after.get(key) if isinstance(redacted_after, Mapping) else after.get(key)
            )
            return key, old_val, new_val
    return "fields", "live state", "manifest state"


def _format_value(value: Any) -> str:
    redacted = redact(value)
    if isinstance(redacted, bool):
        return "true" if redacted else "false"
    if redacted is None:
        return "unset"
    return str(redacted)


def _is_enterprise_user(resource_type: str) -> bool:
    normalized = resource_type.replace("-", "_").lower()
    return "enterprise" in normalized and "user" in normalized


def _is_role(resource_type: str) -> bool:
    return "role" in resource_type.replace("-", "_").lower()


def _is_vault_record(resource_type: str) -> bool:
    normalized = resource_type.replace("-", "_").lower()
    return "record" in normalized or normalized in {"login", "vault"}


def _label(resource_type: str) -> str:
    normalized = resource_type.replace("-", "_").lower()
    if "user" in normalized:
        return "user"
    if "role" in normalized:
        return "role"
    if _is_vault_record(resource_type):
        return "vault record"
    return resource_type.replace("_", " ") or "resource"
