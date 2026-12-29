"""Plan rendering and notification helpers for CLI commands."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from importlib import metadata
from pathlib import Path
from typing import Any

from keeper_manifest._obs import get_logger, log_event
from keeper_manifest.core import CapabilityError, Change, ChangeKind, redact
from keeper_manifest.core.boundaries.net import (
    format_url_origin,
    safe_urlopen,
    validate_outbound_url,
)
from keeper_manifest.core.plan_explainer import explain as explain_plan_change
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.safe_text import safe_text
from keeper_manifest.core.uid_continuity import plan_recreate_warnings

_LOG = get_logger(__name__)

PLAN_RESULT_SCHEMA = "keeper-plan-result.v1"


def _resolve_plan_output_format(as_json: bool, output_format: str | None) -> str:
    if output_format is None:
        return "json" if as_json else "table"

    normalized = output_format.strip().lower()
    if normalized in {"json", "table", "atlantis", "github-comment"}:
        return normalized

    raise CapabilityError(
        reason=(
            f"plan output format `{output_format}` is not implemented "
            "(supported formats: json, table, atlantis, github-comment)"
        ),
        next_action=(
            "use `--json`, `--format json`, `--format table`, "
            "`--format atlantis`, or `--format github-comment`"
        ),
    )


def _exit_from_plan(plan_obj: Plan) -> int:
    from keeper_manifest.cli.main import EXIT_CHANGES, EXIT_CONFLICT, EXIT_OK

    if plan_obj.conflicts:
        return EXIT_CONFLICT
    if plan_obj.is_clean:
        return EXIT_OK
    return EXIT_CHANGES


def _plan_to_dict(
    plan_obj: Plan,
    *,
    explain: bool = False,
    allow_delete: bool = False,
) -> dict[str, Any]:
    return {
        "schema": PLAN_RESULT_SCHEMA,
        "manifest_name": redact(plan_obj.manifest_name),
        "summary": {
            "create": len(plan_obj.creates),
            "update": len(plan_obj.updates),
            "delete": len(plan_obj.deletes),
            "conflict": len(plan_obj.conflicts),
            "noop": len(plan_obj.noops),
            "skip": len(plan_obj.skips),
        },
        "warnings": plan_recreate_warnings(plan_obj),
        "order": plan_obj.order,
        "changes": [
            (
                {
                    "kind": change.kind.value,
                    "uid_ref": redact(change.uid_ref),
                    "resource_type": change.resource_type,
                    "title": redact(change.title),
                    "keeper_uid": redact(change.keeper_uid),
                    "before": redact(change.before),
                    "after": redact(change.after),
                    "reason": redact(change.reason),
                }
                | (
                    {"explanation": explain_plan_change(change, allow_delete=allow_delete)}
                    if explain
                    else {}
                )
            )
            for change in plan_obj.changes
        ],
    }


def _render_atlantis_plan(plan_obj: Plan, manifest_path: Path) -> str:
    rows = [
        f"**Keeper Manifest Plan** - `{_markdown_escape(str(redact(str(manifest_path))))}`",
        "",
        "| Resource | Action | Details |",
        "|----------|--------|---------|",
    ]
    changes = [*plan_obj.ordered(), *plan_obj.conflicts]
    for change in changes:
        label = change.uid_ref or change.title
        if (
            change.resource_type.startswith("enterprise_")
            and change.uid_ref
            and change.title
            and change.title != change.uid_ref
        ):
            label = f"{change.uid_ref} ({change.title})"
        resource = f"{change.resource_type} / {label}"
        rows.append(
            "| "
            f"{_markdown_escape(str(redact(resource)))} | "
            f"{_markdown_escape(change.kind.value.upper())} | "
            f"{_markdown_change_details(change)} |"
        )
    if not changes:
        rows.append("| - | NOOP | No changes |")
    rows.extend(
        [
            "",
            (
                "Summary: "
                f"{len(plan_obj.creates)} create, "
                f"{len(plan_obj.updates)} update, "
                f"{len(plan_obj.deletes)} deletes"
            ),
        ]
    )
    return "\n".join(rows)


def _render_github_comment_plan(plan_obj: Plan, manifest_path: Path) -> str:
    change_count = (
        len(plan_obj.creates)
        + len(plan_obj.updates)
        + len(plan_obj.deletes)
        + len(plan_obj.conflicts)
    )
    body = _render_atlantis_plan(plan_obj, manifest_path)
    return (
        f"<details><summary>Keeper Manifest Plan: {change_count} changes</summary>\n\n"
        f"{body}\n\n"
        "</details>"
    )


_MAX_MARKDOWN_DETAIL_FIELDS = 15


def _enterprise_admin_role_details(change: Change) -> str:
    after = change.after if isinstance(change.after, Mapping) else {}
    managed = after.get("managed_node_uid_refs") or []
    privs = after.get("privileges") or []
    manage_nodes = after.get("manage_nodes") is True
    cascade = after.get("cascade_node_management") is True
    if not (managed or privs or manage_nodes or cascade):
        return ""
    parts = [
        f"managed_nodes={redact(managed)}",
        f"privileges={redact(privs)}",
    ]
    if manage_nodes:
        parts.append("manage_nodes=true")
    if cascade:
        parts.append("cascade_node_management=true")
    return "ADMIN ROLE: " + ", ".join(parts)


_ENTERPRISE_SENSITIVE_DELTA_KEYS = frozenset(
    {
        "enforcements",
        "disable_2fa",
        "expire_master_password",
        "lock_status",
        "aliases",
        "team_uid_refs",
        "node_uid_ref",
        "visible_below",
        "new_user_inherit",
        "role_uid_refs",
        "managed_node_uid_refs",
        "privileges",
        "manage_nodes",
        "cascade_node_management",
    }
)


def _format_update_field_deltas(change: Change) -> str:
    redacted_before = redact(change.before)
    redacted_after = redact(change.after)
    sensitive_parts: list[str] = []
    other_parts: list[str] = []
    for key in sorted(set(change.before) | set(change.after)):
        before = change.before.get(key)
        after = change.after.get(key)
        if before != after:
            r_before = (
                redacted_before.get(key) if isinstance(redacted_before, Mapping) else redact(before)
            )
            r_after = (
                redacted_after.get(key) if isinstance(redacted_after, Mapping) else redact(after)
            )
            entry = (
                f"{_markdown_escape(str(key))}: "
                f"{_markdown_escape(str(r_before))} -> "
                f"{_markdown_escape(str(r_after))}"
            )
            if key in _ENTERPRISE_SENSITIVE_DELTA_KEYS:
                sensitive_parts.append(entry)
            else:
                other_parts.append(entry)
    if not sensitive_parts and not other_parts:
        return ""
    if len(other_parts) > _MAX_MARKDOWN_DETAIL_FIELDS:
        hidden = len(other_parts) - _MAX_MARKDOWN_DETAIL_FIELDS
        other_parts = [*other_parts[:_MAX_MARKDOWN_DETAIL_FIELDS], f"(+{hidden} more)"]
    return "; ".join([*sensitive_parts, *other_parts])


def _markdown_change_details(change: Change) -> str:
    if change.resource_type in {"enterprise_role", "enterprise_user", "enterprise_team"} and (
        change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
    ):
        reason_text = str(redact(change.reason)) if change.reason else ""
        after = change.after if isinstance(change.after, Mapping) else {}
        before = change.before if isinstance(change.before, Mapping) else {}
        pieces: list[str] = []
        if change.kind is ChangeKind.CREATE:
            label_name = str(after.get("name") or after.get("email") or change.title or "")
            if label_name and label_name != change.uid_ref:
                pieces.append(_markdown_escape(f"New {change.resource_type} name={label_name}"))
            else:
                pieces.append(_markdown_escape(f"New {change.resource_type}"))
        if change.resource_type == "enterprise_role":
            admin_details = _enterprise_admin_role_details(change)
            if admin_details and admin_details not in reason_text:
                pieces.append(_markdown_escape(admin_details))
        if change.resource_type in {"enterprise_user", "enterprise_team"}:
            after_roles = after.get("role_uid_refs") or []
            before_roles = before.get("role_uid_refs") or []
            added_roles = (
                sorted(set(after_roles) - set(before_roles))
                if isinstance(after_roles, list) and isinstance(before_roles, list)
                else []
            )
            if added_roles:
                role_note = f"role_uid_refs={redact(added_roles)}"
                if role_note not in reason_text:
                    pieces.append(_markdown_escape(role_note))
        if reason_text:
            pieces.append(_markdown_escape(reason_text))
        if change.kind is ChangeKind.UPDATE:
            deltas = _format_update_field_deltas(change)
            if deltas:
                pieces.append(deltas)
        else:
            sec_parts: list[str] = []
            for k in (
                "enforcements",
                "disable_2fa",
                "expire_master_password",
                "lock_status",
                "aliases",
                "team_uid_refs",
                "node_uid_ref",
                "visible_below",
                "new_user_inherit",
            ):
                if k in after and after[k] not in (None, [], {}):
                    sec_parts.append(f"{k}={redact(after[k])}")
            if sec_parts:
                pieces.append(_markdown_escape("; ".join(sec_parts)))
        if pieces:
            return " | ".join(p for p in pieces if p)
    if change.reason:
        return _markdown_escape(str(redact(change.reason)))
    if change.kind is ChangeKind.CREATE:
        return f"New {_markdown_escape(str(redact(change.resource_type)))}"
    if change.kind is ChangeKind.DELETE:
        return "Removed from manifest"
    if change.kind is ChangeKind.CONFLICT:
        return "Conflict"
    if change.kind is ChangeKind.UPDATE:
        deltas = _format_update_field_deltas(change)
        return deltas or "Fields changed"
    return "No change"


def _markdown_escape(value: str) -> str:
    return safe_text(value, mode="markdown")


def _validate_notify_webhook_url(url: str) -> None:
    """Raise CapabilityError when *url* is not a safe http/https URL."""
    try:
        validate_outbound_url(
            url,
            allow_http=True,
            allow_localhost=True,
            allow_private_targets=False,
            context="--notify-webhook URL",
        )
    except ValueError as exc:
        raise CapabilityError(
            reason=str(exc),
            next_action=(
                "Only http:// and https:// schemes are accepted (SSRF guard). "
                "Cloud IMDS addresses (169.254.169.254 etc.) are also blocked."
            ),
        ) from exc


def _safe_webhook_display_url(url: str) -> str:
    return safe_text(redact(format_url_origin(url)), mode="plain")


def _scrub_webhook_error(text: str, *, webhook_url: str, display_url: str) -> str:
    scrubbed = text.replace(webhook_url, display_url) if webhook_url else text
    return safe_text(redact(scrubbed), mode="plain")


def _maybe_notify_webhook(plan_dict: dict[str, Any], url: str) -> None:
    """POST *plan_dict* as JSON to *url*. Log a stderr warning on errors."""
    display_url = _safe_webhook_display_url(url)
    try:
        _validate_notify_webhook_url(url)
    except CapabilityError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        detail = _scrub_webhook_error(str(exc), webhook_url=url, display_url=display_url)
        km_output.emit_err(f"WARNING: drift webhook URL rejected: {detail}")
        return
    try:
        km_version = metadata.version("keeper-manifest")
    except Exception:  # noqa: BLE001 - package metadata fallback
        km_version = "0.1.0"

    body = json.dumps(plan_dict).encode()
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"keeper-manifest/{km_version}",
        },
        method="POST",
    )
    try:
        # URL is validated by _validate_notify_webhook_url before request construction.
        with safe_urlopen(req, timeout=10, allow_http=True, allow_localhost=True):
            pass
        log_event(_LOG, "drift_webhook.sent", url=display_url)
    except urllib.error.URLError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        reason = _scrub_webhook_error(str(exc.reason), webhook_url=url, display_url=display_url)
        km_output.emit_err(f"WARNING: drift webhook POST to {display_url!r} failed: {reason}")
    except Exception as exc:  # noqa: BLE001 - webhook warning path
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        detail = _scrub_webhook_error(str(exc), webhook_url=url, display_url=display_url)
        km_output.emit_err(f"WARNING: drift webhook POST to {display_url!r} failed: {detail}")
