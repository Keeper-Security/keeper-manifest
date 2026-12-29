"""Rich-based renderer for plans, diffs, and apply outcomes."""

from __future__ import annotations

import io

from rich.console import Console

from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact
from keeper_manifest.core.safe_text import safe_rich_text, safe_text, safe_value

_SIDECAR_RESOURCE_TYPES = frozenset(
    {"pam_rotation_script", "pam_resource_attachment", "pam_folder_permission"}
)


def _enterprise_admin_role_note(change: Change) -> str:
    after = change.after if isinstance(change.after, dict) else {}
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


_ENTERPRISE_SENSITIVE_FIELDS = (
    "enforcements",
    "disable_2fa",
    "expire_master_password",
    "lock_status",
    "aliases",
    "team_uid_refs",
    "node_uid_ref",
    "visible_below",
    "new_user_inherit",
)


def _enterprise_sensitive_field_note(change: Change) -> str:
    after = change.after if isinstance(change.after, dict) else {}
    before = change.before if isinstance(change.before, dict) else {}
    parts: list[str] = []
    for key in _ENTERPRISE_SENSITIVE_FIELDS:
        if change.kind is ChangeKind.CREATE:
            if key in after and after[key] not in (None, [], {}):
                parts.append(f"{key}={redact(after[key])}")
        elif key in after or key in before:
            if before.get(key) != after.get(key):
                parts.append(f"{key}: {redact(before.get(key))} -> {redact(after.get(key))}")
    return "; ".join(parts)


def _format_plan_note(change: Change) -> str:
    base_reason = str(redact(change.reason)) if change.reason else ""
    if change.resource_type in {"enterprise_role", "enterprise_user", "enterprise_team"} and (
        change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
    ):
        note_parts: list[str] = []
        if change.resource_type == "enterprise_role":
            admin_note = _enterprise_admin_role_note(change)
            if admin_note and admin_note != base_reason:
                note_parts.append(admin_note)
        if change.resource_type in {"enterprise_user", "enterprise_team"}:
            after = change.after if isinstance(change.after, dict) else {}
            before = change.before if isinstance(change.before, dict) else {}
            after_roles = after.get("role_uid_refs") or []
            before_roles = before.get("role_uid_refs") or []
            added_roles = (
                sorted(set(after_roles) - set(before_roles))
                if isinstance(after_roles, list) and isinstance(before_roles, list)
                else []
            )
            if added_roles:
                role_note = f"role_uid_refs={redact(added_roles)}"
                if role_note != base_reason:
                    note_parts.append(role_note)
        if base_reason and base_reason not in note_parts:
            note_parts.append(base_reason)
        sens_note = _enterprise_sensitive_field_note(change)
        if sens_note and sens_note not in note_parts:
            note_parts.append(sens_note)
        return " | ".join(note_parts)
    if change.resource_type not in _SIDECAR_RESOURCE_TYPES:
        return base_reason
    after = redact(change.after) if isinstance(change.after, dict) else {}
    parts: list[str] = []
    sha256 = after.get("source_sha256")
    if isinstance(sha256, str) and sha256.strip():
        parts.append(f"sha256={sha256.strip()[:12]}")
    retention = after.get("retention")
    if isinstance(retention, str) and retention.strip():
        parts.append(f"retention={retention.strip()}")
    archive_uid = after.get("script_archive_record_uid")
    if isinstance(archive_uid, str) and archive_uid.strip():
        uid_str = archive_uid.strip()
        if f"script_archive_record_uid={uid_str}" not in base_reason:
            parts.append(f"script_archive_record_uid={uid_str}")
    if base_reason:
        parts.append(base_reason)
    return " | ".join(parts)


_STYLES = {
    ChangeKind.CREATE: "green",
    ChangeKind.UPDATE: "yellow",
    ChangeKind.DELETE: "red",
    ChangeKind.CONFLICT: "bold red",
    ChangeKind.NOOP: "dim",
    ChangeKind.SKIP: "dim",
}


class RichRenderer:
    """Terminal-focused implementation of the :class:`Renderer` protocol.

    All three methods return the rendered table as a plain string (no
    ANSI escapes) so the caller can ``print`` them, capture them for
    tests, or pipe them through other tools. Colour/style information is
    re-applied by Rich when the caller prints to a real TTY.
    """

    def render_plan(self, plan: Plan) -> str:
        console = _console()
        rows: list[list[str]] = []
        for change in plan.ordered():
            rows.append(
                [
                    str(change.kind.value),
                    str(redact(change.resource_type)),
                    str(redact(change.uid_ref)) if change.uid_ref else "-",
                    str(redact(change.title)),
                    str(redact(change.keeper_uid)) if change.keeper_uid else "-",
                    _format_plan_note(change),
                ]
            )
        km_output.emit_rich_table(
            f"Plan: {redact(plan.manifest_name)}",
            ["Action", "Type", "uid_ref", "Title", "Keeper UID", "Note"],
            rows,
            console=console,
        )
        km_output.emit_rich_segments(
            [
                (f"+{len(plan.creates)}", "green"),
                (" create, ", None),
                (f"~{len(plan.updates)}", "yellow"),
                (" update, ", None),
                (f"-{len(plan.deletes)}", "red"),
                (" delete, ", None),
                (f"!{len(plan.conflicts)}", "bold red"),
                (" conflict, ", None),
                (f"·{len(plan.noops)}", "dim"),
                (" noop", None),
            ],
            console=console,
        )
        from keeper_manifest.core.uid_continuity import plan_recreate_warnings

        for warning in plan_recreate_warnings(plan):
            km_output.emit_rich_segments(
                [("warning: ", "yellow"), (str(redact(warning["message"])), None)],
                console=console,
            )
        for change in plan.ordered():
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE) and (
                change.resource_type in {"enterprise_role", "enterprise_user", "enterprise_team"}
            ):
                note = _format_plan_note(change)
                if any(
                    tok in note
                    for tok in (
                        "ADMIN ROLE",
                        "grants role(s):",
                        "role_uid_refs=",
                        "enforcements",
                        "disable_2fa",
                        "expire_master_password",
                        "lock_status",
                        "aliases",
                        "team_uid_refs",
                        "node_uid_ref",
                        "visible_below",
                        "new_user_inherit",
                    )
                ):
                    label = str(redact(change.uid_ref or change.title))
                    km_output.emit_rich_segments(
                        [
                            ("warning: ", "yellow"),
                            (f"{label}: {note}", None),
                        ],
                        console=console,
                    )
        for change in plan.conflicts:
            if change.resource_type in _SIDECAR_RESOURCE_TYPES:
                label = str(redact(change.uid_ref or change.title))
                note = _format_plan_note(change)
                msg = f"{label}: {note}" if note else label
                km_output.emit_rich_segments(
                    [("conflict: ", "bold red"), (msg, None)],
                    console=console,
                )
        return _flush(console)

    def render_diff(self, plan: Plan) -> str:
        console = _console()
        console.print(f"[bold]Diff for {safe_rich_text(redact(plan.manifest_name))}[/]")
        for change in plan.changes:
            if change.kind is ChangeKind.NOOP:
                continue
            console.rule(
                f"{safe_rich_text(change.kind.value)} · "
                f"{safe_rich_text(redact(change.resource_type))} · "
                f"{safe_rich_text(redact(change.title))}"
            )
            if change.before:
                console.print("[dim]before:[/]")
                console.print(
                    safe_value(redact(change.before), mode="terminal", allow_newlines=True)
                )
            if change.after:
                console.print("[dim]after:[/]")
                console.print(
                    safe_value(redact(change.after), mode="terminal", allow_newlines=True)
                )
            if change.reason:
                console.print(f"[yellow]{safe_rich_text(redact(change.reason))}[/]")
        return _flush(console)

    def render_outcomes(self, outcomes: list[ApplyOutcome]) -> str:
        console = _console()
        rows: list[list[str]] = []
        for outcome in outcomes:
            redacted_details = redact(outcome.details)
            details_text = ", ".join(
                f"{safe_text(k, mode='terminal')}={safe_text(v, mode='terminal')}"
                for k, v in redacted_details.items()
            )
            rows.append(
                [
                    str(redact(outcome.action)),
                    str(redact(outcome.uid_ref)),
                    str(redact(outcome.keeper_uid)) if outcome.keeper_uid else "-",
                    details_text,
                ]
            )
        km_output.emit_rich_table(
            "Apply results",
            ["Action", "uid_ref", "Keeper UID", "Details"],
            rows,
            console=console,
        )
        return _flush(console)


def _console() -> Console:
    return Console(file=io.StringIO(), force_terminal=False, record=True)


def _flush(console: Console) -> str:
    return console.export_text()
