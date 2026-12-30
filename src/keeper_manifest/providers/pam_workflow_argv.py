"""Argv builders for ``pam workflow`` apply on PAM machine/database/directory rows."""

from __future__ import annotations

import logging
import unicodedata
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.boundaries.exec import reject_leading_dash
from keeper_manifest.core.diff import ChangeKind

logger = logging.getLogger(__name__)

_WORKFLOW_RESOURCE_TYPES = frozenset({"pamMachine", "pamDatabase", "pamDirectory"})

_DAY_TO_CLI: dict[str, str] = {
    "Mon": "mon",
    "Tue": "tue",
    "Wed": "wed",
    "Thu": "thu",
    "Fri": "fri",
    "Sat": "sat",
    "Sun": "sun",
}


def _manifest_user_emails_by_uid_ref(source: Mapping[str, Any]) -> dict[str, str]:
    """Map ``uid_ref`` of nested ``pamUser`` rows to an email/login string."""
    out: dict[str, str] = {}
    for resource in source.get("resources") or []:
        if not isinstance(resource, dict):
            continue
        for user in resource.get("users") or []:
            if not isinstance(user, dict) or user.get("type") != "pamUser":
                continue
            ref = user.get("uid_ref")
            if not isinstance(ref, str) or not ref:
                continue
            login = user.get("login")
            if isinstance(login, str) and login.strip():
                out[ref] = login.strip()
                continue
            title = user.get("title")
            if isinstance(title, str) and title.strip():
                out[ref] = title.strip()
    for user in source.get("users") or []:
        if not isinstance(user, dict) or user.get("type") != "pamUser":
            continue
        ref = user.get("uid_ref")
        if not isinstance(ref, str) or not ref:
            continue
        login = user.get("login")
        if isinstance(login, str) and login.strip():
            out[ref] = login.strip()
        else:
            title = user.get("title")
            if isinstance(title, str) and title.strip():
                out[ref] = title.strip()
    return out


def _access_duration_flag(minutes_val: Any) -> str | None:
    if minutes_val is None:
        return None
    try:
        m = int(minutes_val)
    except (TypeError, ValueError):
        return None
    if m <= 0:
        return None
    return f"{m}m"


def _allowed_days_csv(days: Any) -> str | None:
    if not isinstance(days, list) or not days:
        return None
    tokens: list[str] = []
    for item in days:
        if item is None:
            continue
        key = str(item)
        cli = _DAY_TO_CLI.get(key)
        if cli is None:
            continue
        tokens.append(cli)
    return ",".join(tokens) if tokens else None


def _validate_time_bound(value: str, *, label: str) -> str:
    reject_leading_dash(value, label=label)
    if any(
        ch.isspace()
        or ord(ch) < 32
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in {"Cc", "Cf", "Zs", "Zl", "Zp"}
        for ch in value
    ):
        raise ValueError(
            f"{label} must not contain whitespace, control, or invisible format characters"
        )
    return value


def _time_range(ws: Mapping[str, Any]) -> str | None:
    start = ws.get("allowed_from_time")
    end = ws.get("allowed_to_time")
    if isinstance(start, str) and isinstance(end, str) and start.strip() and end.strip():
        start_s = _validate_time_bound(start.strip(), label="workflow allowed_from_time")
        end_s = _validate_time_bound(end.strip(), label="workflow allowed_to_time")
        return f"{start_s}-{end_s}"
    return None


def _validate_approver_email(email: str) -> str:
    """Fail-closed validation for workflow approver emails passed to ``pam workflow -u``."""
    reject_leading_dash(email, label="workflow approver email")
    if not email:
        raise ValueError("workflow approver email must not be empty")
    if any(
        ch.isspace()
        or ord(ch) < 32
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in {"Cc", "Cf", "Zs", "Zl", "Zp"}
        for ch in email
    ):
        raise ValueError(
            "workflow approver email must not contain whitespace, control, or invisible format characters"
        )
    return email


def _resolve_approver_emails(
    ws: Mapping[str, Any], manifest: Mapping[str, Any] | None
) -> list[str]:
    raw = ws.get("approver_uid_refs") or []
    if not raw:
        return []
    if manifest is None:
        raise ValueError("manifest required to resolve workflow_settings.approver_uid_refs")
    by_ref = _manifest_user_emails_by_uid_ref(manifest)
    emails: list[str] = []
    for ref in raw:
        if not isinstance(ref, str) or not ref:
            continue
        email = by_ref.get(ref)
        if not email:
            raise ValueError(
                f"approver_uid_ref {ref!r} has no pamUser login/title in manifest to pass "
                f"to pam workflow --approver/--user"
            )
        emails.append(_validate_approver_email(email))
    return emails


def _append_update_bool(argv: list[str], flag: str, value: Any) -> None:
    if value is None:
        return
    if isinstance(value, bool):
        argv.extend([flag, "true" if value else "false"])
        return
    text = str(value).strip().lower()
    if text in {"true", "1", "yes", "on"}:
        argv.extend([flag, "true"])
    elif text in {"false", "0", "no", "off"}:
        argv.extend([flag, "false"])


def _bool_is_true(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"true", "1", "yes", "on"}


def _warn_if_reason_or_ticket_without_approvals(
    record_uid: str,
    ws: Mapping[str, Any],
    *,
    emails: list[str],
) -> None:
    if not (_bool_is_true(ws.get("require_reason")) or _bool_is_true(ws.get("require_ticket"))):
        return
    an = ws.get("approvals_needed")
    approvals_needed = int(an) if an is not None else 0
    if approvals_needed <= 0 and not emails:
        logger.warning(
            "workflow_settings on %s sets require_reason/require_ticket with "
            "approvals_needed=%d and no approvers; Keeper's backend ignores "
            "require_reason/require_ticket unless approvals_needed > 0 (KC-1596)",
            record_uid,
            approvals_needed,
        )


def build_pam_workflow_apply_argvs(
    record_uid: str,
    resource: Mapping[str, Any],
    *,
    change_kind: ChangeKind,
    manifest: Mapping[str, Any] | None = None,
) -> list[list[str]]:
    """Return Commander argv lists for ``pam workflow create|update``."""
    ws_raw = resource.get("workflow_settings")
    if not isinstance(ws_raw, Mapping):
        return []
    if resource.get("type") not in _WORKFLOW_RESOURCE_TYPES:
        return []

    ws = dict(ws_raw)
    if not any(v not in (None, [], {}) for v in ws.values()):
        return []

    emails = _resolve_approver_emails(ws, manifest)
    if change_kind is ChangeKind.UPDATE and (ws.get("approver_uid_refs") or []):
        raise ValueError(
            "workflow_settings.approver_uid_refs on UPDATE is unsupported - "
            "use Commander `pam workflow add-approver` after apply"
        )

    if change_kind is ChangeKind.CREATE:
        _warn_if_reason_or_ticket_without_approvals(record_uid, ws, emails=emails)
        return [_build_workflow_create_argv(record_uid, ws, emails)]
    if change_kind is ChangeKind.UPDATE:
        _warn_if_reason_or_ticket_without_approvals(record_uid, ws, emails=emails)
        upd = _build_workflow_update_argv(record_uid, ws)
        return [upd] if upd else []
    return []


def _build_workflow_create_argv(
    record_uid: str, ws: dict[str, Any], emails: list[str]
) -> list[str]:
    tz = ws.get("allowed_timezone")
    if isinstance(tz, str) and tz.strip():
        raise ValueError(
            "workflow_settings.allowed_timezone is unsupported by Commander "
            "`pam workflow create` (no --timezone option); remove allowed_timezone "
            "before applying (C322)"
        )
    reject_leading_dash(record_uid, label="workflow record_uid")
    argv = ["pam", "workflow", "create", record_uid]
    an = ws.get("approvals_needed")
    if an is not None:
        argv.extend(["-n", str(int(an))])
    elif ws.get("require_mfa") and not emails:
        # Commander defaults approvals_needed to 1 and fails if no approvers are given (C322).
        argv.extend(["-n", "0"])
    if ws.get("checkout_needed"):
        argv.append("-co")
    if ws.get("start_access_on_approval"):
        argv.append("-sa")
    if ws.get("require_reason"):
        argv.append("-rr")
    if ws.get("require_ticket"):
        argv.append("-rt")
    if ws.get("require_mfa"):
        argv.append("-rm")
    dur = _access_duration_flag(ws.get("access_length"))
    if dur:
        argv.extend(["-d", dur])
    days = _allowed_days_csv(ws.get("allowed_days"))
    if days:
        argv.extend(["--allowed-days", days])
    tr = _time_range(ws)
    if tr:
        argv.extend(["--time-range", tr])
    for email in emails:
        argv.extend(["-u", _validate_approver_email(email)])
    return argv


def _build_workflow_update_argv(record_uid: str, ws: dict[str, Any]) -> list[str] | None:
    tz = ws.get("allowed_timezone")
    if isinstance(tz, str) and tz.strip():
        raise ValueError(
            "workflow_settings.allowed_timezone is unsupported by Commander "
            "`pam workflow update` (no --timezone option); remove allowed_timezone "
            "before applying (C322)"
        )
    reject_leading_dash(record_uid, label="workflow record_uid")
    argv = ["pam", "workflow", "update", record_uid]
    had = False
    if ws.get("approvals_needed") is not None:
        argv.extend(["-n", str(int(ws["approvals_needed"]))])
        had = True
    before = len(argv)
    _append_update_bool(argv, "-co", ws.get("checkout_needed"))
    _append_update_bool(argv, "-sa", ws.get("start_access_on_approval"))
    _append_update_bool(argv, "-rr", ws.get("require_reason"))
    _append_update_bool(argv, "-rt", ws.get("require_ticket"))
    _append_update_bool(argv, "-rm", ws.get("require_mfa"))
    if len(argv) > before:
        had = True
    dur = _access_duration_flag(ws.get("access_length"))
    if dur:
        argv.extend(["-d", dur])
        had = True
    days = _allowed_days_csv(ws.get("allowed_days"))
    if days:
        argv.extend(["--allowed-days", days])
        had = True
    tr = _time_range(ws)
    if tr:
        argv.extend(["--time-range", tr])
        had = True
    if not had:
        return None
    return argv


__all__ = ["build_pam_workflow_apply_argvs"]
