"""``keeper-manifest staleness-report`` command."""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from typing import Any

import click

from keeper_manifest.cli._report import runner as keeper_runner
from keeper_manifest.cli._report.common import _SECRET_ASSIGNMENT_RE
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import redact
from keeper_manifest.core.safe_text import safe_text

EXIT_OK = 0
EXIT_GENERIC = 1

_ROTATION_TIME_KEYS = (
    "timestamp",
    "created",
    "created_at",
    "event_time",
    "eventTime",
    "last_rotation",
    "lastRotated",
)
_UID_KEYS = ("resource_uid", "record_uid", "uid", "keeper_uid", "recordUid")
_NAME_KEYS = ("resource_name", "record_title", "record_name", "name", "title")
_TYPE_KEYS = ("resource_type", "record_type", "type")


def _now_utc() -> datetime:
    return datetime.now(UTC)


def run_commander_json(argv: list[str]) -> Any:
    raw = keeper_runner.run_keeper_batch(
        argv,
        keeper_bin=os.environ.get("KEEPER_BIN"),
        config_file=os.environ.get("KEEPER_CONFIG"),
        password=os.environ.get("KEEPER_PASSWORD"),
    )
    text = keeper_runner.extract_json_array_stdout(raw)
    return json.loads(text or "[]")


def discover_live_resources() -> list[dict[str, Any]]:
    """Return a best-effort live PAM/KSM resource inventory.

    Commander output varies by command/version, so this intentionally keeps the
    shape loose and normalises downstream.
    """
    rows: list[dict[str, Any]] = []
    for argv in (
        ["pam", "gateway", "list", "--format", "json"],
        ["list", "-v", "--format", "json"],
        ["secrets-manager", "app", "list", "--format", "json"],
    ):
        try:
            payload = run_commander_json(argv)
        except Exception:  # noqa: BLE001
            continue
        rows.extend(_coerce_list(payload))
    return rows


def build_staleness_rows(
    audit_events: Any,
    live_resources: list[dict[str, Any]],
    *,
    overdue_days: int,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    now = now or _now_utc()
    live_by_uid = {uid: row for row in live_resources if (uid := _first_text(row, _UID_KEYS))}
    latest_by_uid: dict[str, dict[str, Any]] = {}

    for event in _coerce_list(audit_events):
        if not isinstance(event, dict):
            continue
        uid = _first_text(event, _UID_KEYS)
        rotated_at = _event_datetime(event)
        if not uid or rotated_at is None:
            continue
        current = latest_by_uid.get(uid)
        if current is None or rotated_at > current["rotated_at"]:
            latest_by_uid[uid] = {"event": event, "rotated_at": rotated_at}

    rows: list[dict[str, Any]] = []
    for uid, rotation in latest_by_uid.items():
        event = rotation["event"]
        live = live_by_uid.get(uid, {})
        rotated_at = rotation["rotated_at"]
        age_days = max(0, int((now - rotated_at).total_seconds() // 86400))
        rows.append(
            {
                "resource_uid": uid,
                "resource_name": _first_text(live, _NAME_KEYS)
                or _first_text(event, _NAME_KEYS)
                or uid,
                "resource_type": _first_text(live, _TYPE_KEYS)
                or _first_text(event, _TYPE_KEYS)
                or "unknown",
                "last_rotated": rotated_at.isoformat(),
                "age_days": age_days,
                "status": _status(age_days, overdue_days),
            }
        )
    for uid, live in live_by_uid.items():
        if uid not in latest_by_uid:
            rows.append(
                {
                    "resource_uid": uid,
                    "resource_name": _first_text(live, _NAME_KEYS) or uid,
                    "resource_type": _first_text(live, _TYPE_KEYS) or "unknown",
                    "last_rotated": None,
                    "age_days": None,
                    "status": "UNKNOWN",
                }
            )
    return sorted(
        rows, key=lambda row: (row["age_days"] is None, row["age_days"] or 0), reverse=True
    )


def _scrub_staleness_error(text: str) -> str:
    redacted_val = redact(text)
    cleaned = redacted_val if isinstance(redacted_val, str) else str(redacted_val)
    cleaned = _SECRET_ASSIGNMENT_RE.sub(
        lambda m: f"{m.group(1)}<redacted>{m.group(3)}",
        cleaned,
    )
    for env_key in ("KEEPER_PASSWORD", "KEEPER_TOTP_SECRET"):
        secret_val = os.environ.get(env_key) or ""
        if secret_val:
            cleaned = cleaned.replace(secret_val, "<redacted>")
    return cleaned


@click.command("staleness-report")
@click.option("--days", "overdue_days", default=90, show_default=True, type=click.IntRange(min=1))
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json", "csv"]),
    default="text",
    show_default=True,
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Emit JSON output (shorthand for --format json).",
)
def staleness_report_cmd(overdue_days: int, output_format: str, as_json: bool = False) -> None:
    """Report resources whose latest rotation is stale."""
    if as_json:
        output_format = "json"
    try:
        audit_events = run_commander_json(
            ["audit-report", "--report-type", "raw", "--format", "json"]
        )
        rows = build_staleness_rows(
            audit_events,
            discover_live_resources(),
            overdue_days=overdue_days,
        )
    except CapabilityError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"provider error: {_scrub_staleness_error(str(exc))}")
        sys.exit(EXIT_GENERIC)
    except Exception as exc:  # noqa: BLE001
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"error: {_scrub_staleness_error(str(exc))}")
        sys.exit(EXIT_GENERIC)

    from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

    if output_format == "json":
        km_output.emit_terminal_raw(json.dumps({"rows": rows}, indent=2))
    elif output_format == "csv":
        km_output.emit_terminal_raw(_render_csv(rows), nl=False)
    else:
        _render_text(rows)
    sys.exit(EXIT_OK)


def _render_text(rows: list[dict[str, Any]]) -> None:
    if not rows:
        click.echo("No rotation events found.")
        return
    from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

    click.echo("resource_uid | resource_name | resource_type | last_rotated | age_days | status")
    for row in rows:
        km_output.emit_terminal(
            f"{safe_text(row['resource_uid'], mode='plain')} | "
            f"{safe_text(row['resource_name'], mode='plain')} | "
            f"{safe_text(row['resource_type'], mode='plain')} | "
            f"{safe_text(row['last_rotated'], mode='plain')} | "
            f"{row['age_days']} | "
            f"{safe_text(row['status'], mode='plain')}"
        )


def _render_csv(rows: list[dict[str, Any]]) -> str:
    from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

    fields = [
        "resource_uid",
        "resource_name",
        "resource_type",
        "last_rotated",
        "age_days",
        "status",
    ]
    data_rows = [[row.get(field, "") for field in fields] for row in rows]
    return km_output.render_csv_rows(fields, data_rows).replace("\r\n", "\n")


def _status(age_days: int, overdue_days: int) -> str:
    if age_days > overdue_days:
        return "OVERDUE"
    if age_days >= 30:
        return "WARN"
    return "OK"


def _event_datetime(row: dict[str, Any]) -> datetime | None:
    value = _first_text(row, _ROTATION_TIME_KEYS)
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _first_text(row: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


def _coerce_list(payload: Any) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("rows", "events", "records", "resources", "result", "data"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
        if "message" in payload and not any(
            k in payload for k in (*_UID_KEYS, *_ROTATION_TIME_KEYS)
        ):
            return []
        return [payload]
    return []


__all__ = [
    "build_staleness_rows",
    "discover_live_resources",
    "run_commander_json",
    "staleness_report_cmd",
]
