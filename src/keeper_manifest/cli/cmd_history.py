"""keeper-manifest history - audit-log timeline for manifest operations."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import click

from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.boundaries.exec import resolve_safe_keeper_executable
from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd
from keeper_manifest.core.redact import redact
from keeper_manifest.core.safe_text import safe_text

_KEEPER_MANIFEST_RE = re.compile(r"keeper[-_]manifest", re.IGNORECASE)
_MANIFEST_PATH_RE = re.compile(r"([\w./-]+\.(?:ya?ml|json))", re.IGNORECASE)
_OPERATION_RE = re.compile(r"\b(apply|plan|error|validate|diff|import)\b", re.IGNORECASE)
_SUMMARY_ORDER = ("create", "update", "delete", "conflict", "noop")


def _run_audit_log_report() -> list[dict[str, Any]]:
    """Run Commander audit-log report and return its JSON events."""
    try:
        keeper_exe = resolve_safe_keeper_executable("keeper")
    except (FileNotFoundError, ValueError) as exc:
        raise click.ClickException(f"keeper Commander CLI not found or refused: {exc}") from exc
    try:
        with private_child_cwd() as cwd:
            resolved = km_exec.UserCommandExec.resolve_and_audit(
                [keeper_exe, "audit-log", "report", "--format", "json"],
                cwd=cwd,
            )
            with (
                tempfile.TemporaryFile(mode="w+b") as out_f,
                tempfile.TemporaryFile(mode="w+b") as err_f,
            ):
                proc = km_exec.UserCommandExec.run(
                    resolved,
                    env=child_env_for_private_cwd(),
                    stdin=subprocess.DEVNULL,
                    stdout=out_f.fileno(),
                    stderr=err_f.fileno(),
                    timeout=120,
                )
                if proc.stdout is not None or proc.stderr is not None:
                    stdout_text = (
                        proc.stdout.decode("utf-8", errors="replace")
                        if isinstance(proc.stdout, bytes)
                        else str(proc.stdout or "")
                    )
                    stderr_text = (
                        proc.stderr.decode("utf-8", errors="replace")
                        if isinstance(proc.stderr, bytes)
                        else str(proc.stderr or "")
                    )
                else:
                    out_f.seek(0)
                    err_f.seek(0)
                    stdout_text = out_f.read().decode("utf-8", errors="replace")
                    stderr_text = err_f.read().decode("utf-8", errors="replace")
    except FileNotFoundError as exc:
        raise click.ClickException("keeper Commander CLI not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise click.ClickException("keeper audit-log report timed out") from exc

    if proc.returncode != 0:
        detail = (stderr_text or stdout_text or "audit-log report failed").strip()
        raise click.ClickException(safe_text(redact(detail), mode="plain"))
    try:
        parsed = json.loads(stdout_text or "[]")
    except json.JSONDecodeError as exc:
        raise click.ClickException("keeper audit-log report returned invalid JSON") from exc
    return _coerce_event_list(parsed)


def _coerce_event_list(parsed: Any) -> list[dict[str, Any]]:
    if isinstance(parsed, list):
        return [event for event in parsed if isinstance(event, dict)]
    if isinstance(parsed, dict):
        for key in ("events", "audit_events", "records", "result", "data"):
            value = parsed.get(key)
            if isinstance(value, list):
                return [event for event in value if isinstance(event, dict)]
    return []


def build_history_timeline(
    events: Iterable[Mapping[str, Any]],
    *,
    days: int = 30,
    manifest: str | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Filter Commander audit events into keeper-manifest timeline rows."""
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    cutoff = current - timedelta(days=max(days, 0))
    rows: list[dict[str, Any]] = []

    for event in events:
        if not _is_keeper_manifest_event(event):
            continue
        timestamp = _parse_timestamp(
            _first_present(event, "created", "timestamp", "time", "created_at")
        )
        if timestamp is None or timestamp < cutoff:
            continue
        details = _details(event)
        manifest_path = _manifest_path(event, details)
        if manifest and manifest_path != manifest:
            continue
        operation = _operation(event, details)
        rows.append(
            {
                "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
                "timestamp_text": timestamp.strftime("%Y-%m-%d %H:%M UTC"),
                "operation": operation,
                "manifest": manifest_path,
                "user": _user(event, details),
                "changes_summary": _changes_summary(event, details, operation),
                "source": str(event.get("source") or details.get("source") or ""),
            }
        )

    return sorted(rows, key=lambda row: row["timestamp"], reverse=True)


def render_text(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return "No keeper-manifest audit events found."
    return "\n".join(
        (
            f"{safe_text(row['timestamp_text'], mode='plain')}  "
            f"{safe_text(row['operation'], mode='plain'):<5}  "
            f"{safe_text(row['manifest'], mode='plain'):<24}  "
            f"{safe_text(row['user'], mode='plain'):<18}  "
            f"{safe_text(row['changes_summary'], mode='plain')}"
        ).rstrip()
        for row in rows
    )


def render_json(
    rows: list[dict[str, Any]],
    *,
    days: int,
    manifest: str | None,
) -> str:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[str(row["manifest"])].append(row)
    payload = {
        "schema": "keeper-manifest.history.v1",
        "lookback_days": days,
        "manifest_filter": manifest or "",
        "events": rows,
        "grouped_by_manifest": dict(grouped),
    }
    return json.dumps(payload, indent=2)


def render_csv(rows: list[dict[str, Any]]) -> str:
    fieldnames = [
        "timestamp",
        "operation",
        "manifest",
        "user",
        "changes_summary",
        "source",
    ]
    data_rows = [[row.get(key, "") for key in fieldnames] for row in rows]
    return km_output.render_csv_rows(fieldnames, data_rows).rstrip("\r\n")


def _is_keeper_manifest_event(event: Mapping[str, Any]) -> bool:
    details = _details(event)
    haystack = " ".join(
        str(value)
        for value in (
            event.get("description"),
            event.get("source"),
            event.get("user_agent"),
            event.get("userAgent"),
            event.get("client"),
            event.get("application"),
            event.get("note"),
            event.get("message"),
            details.get("source"),
            details.get("user_agent"),
            details.get("note"),
        )
        if value
    )
    return bool(_KEEPER_MANIFEST_RE.search(haystack))


def _details(event: Mapping[str, Any]) -> dict[str, Any]:
    for key in ("details", "detail", "metadata", "audit_data"):
        value = event.get(key)
        if isinstance(value, dict):
            return dict(value)
        if isinstance(value, str) and value.strip():
            try:
                parsed = json.loads(value)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return parsed
    return {}


def _parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 10_000_000_000:
            seconds /= 1000
        return datetime.fromtimestamp(seconds, tz=UTC)
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = f"{raw[:-1]}+00:00"
    if raw.endswith(" UTC"):
        raw = raw[:-4] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M%z"):
            try:
                parsed = datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _first_present(event: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if event.get(key) not in (None, ""):
            return event[key]
    return None


def _manifest_path(event: Mapping[str, Any], details: Mapping[str, Any]) -> str:
    for source in (details, event):
        for key in ("manifest", "manifest_path", "manifest_file", "path"):
            value = source.get(key)
            if value:
                return str(value)
    text = " ".join(str(value) for value in (event.get("description"), event.get("note")) if value)
    match = _MANIFEST_PATH_RE.search(text)
    return match.group(1) if match else "(unknown)"


def _operation(event: Mapping[str, Any], details: Mapping[str, Any]) -> str:
    value = details.get("operation") or event.get("operation") or event.get("action")
    if value:
        return str(value).upper()
    text = " ".join(
        str(value) for value in (event.get("description"), event.get("message")) if value
    )
    match = _OPERATION_RE.search(text)
    return match.group(1).upper() if match else "APPLY"


def _user(event: Mapping[str, Any], details: Mapping[str, Any]) -> str:
    actor = event.get("actor")
    if isinstance(actor, Mapping):
        for key in ("email", "username", "name"):
            if actor.get(key):
                return str(actor[key])
    for source in (event, details):
        for key in ("username", "user", "email", "actor", "login"):
            value = source.get(key)
            if value:
                return str(value)
    return "-"


def _changes_summary(
    event: Mapping[str, Any],
    details: Mapping[str, Any],
    operation: str,
) -> str:
    explicit = details.get("changes_summary") or details.get("summary_text")
    if explicit:
        return str(explicit)
    summary = details.get("summary") or event.get("summary")
    counts: dict[str, int] = {}
    if isinstance(summary, Mapping):
        for key in _SUMMARY_ORDER:
            try:
                counts[key] = int(summary.get(key, 0) or 0)
            except (TypeError, ValueError):
                counts[key] = 0
    changes = details.get("changes") or event.get("changes")
    if isinstance(changes, list):
        for change in changes:
            if isinstance(change, Mapping):
                kind = str(change.get("kind") or change.get("action") or "").lower()
                if kind:
                    counts[kind] = counts.get(kind, 0) + 1
    parts: list[str] = []
    for key in _SUMMARY_ORDER:
        value = counts.get(key, 0)
        if value <= 0:
            continue
        prefix = "+" if key == "create" else "-" if key == "delete" else ""
        parts.append(f"{prefix}{value} {key.upper()}")
    if parts:
        return ", ".join(parts)
    if operation == "ERROR":
        return "error"
    return "0 changes"


@click.command("history")
@click.option("--manifest", default=None, metavar="TEXT", help="Filter to a manifest path.")
@click.option("--days", type=click.IntRange(min=0), default=30, show_default=True)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json", "csv"], case_sensitive=False),
    default="text",
    show_default=True,
)
@click.option("--json", "as_json", is_flag=True, help="Shortcut for --format json.")
def history_cmd(
    manifest: str | None,
    days: int,
    output_format: str,
    as_json: bool,
) -> None:
    """Show keeper-manifest activity from the Commander audit log."""
    events = _run_audit_log_report()
    rows = build_history_timeline(events, days=days, manifest=manifest)
    fmt = "json" if as_json else output_format.lower()
    if fmt == "json":
        km_output.emit_json_text(render_json(rows, days=days, manifest=manifest))
    elif fmt == "csv":
        km_output.emit_terminal_raw(render_csv(rows))
    else:
        km_output.emit_terminal_raw(render_text(rows))
    sys.exit(0)
