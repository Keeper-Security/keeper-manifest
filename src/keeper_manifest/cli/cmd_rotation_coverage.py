"""``keeper-manifest rotation-coverage`` command."""

from __future__ import annotations

import html
import json
import os
import sys
from typing import Any

import click

from keeper_manifest.cli._report import runner as keeper_runner
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import redact
from keeper_manifest.core.safe_text import safe_text

EXIT_OK = 0
EXIT_GENERIC = 1


@click.command("rotation-coverage")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json", "html"]),
    default="text",
    show_default=True,
)
@click.option("--threshold", type=click.IntRange(min=0, max=100), default=None)
def rotation_coverage_cmd(output_format: str, threshold: int | None) -> None:
    """Report PAM resources with and without rotation policies."""
    try:
        payload = run_commander_json(["pam", "rotation", "info", "--format", "json"])
        rows = build_coverage_rows(payload)
        summary = coverage_summary(rows)
    except CapabilityError as exc:
        click.echo(f"provider error: {safe_text(redact(str(exc)), mode='plain')}", err=True)
        sys.exit(EXIT_GENERIC)
    except Exception as exc:  # noqa: BLE001
        click.echo(f"error: {safe_text(redact(str(exc)), mode='plain')}", err=True)
        sys.exit(EXIT_GENERIC)

    if output_format == "json":
        km_output.emit_json(
            {"summary": summary, "rows": rows, "uncovered": _uncovered(rows)}, indent=2
        )
    elif output_format == "html":
        km_output.emit_terminal_raw(_render_html(summary, rows))
    else:
        _render_text(summary, rows)

    if threshold is not None and summary["coverage_percent"] < threshold:
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)


def run_commander_json(argv: list[str]) -> Any:
    raw = keeper_runner.run_keeper_batch(
        argv,
        keeper_bin=os.environ.get("KEEPER_BIN"),
        config_file=os.environ.get("KEEPER_CONFIG"),
        password=os.environ.get("KEEPER_PASSWORD"),
    )
    return json.loads(keeper_runner.extract_json_array_stdout(raw) or "[]")


def build_coverage_rows(payload: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in _coerce_list(payload):
        if not isinstance(item, dict):
            continue
        enabled = _rotation_enabled(item)
        rows.append(
            {
                "resource_uid": _first_text(item, ("resource_uid", "uid", "record_uid")),
                "resource": _first_text(item, ("resource", "resource_name", "name", "title"))
                or _first_text(item, ("resource_uid", "uid", "record_uid")),
                "gateway": _first_text(item, ("gateway", "gateway_name", "gateway_uid")),
                "rotation_enabled": enabled,
                "last_rotation": _first_text(
                    item, ("last_rotation", "last_rotated", "lastRotated")
                ),
                "schedule": _first_text(item, ("schedule", "rotation_schedule", "cron")),
                "resource_type": _first_text(item, ("resource_type", "type")) or "unknown",
            }
        )
    return sorted(
        rows, key=lambda row: (not row["rotation_enabled"], row["resource_type"], row["resource"])
    )


def coverage_summary(rows: list[dict[str, Any]]) -> dict[str, int]:
    total = len(rows)
    covered = sum(1 for row in rows if row["rotation_enabled"])
    percent = round((covered / total) * 100) if total else 0
    return {"covered": covered, "total": total, "coverage_percent": percent}


def _render_text(summary: dict[str, int], rows: list[dict[str, Any]]) -> None:

    km_output.emit_terminal(
        f"{summary['covered']}/{summary['total']} PAM resources have rotation enabled "
        f"({summary['coverage_percent']}%)"
    )
    if rows:
        click.echo("resource | gateway | rotation_enabled | last_rotation | schedule")
    for row in rows:
        km_output.emit_terminal(
            f"{safe_text(row['resource'], mode='plain')} | "
            f"{safe_text(row['gateway'], mode='plain')} | "
            f"{row['rotation_enabled']} | "
            f"{safe_text(row['last_rotation'], mode='plain')} | "
            f"{safe_text(row['schedule'], mode='plain')}"
        )
    uncovered = _uncovered(rows)
    if uncovered:
        click.echo("Uncovered:")
        for row in uncovered:
            click.echo(
                f"  {safe_text(row['resource_type'], mode='plain')} "
                f"{safe_text(row['resource'], mode='plain')} "
                f"({safe_text(row['resource_uid'], mode='plain')})"
            )


def _render_html(summary: dict[str, int], rows: list[dict[str, Any]]) -> str:
    body_rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(safe_text(row['resource_uid'], mode='plain'))}</td>"
        f"<td>{html.escape(safe_text(row['resource'], mode='plain'))}</td>"
        f"<td>{html.escape(safe_text(row['gateway'], mode='plain'))}</td>"
        f"<td>{str(row['rotation_enabled']).lower()}</td>"
        f"<td>{html.escape(safe_text(row['last_rotation'], mode='plain'))}</td>"
        f"<td>{html.escape(safe_text(row['schedule'], mode='plain'))}</td>"
        "</tr>"
        for row in rows
    )
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Keeper Manifest Rotation Coverage</title></head>
<body>
<h1>Rotation Coverage</h1>
<p>{summary["covered"]}/{summary["total"]} PAM resources have rotation enabled ({summary["coverage_percent"]}%)</p>
<table>
<thead><tr><th>UID</th><th>Resource</th><th>Gateway</th><th>Enabled</th><th>Last rotation</th><th>Schedule</th></tr></thead>
<tbody>
{body_rows}
</tbody>
</table>
</body>
</html>"""


def _uncovered(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        [row for row in rows if not row["rotation_enabled"]],
        key=lambda row: (row["resource_type"], row["resource"]),
    )


def _rotation_enabled(item: dict[str, Any]) -> bool:
    if "rotation_enabled" in item:
        return bool(item["rotation_enabled"])
    if "enabled" in item:
        return bool(item["enabled"])
    status = str(item.get("status") or item.get("rotation_status") or "").lower()
    if status in {"enabled", "active", "on"}:
        return True
    return bool(item.get("schedule") or item.get("rotation_schedule") or item.get("policy_uid"))


def _coerce_list(payload: Any) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("rows", "resources", "records", "data", "result"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
        return [payload]
    return []


def _first_text(row: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


__all__ = [
    "build_coverage_rows",
    "coverage_summary",
    "rotation_coverage_cmd",
    "run_commander_json",
]
