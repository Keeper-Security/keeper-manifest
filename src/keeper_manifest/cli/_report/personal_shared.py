"""Personal-vault to shared-folder promotion candidate report.

Calls Commander ``get-audit-report``, ``list-records``, and
``shared-folder-list`` to collect raw data, then delegates scoring to
:func:`keeper_manifest.core.personal_shared_analyzer.analyze`.

The report surfaces records whose usage signals (multi-user access, shared-
asset naming, personal-root placement, unprotected rotation targets) suggest
they should be promoted to a shared folder before the record owner departs.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import keeper_manifest.cli._report.runner as keeper_runner
from keeper_manifest.cli._report.common import build_envelope, prepare_report_rows
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.personal_shared_analyzer import analyze

_AUDIT_COMMAND = "audit-report"
_LIST_RECORDS_COMMAND = "list"
_SF_COMMAND = "list-sf"


def run_personal_shared_candidates(
    *,
    days: int,
    min_score: float,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None = None,
    config_file: str | None = None,
    password: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Detect personal-vault records exhibiting shared-secret behaviour.

    Calls ``audit-report``, ``list``, and ``list-sf`` via the Commander CLI
    subprocess wrapper, then scores each record with the four-signal analyzer.
    Returns a Keeper Manifest JSON envelope.

    Args:
        days: Audit lookback window.
        min_score: Minimum combined signal score to include (0.0-4.0).
        quiet: Fingerprint record_uid values instead of emitting raw UIDs.
        sanitize_uids: Fingerprint UID-like substrings across all string fields.
        keeper_bin: Path to the ``keeper`` binary; falls back to ``$KEEPER_BIN``
            or ``keeper`` on PATH.
        config_file: Commander ``--config`` path; falls back to ``$KEEPER_CONFIG``.
        password: Commander password; falls back to ``$KEEPER_PASSWORD``.
        now: Override UTC now for deterministic tests.
    """
    ref_now = now or datetime.now(UTC)
    cutoff_date = (ref_now - timedelta(days=days)).strftime("%Y-%m-%d")
    audit_raw = keeper_runner.run_keeper_batch(
        [
            _AUDIT_COMMAND,
            "--report-type",
            "raw",
            "--created",
            f">={cutoff_date}",
            "--format",
            "json",
        ],
        keeper_bin=keeper_bin,
        config_file=config_file,
        password=password,
    )
    records_raw = keeper_runner.run_keeper_batch(
        [_LIST_RECORDS_COMMAND, "--format", "json"],
        keeper_bin=keeper_bin,
        config_file=config_file,
        password=password,
    )
    sf_raw = keeper_runner.run_keeper_batch(
        [_SF_COMMAND, "--format", "json"],
        keeper_bin=keeper_bin,
        config_file=config_file,
        password=password,
    )

    audit_events = _parse_json_list(audit_raw, command=_AUDIT_COMMAND)
    records = _parse_json_list(records_raw, command=_LIST_RECORDS_COMMAND)
    shared_folders = _parse_json_list(sf_raw, command=_SF_COMMAND)

    candidates = analyze(
        audit_events=audit_events,
        records=records,
        shared_folders=shared_folders,
        days=days,
        min_score=min_score,
        now=now,
    )

    checked_at = (now or datetime.now(UTC)).isoformat().replace("+00:00", "Z")
    rows: list[dict[str, Any]] = [c.as_dict() for c in candidates]
    sanitized_rows = prepare_report_rows(
        rows,
        sanitize_uids=sanitize_uids,
        quiet=quiet,
        fingerprint_keys=("record_uid",),
    )
    return build_envelope(
        command="personal-shared-candidates",
        rows=sanitized_rows,
        meta={
            "days": days,
            "min_score": min_score,
            "quiet": quiet,
            "sanitize_uids": sanitize_uids,
            "total_records_scanned": len(records),
            "candidates_found": len(candidates),
            "checked_at": checked_at,
        },
    )


# ---------------------------------------------------------------------------
# Renderers (Rich table / CSV) - kept here so tests can import them directly
# ---------------------------------------------------------------------------


def render_table(rows: list[dict[str, Any]], *, min_score: float) -> str:
    """Render a Rich table of promotion candidates.  Returns a plain string."""
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    buf = io.StringIO()
    console = Console(file=buf, highlight=False, markup=True)

    if not rows:
        console.print(f"[green]No candidates found with score ≥ {min_score:.1f}[/green]")
        return buf.getvalue()

    table = Table(
        title=f"Personal→Shared Promotion Candidates  (min-score ≥ {min_score:.1f})",
        show_lines=False,
    )
    table.add_column("Score", justify="right", no_wrap=True)
    table.add_column("Title")
    table.add_column("Type")
    table.add_column("Signals")
    table.add_column("Accessors", justify="right")
    table.add_column("Record UID")

    from keeper_manifest.core.safe_text import safe_rich_text

    for row in rows:
        score = float(row.get("score", 0))
        style = "bold red" if score >= 3.0 else "yellow" if score >= 2.0 else "dim"
        signals = row.get("signals") or []
        table.add_row(
            Text(f"{score:.1f}", style=style),
            safe_rich_text(row.get("title", "")),
            safe_rich_text(row.get("record_type", "")),
            safe_rich_text(", ".join(signals)) if signals else "-",
            str(row.get("distinct_accessor_count", 0)),
            safe_rich_text(row.get("record_uid", "")),
        )

    console.print(table)
    console.print(
        f"[bold]{len(rows)}[/bold] candidate(s) - promote to shared folders before owner departs"
    )
    return buf.getvalue()


def render_csv(rows: list[dict[str, Any]]) -> str:
    """Render candidates as CSV suitable for spreadsheet handoff."""
    buf = io.StringIO()
    fieldnames = [
        "record_uid",
        "title",
        "record_type",
        "score",
        "signals",
        "distinct_accessor_count",
        "in_personal_root",
        "has_rotation_signal",
        "record_url",
    ]
    from keeper_manifest.core.safe_text import safe_csv_cell

    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        flat = {k: safe_csv_cell(v) for k, v in row.items()}
        flat["signals"] = safe_csv_cell("|".join(str(s) for s in (row.get("signals") or [])))
        writer.writerow(flat)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Internal parse helper
# ---------------------------------------------------------------------------


def _parse_json_list(raw: str, *, command: str) -> list[dict[str, Any]]:
    """Extract a JSON array from Commander stdout; tolerate wrapped objects.

    Applies the shared report stdout size guard before any JSON extraction
    or parse so a runaway Commander output cannot force unbounded scans.
    On parse failure, the returned ``head`` context is itself redacted to
    avoid leaking secrets when Commander emits noise interleaved with data.
    """
    from keeper_manifest.cli._report.common import ensure_report_stdout_within_limit
    from keeper_manifest.core.redact import redact

    ensure_report_stdout_within_limit(raw or "", command=command)
    text = keeper_runner.extract_json_array_stdout(raw)
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        head_raw = (raw or "")[:400]
        head_safe = redact(head_raw)
        raise CapabilityError(
            reason=f"{command} returned non-JSON stdout: {exc}",
            context={"head": head_safe if isinstance(head_safe, str) else str(head_safe)},
            next_action=f"run `keeper {command} --format json` manually and inspect output",
        ) from exc
    if isinstance(parsed, list):
        return [item if isinstance(item, dict) else {"value": item} for item in parsed]
    if isinstance(parsed, dict):
        for key in ("records", "items", "rows", "data", "audit_events", "events", "results"):
            val = parsed.get(key)
            if isinstance(val, list):
                return [item if isinstance(item, dict) else {"value": item} for item in val]
        if "message" in parsed and not any(
            k in parsed for k in ("record_uid", "shared_folder_uid", "uid", "username")
        ):
            return []
        return [parsed]
    return []
