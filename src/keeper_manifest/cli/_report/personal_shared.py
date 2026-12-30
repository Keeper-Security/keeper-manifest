"""Personal-vault to shared-folder promotion candidate report.

Calls Commander ``get-audit-report``, ``list-records``, and
``shared-folder-list`` to collect raw data, then delegates scoring to
:func:`keeper_manifest.core.personal_shared_analyzer.analyze`.

The report surfaces records whose usage signals (multi-user access, shared-
asset naming, personal-root placement, unprotected rotation targets) suggest
they should be promoted to a shared folder before the record owner departs.
"""

from __future__ import annotations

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

    from keeper_manifest.core.boundaries import output as km_output

    buf = io.StringIO()
    console = Console(file=buf, highlight=False, markup=False)

    if not rows:
        km_output.emit_rich_line(
            f"No candidates found with score >= {min_score:.1f}",
            style="green",
            console=console,
        )
        return buf.getvalue()

    table_rows: list[list[str]] = []
    for row in rows:
        score = float(row.get("score", 0))
        signals = row.get("signals") or []
        table_rows.append(
            [
                f"{score:.1f}",
                str(row.get("title", "")),
                str(row.get("record_type", "")),
                ", ".join(str(s) for s in signals) if signals else "-",
                str(row.get("distinct_accessor_count", 0)),
                str(row.get("record_uid", "")),
            ]
        )

    km_output.emit_rich_table(
        f"Personal->Shared Promotion Candidates  (min-score >= {min_score:.1f})",
        ["Score", "Title", "Type", "Signals", "Accessors", "Record UID"],
        table_rows,
        console=console,
    )
    km_output.emit_rich_segments(
        [
            (str(len(rows)), "bold"),
            (" candidate(s) - promote to shared folders before owner departs", None),
        ],
        console=console,
    )
    return buf.getvalue()


def render_csv(rows: list[dict[str, Any]]) -> str:
    """Render candidates as CSV suitable for spreadsheet handoff."""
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
    from keeper_manifest.core.boundaries import output as km_output

    data_rows: list[list[Any]] = []
    for row in rows:
        values: list[Any] = []
        for field in fieldnames:
            if field == "signals":
                values.append("|".join(str(s) for s in (row.get("signals") or [])))
            else:
                values.append(row.get(field, ""))
        data_rows.append(values)
    return km_output.render_csv_rows(fieldnames, data_rows)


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
