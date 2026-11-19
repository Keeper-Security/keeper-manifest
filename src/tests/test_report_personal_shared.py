"""CLI integration tests for ``keeper-manifest report personal-shared-candidates``.

Tests mock the Commander subprocess layer
(``keeper_manifest.cli._report.runner.run_keeper_batch``) so no live Keeper
installation is required.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main

_NOW_STR = "2024-06-01T12:00:00Z"
# Use a timestamp that is always within the last 30 days relative to the real current time.
_RECENT = (datetime.now(UTC) - timedelta(days=5)).isoformat().replace("+00:00", "Z")


def _run(args: list[str]) -> Any:
    return CliRunner().invoke(main, args, catch_exceptions=False)


# ---------------------------------------------------------------------------
# Fake Commander subprocess wiring
# ---------------------------------------------------------------------------


def _make_fake_batch(
    audit_rows: list[dict[str, Any]],
    record_rows: list[dict[str, Any]],
    sf_rows: list[dict[str, Any]],
) -> Any:
    """Return a ``run_keeper_batch`` monkeypatch that serves canned JSON."""

    def fake(argv: list[str], **_: object) -> str:
        cmd = argv[0]
        if cmd == "audit-report":
            return json.dumps(audit_rows)
        if cmd == "list":
            return json.dumps(record_rows)
        if cmd == "list-sf":
            return json.dumps(sf_rows)
        raise AssertionError(f"Unexpected keeper command: {cmd!r}")

    return fake


def _install(
    monkeypatch: pytest.MonkeyPatch,
    audit: list[dict[str, Any]],
    records: list[dict[str, Any]],
    sf: list[dict[str, Any]],
) -> None:
    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch",
        _make_fake_batch(audit, records, sf),
    )


def _login_record(
    uid: str = "REC001",
    title: str = "My Login",
    sf_uid: str = "",
) -> dict[str, Any]:
    r: dict[str, Any] = {"record_uid": uid, "title": title, "type": "login"}
    if sf_uid:
        r["shared_folder_uid"] = sf_uid
    return r


def _audit_event(uid: str, user: str) -> dict[str, Any]:
    return {"record_uid": uid, "username": user, "created": _RECENT}


# ---------------------------------------------------------------------------
# Default (Rich table) output
# ---------------------------------------------------------------------------


def test_personal_shared_default_table_exit_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [_login_record("R1", "prod-db")]
    _install(monkeypatch, audit=[], records=records, sf=[])
    result = _run(["report", "personal-shared-candidates"])
    assert result.exit_code == 0, result.output


def test_personal_shared_table_shows_candidate(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [_login_record("R1", "prod-db")]
    _install(monkeypatch, audit=[], records=records, sf=[])
    result = _run(["report", "personal-shared-candidates"])
    assert result.exit_code == 0
    assert "prod-db" in result.output


def test_personal_shared_table_no_candidates_message(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [_login_record("R1", "My Gmail", sf_uid="SF1")]
    sf = [{"shared_folder_uid": "SF1", "name": "Personal"}]
    _install(monkeypatch, audit=[], records=records, sf=sf)
    result = _run(["report", "personal-shared-candidates", "--min-score", "4.0"])
    assert result.exit_code == 0
    assert "No candidates" in result.output


# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------


def test_personal_shared_json_flag_emits_envelope(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [_login_record("R1", "prod-db")]
    _install(monkeypatch, audit=[], records=records, sf=[])
    result = _run(["report", "personal-shared-candidates", "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["command"] == "personal-shared-candidates"
    assert "rows" in payload
    assert "meta" in payload


def test_personal_shared_json_meta_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [_login_record("R1", "prod-db")]
    _install(monkeypatch, audit=[], records=records, sf=[])
    result = _run(["report", "personal-shared-candidates", "--json", "--days", "14"])
    payload = json.loads(result.output)
    meta = payload["meta"]
    assert meta["days"] == 14
    assert "min_score" in meta
    assert "total_records_scanned" in meta
    assert "candidates_found" in meta
    assert "checked_at" in meta


def test_personal_shared_json_candidate_has_signals(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [_login_record("R1", "prod-db")]  # personal_root + shared_asset_name + rotation
    _install(monkeypatch, audit=[], records=records, sf=[])
    result = _run(["report", "personal-shared-candidates", "--json", "--min-score", "0"])
    payload = json.loads(result.output)
    rows = payload["rows"]
    assert rows, "Expected at least one candidate row"
    row = rows[0]
    assert "score" in row
    assert "signals" in row
    assert isinstance(row["signals"], list)
    assert row["score"] >= 0


def test_personal_shared_json_empty_vault(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, audit=[], records=[], sf=[])
    result = _run(["report", "personal-shared-candidates", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["rows"] == []
    assert payload["meta"]["total_records_scanned"] == 0
    assert payload["meta"]["candidates_found"] == 0


def test_personal_shared_json_multi_user_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [_login_record("R1", "corp-ssh-key")]
    audit = [_audit_event("R1", "alice@corp"), _audit_event("R1", "bob@corp")]
    _install(monkeypatch, audit=audit, records=records, sf=[])
    result = _run(["report", "personal-shared-candidates", "--json", "--min-score", "0"])
    payload = json.loads(result.output)
    row = next((r for r in payload["rows"] if r.get("record_uid") == "R1"), None)
    assert row is not None
    assert "multi_user_access" in row.get("signals", [])
    assert row["distinct_accessor_count"] == 2


# ---------------------------------------------------------------------------
# CSV output
# ---------------------------------------------------------------------------


def test_personal_shared_csv_flag_emits_csv(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [_login_record("R1", "prod-db")]
    _install(monkeypatch, audit=[], records=records, sf=[])
    result = _run(["report", "personal-shared-candidates", "--csv"])
    assert result.exit_code == 0, result.output
    reader = csv.DictReader(io.StringIO(result.output))
    rows = list(reader)
    assert len(rows) >= 1
    assert "record_uid" in reader.fieldnames  # type: ignore[operator]
    assert "score" in reader.fieldnames  # type: ignore[operator]


def test_personal_shared_csv_empty_vault(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, audit=[], records=[], sf=[])
    result = _run(["report", "personal-shared-candidates", "--csv"])
    assert result.exit_code == 0
    lines = result.output.strip().splitlines()
    assert len(lines) == 1  # header only
    assert "record_uid" in lines[0]


def test_personal_shared_csv_signals_pipe_separated(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [_login_record("R1", "prod-db")]
    _install(monkeypatch, audit=[], records=records, sf=[])
    result = _run(["report", "personal-shared-candidates", "--csv", "--min-score", "0"])
    reader = csv.DictReader(io.StringIO(result.output))
    rows = list(reader)
    assert rows
    signals = rows[0].get("signals", "")
    # Each signal token should not contain commas; they are pipe-separated
    assert "," not in signals


# ---------------------------------------------------------------------------
# --days and --min-score flags
# ---------------------------------------------------------------------------


def test_personal_shared_days_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """--days 7 should be forwarded in the JSON meta."""
    records = [_login_record("R1", "prod-db")]
    _install(monkeypatch, audit=[], records=records, sf=[])
    result = _run(["report", "personal-shared-candidates", "--json", "--days", "7"])
    payload = json.loads(result.output)
    assert payload["meta"]["days"] == 7


def test_personal_shared_min_score_filters_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    """With --min-score 4.0 only records hitting all four signals should appear."""
    records = [
        _login_record("R1", "prod-db"),  # ~3 signals (shared_name, personal_root, rotation)
        _login_record("R2", "My Gmail", sf_uid="SF1"),  # 0 signals when SF is known
    ]
    sf = [{"shared_folder_uid": "SF1", "name": "Personal"}]
    # two-user access for R1
    audit = [_audit_event("R1", "alice@x"), _audit_event("R1", "bob@x")]
    _install(monkeypatch, audit=audit, records=records, sf=sf)

    result_high = _run(["report", "personal-shared-candidates", "--json", "--min-score", "4.0"])
    payload_high = json.loads(result_high.output)
    uids_high = {r["record_uid"] for r in payload_high["rows"]}
    assert "R1" in uids_high  # 4 signals
    assert "R2" not in uids_high

    result_low = _run(["report", "personal-shared-candidates", "--json", "--min-score", "1.0"])
    payload_low = json.loads(result_low.output)
    assert len(payload_low["rows"]) >= 1


# ---------------------------------------------------------------------------
# --quiet flag fingerprints record_uid
# ---------------------------------------------------------------------------


def test_personal_shared_quiet_fingerprints_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    uid = "ZZZZZZZZZZZZZZZZZZZZZZZZZZ"
    records = [_login_record(uid, "prod-db")]
    _install(monkeypatch, audit=[], records=records, sf=[])
    result = _run(["report", "personal-shared-candidates", "--json", "--quiet", "--min-score", "0"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    rows = payload["rows"]
    if rows:
        assert rows[0]["record_uid"] != uid, "Expected UID to be fingerprinted with --quiet"


# ---------------------------------------------------------------------------
# --output flag writes to file
# ---------------------------------------------------------------------------


def test_personal_shared_output_flag_writes_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    records = [_login_record("R1", "prod-db")]
    _install(monkeypatch, audit=[], records=records, sf=[])
    out = tmp_path / "report.json"
    result = _run(["report", "personal-shared-candidates", "--json", "--output", str(out)])
    assert result.exit_code == 0, result.output
    assert result.output == "" or result.output.strip() == ""
    payload = json.loads(out.read_text())
    assert payload["command"] == "personal-shared-candidates"


# ---------------------------------------------------------------------------
# --help is reachable
# ---------------------------------------------------------------------------


def test_personal_shared_help_reachable() -> None:
    result = _run(["report", "personal-shared-candidates", "--help"])
    assert result.exit_code == 0
    assert "personal" in result.output.lower() or "score" in result.output.lower()


def test_c2_01_personal_shared_invokes_valid_commander_verbs_lookback_and_empty_envelope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C2-01: personal-shared-candidates uses pinned Commander verbs, --created lookback, and rowless envelope."""
    from keepercommander.commands.aram import AuditReportCommand
    from keepercommander.commands.record import RecordListCommand, RecordListSfCommand

    seen_argv: list[list[str]] = []

    def fake_batch(argv: list[str], **_: object) -> str:
        seen_argv.append(list(argv))
        if argv[0] == "audit-report":
            ns = AuditReportCommand().get_parser().parse_args(argv[1:])
            assert ns.report_type == "raw"
            assert ns.format == "json"
            assert isinstance(ns.created, str) and ns.created.startswith(">=")
            return json.dumps({"message": "No audit events"})
        if argv[0] == "list":
            ns = RecordListCommand().get_parser().parse_args(argv[1:])
            assert ns.format == "json"
            return json.dumps([_login_record("R1", "prod-db")])
        if argv[0] == "list-sf":
            ns = RecordListSfCommand().get_parser().parse_args(argv[1:])
            assert ns.format == "json"
            return json.dumps({"message": "No shared folders"})
        raise AssertionError(f"Unexpected Commander argv: {argv!r}")

    monkeypatch.setattr("keeper_manifest.cli._report.runner.run_keeper_batch", fake_batch)
    result = _run(["report", "personal-shared-candidates", "--json", "--days", "14"])
    assert result.exit_code == 0, result.output
    assert [cmd[0] for cmd in seen_argv] == ["audit-report", "list", "list-sf"]
    expected_cutoff = (datetime.now(UTC) - timedelta(days=14)).strftime("%Y-%m-%d")
    assert f">={expected_cutoff}" in seen_argv[0]
    payload = json.loads(result.output)
    assert payload["meta"]["total_records_scanned"] == 1
