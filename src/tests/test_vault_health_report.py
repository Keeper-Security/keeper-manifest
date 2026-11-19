from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli._report.vault_health import run_vault_health_report
from keeper_manifest.core.errors import CapabilityError


def _run(args: list[str]):
    runner = CliRunner()
    return runner.invoke(main, args, catch_exceptions=False)


def _install_list_records(
    monkeypatch: pytest.MonkeyPatch,
    rows: list[dict[str, Any]] | dict[str, Any],
    *,
    shared_folders: list[dict[str, Any]] | None = None,
    calls: list[list[str]] | None = None,
) -> None:
    sf_payload = [] if shared_folders is None else shared_folders

    def fake_run_keeper_batch(argv: list[str], **_kwargs: object) -> str:
        if calls is not None:
            calls.append(argv)
        if argv[:2] == ["list", "--format"]:
            return json.dumps(rows)
        if argv[:2] == ["list-sf", "--format"]:
            return json.dumps(sf_payload)
        raise AssertionError(f"unexpected keeper argv head: {argv[:4]}")

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", fake_run_keeper_batch
    )


def _healthy_row(uid: str = "AaBbCcDdEeFfGgHhIiJjKk") -> dict[str, Any]:
    return {
        "record_uid": uid,
        "title": "healthy login",
        "type": "login",
        "folder_uid": "user-folder-stable",
        "fields": [{"type": "password", "value": [f"vault-health-password-{uid}"]}],
        "rotation_policy": {"name": "quarterly"},
        "modified": "2999-01-01T00:00:00Z",
    }


def test_vault_health_calls_list_records_and_reports_no_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    _install_list_records(
        monkeypatch,
        [
            _healthy_row("UIDHEALTHY000000000001"),
            {
                "record_uid": "UIDNOPASS000000000001",
                "title": "missing password",
                "type": "login",
                "folder_uid": "user-folder-stable",
                "fields": [{"type": "login", "value": ["svc@example.invalid"]}],
                "rotation_policy": {"name": "quarterly"},
                "modified": "2999-01-01T00:00:00Z",
            },
        ],
        calls=calls,
    )

    result = _run(["report", "vault-health"])

    assert result.exit_code == 0, result.output
    assert calls == [
        ["list", "--format", "json"],
        ["list-sf", "--format", "json"],
    ]
    payload = json.loads(result.output)
    assert payload["command"] == "vault-health"
    assert payload["summary"]["total_records"] == 2
    assert payload["summary"]["flagged_records"] == 1
    assert payload["summary"]["no_password"] == 1
    assert payload["records"][0]["issues"] == ["no_password"]


def test_vault_health_detects_weak_password_indicator_and_omits_password_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = _healthy_row()
    row["weak_password"] = True

    needle = "vault-health-password-" + row["record_uid"]

    _install_list_records(monkeypatch, [row])

    result = _run(["report", "vault-health"])

    assert result.exit_code == 0, result.output
    assert needle not in result.output
    payload = json.loads(result.output)
    assert payload["summary"]["weak_password"] == 1
    assert payload["records"][0]["issues"] == ["weak_password"]


def test_vault_health_flags_records_shared_above_threshold(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = _healthy_row()
    row["shared_users"] = ["a@example.invalid", "b@example.invalid", "c@example.invalid"]
    _install_list_records(monkeypatch, [row])

    result = _run(["report", "vault-health", "--shared-threshold", "2"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["shared_over_threshold"] == 1
    assert payload["records"][0]["shared_user_count"] == 3
    assert payload["records"][0]["issues"] == ["shared_over_threshold"]


def test_vault_health_flags_missing_rotation_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = _healthy_row()
    row.pop("rotation_policy")
    _install_list_records(monkeypatch, [row])

    result = _run(["report", "vault-health"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["no_rotation_policy"] == 1
    assert payload["records"][0]["issues"] == ["no_rotation_policy"]


def test_vault_health_flags_stale_records_with_fixed_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = _healthy_row()
    row["modified"] = "2026-01-01T00:00:00Z"
    _install_list_records(monkeypatch, [row])

    payload = run_vault_health_report(
        shared_threshold=10,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
        now=datetime(2026, 4, 29, tzinfo=UTC),
    )

    assert payload["summary"]["stale"] == 1
    assert payload["records"][0]["issues"] == ["stale"]
    assert payload["records"][0]["modified_at"] == "2026-01-01T00:00:00Z"


def test_vault_health_accepts_object_wrapped_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = _healthy_row()
    row["password_strength"] = "weak"
    _install_list_records(monkeypatch, {"records": [row]})

    result = _run(["report", "vault-health"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["weak_password"] == 1


def test_vault_health_empty_list_returns_clean_summary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_list_records(monkeypatch, [])
    payload = run_vault_health_report(
        shared_threshold=10,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
        now=datetime(2026, 4, 29, tzinfo=UTC),
    )
    assert payload["summary"]["total_records"] == 0
    assert payload["summary"]["flagged_records"] == 0
    assert payload["records"] == []
    for issue in (
        "no_password",
        "weak_password",
        "reused_password",
        "shared_over_threshold",
        "no_rotation_policy",
        "stale",
        "orphan",
    ):
        assert payload["summary"][issue] == 0


def test_vault_health_weak_password_adds_flagged_record_while_clean_vault_has_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """More posture issues when a row carries weak-password markers vs all-clean rows."""
    clean_a = _healthy_row("UIDCLEAN00000000000001")
    clean_b = _healthy_row("UIDCLEAN00000000000002")
    _install_list_records(monkeypatch, [clean_a, clean_b])
    baseline = run_vault_health_report(
        shared_threshold=10,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
        now=datetime(2026, 4, 29, tzinfo=UTC),
    )
    weak_row = _healthy_row("UIDWEAK000000000000001")
    weak_row["breachwatch_status"] = "at risk"
    _install_list_records(monkeypatch, [clean_a, weak_row])
    degraded = run_vault_health_report(
        shared_threshold=10,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
        now=datetime(2026, 4, 29, tzinfo=UTC),
    )
    assert baseline["summary"]["flagged_records"] == 0
    assert baseline["summary"]["weak_password"] == 0
    assert degraded["summary"]["weak_password"] == 1
    assert degraded["summary"]["flagged_records"] == 1


def test_vault_health_report_envelope_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_list_records(monkeypatch, [])
    payload = run_vault_health_report(
        shared_threshold=3,
        stale_days=30,
        quiet=True,
        sanitize_uids=True,
        now=datetime(2026, 5, 1, tzinfo=UTC),
    )
    assert set(payload) == {
        "keeper_manifest_report_version",
        "command",
        "summary",
        "records",
        "meta",
    }
    assert payload["keeper_manifest_report_version"] == 1
    assert payload["command"] == "vault-health"
    meta = payload["meta"]
    assert meta["shared_threshold"] == 3
    assert meta["stale_days"] == 30
    assert meta["quiet"] is True
    assert meta["sanitize_uids"] is True
    assert "checked_at" in meta
    assert meta["shared_folders"] == []


def test_vault_health_non_json_stdout_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run_keeper_batch(_argv: list[str], **_kwargs: object) -> str:
        return "not valid json"

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", fake_run_keeper_batch
    )
    with pytest.raises(CapabilityError) as exc_info:
        run_vault_health_report(
            shared_threshold=10,
            stale_days=90,
            quiet=False,
            sanitize_uids=False,
        )
    assert "non-JSON" in exc_info.value.reason


def test_vault_health_json_object_without_record_lists_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # No top-level list keys; avoid inner `[...]` blobs that extract_json_array_stdout
    # would peel off as the record payload.
    wrapped = {"unexpected": {"record_uid": "x"}}

    def fake_run_keeper_batch(_argv: list[str], **_kwargs: object) -> str:
        return json.dumps(wrapped)

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", fake_run_keeper_batch
    )
    with pytest.raises(CapabilityError) as exc_info:
        run_vault_health_report(
            shared_threshold=10,
            stale_days=90,
            quiet=False,
            sanitize_uids=False,
        )
    assert "did not contain records/items/rows/data" in exc_info.value.reason


def test_vault_health_quiet_fingerprints_record_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    uid = "ZzYyXxWwVvUuTtSsRrQqPp"
    row = _healthy_row(uid)
    row.pop("rotation_policy")
    _install_list_records(monkeypatch, [row])

    result = _run(["report", "vault-health", "--quiet"])

    assert result.exit_code == 0, result.output
    assert uid not in result.output
    payload = json.loads(result.output)
    assert payload["records"][0]["record_uid"].startswith("<uid:")


def test_report_help_lists_all_report_commands() -> None:
    result = _run(["report", "--help"])

    assert result.exit_code == 0, result.output
    for name in (
        "password-report",
        "compliance-report",
        "security-audit-report",
        "vault-health",
        "ksm-usage",
        "team-report",
        "role-report",
    ):
        assert name in result.output
    assert "Weak-password rows" in result.output
    assert "Vault posture findings" in result.output


def test_ksm_usage_default_mock_exits_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    # Force mock even when operator shell exports KEEPER_MANIFEST_PROVIDER.
    monkeypatch.setenv("KEEPER_MANIFEST_PROVIDER", "mock")
    result = _run(["--provider", "mock", "report", "ksm-usage"])

    assert result.exit_code == 0, result.output
    assert "KSM Usage" in result.output
    assert "0 apps, 0 keys" in result.output


def test_km10_metadata_only_commander_list_rows_report_unknown_not_false_positive_issues(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-10: Commander RecordListCommand JSON rows omit password/rotation fields -> unknown, not false positives."""
    metadata_only_rows = [
        {
            "record_uid": "MetaRecUid000000000001",
            "type": "login",
            "title": "Prod Bastion",
            "description": "SSH login",
            "shared": False,
            "record_category": "v3",
        },
        {
            "record_uid": "MetaRecUid000000000002",
            "type": "pamMachine",
            "title": "Prod DB Host",
            "description": "Database server",
            "shared": True,
            "record_category": "pam",
        },
    ]
    _install_list_records(monkeypatch, metadata_only_rows)

    payload = run_vault_health_report(
        shared_threshold=10,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
    )
    for rec in payload["records"]:
        assert "no_password" not in rec["issues"]
        assert "no_rotation_policy" not in rec["issues"]
    assert payload["summary"]["total_records"] == 2
    assert payload["summary"]["evaluated"] == 0
    assert payload["summary"]["unknown"] == 2
    assert payload["summary"]["no_password"] == 0
    assert payload["summary"]["no_rotation_policy"] == 0


def test_km13_vault_health_observation_distinguishes_verified_empty_vs_partial_list_sf_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-13: vault-health preserves top-level envelope, marks verified_empty only when both list and list-sf succeed empty, and keeps partial rows when list-sf fails."""
    # 1. Both list and list-sf succeed empty -> complete + verified_empty=True.
    _install_list_records(monkeypatch, [], shared_folders=[])
    clean_empty = run_vault_health_report(
        shared_threshold=10,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
    )
    assert set(clean_empty) == {
        "keeper_manifest_report_version",
        "command",
        "summary",
        "records",
        "meta",
    }
    obs_clean = clean_empty["meta"].get("observation")
    assert isinstance(obs_clean, dict), "meta.observation missing from vault-health"
    assert obs_clean["status"] == "complete"
    assert obs_clean["verified_empty"] is True
    assert obs_clean["degraded_sources"] == []

    # 2. list succeeds with 1 flagged record, list-sf raises CapabilityError -> keeps record row with status="partial", verified_empty=False!
    row = _healthy_row("UIDPARTIALSF0000000001")
    row["weak_password"] = True

    def partial_batch(argv: list[str], **_kw: object) -> str:
        if argv[:2] == ["list", "--format"]:
            return json.dumps([row])
        raise CapabilityError(reason="list-sf denied", next_action="grant permission")

    monkeypatch.setattr("keeper_manifest.cli._report.runner.run_keeper_batch", partial_batch)
    partial_payload = run_vault_health_report(
        shared_threshold=10,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
    )
    assert partial_payload["summary"]["flagged_records"] == 1
    assert partial_payload["records"][0]["issues"] == ["weak_password"]
    obs_partial = partial_payload["meta"].get("observation")
    assert isinstance(obs_partial, dict)
    assert obs_partial["status"] == "partial"
    assert obs_partial["verified_empty"] is False
    assert "list-sf" in obs_partial["degraded_sources"]

    # 3. list succeeds empty, list-sf fails -> 0 records, MUST NOT mark verified_empty!
    def zero_records_sf_failed(argv: list[str], **_kw: object) -> str:
        if argv[:2] == ["list", "--format"]:
            return "[]"
        raise CapabilityError(reason="list-sf denied", next_action="grant permission")

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", zero_records_sf_failed
    )
    unverified_empty = run_vault_health_report(
        shared_threshold=10,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
    )
    assert unverified_empty["summary"]["total_records"] == 0
    obs_unverified = unverified_empty["meta"].get("observation")
    assert isinstance(obs_unverified, dict)
    assert obs_unverified["status"] == "partial"
    assert obs_unverified["verified_empty"] is False


def test_km13_r2_vault_health_error_envelope_and_malformed_rows_refuse_verified_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C2A-OBS-04: vault-health never claims complete/verified_empty on {"records": [], "error": "denied"} or malformed scalar rows."""
    _install_list_records(monkeypatch, {"records": [], "error": "denied"}, shared_folders=[])
    denied_payload = run_vault_health_report(
        shared_threshold=10,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
    )
    assert denied_payload["summary"]["total_records"] == 0
    obs_denied = denied_payload["meta"]["observation"]
    assert obs_denied["status"] in ("failed", "partial")
    assert obs_denied["verified_empty"] is False
    assert "list" in obs_denied["degraded_sources"]

    # Partial error envelope with 1 valid row retains the row with status="partial", verified_empty=False!
    row = _healthy_row("UIDPARTIALERR000000001")
    row["weak_password"] = True
    _install_list_records(
        monkeypatch,
        {"records": [row], "error": "page 2 denied"},
        shared_folders=[],
    )
    partial_err = run_vault_health_report(
        shared_threshold=10,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
    )
    assert partial_err["summary"]["flagged_records"] == 1
    assert partial_err["meta"]["observation"]["status"] == "partial"
    assert partial_err["meta"]["observation"]["verified_empty"] is False
