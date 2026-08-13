"""Direct tests for extracted ``keeper_manifest.cli.main`` dispatch helpers."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner

cli_main = importlib.import_module("keeper_manifest.cli.main")


def _context() -> click.Context:
    ctx = click.Context(cli_main.main)
    ctx.obj = {"provider": "mock", "renderer": _Renderer()}
    return ctx


class _Renderer:
    def render_plan(self, _plan: object) -> str:
        return "PLAN"

    def render_diff(self, _plan: object) -> str:
        return "DIFF"


def test_dispatch_main_populates_click_context(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli_main, "configure_json_logging", lambda: None)
    monkeypatch.setattr(cli_main, "set_correlation_id", lambda: "cid-1")
    events: list[dict[str, Any]] = []
    monkeypatch.setattr(cli_main, "log_event", lambda *_args, **kwargs: events.append(kwargs))

    with click.Context(cli_main.main) as ctx:
        ctx.invoked_subcommand = "doctor"
        cli_main._dispatch_main(ctx, "commander", "FOLDER_UID")

    assert ctx.obj["provider"] == "commander"
    assert ctx.obj["folder_uid"] == "FOLDER_UID"
    assert ctx.obj["correlation_id"] == "cid-1"
    assert events[-1]["command"] == "doctor"


def test_dispatch_plan_renders_text_and_exits(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    plan = object()
    monkeypatch.setattr(cli_main, "_build_plan", lambda *_args, **_kwargs: plan)
    monkeypatch.setattr(cli_main, "_exit_from_plan", lambda _plan: cli_main.EXIT_CHANGES)
    monkeypatch.setattr(cli_main, "_plan_to_dict", lambda _plan: {"summary": {"create": 1}})
    monkeypatch.setattr(cli_main, "log_event", lambda *_args, **_kwargs: None)

    with pytest.raises(SystemExit) as exc:
        cli_main._dispatch_plan(_context(), Path("manifest.yml"), False, False, None, None)

    assert exc.value.code == cli_main.EXIT_CHANGES
    assert capsys.readouterr().out == "PLAN\n"


def test_dispatch_diff_renders_diff_and_exits(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    plan = object()
    monkeypatch.setattr(cli_main, "_build_plan", lambda *_args, **_kwargs: plan)
    monkeypatch.setattr(cli_main, "_exit_from_plan", lambda _plan: cli_main.EXIT_OK)
    monkeypatch.setattr(cli_main, "log_event", lambda *_args, **_kwargs: None)

    with pytest.raises(SystemExit) as exc:
        cli_main._dispatch_diff(_context(), Path("manifest.yml"), False)

    assert exc.value.code == cli_main.EXIT_OK
    assert capsys.readouterr().out == "DIFF\n"


def test_plan_workflow_mock_accepts_device_approval_dispatch_plumbing(tmp_path: Path) -> None:
    manifest = tmp_path / "workflow.yaml"
    manifest.write_text(
        "schema: keeper-workflow.v1\n"
        "approvers:\n"
        "  - uid_ref: approver.admin\n"
        "    name: Lab Admin\n"
        "    email: admin@example.com\n"
        "workflows:\n"
        "  - uid_ref: wf.lab\n"
        "    name: Lab workflow\n"
        "    resource_uid_ref: REC_UID\n"
        "    approver_uid_refs:\n"
        "      - keeper-workflow:approvers:approver.admin\n",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        cli_main.main,
        ["--provider", "mock", "plan", str(manifest), "--json"],
        catch_exceptions=False,
    )

    assert result.exit_code == cli_main.EXIT_CHANGES, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["create"] == 2


def test_plan_siem_does_not_call_generic_discover(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = tmp_path / "siem.yaml"
    manifest.write_text(
        "schema: keeper-siem.v1\n"
        "name: test-siem\n"
        "alerts:\n"
        "  - uid_ref: alert.login\n"
        "    name: Login alert\n",
        encoding="utf-8",
    )

    class Provider:
        def __init__(self, _manifest_name: str) -> None:
            pass

        def discover(self) -> list[object]:
            raise AssertionError("generic discover should not run for keeper-siem.v1")

    monkeypatch.setattr(cli_main, "MockProvider", Provider)

    result = CliRunner().invoke(
        cli_main.main,
        ["--provider", "mock", "plan", str(manifest), "--json"],
        catch_exceptions=False,
    )

    assert result.exit_code == cli_main.EXIT_CHANGES, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["create"] == 1


def test_apply_siem_sinks_routes_mock_exit_zero(tmp_path: Path) -> None:
    """keeper-siem.v1 declaration catalogue rows must not become exit-5 errors."""
    manifest = tmp_path / "siem.yaml"
    manifest.write_text(
        "schema: keeper-siem.v1\n"
        "name: lab-siem\n"
        "sinks:\n"
        "  - uid_ref: sink.splunk\n"
        "    name: Splunk HEC\n"
        "    type: splunk\n"
        "    endpoint: https://splunk.example.test/hec\n"
        "routes:\n"
        "  - uid_ref: route.auth\n"
        "    event_type_patterns: [login_*]\n"
        "    sink_uid_refs: [sink.splunk]\n"
        "alerts:\n"
        "  - uid_ref: alert.login\n"
        "    name: Login alert\n",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        cli_main.main,
        [
            "--provider",
            "mock",
            "apply",
            "--auto-approve",
            "--allow-plaintext-credentials",
            str(manifest),
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == cli_main.EXIT_OK, result.output
    assert "siem_sink" in result.output
    assert "noop" in result.output


def test_dispatch_run_commander_rejects_mock_provider(capsys: Any) -> None:
    with pytest.raises(SystemExit) as exc:
        cli_main._dispatch_run_commander(_context(), False, False, ("whoami",))

    assert exc.value.code == cli_main.EXIT_CAPABILITY
    assert "requires --provider commander" in capsys.readouterr().err


def test_live_smoke_writes_transcript_success(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.cli._live import runbook
    from keeper_manifest.cli._live.transcript import Phase

    def fake_iter_default_phases(**_kwargs: Any):
        yield Phase(
            name="apply",
            status="ok",
            elapsed_ms=7,
            details={"record_uid": "ABCDEFGHIJKLMNOPQRSTUV"},
        )

    monkeypatch.setattr(runbook, "make_workdir_cleanup", lambda **_kwargs: lambda: None)
    monkeypatch.setattr(runbook, "iter_default_phases", fake_iter_default_phases)
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("schema: pam-environment.v1\nname: smoke\n", encoding="utf-8")
    evidence = tmp_path / "evidence" / "smoke.json"

    result = CliRunner().invoke(
        cli_main.main,
        [
            "live-smoke",
            "--ksm-record-uid",
            "KSM_RECORD",
            "--manifest",
            str(manifest),
            "--workdir",
            str(tmp_path / "work"),
            "--evidence-out",
            str(evidence),
            "--schema-family",
            "pam-environment",
            "--schema-version",
            "v1",
            "--commander-pin",
            "abcdef1234567890",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == cli_main.EXIT_OK
    payload = json.loads(evidence.read_text(encoding="utf-8"))
    assert payload["commander_pin"] == "abcdef12..."
    assert payload["summary"] == {"failed": 0, "ok": 1, "skipped": 0, "total_phases": 1}
    assert payload["phases"][0]["details"]["record_uid"] != "ABCDEFGHIJKLMNOPQRSTUV"
    assert "[live-smoke] apply: ok (7ms)" in result.output


def test_live_smoke_secret_leak_check_removes_evidence_and_exits_generic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.cli._live import runbook, transcript
    from keeper_manifest.cli._live.transcript import Phase

    def fake_iter_default_phases(**_kwargs: Any):
        yield Phase(name="apply", status="ok", elapsed_ms=1)

    monkeypatch.setattr(runbook, "make_workdir_cleanup", lambda **_kwargs: lambda: None)
    monkeypatch.setattr(runbook, "iter_default_phases", fake_iter_default_phases)
    monkeypatch.setattr(transcript, "secret_leak_check", lambda *_args, **_kwargs: ["leak"])
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("schema: pam-environment.v1\nname: smoke\n", encoding="utf-8")
    evidence = tmp_path / "evidence" / "smoke.json"

    result = CliRunner().invoke(
        cli_main.main,
        [
            "live-smoke",
            "--ksm-record-uid",
            "KSM_RECORD",
            "--manifest",
            str(manifest),
            "--workdir",
            str(tmp_path / "work"),
            "--evidence-out",
            str(evidence),
            "--schema-family",
            "pam-environment",
            "--commander-pin",
            "pin",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == cli_main.EXIT_GENERIC
    assert not evidence.exists()
    assert "SECRET LEAK DETECTED" in result.output
