"""Direct tests for extracted ``keeper_manifest.cli.main`` dispatch helpers."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

import click
import pytest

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


def test_dispatch_run_commander_rejects_mock_provider(capsys: Any) -> None:
    with pytest.raises(SystemExit) as exc:
        cli_main._dispatch_run_commander(_context(), False, False, ("whoami",))

    assert exc.value.code == cli_main.EXIT_CAPABILITY
    assert "requires --provider commander" in capsys.readouterr().err
