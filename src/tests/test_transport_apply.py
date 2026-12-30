"""Tests for transport apply command paths."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_mixins import transport as transport_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_service_mode", False)
    setattr(provider, "_bin", "keeper")
    setattr(provider, "_bin_path", "keeper")
    setattr(provider, "_config", None)
    setattr(provider, "_password", None)
    setattr(provider, "_service_timeout", 5)
    monkeypatch.setattr(provider, "_can_attempt_in_process_login", lambda: False)
    return provider


def test_apply_transport_service_mode_dispatch_returns_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    setattr(provider, "_service_mode", True)
    monkeypatch.setattr(provider, "_run_service_mode_cmd", lambda args: "service-output")

    assert provider._run_cmd(["whoami"]) == "service-output"


def test_apply_transport_subprocess_returns_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)
    seen: list[list[str]] = []

    def _run(args: list[str], **_kwargs: object) -> SimpleNamespace:
        seen.append(args)
        return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")

    monkeypatch.setattr(transport_mixin.subprocess, "run", _run)

    assert provider._run_cmd(["whoami"]) == "ok\n"
    assert seen == [["keeper", "--batch-mode", "--", "whoami"]]


def test_apply_transport_subprocess_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    monkeypatch.setattr(
        transport_mixin.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=1, stdout="", stderr="boom"),
    )

    with pytest.raises(CapabilityError, match="keeper whoami failed"):
        provider._run_cmd(["whoami"])
