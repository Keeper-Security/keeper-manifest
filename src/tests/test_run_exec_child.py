"""Tests for keeper-manifest run child exec wrapper."""

from __future__ import annotations

import os

import pytest

from keeper_manifest.cli._run.exec_child import exec_child
from keeper_manifest.core.errors import CapabilityError


def test_exec_child_rejects_empty_command() -> None:
    with pytest.raises(CapabilityError, match="child command is empty"):
        exec_child([], {})


def test_exec_child_rejects_missing_executable(tmp_path) -> None:
    with pytest.raises(CapabilityError, match="executable not found"):
        exec_child(["definitely-not-present"], {"PATH": str(tmp_path)})


def test_exec_child_wraps_exec_oserror() -> None:
    def fail_exec(file: str, args: list[str], env: dict[str, str]) -> None:
        raise OSError("permission denied")

    with pytest.raises(CapabilityError, match="exec failed"):
        exec_child(
            [os.environ.get("SHELL", "/bin/sh"), "-c", "true"],
            os.environ.copy(),
            _execvpe=fail_exec,
        )


def test_exec_child_hands_off_to_execvpe() -> None:
    class ExecHandOff(Exception):
        pass

    seen: dict[str, object] = {}

    def fake_exec(file: str, args: list[str], env: dict[str, str]) -> None:
        seen["file"] = file
        seen["args"] = args
        seen["env"] = env
        raise ExecHandOff

    env = {"PATH": os.environ.get("PATH", "")}

    with pytest.raises(ExecHandOff):
        exec_child(["sh", "-c", "true"], env, _execvpe=fake_exec)

    assert str(seen["file"]).endswith("/sh")
    assert seen["args"] == ["sh", "-c", "true"]
    assert seen["env"] is env
