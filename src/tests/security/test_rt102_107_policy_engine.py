"""Regression tests for OPA fail-closed evaluation and policy executable/path hardening."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from keeper_manifest.policy import engine as policy_engine
from keeper_manifest.policy.engine import (
    PolicyEngine,
    _resolve_policy_executable,
    _validate_opa_policy_path,
    validate_with_cedar,
    validate_with_opa,
)

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX permissions and symlinks")


def _write_exe(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_opa_empty_result_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    policy = tmp_path / "wrong.rego"
    policy.write_text("package wrong.pkg\n", encoding="utf-8")

    caps_proc = MagicMock(returncode=0, stderr="", stdout='{"builtins": []}')
    eval_proc = MagicMock(returncode=0, stderr="", stdout=json.dumps({"result": []}))

    def _fake_run(cmd: list[str], *_a: object, **_k: object) -> MagicMock:
        if len(cmd) > 1 and cmd[1] == "capabilities":
            return caps_proc
        return eval_proc

    monkeypatch.setattr(policy_engine, "_resolve_policy_executable", lambda _name: "/usr/bin/opa")
    monkeypatch.setattr(
        policy_engine.km_exec.TrustedToolExec, "run", lambda _self, cmd, **kw: _fake_run(cmd, **kw)
    )

    res = validate_with_opa({"resources": []}, str(policy))
    assert res.decision == "error"
    assert res.evaluated is False
    assert res.passed is False
    assert "empty" in (res.error or "").lower()


def test_opa_defined_empty_deny_set_is_allowed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    policy = tmp_path / "allow.rego"
    policy.write_text("package keeper.pam\ndeny contains msg if { false }\n", encoding="utf-8")

    caps_proc = MagicMock(returncode=0, stderr="", stdout='{"builtins": []}')
    eval_proc = MagicMock(
        returncode=0,
        stderr="",
        stdout=json.dumps({"result": [{"expressions": [{"value": []}]}]}),
    )

    def _fake_run(cmd: list[str], *_a: object, **_k: object) -> MagicMock:
        if len(cmd) > 1 and cmd[1] == "capabilities":
            return caps_proc
        return eval_proc

    monkeypatch.setattr(policy_engine, "_resolve_policy_executable", lambda _name: "/usr/bin/opa")
    monkeypatch.setattr(
        policy_engine.km_exec.TrustedToolExec, "run", lambda _self, cmd, **kw: _fake_run(cmd, **kw)
    )

    res = validate_with_opa({"resources": []}, str(policy))
    assert res.decision == "allowed"
    assert res.evaluated is True
    assert res.passed is True


@posix_only
def test_validate_opa_policy_rejects_symlink_ancestor(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_policy = real_dir / "policy.rego"
    real_policy.write_text("package keeper.pam\n", encoding="utf-8")
    sym_dir = tmp_path / "sym"
    sym_dir.symlink_to(real_dir)

    with pytest.raises(ValueError, match="symlink"):
        _validate_opa_policy_path(str(sym_dir / "policy.rego"))


@posix_only
def test_resolve_policy_executable_rejects_writable_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    writable_dir = tmp_path / "world-bin"
    writable_dir.mkdir()
    writable_dir.chmod(0o777)
    _write_exe(writable_dir / "opa", "exit 0\n")
    monkeypatch.setenv("PATH", str(writable_dir))

    with pytest.raises(ValueError, match="writable"):
        _resolve_policy_executable("opa")


@posix_only
def test_resolve_policy_executable_rejects_writable_binary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    safe_dir = tmp_path / "bin"
    safe_dir.mkdir()
    safe_dir.chmod(0o755)
    exe = _write_exe(safe_dir / "opa", "exit 0\n")
    exe.chmod(0o775)
    monkeypatch.setenv("PATH", str(safe_dir))

    with pytest.raises(ValueError, match="writable"):
        _resolve_policy_executable("opa")


@posix_only
def test_opa_stages_policy_copy_in_private_workdir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    policy = tmp_path / "gate.rego"
    policy_bytes = b"package keeper.pam\ndeny contains msg if { false }\n"
    policy.write_bytes(policy_bytes)

    seen_data_path: list[Path] = []
    seen_work_modes: list[int] = []

    def _fake_run(cmd: list[str], *_a: object, **kwargs: object) -> MagicMock:
        if cmd[1] == "capabilities":
            return MagicMock(returncode=0, stderr="", stdout='{"builtins": []}')
        data_idx = cmd.index("--data") + 1
        staged = Path(cmd[data_idx])
        seen_data_path.append(staged)
        seen_work_modes.append(stat.S_IMODE(staged.parent.stat().st_mode))
        assert staged.read_bytes() == policy_bytes
        return MagicMock(
            returncode=0,
            stderr="",
            stdout=json.dumps({"result": [{"expressions": [{"value": []}]}]}),
        )

    monkeypatch.setattr(policy_engine, "_resolve_policy_executable", lambda _name: "/usr/bin/opa")
    monkeypatch.setattr(
        policy_engine.km_exec.TrustedToolExec, "run", lambda _self, cmd, **kw: _fake_run(cmd, **kw)
    )

    res = validate_with_opa({"resources": []}, str(policy))
    assert res.decision == "allowed"
    assert res.engine == PolicyEngine.OPA
    assert seen_data_path and seen_data_path[0] != policy.resolve()
    assert seen_work_modes == [0o700]


@posix_only
def test_cedar_stages_policy_copy_and_fails_on_unreadable_policy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    policy = tmp_path / "allow.cedar"
    policy_bytes = b"permit(principal, action, resource);\n"
    policy.write_bytes(policy_bytes)

    seen_policy_path: list[Path] = []

    def _fake_run(cmd: list[str], *_a: object, **_k: object) -> MagicMock:
        pol_idx = cmd.index("--policies") + 1
        staged = Path(cmd[pol_idx])
        seen_policy_path.append(staged)
        assert staged.read_bytes() == policy_bytes
        return MagicMock(returncode=0, stderr="", stdout=json.dumps({"decision": "ALLOW"}))

    monkeypatch.setattr(policy_engine, "_resolve_policy_executable", lambda _name: "/usr/bin/cedar")
    monkeypatch.setattr(
        policy_engine.km_exec.TrustedToolExec, "run", lambda _self, cmd, **kw: _fake_run(cmd, **kw)
    )

    res = validate_with_cedar({"resources": []}, str(policy))
    assert res.decision == "allowed"
    assert seen_policy_path and seen_policy_path[0] != policy.resolve()


def test_opa_fails_closed_when_policy_exceeds_limit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    policy = tmp_path / "big.rego"
    policy.write_text("package keeper.pam\n", encoding="utf-8")
    monkeypatch.setattr(policy_engine, "_POLICY_FILE_MAX_BYTES", 4)

    res = validate_with_opa({"resources": []}, str(policy))
    assert res.decision == "error"
    assert res.evaluated is False
    assert res.passed is False
