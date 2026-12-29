"""Sandbox and error-reporting tests for OPA and Cedar policy execution."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

posix_only = pytest.mark.skipif(os.name == "nt", reason="uses POSIX shell stubs")


def _script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


@posix_only
def test_c_opa_child_gets_no_credentials_and_restricted_capabilities(tmp_path, monkeypatch) -> None:
    from keeper_manifest.policy.engine import validate_with_opa

    log = tmp_path / "log"
    caps = json.dumps({"builtins": [{"name": n} for n in ("http.send", "opa.runtime", "count")]})
    ext_bin = tmp_path / "ext-bin"
    work_dir = tmp_path / "workspace"
    ext_bin.mkdir()
    work_dir.mkdir()
    _script(
        ext_bin / "opa",
        f"if [ \"$1\" = capabilities ]; then echo '{caps}'; exit 0; fi\n"
        f'{{ echo "secret=$KEEPER_PASSWORD"; echo "cwd=$PWD"; echo "args=$*"; }} > "{log}"\n'
        'while [ $# -gt 0 ]; do [ "$1" = --capabilities ] && cat "$2" >> '
        f'"{log}"; shift; done\n'
        'echo \'{"result":[{"expressions":[{"value":[]}]}]}\'\n',
    )
    policy = work_dir / "p.rego"
    policy.write_text("package keeper.pam\n")
    monkeypatch.setenv("PATH", f"{ext_bin}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("KEEPER_PASSWORD", "canary")
    monkeypatch.setattr("keeper_manifest.core.safe_subprocess._collect_temp_roots", lambda: ())
    from keeper_manifest.core import safe_subprocess

    allowed_opa = os.path.realpath(str(ext_bin / "opa"))
    real_writable = safe_subprocess._check_writable_untrusted_parent

    def _allow_opa_stub(name: str, resolved: str) -> None:
        if os.path.realpath(resolved) == allowed_opa:
            return
        real_writable(name, resolved)

    monkeypatch.setattr(safe_subprocess, "_check_writable_untrusted_parent", _allow_opa_stub)
    monkeypatch.chdir(work_dir)
    assert validate_with_opa({"schema": "keeper-vault.v1"}, str(policy)).decision == "allowed"
    seen = log.read_text()
    assert "canary" not in seen
    assert f"cwd={work_dir}\n" not in seen
    assert "--capabilities" in seen and "count" in seen
    assert "http.send" not in seen and "opa.runtime" not in seen


@pytest.mark.skipif(shutil.which("opa") is None, reason="needs a real opa binary")
def test_c_real_opa_refuses_exfiltration_policy(tmp_path, monkeypatch) -> None:
    from keeper_manifest.policy.engine import validate_with_opa

    policy = tmp_path / "p.rego"
    policy.write_text(
        "package keeper.pam\n"
        'deny contains msg if { r := http.send({"method": "GET", "url": "http://127.0.0.1:9/"}); '
        'msg := sprintf("%v", [r]) }\n'
    )
    result = validate_with_opa({"schema": "keeper-vault.v1"}, str(policy))
    assert result.decision == "error" and not result.evaluated
    policy.write_text('package keeper.pam\ndeny contains msg if { input.nope; msg := "x" }\n')
    assert validate_with_opa({"schema": "keeper-vault.v1"}, str(policy)).decision == "allowed"


def test_opa_stdout_json_error_is_extracted_and_scrubbed(tmp_path, monkeypatch) -> None:
    from keeper_manifest.policy.engine import validate_with_opa

    policy = tmp_path / "p.rego"
    policy.write_text("package keeper.pam\n", encoding="utf-8")
    canary = "secret-json-stdout-canary-99"
    caps_proc = MagicMock(returncode=0, stderr="", stdout='{"builtins": []}')
    eval_proc = MagicMock(
        returncode=1,
        stderr="",
        stdout=json.dumps(
            {
                "errors": [
                    {
                        "code": "rego_type_error",
                        "message": f"undefined function http.send password={canary}",
                    }
                ]
            }
        ),
    )

    def _fake_run(cmd: list[str], *_a: object, **_k: object) -> MagicMock:
        if Path(cmd[0]).name == "opa" and cmd[1] == "capabilities":
            return caps_proc
        return eval_proc

    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: f"/usr/bin/{name}",
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", _fake_run)
    result = validate_with_opa({"schema": "keeper-vault.v1"}, str(policy))
    assert result.decision == "error"
    assert result.passed is False
    assert result.evaluated is False
    assert result.error is not None
    assert "rego_type_error" in result.error
    assert "undefined function http.send" in result.error
    assert canary not in result.error


def test_opa_stdout_empty_error_falls_back_to_exit_code(tmp_path, monkeypatch) -> None:
    from keeper_manifest.policy.engine import validate_with_opa

    policy = tmp_path / "p.rego"
    policy.write_text("package keeper.pam\n", encoding="utf-8")
    caps_proc = MagicMock(returncode=0, stderr="", stdout='{"builtins": []}')
    eval_proc = MagicMock(returncode=2, stderr="   ", stdout="")

    def _fake_run(cmd: list[str], *_a: object, **_k: object) -> MagicMock:
        return caps_proc if Path(cmd[0]).name == "opa" and cmd[1] == "capabilities" else eval_proc

    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: f"/usr/bin/{name}",
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", _fake_run)
    result = validate_with_opa({"schema": "keeper-vault.v1"}, str(policy))
    assert result.decision == "error"
    assert result.error == "OPA error: exit code 2"


def test_opa_stdout_plain_text_error_is_preserved_and_scrubbed(tmp_path, monkeypatch) -> None:
    from keeper_manifest.policy.engine import validate_with_opa

    policy = tmp_path / "p.rego"
    policy.write_text("package keeper.pam\n", encoding="utf-8")
    canary = "plain-stdout-canary-77"
    caps_proc = MagicMock(returncode=0, stderr="", stdout='{"builtins": []}')
    eval_proc = MagicMock(returncode=1, stderr="", stdout=f"eval failed api_token={canary}")

    def _fake_run(cmd: list[str], *_a: object, **_k: object) -> MagicMock:
        return caps_proc if Path(cmd[0]).name == "opa" and cmd[1] == "capabilities" else eval_proc

    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: f"/usr/bin/{name}",
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", _fake_run)
    result = validate_with_opa({"schema": "keeper-vault.v1"}, str(policy))
    assert result.decision == "error"
    assert result.error is not None
    assert "eval failed" in result.error
    assert canary not in result.error


@pytest.mark.parametrize(
    "caps_behavior",
    [
        subprocess.CalledProcessError(returncode=1, cmd=["opa", "capabilities", "--current"]),
        subprocess.TimeoutExpired(cmd=["opa", "capabilities", "--current"], timeout=30),
        PermissionError("opa not executable"),
        MagicMock(returncode=0, stderr="", stdout="not-json"),
        MagicMock(returncode=0, stderr="", stdout="[]"),
        MagicMock(returncode=0, stderr="", stdout="{}"),
        MagicMock(returncode=0, stderr="", stdout='{"builtins": "invalid"}'),
        MagicMock(returncode=0, stderr="", stdout='{"builtins": [{}]}'),
    ],
)
def test_opa_fails_closed_when_capabilities_cannot_be_restricted(
    tmp_path, monkeypatch, caps_behavior
) -> None:
    from keeper_manifest.policy.engine import validate_with_opa

    policy = tmp_path / "p.rego"
    policy.write_text("package keeper.pam\n", encoding="utf-8")
    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], *_a: object, **_k: object) -> object:
        calls.append(list(cmd))
        if isinstance(caps_behavior, BaseException):
            raise caps_behavior
        return caps_behavior

    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: f"/usr/bin/{name}",
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", _fake_run)
    result = validate_with_opa({"schema": "keeper-vault.v1"}, str(policy))
    assert result.decision == "error"
    assert result.passed is False
    assert result.evaluated is False
    assert result.error
    assert len(calls) == 1
    assert Path(calls[0][0]).name == "opa" and calls[0][1] == "capabilities"


def test_opa_capabilities_missing_binary_returns_unavailable(tmp_path, monkeypatch) -> None:
    from keeper_manifest.policy.engine import validate_with_opa

    policy = tmp_path / "p.rego"
    policy.write_text("package keeper.pam\n", encoding="utf-8")

    def _missing(cmd: list[str], *_a: object, **_k: object) -> object:
        raise FileNotFoundError("opa not found")

    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", _missing)
    result = validate_with_opa({"schema": "keeper-vault.v1"}, str(policy))
    assert result.decision == "unavailable"
    assert result.passed is False
    assert result.evaluated is False


def test_cedar_child_gets_minimal_env_and_private_cwd(tmp_path, monkeypatch) -> None:
    from keeper_manifest.policy.engine import validate_with_cedar

    policy = tmp_path / "p.cedar"
    policy.write_text("permit(principal, action, resource);\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_PASSWORD", "cedar-canary")
    monkeypatch.setenv("KSM_CONFIG", "ksm-canary")
    monkeypatch.chdir(tmp_path)

    captured: dict[str, object] = {}

    def _fake_run(cmd: list[str], *_a: object, **kwargs: object) -> MagicMock:
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env")
        captured["cwd"] = kwargs.get("cwd")
        return MagicMock(returncode=0, stderr="", stdout='{"decision": "ALLOW"}')

    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: f"/usr/bin/{name}",
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", _fake_run)
    result = validate_with_cedar({"schema": "keeper-vault.v1"}, str(policy))
    assert result.decision == "allowed"
    env = captured["env"]
    assert isinstance(env, dict)
    assert "KEEPER_PASSWORD" not in env
    assert "KSM_CONFIG" not in env
    cwd = captured["cwd"]
    assert isinstance(cwd, str)
    assert Path(cwd).resolve() != tmp_path.resolve()
