"""Tests for keeper-manifest run child exec wrapper."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from keeper_manifest.cli._run.exec_child import exec_child
from keeper_manifest.core.errors import CapabilityError


def test_exec_child_rejects_empty_command() -> None:
    with pytest.raises(CapabilityError, match="child command is empty"):
        exec_child([], {})


def test_exec_child_rejects_missing_executable(tmp_path: Path) -> None:
    with pytest.raises(CapabilityError, match="executable not found"):
        exec_child(["definitely-not-present"], {"PATH": str(tmp_path)})


def test_exec_child_wraps_exec_oserror() -> None:
    def fail_exec(file: str, args: list[str], env: dict[str, str]) -> None:
        raise OSError("permission denied")

    with pytest.raises(CapabilityError, match="exec failed"):
        exec_child(
            [sys.executable, "-c", "pass"],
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
        exec_child([sys.executable, "-c", "pass"], env, _execvpe=fake_exec)

    assert os.path.normcase(str(seen["file"])) == os.path.normcase(os.path.abspath(sys.executable))
    assert seen["args"] == [sys.executable, "-c", "pass"]
    assert seen["env"] is env


# ---------------------------------------------------------------------------
# KM-37 Stage 1 RED behavioral locks (3C-39)
# ---------------------------------------------------------------------------


def test_km37_exec_child_missing_executable_scrubs_extra_secrets(tmp_path: Path) -> None:
    """Missing executable path carrying acquired secret canaries is scrubbed in CapabilityError."""
    from typing import Any, cast

    high_canary = "kmEx3cHighEntr0pyCanary5zP9qR2x"  # pragma: allowlist secret
    low_canary = "correct-horse-battery-staple-exec-passphrase-2026"
    missing_bin = f"/nonexistent/{high_canary}/{low_canary}/runner"

    with pytest.raises(CapabilityError) as exc_info:
        cast(Any, exec_child)(
            [missing_bin],
            {"PATH": str(tmp_path)},
            extra_secrets=[high_canary, low_canary],
        )

    rendered = str(exc_info.value)
    assert high_canary not in rendered
    assert low_canary not in rendered
    assert high_canary not in exc_info.value.reason
    assert low_canary not in exc_info.value.reason


def _allow_stub_writable_parent(monkeypatch: pytest.MonkeyPatch, stub: Path) -> None:
    """Exempt only *stub* from ancestor-writability refusal when tmp_path lives under /tmp."""
    from keeper_manifest.core import safe_subprocess

    allowed = os.path.normcase(os.path.realpath(str(stub)))
    real_writable = safe_subprocess._check_writable_untrusted_parent

    def _check(name: str, resolved: str) -> None:
        if os.path.normcase(os.path.realpath(resolved)) == allowed:
            return
        real_writable(name, resolved)

    monkeypatch.setattr(safe_subprocess, "_check_writable_untrusted_parent", _check)


def test_km37_exec_child_oserror_scrubs_extra_secrets_keeping_path_and_home_readable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OSError wrapping scrubs extra_secrets without treating PATH/HOME in env as secrets."""
    from typing import Any, cast

    monkeypatch.setattr("keeper_manifest.core.safe_subprocess._collect_temp_roots", lambda: ())

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_bin = bin_dir / ("worker-cmd.cmd" if os.name == "nt" else "worker-cmd")
    fake_bin.write_text(
        "@echo off\r\nexit /b 0\r\n" if os.name == "nt" else "#!/bin/sh\nexit 0\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        fake_bin.chmod(0o755)
    _allow_stub_writable_parent(monkeypatch, fake_bin)

    high_canary = "kmEx3cOsErrHighEntr0py8mK4wL1v"  # pragma: allowlist secret
    low_canary = "correct-horse-battery-staple-oserror-passphrase-2026"
    home_dir = "/Users/ci-runner-home"

    child_env = {
        "PATH": str(bin_dir),
        "HOME": home_dir,
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "KEEPER_PASSWORD": high_canary,
        "KSM_TOKEN": low_canary,
    }

    def fail_exec(_file: str, _args: list[str], _env: dict[str, str]) -> None:
        raise OSError(
            f"execve failed under HOME={home_dir} PATH={bin_dir}: {high_canary} / {low_canary}"
        )

    with pytest.raises(CapabilityError) as exc_info:
        cast(Any, exec_child)(
            ["worker-cmd", "--check"],
            child_env,
            _execvpe=fail_exec,
            extra_secrets=[high_canary, low_canary],
        )

    rendered = str(exc_info.value)
    assert high_canary not in rendered
    assert low_canary not in rendered
    assert home_dir in rendered
    assert str(bin_dir) in rendered


def test_km37_broker_exec_child_error_scrubs_acquired_secrets_without_post_exec_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Broker->exec_child scrubs acquired secrets, keeps HOME/metadata intact, 0 post-exec rows."""
    import json
    import textwrap

    from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity

    manifest_path = tmp_path / "ci-bot.yaml"
    manifest_path.write_text(
        textwrap.dedent("""\
            schema: ai-token.v1
            name: ci-bot
            version: "1"
            manager: keeper-manifest
            tokens:
              - name: ci-bot
                agent_uid_ref: nhi.ci-bot
                ttl_seconds: 300
                resources:
                  - uid_ref: rec.build-secrets
                    scope: read
        """),
        encoding="utf-8",
    )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_bin = bin_dir / ("worker-cmd.cmd" if os.name == "nt" else "worker-cmd")
    fake_bin.write_text(
        "@echo off\r\nexit /b 0\r\n" if os.name == "nt" else "#!/bin/sh\nexit 0\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        fake_bin.chmod(0o755)

    audit_file = tmp_path / "audit.jsonl"
    high_canary = "kmBrkEx3cHighEntr0py3qW7nZ5c"
    low_canary = "correct-horse-battery-staple-broker-exec-2026"
    home_dir = "/Users/ci-broker-home"

    def fake_acquire(**_kwargs: object) -> dict[str, str]:
        return {
            "KEEPER_PASSWORD": high_canary,
            "KSM_TOKEN": low_canary,
            "KEEPER_MANIFEST_IDENTITY": "ci-bot",
            "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
            "KEEPER_MANIFEST_TTL_SECONDS": "300",
        }

    def fail_os_execvpe(_file: str, _args: list[str], _env: dict[str, str]) -> None:
        raise OSError(
            f"kernel rejected launch for ci-bot in {home_dir}: {high_canary} {low_canary}"
        )

    monkeypatch.setattr(os, "execvpe", fail_os_execvpe)
    monkeypatch.setattr("keeper_manifest.core.safe_subprocess._collect_temp_roots", lambda: ())
    _allow_stub_writable_parent(monkeypatch, fake_bin)

    with pytest.raises(CapabilityError) as exc_info:
        run_agent_identity(
            BrokerOptions(
                identity_id="ci-bot",
                child_argv=["worker-cmd"],
                manifest_path=manifest_path,
                audit_sink=str(audit_file),
            ),
            _acquire_fn=fake_acquire,
            _base_env={
                "PATH": str(bin_dir),
                "HOME": home_dir,
                "LANG": "en_US.UTF-8",
                "LC_CTYPE": "UTF-8",
            },
        )

    rendered = str(exc_info.value)
    assert high_canary not in rendered
    assert low_canary not in rendered
    assert home_dir in rendered
    assert "ci-bot" in rendered

    audit_lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(audit_lines) == 1
    audit_row = json.loads(audit_lines[0])
    assert audit_row.get("audit_phase") == "pre_exec_intent"
    assert audit_row["exit_code"] is None
    assert audit_row["duration_seconds"] is None
