"""Regression tests for RT-51: child_cwd PATH sanitization and eso_bridge worker/keeper guards."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from unittest.mock import patch

from keeper_manifest.core.child_cwd import child_env_for_private_cwd, sanitize_path
from keeper_manifest.integrations import eso_bridge


def test_rt51_sanitize_path_strips_dot_relative_and_cwd(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    sub = repo / "sub"
    sub.mkdir()
    monkeypatch.chdir(sub)

    usr_bin = os.path.abspath("/usr/bin")
    bin_dir = os.path.abspath("/bin")
    cleaned = sanitize_path(
        os.pathsep.join([".", "relative", str(sub), str(repo), usr_bin, bin_dir])
    )
    assert cleaned == os.pathsep.join([usr_bin, bin_dir])

    env = child_env_for_private_cwd({"PATH": os.pathsep.join([".", str(sub), usr_bin])})
    assert env["PATH"] == usr_bin


def test_rt51_eso_ksm_worker_scrubs_env_and_commander_uses_safe_resolve(
    tmp_path: Path, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.chdir(repo)
    monkeypatch.setenv("KEEPER_PASSWORD", "pw-should-drop")  # pragma: allowlist secret
    monkeypatch.setenv("KEEPER_TOTP_SECRET", "tt-should-drop")  # pragma: allowlist secret
    monkeypatch.setenv("OPENSSL_CONF", "/evil.cnf")
    monkeypatch.setenv("LD_PRELOAD", "/evil.so")
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join([".", str(repo), os.path.abspath("/usr/bin"), os.path.abspath("/bin")]),
    )

    # Commander branch rejects untrusted keeper binary in cwd via resolve_executable.
    evil_keeper = repo / ("keeper.cmd" if os.name == "nt" else "keeper")
    evil_keeper.write_text(
        "@echo off\r\nexit /b 0\r\n" if os.name == "nt" else "#!/bin/sh\nexit 0\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        evil_keeper.chmod(0o755)
    uid = "A" * 21 + "A"
    assert eso_bridge._resolve_via_commander(uid) is None

    # KSM worker branch receives scrubbed env without KEEPER_PASSWORD/OPENSSL_CONF/LD_PRELOAD.
    captured: dict[str, object] = {}

    def fake_user_run(
        command: object,
        *,
        env: dict[str, str],
        stdin: int | None = None,
        stdout: int | None = None,
        stderr: int | None = None,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        captured["env"] = dict(env)
        if stdin is not None:
            captured["stdin"] = os.read(stdin, 65536).decode("utf-8", errors="replace")
        if stdout is not None:
            os.write(stdout, b'{"raw_json": null}')
        return subprocess.CompletedProcess([], 0, b"", b"")

    monkeypatch.setenv("KSM_CONFIG_FILE", str(tmp_path / "ksm.json"))
    fake_mod = type("M", (), {"__file__": "/opt/ksm/mod.py"})()
    with (
        patch.dict("sys.modules", {"keeper_secrets_manager_core": fake_mod}),
        patch.object(eso_bridge.UserCommandExec, "run", side_effect=fake_user_run),
    ):
        eso_bridge._resolve_via_ksm(uid)

    worker_env = captured["env"]
    assert isinstance(worker_env, dict)
    for blocked in ("KEEPER_PASSWORD", "KEEPER_TOTP_SECRET", "OPENSSL_CONF", "LD_PRELOAD"):
        assert blocked not in worker_env
    assert "." not in worker_env.get("PATH", "").split(os.pathsep)
    assert str(repo) not in worker_env.get("PATH", "").split(os.pathsep)
