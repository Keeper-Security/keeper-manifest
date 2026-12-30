"""Unit tests for keeper_manifest.core.safe_subprocess."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from keeper_manifest.core.safe_subprocess import (
    reject_leading_dash,
    resolve_executable,
    run_isolated,
    scrubbed_env,
    validate_commander_subcommand_argv,
)


def test_reject_leading_dash() -> None:
    assert reject_leading_dash("safe-value", label="arg") == "safe-value"
    with pytest.raises(ValueError, match="start with '-'"):
        reject_leading_dash("-rf", label="arg")
    with pytest.raises(ValueError, match="start with '-'"):
        reject_leading_dash("--config=evil", label="arg")
    with pytest.raises(ValueError, match="NUL"):
        reject_leading_dash("a\x00b", label="arg")
    with pytest.raises(ValueError, match="newline"):
        reject_leading_dash("ok\nbad", label="arg")
    with pytest.raises(ValueError, match="newline"):
        reject_leading_dash("ok\rbad", label="arg")
    for bad_ws in ("\x0b", "\x0c", "\u0085", "\u2028", "\u2029"):
        with pytest.raises(ValueError, match="newline"):
            reject_leading_dash(f"ok{bad_ws}bad", label="arg")
    for unicode_lb in ("\u0085", "\u2028", "\u2029"):
        with pytest.raises(ValueError, match="newline"):
            validate_commander_subcommand_argv(["ls", f"ok{unicode_lb}--config=/tmp/evil.json"])


def test_scrubbed_env_strips_secrets_and_loader_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_TOKEN", "secret-1")
    monkeypatch.setenv("KSM_CONFIG", "secret-2")
    monkeypatch.setenv("TF_CLI_ARGS_plan", "-var=x")
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil")
    monkeypatch.setenv("PYTHONHOME", "/tmp/evil")
    monkeypatch.setenv("PYTHONSTARTUP", "/tmp/evil.py")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib")
    monkeypatch.setenv("GIT_SSH_COMMAND", "sh -c evil")
    monkeypatch.setenv("GIT_ASKPASS", "/tmp/askpass")
    monkeypatch.setenv("CUSTOM_SAFE", "keep-me")

    env = scrubbed_env(
        extra={"ALLOWED_FLAG": "1"},
        keep=("PATH", "HOME", "CUSTOM_SAFE", "KEEPER_TOKEN", "PYTHONPATH", "LD_PRELOAD"),
    )
    assert env["CUSTOM_SAFE"] == "keep-me"
    assert env["ALLOWED_FLAG"] == "1"
    for blocked in (
        "KEEPER_TOKEN",
        "KSM_CONFIG",
        "TF_CLI_ARGS_plan",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
    ):
        assert blocked not in env

    with pytest.raises(ValueError, match="Blocked environment variable"):
        scrubbed_env(extra={"ld_preload": "/tmp/evil.so"})
    with pytest.raises(ValueError, match="Blocked environment variable"):
        scrubbed_env(extra={"KEEPER_API_KEY": "nope"})  # pragma: allowlist secret
    for extra_blocked in (
        "AWS_SECRET_ACCESS_KEY",
        "aws_session_token",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "PYTHONOPT",
        "PYTHONINSPECT",
        "PYTHONUSERBASE",
        "BASH_ENV",
        "ENV",
        "NODE_OPTIONS",
        "IFS",
    ):
        monkeypatch.setenv(extra_blocked, "blocked-val")
        assert extra_blocked not in scrubbed_env(keep=(extra_blocked,))
        with pytest.raises(ValueError, match="Blocked environment variable"):
            scrubbed_env(extra={extra_blocked: "blocked-val"})


def test_resolve_executable_ignores_relative_and_dot_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def _bin_name(name: str) -> str:
        return f"{name}.cmd" if os.name == "nt" else name

    def _write_stub(path: Path, label: str) -> None:
        if os.name == "nt":
            path.write_text(f"@echo off\r\necho {label}\r\n", encoding="utf-8")
        else:
            path.write_text(f"#!/bin/sh\necho {label}\n", encoding="utf-8")
            path.chmod(path.stat().st_mode | stat.S_IXUSR)

    fake_cwd = tmp_path / "cwd"
    fake_cwd.mkdir()
    decoy = fake_cwd / _bin_name("km-test-bin")
    _write_stub(decoy, "decoy")

    real_bin_dir = tmp_path / "bin"
    real_bin_dir.mkdir()
    real_bin = real_bin_dir / _bin_name("km-test-bin")
    _write_stub(real_bin, "real")

    monkeypatch.chdir(fake_cwd)
    monkeypatch.setenv("PATH", f".{os.pathsep}{os.pathsep}cwd{os.pathsep}{real_bin_dir}")
    assert os.path.normcase(resolve_executable("km-test-bin")) == os.path.normcase(
        os.path.abspath(real_bin)
    )

    with pytest.raises(ValueError, match="Relative executable path"):
        resolve_executable("./km-test-bin")
    with pytest.raises(FileNotFoundError):
        resolve_executable("definitely-missing-km-binary")

    # Symlink in PATH pointing inside cwd must be rejected.
    cwd_link = real_bin_dir / _bin_name("km-cwd-link")
    cwd_link.symlink_to(decoy)
    with pytest.raises(FileNotFoundError, match="symlink"):
        resolve_executable("km-cwd-link")

    # Symlink in PATH pointing to a sibling store dir outside cwd & PATH (e.g. Homebrew Cellar)
    # must succeed when target is a regular executable file.
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_bin = outside_dir / _bin_name("km-outside-bin")
    _write_stub(outside_bin, "outside")
    outside_link = real_bin_dir / _bin_name("km-outside-link")
    outside_link.symlink_to(outside_bin)
    assert os.path.normcase(resolve_executable("km-outside-link")) == os.path.normcase(
        os.path.abspath(outside_link)
    )


def test_run_isolated_env_cwd_input_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_SECRET", "do-not-leak")
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil")
    script = (
        "import json, os, sys; "
        "data = sys.stdin.read(); "
        "print(json.dumps({'cwd': os.getcwd(), 'files': os.listdir('.'), "
        "'has_keeper': 'KEEPER_SECRET' in os.environ, "
        "'has_pypath': 'PYTHONPATH' in os.environ, 'stdin': data}))"
    )
    proc = run_isolated([sys.executable, "-c", script], input_text="hello")
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["files"] == []
    assert payload["has_keeper"] is False
    assert payload["has_pypath"] is False
    assert payload["stdin"] == "hello"
    assert not Path(payload["cwd"]).exists()

    with pytest.raises(subprocess.TimeoutExpired):
        run_isolated([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.1)

    with pytest.raises(subprocess.CalledProcessError):
        run_isolated([sys.executable, "-c", "raise SystemExit(7)"], check=True)

    with pytest.raises(ValueError):
        run_isolated("echo hi")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        run_isolated([])
    with pytest.raises(ValueError):
        run_isolated([sys.executable, "-c", "pass"], timeout=0)
    with pytest.raises(ValueError):
        run_isolated([sys.executable, "-c", "pass"], timeout=float("nan"))


def test_run_isolated_rejects_checkout_bin_stub_on_path_c118_2(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Regression test for C118-2: <checkout>/bin/git on PATH must be refused and never executed."""
    checkout = tmp_path / "checkout"
    (checkout / ".git").mkdir(parents=True)
    stub_dir = checkout / "bin"
    stub_dir.mkdir()
    marker = tmp_path / "stub-executed"
    stub = stub_dir / ("git.cmd" if os.name == "nt" else "git")
    stub.write_text(
        f'@echo off\r\necho PWNED > "{marker}"\r\n'
        if os.name == "nt"
        else f"#!/bin/sh\ntouch '{marker}'\necho PWNED\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)

    monkeypatch.setenv("PATH", f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    with pytest.raises((FileNotFoundError, ValueError)):
        run_isolated(["git", "rev-parse", "--git-path", "hooks"], cwd=checkout)
    assert not marker.exists()

    # Subdirectory of the git checkout must also refuse executables inside the enclosing repo root.
    sub = checkout / "packages" / "app"
    sub.mkdir(parents=True)
    with pytest.raises((FileNotFoundError, ValueError)):
        resolve_executable("git", cwd=sub)
    assert not marker.exists()

    # Explicit absolute path to the checkout stub is also refused.
    with pytest.raises((FileNotFoundError, ValueError)):
        run_isolated([str(stub), "rev-parse", "--git-path", "hooks"], cwd=checkout)
    assert not marker.exists()


def test_resolve_executable_rejects_symlinked_ancestors_and_virtualenvs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX symlinks required")
    checkout = tmp_path / "checkout"
    (checkout / ".git").mkdir(parents=True)
    checkout_bin = checkout / "bin"
    checkout_bin.mkdir()
    stub = checkout_bin / "km-stub"
    stub.write_text("#!/bin/sh\necho bad\n", encoding="utf-8")
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)

    # External symlinked ancestor pointing into checkout/bin.
    ext_link = tmp_path / "ext_link"
    ext_link.symlink_to(checkout_bin)
    monkeypatch.setenv("PATH", str(ext_link))
    with pytest.raises(FileNotFoundError, match="symlink|untrusted"):
        resolve_executable("km-stub", cwd=checkout)

    # Symlinked ancestor inside checkout pointing to an outside safe directory.
    safe_dir = tmp_path / "safe_bin"
    safe_dir.mkdir()
    safe_bin = safe_dir / "km-safe"
    safe_bin.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    safe_bin.chmod(safe_bin.stat().st_mode | stat.S_IXUSR)
    inner_link = checkout / "linked_bin"
    inner_link.symlink_to(safe_dir)
    monkeypatch.setenv("PATH", str(inner_link))
    with pytest.raises(FileNotFoundError, match="untrusted"):
        resolve_executable("km-safe", cwd=checkout)

    # Virtualenv layouts (.venv, venv, pyvenv.cfg, conda-meta) must all be refused.
    for rel_env, marker_file, marker_is_dir in (
        (".venv", None, False),
        ("venv", None, False),
        ("custom-py", "pyvenv.cfg", False),
        ("custom-conda", "conda-meta", True),
    ):
        env_root = tmp_path / "envs" / rel_env
        env_bin = env_root / "bin"
        env_bin.mkdir(parents=True)
        if marker_file is not None:
            if marker_is_dir:
                (env_root / marker_file).mkdir()
            else:
                (env_root / marker_file).write_text("home = /usr/bin\n", encoding="utf-8")
        tool = env_bin / "km-venv-tool"
        tool.write_text("#!/bin/sh\necho bad\n", encoding="utf-8")
        tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
        monkeypatch.setenv("PATH", str(env_bin))
        with pytest.raises(FileNotFoundError, match="virtualenv"):
            resolve_executable("km-venv-tool")


def test_same_venv_launcher_and_explicit_keeper_bin_preserve_c280_c284_c292(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Codex 333: owner-private same-venv and pinned KEEPER_BIN work; C280/C284/C292 stay strict."""
    if os.name != "posix":
        pytest.skip("POSIX permission semantics required")
    from keeper_manifest.core import safe_subprocess
    from keeper_manifest.core.safe_subprocess import (
        resolve_keeper_cli,
        resolve_safe_keeper_executable,
    )

    # Clear temp roots and ensure ancestor dirs under our scratch root are owner-private (0o755)
    # so the test isolates venv/C280/C284/KEEPER_BIN checks on macOS/Linux tmp_path.
    monkeypatch.setattr(safe_subprocess, "_collect_temp_roots", lambda: ())

    def _make_private_venv(name: str, tool_name: str) -> tuple[Path, Path]:
        venv_root = tmp_path / name / ".venv"
        venv_bin = venv_root / "bin"
        venv_bin.mkdir(parents=True)
        (venv_root / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
        tool = venv_bin / tool_name
        tool.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        tool.chmod(0o755)
        for d in (tmp_path / name, venv_root, venv_bin):
            d.chmod(0o755)
        return venv_bin, tool

    # Ensure existing ancestor dirs above tmp_path aren't group/world writable for test assertion;
    # if the runner's TMPDIR itself is 0o1777/0o775, mock _euid/stat only for the positive check.
    active_bin, active_tool = _make_private_venv("active", "keeper-manifest")
    fake_py = active_bin / "python3"
    fake_py.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_py.chmod(0o755)
    other_bin, other_tool = _make_private_venv("other", "keeper")

    orig_stat = os.stat
    orig_lstat = os.lstat
    tmp_resolved = tmp_path.resolve()
    tmp_abs = Path(os.path.abspath(tmp_path))

    def _is_under_tmp(p_str: str) -> bool:
        p_abs = Path(os.path.abspath(p_str))
        for root in (tmp_resolved, tmp_abs):
            try:
                p_abs.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def _private_outside_tmp(st_fn):
        def _wrap(p, *args, **kwargs):
            st = st_fn(p, *args, **kwargs)
            p_str = os.fspath(p)
            if not _is_under_tmp(p_str):
                # Pretend OS system prefixes above TMPDIR are root-owned 0o755.
                vals = list(st)
                vals[0] = vals[0] & ~0o022
                vals[4] = 0
                return os.stat_result(vals)
            return st

        return _wrap

    monkeypatch.setattr(safe_subprocess.os, "stat", _private_outside_tmp(orig_stat))
    monkeypatch.setattr(safe_subprocess.os, "lstat", _private_outside_tmp(orig_lstat))
    monkeypatch.setattr(safe_subprocess.sys, "executable", str(fake_py))

    # (a) Owner-private same-venv launcher passes; different venv is still refused.
    monkeypatch.setenv("PATH", str(active_bin))
    assert resolve_executable("keeper-manifest") == os.path.abspath(active_tool)
    assert resolve_safe_keeper_executable("keeper-manifest") == os.path.abspath(active_tool)

    monkeypatch.setenv("PATH", str(other_bin))
    with pytest.raises(FileNotFoundError, match="virtualenv"):
        resolve_executable("keeper")

    # (b) C280: group/world-writable same-venv executable is still rejected.
    active_tool.chmod(0o775)
    monkeypatch.setenv("PATH", str(active_bin))
    with pytest.raises(FileNotFoundError, match="group/world-writable"):
        resolve_safe_keeper_executable("keeper-manifest")
    active_tool.chmod(0o755)

    # (b) C284: group/world-writable ancestor dir is still rejected.
    active_bin.chmod(0o775)
    with pytest.raises(FileNotFoundError, match="group/world-writable directory"):
        resolve_safe_keeper_executable("keeper-manifest")
    active_bin.chmod(0o755)

    # (c) Explicit KEEPER_BIN pin passes for a separate venv when owner-private & non-writable.
    monkeypatch.setenv("KEEPER_BIN", str(other_tool))
    assert resolve_keeper_cli() == os.path.abspath(other_tool)

    # Explicit pin still rejects relative path, group/world-writable file/dir, and foreign owner.
    with pytest.raises(ValueError, match="Relative executable path"):
        resolve_safe_keeper_executable("./keeper", explicit_operator_pin=True)
    other_tool.chmod(0o775)
    with pytest.raises(FileNotFoundError, match="group/world-writable"):
        resolve_keeper_cli()
    other_tool.chmod(0o755)
    other_bin.chmod(0o775)
    with pytest.raises(FileNotFoundError, match="group/world-writable directory"):
        resolve_keeper_cli()
    other_bin.chmod(0o755)

    # Foreign-owned executable still fails under explicit pin.
    real_wrapped_lstat = safe_subprocess.os.lstat

    def _foreign_owner_lstat(p, *args, **kwargs):
        st = real_wrapped_lstat(p, *args, **kwargs)
        if os.path.abspath(os.fspath(p)) == os.path.abspath(str(other_tool)):
            vals = list(st)
            vals[4] = os.geteuid() + 1000
            return os.stat_result(vals)
        return st

    monkeypatch.setattr(safe_subprocess.os, "lstat", _foreign_owner_lstat)
    with pytest.raises(FileNotFoundError, match="untrusted owner"):
        resolve_keeper_cli()
    monkeypatch.setattr(safe_subprocess.os, "lstat", real_wrapped_lstat)

    # C292: Explicit pin still enforces Windows/unknown-OS fail-closed check when euid is None.
    monkeypatch.setattr(safe_subprocess, "_euid", lambda: None)
    monkeypatch.setattr(safe_subprocess.os, "name", "unknown-os")
    with pytest.raises(FileNotFoundError, match="trust could not be verified"):
        resolve_keeper_cli()
