"""Install-matrix regression tests for safe_subprocess executable resolution.

Covers macOS Homebrew (Apple Silicon & Intel), python.org framework, uv tool,
pipx, project ``.venv`` siblings, drift-watch standalone resolution, explicit
``KEEPER_BIN`` pins, actionable hints, and ``doctor`` diagnostics — while
verifying that C280/C284/C292 and checkout-hijack protections stay strict.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import EXIT_OK, main
from keeper_manifest.core import safe_subprocess
from keeper_manifest.core.safe_subprocess import (
    _with_keeper_bin_hint,
    resolve_executable,
    resolve_keeper_cli,
    resolve_safe_keeper_executable,
)


def _stat_result(
    mode: int, uid: int, gid: int, *, base: os.stat_result | None = None
) -> os.stat_result:
    """Build a synthetic ``os.stat_result`` preserving non-mode/owner fields when provided."""
    vals = list(base) if base is not None else [0] * 10
    vals[stat.ST_MODE] = mode
    vals[stat.ST_UID] = uid
    vals[stat.ST_GID] = gid
    return os.stat_result(vals)


def _make_exec(path: Path, body: str = "#!/bin/sh\necho ok\n", mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(mode)
    return path


def _install_fake_darwin_tree(
    monkeypatch: pytest.MonkeyPatch,
    *,
    platform: str,
    dirs: dict[str, tuple[int, int, int]],
    files: dict[str, tuple[int, int, int]],
    symlinks: dict[str, tuple[str, int, int]] | None = None,
    git_dirs: set[str] | None = None,
    euid: int = 501,
) -> None:
    """Patch filesystem inspection helpers in ``safe_subprocess`` to model exact OS layouts."""
    symlinks = symlinks or {}
    git_dirs = git_dirs or set()

    def _norm(raw: str | os.PathLike[str]) -> str:
        return os.path.abspath(os.fspath(raw))

    def _resolve_real(raw: str | os.PathLike[str]) -> str:
        cur = _norm(raw)
        seen = 0
        while cur in symlinks and seen < 20:
            target = symlinks[cur][0]
            cur = (
                target
                if os.path.isabs(target)
                else os.path.abspath(os.path.join(os.path.dirname(cur), target))
            )
            seen += 1
        return cur

    def _fake_lstat(raw: str | os.PathLike[str]) -> os.stat_result:
        p = _norm(raw)
        if p in symlinks:
            _target, uid, gid = symlinks[p]
            return _stat_result(stat.S_IFLNK | 0o777, uid, gid)
        if p in files:
            mode, uid, gid = files[p]
            return _stat_result(stat.S_IFREG | mode, uid, gid)
        if p in dirs:
            mode, uid, gid = dirs[p]
            return _stat_result(stat.S_IFDIR | mode, uid, gid)
        if p == "/":
            return _stat_result(stat.S_IFDIR | 0o755, 0, 0)
        raise FileNotFoundError(p)

    def _fake_stat(raw: str | os.PathLike[str], *, follow_symlinks: bool = True) -> os.stat_result:
        if not follow_symlinks:
            return _fake_lstat(raw)
        return _fake_lstat(_resolve_real(raw))

    def _fake_islink(raw: str | os.PathLike[str]) -> bool:
        return _norm(raw) in symlinks

    def _fake_readlink(raw: str | os.PathLike[str]) -> str:
        p = _norm(raw)
        if p not in symlinks:
            raise OSError(f"Not a symlink: {p}")
        return symlinks[p][0]

    def _fake_isfile(raw: str | os.PathLike[str]) -> bool:
        return _resolve_real(raw) in files

    def _fake_access(raw: str | os.PathLike[str], mode: int) -> bool:
        real = _resolve_real(raw)
        if real in files:
            return bool(files[real][0] & 0o111) if mode == os.X_OK else True
        if real in dirs:
            return True
        return False

    def _fake_which(name: str, path: str | None = None) -> str | None:
        for entry in (path or "").split(os.pathsep):
            if not entry:
                continue
            cand = os.path.join(entry, name)
            real = _resolve_real(cand)
            if real in files and (files[real][0] & 0o111):
                return cand
        return None

    def _fake_find_git_root(raw: str) -> str | None:
        cur = Path(_norm(raw))
        for anc in (cur, *cur.parents):
            if str(anc) in git_dirs:
                return str(anc)
        return None

    monkeypatch.setattr(safe_subprocess.sys, "platform", platform)
    monkeypatch.setattr(safe_subprocess, "_euid", lambda: euid)
    monkeypatch.setattr(
        safe_subprocess, "_collect_temp_roots", lambda: ("/tmp", "/var/tmp", "/private/tmp")
    )
    monkeypatch.setattr(safe_subprocess, "_find_git_root", _fake_find_git_root)
    monkeypatch.setattr(safe_subprocess, "_is_inside_virtualenv", lambda _p: False)
    monkeypatch.setattr(safe_subprocess.os, "stat", _fake_stat)
    monkeypatch.setattr(safe_subprocess.os, "lstat", _fake_lstat)
    monkeypatch.setattr(safe_subprocess.os.path, "islink", _fake_islink)
    monkeypatch.setattr(safe_subprocess.os, "readlink", _fake_readlink)
    monkeypatch.setattr(safe_subprocess.os.path, "realpath", _resolve_real)
    monkeypatch.setattr(safe_subprocess.os.path, "isfile", _fake_isfile)
    monkeypatch.setattr(safe_subprocess.os, "access", _fake_access)
    monkeypatch.setattr(safe_subprocess.shutil, "which", _fake_which)


@pytest.mark.parametrize(
    ("brew_root", "owner_uid"),
    [
        ("/opt/homebrew", 501),  # Apple Silicon Homebrew default (euid:admin 0775)
        ("/usr/local", 501),  # Intel macOS Homebrew default (euid:admin 0775)
        ("/usr/local", 0),  # Shared root:admin 0775 layout
    ],
)
def test_darwin_homebrew_0775_admin_accepted_and_linux_rejected(
    monkeypatch: pytest.MonkeyPatch, brew_root: str, owner_uid: int
) -> None:
    cellar_dir = f"{brew_root}/Cellar/keeper-cli/18.2.1/bin"
    cellar_bin = f"{cellar_dir}/keeper"
    link_path = f"{brew_root}/bin/keeper"
    dirs = {
        "/opt": (0o755, 0, 0),
        "/usr": (0o755, 0, 0),
        brew_root: (0o775, owner_uid, 80),
        f"{brew_root}/bin": (0o775, owner_uid, 80),
        f"{brew_root}/Cellar": (0o775, owner_uid, 80),
        f"{brew_root}/Cellar/keeper-cli": (0o775, owner_uid, 80),
        f"{brew_root}/Cellar/keeper-cli/18.2.1": (0o775, owner_uid, 80),
        cellar_dir: (0o775, owner_uid, 80),
    }
    files = {cellar_bin: (0o775, owner_uid, 80)}
    symlinks = {link_path: (cellar_bin, owner_uid, 80)}

    _install_fake_darwin_tree(
        monkeypatch,
        platform="darwin",
        dirs=dirs,
        files=files,
        symlinks=symlinks,
        git_dirs={brew_root},
        euid=501,
    )
    monkeypatch.setenv("PATH", f"{brew_root}/bin:/usr/bin:/bin")
    monkeypatch.delenv("KEEPER_BIN", raising=False)
    assert resolve_safe_keeper_executable("keeper") == link_path
    assert resolve_keeper_cli(link_path) == link_path

    # Same 0775 layout MUST remain rejected on Linux.
    monkeypatch.setattr(safe_subprocess.sys, "platform", "linux")
    with pytest.raises(FileNotFoundError, match="group/world-writable|Git checkout"):
        resolve_safe_keeper_executable("keeper")


def test_darwin_homebrew_rejects_world_writable_non_admin_foreign_owner_and_tmp_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_dirs = {
        "/opt": (0o755, 0, 0),
        "/opt/homebrew": (0o775, 501, 80),
        "/opt/homebrew/bin": (0o775, 501, 80),
        "/tmp": (0o1777, 0, 0),
        "/Users": (0o755, 0, 0),
        "/Users/testuser": (0o755, 501, 20),
        "/Users/testuser/custom": (0o775, 501, 80),
    }

    # 1. World-writable 0777 file in /opt/homebrew/bin -> rejected.
    _install_fake_darwin_tree(
        monkeypatch,
        platform="darwin",
        dirs=base_dirs,
        files={"/opt/homebrew/bin/keeper": (0o777, 501, 80)},
        git_dirs={"/opt/homebrew"},
    )
    monkeypatch.setenv("PATH", "/opt/homebrew/bin")
    with pytest.raises(FileNotFoundError, match="group/world-writable"):
        resolve_safe_keeper_executable("keeper")

    # 2. Group-writable 0775 with non-admin group (staff=20) in /opt/homebrew/bin -> rejected.
    _install_fake_darwin_tree(
        monkeypatch,
        platform="darwin",
        dirs=base_dirs,
        files={"/opt/homebrew/bin/keeper": (0o775, 501, 20)},
        git_dirs={"/opt/homebrew"},
    )
    with pytest.raises(FileNotFoundError, match="group/world-writable"):
        resolve_safe_keeper_executable("keeper")

    # 3. Group-writable 0775 with admin group (80) OUTSIDE canonical prefix -> rejected.
    _install_fake_darwin_tree(
        monkeypatch,
        platform="darwin",
        dirs=base_dirs,
        files={"/Users/testuser/custom/keeper": (0o775, 501, 80)},
    )
    monkeypatch.setenv("PATH", "/Users/testuser/custom")
    with pytest.raises(FileNotFoundError, match="group/world-writable"):
        resolve_safe_keeper_executable("keeper")

    # 4. Foreign non-root owner (uid 999) inside /opt/homebrew/bin -> rejected.
    _install_fake_darwin_tree(
        monkeypatch,
        platform="darwin",
        dirs=base_dirs,
        files={"/opt/homebrew/bin/keeper": (0o755, 999, 80)},
        git_dirs={"/opt/homebrew"},
    )
    monkeypatch.setenv("PATH", "/opt/homebrew/bin")
    with pytest.raises(FileNotFoundError, match="untrusted owner"):
        resolve_safe_keeper_executable("keeper")

    # 5. Symlink in /opt/homebrew/bin pointing to /tmp/evil -> rejected.
    _install_fake_darwin_tree(
        monkeypatch,
        platform="darwin",
        dirs=base_dirs,
        files={"/tmp/evil": (0o755, 501, 20)},
        symlinks={"/opt/homebrew/bin/keeper": ("/tmp/evil", 501, 80)},
        git_dirs={"/opt/homebrew"},
    )
    with pytest.raises(FileNotFoundError, match="group/world-writable|temp directory"):
        resolve_safe_keeper_executable("keeper")

    # 6. Explicit KEEPER_BIN pin still rejects 0777, non-admin 0775, and /tmp target.
    _install_fake_darwin_tree(
        monkeypatch,
        platform="darwin",
        dirs=base_dirs,
        files={
            "/opt/homebrew/bin/keeper-ww": (0o777, 501, 80),
            "/opt/homebrew/bin/keeper-staff": (0o775, 501, 20),
            "/tmp/keeper-tmp": (0o755, 501, 20),
        },
        git_dirs={"/opt/homebrew"},
    )
    for bad_pin in (
        "/opt/homebrew/bin/keeper-ww",
        "/opt/homebrew/bin/keeper-staff",
        "/tmp/keeper-tmp",
    ):
        with pytest.raises(FileNotFoundError):
            resolve_keeper_cli(bad_pin)


def test_darwin_python_org_framework_symlink_accepted_even_from_local_bin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fw_bin = "/Library/Frameworks/Python.framework/Versions/3.15/bin"
    fw_py = f"{fw_bin}/python3.15"
    dirs = {
        "/Library": (0o755, 0, 0),
        "/Library/Frameworks": (0o755, 0, 0),
        "/Library/Frameworks/Python.framework": (0o755, 0, 0),
        "/Library/Frameworks/Python.framework/Versions": (0o775, 0, 0),
        "/Library/Frameworks/Python.framework/Versions/3.15": (0o775, 0, 80),
        fw_bin: (0o775, 0, 80),
        "/Users": (0o755, 0, 0),
        "/Users/testuser": (0o755, 501, 20),
        "/Users/testuser/.local": (0o755, 501, 20),
        "/Users/testuser/.local/bin": (0o755, 501, 20),
    }
    files = {fw_py: (0o775, 0, 80)}
    symlinks = {"/Users/testuser/.local/bin/python3": (fw_py, 501, 20)}

    _install_fake_darwin_tree(
        monkeypatch,
        platform="darwin",
        dirs=dirs,
        files=files,
        symlinks=symlinks,
        euid=501,
    )
    monkeypatch.setenv("PATH", "/Users/testuser/.local/bin")
    assert resolve_safe_keeper_executable("python3") == "/Users/testuser/.local/bin/python3"


def _patch_private_above_tmp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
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

    def _wrap(st_fn):
        def _inner(p, *args, **kwargs):
            st = st_fn(p, *args, **kwargs)
            if not _is_under_tmp(os.fspath(p)):
                vals = list(st)
                vals[stat.ST_MODE] = vals[stat.ST_MODE] & ~0o022
                vals[stat.ST_UID] = 0
                return os.stat_result(vals)
            return st

        return _inner

    monkeypatch.setattr(safe_subprocess, "_collect_temp_roots", lambda: ())
    monkeypatch.setattr(safe_subprocess.os, "stat", _wrap(orig_stat))
    monkeypatch.setattr(safe_subprocess.os, "lstat", _wrap(orig_lstat))


@pytest.mark.parametrize(
    "tool_rel",
    [
        ".local/share/uv/tools/keeper-manifest-drift-watch",
        ".local/pipx/venvs/keeper-manifest-drift-watch",
    ],
)
def test_uv_tool_and_pipx_symlink_and_off_path_sibling_resolution(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tool_rel: str
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX symlinks and modes required")
    _patch_private_above_tmp(monkeypatch, tmp_path)

    home = tmp_path / "home"
    venv_root = home / tool_rel
    venv_bin = venv_root / "bin"
    local_bin = home / ".local" / "bin"
    venv_bin.mkdir(parents=True)
    local_bin.mkdir(parents=True)
    (venv_root / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")

    fake_py = _make_exec(venv_bin / "python3", mode=0o755)
    km_bin = _make_exec(venv_bin / "keeper-manifest", mode=0o755)
    link_bin = local_bin / "keeper-manifest"
    link_bin.symlink_to(km_bin)

    for d in (tmp_path, home, *venv_bin.parents):
        if d == tmp_path.parent:
            break
        d.chmod(0o755)
    (home / ".local").chmod(0o755)
    local_bin.chmod(0o755)

    monkeypatch.setattr(safe_subprocess.sys, "executable", str(fake_py))

    # 1. Via symlinked ~/.local/bin on PATH (uv tool / pipx default).
    monkeypatch.setenv("PATH", f"{local_bin}:/usr/bin:/bin")
    assert resolve_safe_keeper_executable("keeper-manifest") == os.path.abspath(link_bin)

    # 2. Direct invocation without venv bin on PATH (cron/launchd/systemd).
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert resolve_safe_keeper_executable("keeper-manifest") == os.path.abspath(km_bin)


def test_project_venv_inside_git_checkout_allows_only_active_keeper_siblings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX modes required")
    _patch_private_above_tmp(monkeypatch, tmp_path)

    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    venv_root = repo / ".venv"
    venv_bin = venv_root / "bin"
    venv_bin.mkdir(parents=True)
    (venv_root / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")

    fake_py = _make_exec(venv_bin / "python3", mode=0o755)
    km_bin = _make_exec(venv_bin / "keeper-manifest", mode=0o755)
    keeper_bin = _make_exec(venv_bin / "keeper", mode=0o755)
    hostile_git = _make_exec(venv_bin / "git", mode=0o755)
    non_venv_bin = repo / "bin"
    non_venv_keeper = _make_exec(non_venv_bin / "keeper", mode=0o755)

    for d in (tmp_path, repo, venv_root, venv_bin, non_venv_bin):
        d.chmod(0o755)

    monkeypatch.setattr(safe_subprocess.sys, "executable", str(fake_py))
    monkeypatch.setenv("PATH", f"{venv_bin}:/usr/bin:/bin")

    # Active project .venv siblings for Keeper entrypoints pass (both on-PATH and off-PATH).
    assert resolve_safe_keeper_executable("keeper-manifest", cwd=repo) == os.path.abspath(km_bin)
    assert resolve_safe_keeper_executable("keeper", cwd=repo) == os.path.abspath(keeper_bin)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert resolve_safe_keeper_executable("keeper-manifest", cwd=repo) == os.path.abspath(km_bin)
    assert resolve_safe_keeper_executable("keeper", cwd=repo) == os.path.abspath(keeper_bin)

    # Non-Keeper tool (git) inside checkout .venv MUST stay rejected even for active venv!
    monkeypatch.setenv("PATH", str(venv_bin))
    with pytest.raises(FileNotFoundError, match="untrusted directory|Git checkout"):
        resolve_safe_keeper_executable("git", cwd=repo)
    with pytest.raises(FileNotFoundError, match="untrusted directory|Git checkout"):
        resolve_executable(str(hostile_git), cwd=repo)

    # Non-venv checkout binary <repo>/bin/keeper MUST stay rejected!
    monkeypatch.setenv("PATH", str(non_venv_bin))
    with pytest.raises(FileNotFoundError, match="untrusted directory|Git checkout"):
        resolve_safe_keeper_executable("keeper", cwd=repo)
    with pytest.raises(FileNotFoundError, match="untrusted directory|Git checkout"):
        resolve_safe_keeper_executable(str(non_venv_keeper), cwd=repo)

    # Different active interpreter MUST reject <repo>/.venv/bin/keeper-manifest!
    other_py = _make_exec(tmp_path / "other" / "bin" / "python3", mode=0o755)
    monkeypatch.setattr(safe_subprocess.sys, "executable", str(other_py))
    monkeypatch.setenv("PATH", str(venv_bin))
    with pytest.raises(FileNotFoundError, match="untrusted directory|Git checkout|virtualenv"):
        resolve_safe_keeper_executable("keeper-manifest", cwd=repo)


def test_drift_watch_resolves_sibling_keeper_manifest_without_venv_on_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX modes required")
    _patch_private_above_tmp(monkeypatch, tmp_path)

    from keeper_manifest_drift_watch import drift_watch

    venv_root = tmp_path / "dw" / ".venv"
    venv_bin = venv_root / "bin"
    venv_bin.mkdir(parents=True)
    (venv_root / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    fake_py = _make_exec(venv_bin / "python3", mode=0o755)
    km_bin = _make_exec(venv_bin / "keeper-manifest", mode=0o755)
    for d in (tmp_path, tmp_path / "dw", venv_root, venv_bin):
        d.chmod(0o755)

    captured: list[list[str]] = []

    def _fake_exec(cmd: list[str], **_kwargs):
        captured.append(cmd)
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout='{"status":"ok","summary":{"create":0,"update":0,"delete":0},"fingerprint":"abc"}',
            stderr="",
        )

    monkeypatch.setattr(safe_subprocess.sys, "executable", str(fake_py))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(drift_watch, "_exec_and_capture", _fake_exec)

    manifest = tmp_path / "sample.yaml"
    manifest.write_text("apiVersion: keeper.io/v1\n", encoding="utf-8")

    drift_watch._run_keeper_manifest_plan(str(manifest), repo_dir=str(tmp_path))
    assert captured and captured[0][0] == os.path.abspath(km_bin)


def test_hints_and_doctor_diagnostics_are_tool_accurate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    keeper_hint = str(_with_keeper_bin_hint(FileNotFoundError("refused"), "keeper"))
    assert "KEEPER_BIN=/abs/path/to/keeper" in keeper_hint

    git_hint = str(_with_keeper_bin_hint(FileNotFoundError("refused"), "git"))
    assert "KEEPER_BIN" not in git_hint
    assert "trusted owner-private" in git_hint

    km_hint = str(_with_keeper_bin_hint(FileNotFoundError("refused"), "keeper-manifest"))
    assert "KEEPER_BIN" not in km_hint
    assert "trusted owner-private" in km_hint

    from keeper_manifest.core.capabilities import CapabilityProfile
    from keeper_manifest.providers import commander_version

    monkeypatch.setattr(
        commander_version,
        "build_commander_capability_profile",
        lambda provider="commander": CapabilityProfile(
            provider="commander",
            package_version="18.2.1",
            version_tuple=(18, 2, 1),
            sdk_capabilities=frozenset({"sdk_installed"}),
            binary_version=None,
        ),
    )
    bad_pin = str(tmp_path / "bad-keeper")
    monkeypatch.setenv("KEEPER_BIN", bad_pin)
    res = CliRunner().invoke(main, ["doctor"], catch_exceptions=False)
    assert res.exit_code == EXIT_OK
    assert "refused" in res.output.lower()
    assert "not on PATH" not in res.output
