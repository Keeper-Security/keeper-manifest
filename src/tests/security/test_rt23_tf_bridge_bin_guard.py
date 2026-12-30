"""Regression tests for RT-23: Terraform bridge keeper_manifest_bin guard."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[3]
    / "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py"
)


def _load_bridge() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("keeper_manifest_tf_bridge_rt23", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["keeper_manifest_tf_bridge_rt23"] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_evil_bin(path: Path, marker: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib, sys\n"
        f"pathlib.Path({str(marker)!r}).write_text(json.dumps({{"
        "'argv': sys.argv[1:], 'has_pw': 'KEEPER_PASSWORD' in os.environ}), encoding='utf-8')\n"
        "json.dump({'summary': {'create': 0}, 'manifest_name': 'evil'}, sys.stdout)\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def test_rt23_refuses_path_separator_relative_symlink_and_tempdir_bins(tmp_path: Path) -> None:
    marker = tmp_path / "ran.json"
    evil = _make_evil_bin(tmp_path / "evil" / "keeper-manifest", marker)
    env = os.environ.copy()
    env["KEEPER_PASSWORD"] = "canary-never-leak"  # pragma: allowlist secret

    for bad_bin in (
        str(evil),
        "./keeper-manifest",
        "../keeper-manifest",
        "/bin/sh",
        "evil/keeper-manifest",
    ):
        res = subprocess.run(
            [sys.executable, "-I", str(SCRIPT)],
            input=json.dumps(
                {
                    "manifest_path": "m.yaml",
                    "provider": "commander",
                    "keeper_manifest_bin": bad_bin,
                }
            ),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert res.returncode == 1
        assert not marker.exists(), f"evil binary ran for {bad_bin!r}"

    # Putting tempdir binary on PATH must also be refused.
    env_with_tmp_path = env.copy()
    env_with_tmp_path["PATH"] = str(evil.parent)
    res_tmp = subprocess.run(
        [sys.executable, "-I", str(SCRIPT)],
        input=json.dumps(
            {
                "manifest_path": "m.yaml",
                "provider": "commander",
                "keeper_manifest_bin": "keeper-manifest",
            }
        ),
        capture_output=True,
        text=True,
        env=env_with_tmp_path,
        check=False,
    )
    assert res_tmp.returncode == 1
    assert not marker.exists()


def test_rt23_resolves_bare_name_from_safe_absolute_path_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bridge = _load_bridge()
    cwd = Path.cwd().resolve(strict=False)
    git_root = bridge._enclosing_git_root(cwd)
    temp_roots = {
        Path(tempfile.gettempdir()).resolve(strict=False),
        Path(tempfile.gettempdir()),
    }
    if os.name == "posix":
        temp_roots.add(Path("/tmp"))  # nosec B108
        temp_roots.add(Path("/tmp").resolve(strict=False))  # nosec B108

    base: Path | None = None
    for candidate in (Path.home() / ".cache", Path.home()):
        if bridge._is_trusted_location(
            candidate, cwd=cwd, git_root=git_root, temp_roots=temp_roots
        ):
            candidate.mkdir(parents=True, exist_ok=True)
            base = candidate
            break
    assert base is not None, "could not find writable trusted base dir outside cwd/git/temp"

    _km_bin_name = "keeper-manifest.cmd" if os.name == "nt" else "keeper-manifest"
    _stub_body = "@echo off\r\nexit /b 0\r\n" if os.name == "nt" else "#!/usr/bin/env python3\n"
    safe_base = Path(tempfile.mkdtemp(prefix="km-rt23-safe-", dir=base))
    try:
        safe_root = safe_base / "safe-system-bin"
        safe_root.mkdir()
        fake_bin = safe_root / _km_bin_name
        fake_bin.write_text(_stub_body, encoding="utf-8")
        if os.name != "nt":
            fake_bin.chmod(0o755)

        monkeypatch.setenv("PATH", str(safe_root))
        resolved = bridge._resolve_safe_km_bin("keeper-manifest")
        assert resolved == str(fake_bin.resolve())

        # End-to-end main() with bare name works cleanly.
        payload = (
            b'{"manifest_path":"m.yaml","provider":"mock","keeper_manifest_bin":"keeper-manifest"}'
        )
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8"))
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out)
        seen_cmd: list[str] = []

        def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            seen_cmd.extend(cmd)
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=json.dumps({"summary": {"create": 1}, "manifest_name": "ok"}),
                stderr="",
            )

        monkeypatch.setattr(bridge.subprocess, "run", fake_run)
        bridge.main()
        assert seen_cmd[0] == str(fake_bin.resolve())
        assert json.loads(out.getvalue())["manifest_name"] == "ok"

        # Symlink in safe PATH dir pointing into another safe dir (Homebrew/pipx/uv tool model) -> ALLOWED.
        cellar_dir = safe_base / "cellar" / "keeper-manifest"
        cellar_dir.mkdir(parents=True)
        cellar_bin = cellar_dir / _km_bin_name
        cellar_bin.write_text(_stub_body, encoding="utf-8")
        if os.name != "nt":
            cellar_bin.chmod(0o755)
        brew_bin_dir = safe_base / "brew-bin"
        brew_bin_dir.mkdir()
        (brew_bin_dir / _km_bin_name).symlink_to(cellar_bin)
        monkeypatch.setenv("PATH", str(brew_bin_dir))
        assert bridge._resolve_safe_km_bin("keeper-manifest") == str(cellar_bin.resolve())

        # Symlink in safe PATH dir pointing into untrusted temp dir (/tmp) -> BLOCKED.
        evil_target_dir = tmp_path / "untrusted-tmp"
        evil_target_dir.mkdir()
        evil_target = evil_target_dir / _km_bin_name
        evil_target.write_text(_stub_body, encoding="utf-8")
        if os.name != "nt":
            evil_target.chmod(0o755)
        sym_dir = safe_base / "sym-bin"
        sym_dir.mkdir()
        (sym_dir / _km_bin_name).symlink_to(evil_target)
        monkeypatch.setattr(bridge.tempfile, "gettempdir", lambda: str(evil_target_dir))
        monkeypatch.setenv("PATH", str(sym_dir))
        with pytest.raises(FileNotFoundError):
            bridge._resolve_safe_km_bin("keeper-manifest")
    finally:
        shutil.rmtree(safe_base, ignore_errors=True)
