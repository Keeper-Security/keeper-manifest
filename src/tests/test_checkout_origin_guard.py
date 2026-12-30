"""Unit tests for the pytest checkout-origin guard."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

import keeper_manifest
from tests.conftest import assert_checkout_module_origins

_REPO_ROOT = Path(__file__).resolve().parents[2]
_EXPECTED_KM_ROOT = (_REPO_ROOT / "src" / "keeper_manifest").resolve()
_CHECK_SCRIPT = (_REPO_ROOT / "scripts" / "security" / "check_checkout_origin.py").resolve()


def _make_module(name: str, file_path: Path | None, paths: list[Path] | None = None) -> ModuleType:
    mod = ModuleType(name)
    mod.__file__ = str(file_path) if file_path is not None else None
    if paths is not None:
        mod.__path__ = [str(p) for p in paths]
    return mod


def test_live_keeper_manifest_origin_matches_checkout() -> None:
    assert keeper_manifest.__file__ is not None
    origin = Path(keeper_manifest.__file__).resolve()
    assert origin.is_relative_to(_EXPECTED_KM_ROOT), (
        f"keeper_manifest loaded from {origin}, expected under {_EXPECTED_KM_ROOT}"
    )


def test_assert_checkout_module_origins_accepts_matching_modules(tmp_path: Path) -> None:
    expected_root = tmp_path / "checkout" / "src" / "keeper_manifest"
    expected_root.mkdir(parents=True)
    init_file = expected_root / "__init__.py"
    sub_file = expected_root / "planner.py"
    init_file.write_text("", encoding="utf-8")
    sub_file.write_text("", encoding="utf-8")

    fake_modules = {
        "keeper_manifest": _make_module("keeper_manifest", init_file),
        "keeper_manifest.planner": _make_module("keeper_manifest.planner", sub_file),
        "unrelated_pkg": _make_module("unrelated_pkg", tmp_path / "other" / "pkg.py"),
    }

    origins = assert_checkout_module_origins(
        {"keeper_manifest": expected_root},
        modules=fake_modules,
    )
    assert origins == {"keeper_manifest": str(init_file.resolve())}


def test_assert_checkout_module_origins_accepts_matching_namespace_package(
    tmp_path: Path,
) -> None:
    expected_root = tmp_path / "checkout" / "src" / "keeper_manifest"
    sub_dir = expected_root / "ns"
    sub_dir.mkdir(parents=True)

    fake_modules = {
        "keeper_manifest": _make_module("keeper_manifest", None, paths=[expected_root]),
        "keeper_manifest.ns": _make_module("keeper_manifest.ns", None, paths=[sub_dir]),
    }

    origins = assert_checkout_module_origins(
        {"keeper_manifest": expected_root},
        modules=fake_modules,
    )
    assert origins == {"keeper_manifest": str(expected_root.resolve())}


def test_assert_checkout_module_origins_rejects_shadowed_top_level(tmp_path: Path) -> None:
    expected_root = tmp_path / "checkout" / "src" / "keeper_manifest"
    shadow_root = tmp_path / "other-checkout" / "src" / "keeper_manifest"
    expected_root.mkdir(parents=True)
    shadow_root.mkdir(parents=True)
    shadow_init = shadow_root / "__init__.py"
    shadow_init.write_text("", encoding="utf-8")

    fake_modules = {
        "keeper_manifest": _make_module("keeper_manifest", shadow_init),
    }

    with pytest.raises(pytest.UsageError) as exc_info:
        assert_checkout_module_origins(
            {"keeper_manifest": expected_root},
            modules=fake_modules,
        )

    message = str(exc_info.value)
    assert "keeper_manifest" in message
    assert str(shadow_init.resolve()) in message
    assert str(expected_root.resolve()) in message


def test_assert_checkout_module_origins_rejects_shadowed_submodule(tmp_path: Path) -> None:
    expected_root = tmp_path / "checkout" / "src" / "keeper_manifest"
    shadow_root = tmp_path / "other-checkout" / "src" / "keeper_manifest"
    expected_root.mkdir(parents=True)
    shadow_root.mkdir(parents=True)
    good_init = expected_root / "__init__.py"
    shadow_sub = shadow_root / "planner.py"
    good_init.write_text("", encoding="utf-8")
    shadow_sub.write_text("", encoding="utf-8")

    fake_modules = {
        "keeper_manifest": _make_module("keeper_manifest", good_init),
        "keeper_manifest.planner": _make_module("keeper_manifest.planner", shadow_sub),
    }

    with pytest.raises(pytest.UsageError) as exc_info:
        assert_checkout_module_origins(
            {"keeper_manifest": expected_root},
            modules=fake_modules,
        )

    message = str(exc_info.value)
    assert "keeper_manifest.planner" in message
    assert str(shadow_sub.resolve()) in message
    assert str(expected_root.resolve()) in message


def test_assert_checkout_module_origins_rejects_external_namespace_path(
    tmp_path: Path,
) -> None:
    expected_root = tmp_path / "checkout" / "src" / "keeper_manifest"
    shadow_root = tmp_path / "other-checkout" / "src" / "keeper_manifest"
    expected_root.mkdir(parents=True)
    shadow_root.mkdir(parents=True)

    fake_modules = {
        "keeper_manifest": _make_module(
            "keeper_manifest", None, paths=[expected_root, shadow_root]
        ),
    }

    with pytest.raises(pytest.UsageError) as exc_info:
        assert_checkout_module_origins(
            {"keeper_manifest": expected_root},
            modules=fake_modules,
        )

    message = str(exc_info.value)
    assert "keeper_manifest" in message
    assert str(shadow_root.resolve()) in message
    assert str(expected_root.resolve()) in message


def test_check_checkout_origin_cli_positive() -> None:
    if not (_REPO_ROOT / ".git").exists():
        pytest.skip("requires a .git checkout")
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-B", str(_CHECK_SCRIPT), "--checkout", str(_REPO_ROOT)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    expected_src = (_REPO_ROOT / "src").resolve()
    assert "status=ok" in result.stdout
    assert f"expected_src={expected_src}" in result.stdout
    for pkg in (
        "keeper_manifest",
        "keeper_manifest_mcp_server",
        "keeper_manifest_drift_watch",
    ):
        assert f"{pkg}=" in result.stdout


def test_check_checkout_origin_cli_rejects_shadowed_pythonpath(tmp_path: Path) -> None:
    shadow_root = tmp_path / "shadow"
    shadow_pkg = shadow_root / "keeper_manifest"
    shadow_pkg.mkdir(parents=True)
    shadow_init = shadow_pkg / "__init__.py"
    shadow_init.write_text("# shadowed package\n", encoding="utf-8")

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{shadow_root}{os.pathsep}{existing}" if existing else str(shadow_root)

    result = subprocess.run(
        [sys.executable, "-B", str(_CHECK_SCRIPT), "--checkout", str(_REPO_ROOT)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert result.returncode != 0
    combined = f"{result.stdout}\n{result.stderr}"
    assert "keeper_manifest" in combined
    assert str(shadow_init.resolve()) in combined
    assert str((_REPO_ROOT / "src").resolve()) in combined


def test_check_checkout_origin_cli_checks_head_and_clean(tmp_path: Path) -> None:
    repo = tmp_path / "mini"
    src_pkg = repo / "src" / "keeper_manifest"
    src_pkg.mkdir(parents=True)
    init_file = src_pkg / "__init__.py"
    init_file.write_text("VALUE = 1\n", encoding="utf-8")

    git_env = os.environ.copy()
    git_env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True, env=git_env)
    subprocess.run(
        ["git", "-C", str(repo), "add", "."], check=True, capture_output=True, env=git_env
    )
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"],
        check=True,
        capture_output=True,
        env=git_env,
    )
    head_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
        env=git_env,
    ).stdout.strip()

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(repo / "src")

    ok_res = subprocess.run(
        [
            sys.executable,
            "-B",
            str(_CHECK_SCRIPT),
            "--checkout",
            str(repo),
            "--expected-head",
            head_sha,
            "--clean",
            "--packages",
            "keeper_manifest",
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert ok_res.returncode == 0, ok_res.stderr
    assert f"head={head_sha}" in ok_res.stdout
    assert "clean=ok:" in ok_res.stdout

    wrong_head = subprocess.run(
        [
            sys.executable,
            "-B",
            str(_CHECK_SCRIPT),
            "--checkout",
            str(repo),
            "--expected-head",
            "0" * 40,
            "--packages",
            "keeper_manifest",
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert wrong_head.returncode != 0
    assert "HEAD mismatch" in wrong_head.stderr

    init_file.write_text("VALUE = 2\n", encoding="utf-8")
    dirty_res = subprocess.run(
        [
            sys.executable,
            "-B",
            str(_CHECK_SCRIPT),
            "--checkout",
            str(repo),
            "--clean",
            "--packages",
            "keeper_manifest",
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert dirty_res.returncode != 0
    assert "not clean" in dirty_res.stderr
    assert "modified:src/keeper_manifest/__init__.py" in dirty_res.stderr
