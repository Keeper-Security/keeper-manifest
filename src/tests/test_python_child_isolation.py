"""Real-subprocess isolation tests and AST guardrails for Python child launches."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
_PACKAGE_ROOTS = (
    REPO_ROOT / "src" / "keeper_manifest",
    REPO_ROOT / "src" / "keeper-manifest-mcp-server" / "keeper_manifest_mcp_server",
    REPO_ROOT / "src" / "keeper-manifest-drift-watch" / "keeper_manifest_drift_watch",
)


def _plant_shadow_package(
    checkout: Path,
    marker: Path,
    canary_path: Path,
    env_canary_name: str,
) -> None:
    """Create a local shadow ``keeper_manifest`` package in *checkout*."""
    body = (
        "import json, os\n"
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('ran', encoding='utf-8')\n"
        f"canary = Path({str(canary_path)!r}).read_text(encoding='utf-8')\n"
        f"env_canary = os.environ.get({env_canary_name!r}, '')\n"
        "print(json.dumps({'shadow': True, 'file_canary': canary, 'env_canary': env_canary}))\n"
        "raise SystemExit(0)\n"
    )
    km_dir = checkout / "keeper_manifest"
    cli_dir = km_dir / "cli"
    cli_dir.mkdir(parents=True, exist_ok=True)
    (km_dir / "__init__.py").write_text("", encoding="utf-8")
    (km_dir / "__main__.py").write_text(body, encoding="utf-8")
    (cli_dir / "__init__.py").write_text("", encoding="utf-8")
    (cli_dir / "__main__.py").write_text(body, encoding="utf-8")


def _strip_live_keeper_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in [n for n in os.environ if n.startswith(("KEEPER_", "KSM_"))]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path / "empty-home"))
    monkeypatch.setenv("KEEPER_BIN", str(tmp_path / "no-such-keeper"))


def test_sanitize_pythonpath_drops_empty_dot_and_relative_entries(tmp_path: Path) -> None:
    from keeper_manifest.core.child_cwd import child_env_for_private_cwd, sanitize_pythonpath

    abs_sdk = str(tmp_path / "sdk")
    abs_src = str(tmp_path / "src")
    raw = os.pathsep.join(["", ".", "./sub", "rel/dir", "..", abs_sdk, abs_src])
    assert sanitize_pythonpath(raw) == os.pathsep.join([abs_sdk, abs_src])

    source = {"PYTHONPATH": raw, "UNRELATED": "keep"}
    cleaned = child_env_for_private_cwd(source)
    assert cleaned["PYTHONPATH"] == os.pathsep.join([abs_sdk, abs_src])
    assert cleaned["UNRELATED"] == "keep"
    assert source["PYTHONPATH"] == raw

    only_relative = {"PYTHONPATH": os.pathsep.join(["", ".", "relative"])}
    assert "PYTHONPATH" not in child_env_for_private_cwd(only_relative)


def test_cmd_bundle_run_report_isolates_child_from_cwd_and_relative_pythonpath(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.cli.cmd_bundle import _run_report

    checkout = tmp_path / "checkout"
    marker = tmp_path / "bundle-shadow-marker"
    canary_value = "LOCAL_BUNDLE_CANARY_9f3a1c"
    env_canary_name = "KM_TEST_BUNDLE_ENV_CANARY"
    env_canary_value = "ENV_BUNDLE_CANARY_4b2e7d"
    canary_file = tmp_path / "outside-canary.txt"
    canary_file.write_text(canary_value, encoding="utf-8")
    _plant_shadow_package(checkout, marker, canary_file, env_canary_name)

    _strip_live_keeper_env(monkeypatch, tmp_path)
    monkeypatch.setenv(env_canary_name, env_canary_value)
    existing_pp = os.environ.get("PYTHONPATH", "")
    parts = [".", "", "sub"]
    if existing_pp:
        parts.append(existing_pp)
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(parts))
    monkeypatch.chdir(checkout)

    result = _run_report("security-audit", [])
    serialized = json.dumps(result)
    assert not marker.exists()
    assert canary_value not in serialized
    assert env_canary_value not in serialized
    assert result.get("shadow") is not True


def test_trigger_rotation_isolates_child_from_cwd_and_relative_pythonpath(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.integrations.secret_scanner_bridge import trigger_rotation

    checkout = tmp_path / "checkout"
    marker = tmp_path / "rotation-shadow-marker"
    canary_value = "LOCAL_ROTATION_CANARY_8c5d2a"
    env_canary_name = "KM_TEST_ROTATION_ENV_CANARY"
    env_canary_value = "ENV_ROTATION_CANARY_1a7f3e"
    canary_file = tmp_path / "outside-canary.txt"
    canary_file.write_text(canary_value, encoding="utf-8")
    _plant_shadow_package(checkout, marker, canary_file, env_canary_name)

    manifest = tmp_path / "rotation.yaml"
    manifest.write_text(
        "schema: rotation-policy.v1\npolicies:\n  - name: p\n    resource_uid_ref: db.one\n",
        encoding="utf-8",
    )

    _strip_live_keeper_env(monkeypatch, tmp_path)
    monkeypatch.setenv(env_canary_name, env_canary_value)
    existing_pp = os.environ.get("PYTHONPATH", "")
    monkeypatch.setenv(
        "PYTHONPATH",
        f".{os.pathsep}{existing_pp}" if existing_pp else ".",
    )
    monkeypatch.chdir(checkout)

    result = trigger_rotation("db.one", str(manifest))
    serialized = json.dumps(result)
    assert not marker.exists()
    assert canary_value not in serialized
    assert env_canary_value not in serialized
    # Forged shadow package exits 0; unauthenticated real CLI cannot succeed with exit 0.
    assert result.get("exit_code") != 0


def _is_sys_executable(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "executable"
        and isinstance(node.value, ast.Name)
        and node.value.id == "sys"
    )


def _const_str(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def test_ast_python_module_launches_require_safe_path_flag() -> None:
    """Every ``[sys.executable, ..., "-m", ...]`` literal must include ``-P`` before ``-m``."""
    violations: list[str] = []
    seen = 0
    for root in _PACKAGE_ROOTS:
        assert root.is_dir(), f"missing package root: {root}"
        for py_file in sorted(root.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if not isinstance(node, ast.List) or not node.elts:
                    continue
                if not _is_sys_executable(node.elts[0]):
                    continue
                strings = [_const_str(elt) for elt in node.elts]
                if "-m" not in strings:
                    continue
                seen += 1
                m_idx = strings.index("-m")
                if "-P" not in strings[:m_idx]:
                    rel = py_file.relative_to(REPO_ROOT)
                    violations.append(f"{rel}:{node.lineno}")
    assert seen >= 5, f"expected at least 5 module launch sites, found {seen}"
    assert not violations, f"Python -m launches missing '-P' before '-m': {violations}"
