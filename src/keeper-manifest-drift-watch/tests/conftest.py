"""Shared fixtures and checkout-origin guard for keeper-manifest-drift-watch tests."""

from __future__ import annotations

import importlib
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

os.environ.setdefault("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "0")

_DRIFT_ROOT = Path(__file__).resolve().parents[1]
_REPO_ROOT = Path(__file__).resolve().parents[3]

# `uv run` prepends the checkout's `.venv/bin` to PATH, which places editable
# console scripts inside the repository tree where untrusted-checkout guards
# intentionally refuse to execute them. Drop only the repo-local `.venv/bin`
# entry so `uv run pytest` matches direct `.venv/bin/pytest` invocations.
_REPO_VENV_BIN = os.path.normcase(os.path.abspath(str(_REPO_ROOT / ".venv" / "bin")))
if "PATH" in os.environ:
    os.environ["PATH"] = os.pathsep.join(
        entry
        for entry in os.environ["PATH"].split(os.pathsep)
        if not (entry and os.path.normcase(os.path.abspath(entry)) == _REPO_VENV_BIN)
    )

# pytest resolves `pythonpath = [".", ".."]` lexically without collapsing `..`,
# which causes path_guard.open_dir_fd_no_follow to reject packaged schema paths.
for _idx, _entry in enumerate(list(sys.path)):
    if _entry and ".." in Path(_entry).parts:
        sys.path[_idx] = str(Path(_entry).resolve())


def _assert_checkout_module_origins(
    expected_roots: Mapping[str, Path],
    modules: Mapping[str, ModuleType] | None = None,
) -> dict[str, str]:
    if modules is None:
        for pkg in expected_roots:
            importlib.import_module(pkg)
        target_modules: Mapping[str, ModuleType] = sys.modules
    else:
        target_modules = modules

    origins: dict[str, str] = {}
    for pkg, expected_dir in expected_roots.items():
        expected_resolved = expected_dir.resolve()
        prefix = f"{pkg}."
        matched = [
            (name, mod)
            for name, mod in list(target_modules.items())
            if name == pkg or name.startswith(prefix)
        ]
        for mod_name, mod in sorted(matched, key=lambda item: item[0]):
            mod_file = getattr(mod, "__file__", None)
            if mod_file is not None:
                origin_path = Path(mod_file).resolve()
                if not origin_path.is_relative_to(expected_resolved):
                    raise pytest.UsageError(
                        f"Checkout origin mismatch for module {mod_name!r}: "
                        f"loaded from {origin_path}, expected under {expected_resolved}"
                    )
                origin_str = str(origin_path)
            else:
                raw_paths = list(getattr(mod, "__path__", ()) or ())
                if not raw_paths:
                    raise pytest.UsageError(
                        f"Checkout origin mismatch for module {mod_name!r}: "
                        f"missing __file__ and __path__, expected under {expected_resolved}"
                    )
                resolved_paths: list[str] = []
                for entry in raw_paths:
                    entry_path = Path(entry).resolve()
                    if not entry_path.is_relative_to(expected_resolved):
                        raise pytest.UsageError(
                            f"Checkout origin mismatch for namespace module {mod_name!r}: "
                            f"__path__ entry {entry_path}, expected under {expected_resolved}"
                        )
                    resolved_paths.append(str(entry_path))
                origin_str = ", ".join(resolved_paths)
            if mod_name == pkg:
                origins[pkg] = origin_str

        if pkg not in origins:
            raise pytest.UsageError(
                f"Checkout origin mismatch for module {pkg!r}: "
                f"package not loaded, expected under {expected_resolved}"
            )

    return origins


def _expected_origin_roots() -> dict[str, Path]:
    roots: dict[str, Path] = {
        "keeper_manifest_drift_watch": _DRIFT_ROOT / "keeper_manifest_drift_watch",
    }
    km_root = _REPO_ROOT / "src" / "keeper_manifest"
    if (km_root / "__init__.py").is_file():
        roots["keeper_manifest"] = km_root
    return roots


def pytest_configure(config: pytest.Config) -> None:
    _assert_checkout_module_origins(_expected_origin_roots())


def pytest_report_header(config: pytest.Config) -> list[str]:
    lines: list[str] = []
    for pkg in _expected_origin_roots():
        mod = sys.modules.get(pkg) or importlib.import_module(pkg)
        mod_file = getattr(mod, "__file__", None)
        if mod_file is not None:
            lines.append(f"{pkg} origin: {Path(mod_file).resolve()}")
    return lines


@pytest.fixture
def fake_gh_resolver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Stub only ``gh`` executable resolution with a private file while leaving other tools live."""
    from keeper_manifest.core.boundaries import exec as km_exec

    from keeper_manifest_drift_watch import drift_watch

    gh_stub = tmp_path / "gh"
    gh_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    gh_stub.chmod(0o755)
    gh_stub_str = str(gh_stub)

    real_safe_resolve = drift_watch.resolve_safe_keeper_executable
    real_exec_resolve = km_exec._resolve_executable

    def _safe_resolve(name: str, **kwargs: Any) -> str:
        if name == "gh":
            return gh_stub_str
        return real_safe_resolve(name, **kwargs)

    def _exec_resolve(name: str, **kwargs: Any) -> str:
        if name == gh_stub_str:
            return gh_stub_str
        return real_exec_resolve(name, **kwargs)

    monkeypatch.setattr(drift_watch, "resolve_safe_keeper_executable", _safe_resolve)
    monkeypatch.setattr(km_exec, "_resolve_executable", _exec_resolve)
    return gh_stub
