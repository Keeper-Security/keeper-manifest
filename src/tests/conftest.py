"""Shared fixtures. Reuse the authoritative manifest examples shipped in
``keeper-pam-declarative/examples/``.
"""

from __future__ import annotations

import importlib
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType

import pytest

# Example manifests intentionally exercise rotation/JIT/etc. to pin the
# full intended surface for forward-compatibility tests. The SDK's
# preview gate (see ``keeper_manifest.core.preview``) would reject them at
# load time; enable preview by default for the test suite and let
# individual tests clear the variable when they assert the gate.
os.environ.setdefault("KEEPER_MANIFEST_PREVIEW", "1")
os.environ.setdefault("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "0")

# Ambient CI/GITHUB_ACTIONS/GITLAB_CI env vars are always set on real CI
# runners. main.py's `_warn_if_ci_default_provider` reacts to them by
# printing a banner to stderr, and click>=8.2's `Result.output` mixes
# stdout+stderr - so on a real CI runner (but never on a dev laptop) that
# banner silently prepends itself to every CliRunner-captured `.output` and
# breaks JSON/CSV parsing across the suite. Strip them for the whole run;
# test_cli_root.py's own CI-warning test sets them back via monkeypatch.
for _ci_var in ("CI", "GITHUB_ACTIONS", "GITLAB_CI"):
    os.environ.pop(_ci_var, None)

# Point integration tests at the committed demo run-dir fixture so
# test_e2e_synthetic.py works without requiring an external checkout.
_REPO_ROOT = Path(__file__).resolve().parents[2]

# `uv run` prepends the checkout's `.venv/bin` to PATH, which places editable
# console scripts inside the repository tree where untrusted-checkout guards
# intentionally refuse to execute them (and shadows system `keeper` probes).
# Drop only the repo-local `.venv/bin` entry so `uv run pytest` matches direct
# `.venv/bin/pytest` invocations without weakening any executable guard.
_REPO_VENV_BIN = os.path.normcase(os.path.abspath(str(_REPO_ROOT / ".venv" / "bin")))
if "PATH" in os.environ:
    os.environ["PATH"] = os.pathsep.join(
        entry
        for entry in os.environ["PATH"].split(os.pathsep)
        if not (entry and os.path.normcase(os.path.abspath(entry)) == _REPO_VENV_BIN)
    )
_DEFAULT_DEMO_RUN_DIR = (
    _REPO_ROOT / "examples" / "03-rehearse-vs-apply" / "fixtures" / "demo-run-dir"
)
os.environ.setdefault("KEEPER_MANIFEST_DEMO_RUN_DIR", str(_DEFAULT_DEMO_RUN_DIR))

# Preferred: vendored copy inside the repo (ships with the package for
# CI + contributors who don't check out the upstream declarative repo).
# Fallback: sibling checkout - convenient for local development where
# both repos sit under the same parent so edits in one show up in the
# other without re-copying.
_VENDORED = Path(__file__).resolve().parent / "fixtures" / "examples"
_SIBLING = Path(__file__).resolve().parents[2] / "keeper-pam-declarative" / "examples"
EXAMPLES = _VENDORED if _VENDORED.is_dir() else _SIBLING


@pytest.fixture(scope="session")
def examples_dir() -> Path:
    assert EXAMPLES.is_dir(), f"examples folder not found: {EXAMPLES}"
    return EXAMPLES


@pytest.fixture
def minimal_manifest_path(examples_dir: Path) -> Path:
    return examples_dir / "minimal" / "environment.yaml"


@pytest.fixture
def pam_db_overlay_manifest_path(examples_dir: Path) -> Path:
    return examples_dir / "diff-pamdb-overlay" / "environment.yaml"


@pytest.fixture
def pam_dir_overlay_manifest_path(examples_dir: Path) -> Path:
    return examples_dir / "diff-pamdir-overlay" / "environment.yaml"


@pytest.fixture
def full_local_manifest_path(examples_dir: Path) -> Path:
    return examples_dir / "full-local" / "environment.yaml"


@pytest.fixture
def aws_manifest_path(examples_dir: Path) -> Path:
    return examples_dir / "aws-iam-rotation" / "environment.yaml"


@pytest.fixture
def domain_manifest_path(examples_dir: Path) -> Path:
    return examples_dir / "domain-rotation" / "environment.yaml"


@pytest.fixture
def invalid_manifest(examples_dir: Path):  # type: ignore[no-untyped-def]
    def _pick(name: str) -> Path:
        return examples_dir / "invalid" / name

    return _pick


# ---------------------------------------------------------------------------
# Environment isolation helpers
# ---------------------------------------------------------------------------

_KEEPER_ENV_VARS = (
    "KEEPER_EMAIL",
    "KEEPER_PASSWORD",
    "KEEPER_TOTP_SECRET",
    "KEEPER_SERVER",
    "KEEPER_CONFIG",
    "KEEPER_MANIFEST_LOGIN_HELPER",
)


def strip_keeper_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove live Keeper credentials from the environment.

    Call this at the top of any test that monkeypatches subprocess.run or
    CommanderCliProvider internals and must not trigger a real Commander login.
    Without this, the provider detects KEEPER_EMAIL in the environment and
    attempts a live TOTP login, bypassing the subprocess monkeypatch.
    """
    for var in _KEEPER_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def assert_checkout_module_origins(
    expected_roots: Mapping[str, Path],
    modules: Mapping[str, ModuleType] | None = None,
) -> dict[str, str]:
    """Fail with ``pytest.UsageError`` if any checked package or loaded submodule
    resolves outside its expected checkout directory.
    """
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


def pytest_configure(config: pytest.Config) -> None:
    """Assert ``keeper_manifest`` resolves inside this checkout."""
    expected_pkg = _REPO_ROOT / "src" / "keeper_manifest"
    if (expected_pkg / "__init__.py").is_file():
        assert_checkout_module_origins({"keeper_manifest": expected_pkg})


def pytest_report_header(config: pytest.Config) -> list[str]:
    """Report the resolved ``keeper_manifest`` module origin in pytest output."""
    expected_pkg = _REPO_ROOT / "src" / "keeper_manifest"
    if not (expected_pkg / "__init__.py").is_file():
        return []
    import keeper_manifest

    mod_file = getattr(keeper_manifest, "__file__", None)
    if mod_file is not None:
        return [f"keeper_manifest origin: {Path(mod_file).resolve()}"]
    return []


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register custom CLI flags for test-suite segmentation."""
    parser.addoption(
        "--lab",
        action="store_true",
        default=False,
        help="Run tests that require live Keeper lab credentials (marked @pytest.mark.lab).",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Apply automatic skip markers for segmented test runs.

    - ``lab`` tests are skipped unless ``--lab`` is passed.
    - ``benchmark`` fixture tests are skipped when pytest-benchmark is disabled.
    """
    run_lab = config.getoption("--lab", default=False)
    skip_lab = pytest.mark.skip(reason="lab test - pass --lab to run (requires KEEPER_CONFIG)")
    skip_benchmark = pytest.mark.skip(reason="pytest-benchmark plugin disabled")
    benchmark_plugin_active = config.pluginmanager.hasplugin("benchmark")

    for item in items:
        if not run_lab and "lab" in item.keywords:
            item.add_marker(skip_lab)
        if not benchmark_plugin_active and "benchmark" in getattr(item, "fixturenames", ()):
            item.add_marker(skip_benchmark)


@pytest.fixture(autouse=True)
def _reset_secret_scanner_replay_cache() -> None:
    """Clear the webhook replay-protection cache between tests.

    ``secret_scanner_bridge`` keeps a process-global cache so a captured signed
    webhook cannot be replayed to re-trigger a live rotation. Tests legitimately
    post byte-identical payloads, which the cache would treat as replays, so reset
    it per test rather than weakening the control.
    """
    from keeper_manifest.integrations import secret_scanner_bridge

    secret_scanner_bridge._REPLAY_CACHE.clear()
