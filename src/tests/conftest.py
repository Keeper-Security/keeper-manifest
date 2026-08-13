"""Shared fixtures. Reuse the authoritative manifest examples shipped in
``keeper-pam-declarative/examples/``.
"""

from __future__ import annotations

import os
from pathlib import Path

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
