"""Smoke and cold-start benchmark tests for lazy CLI registration and PEP 562 core."""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from click.testing import CliRunner

_SRC_DIR = Path(__file__).resolve().parents[1]
_SUBPROCESS_ENV = {
    **os.environ,
    "PYTHONPATH": os.pathsep.join(
        [
            str(_SRC_DIR),
            str(_SRC_DIR / "keeper-manifest-mcp-server"),
            str(_SRC_DIR / "keeper-manifest-drift-watch"),
        ]
    ),
}

_EXPECTED_COMMANDS = {
    "adopt",
    "apply",
    "audit",
    "audit-refs",
    "bootstrap-ksm",
    "bundle",
    "ci-check",
    "diff",
    "discover",
    "doctor",
    "drift-watch",
    "env",
    "export",
    "generate-compose",
    "generate-k8s-externalsecret",
    "generate-workflow",
    "history",
    "import",
    "keeper-run",
    "ksm-ref",
    "live-smoke",
    "mcp",
    "migrate",
    "orient",
    "orphan-detect",
    "panic-revoke",
    "plan",
    "pre-commit",
    "pull",
    "refusal",
    "rehearse-report",
    "report",
    "rotation-coverage",
    "run",
    "scan",
    "shim-info",
    "snapshot",
    "spiffe-verify",
    "staleness-report",
    "state",
    "validate",
    "verify",
}


def test_cold_import_cli_main_stays_lazy_and_fast() -> None:
    script = (
        "import json, sys, time; "
        "t0 = time.perf_counter(); "
        "import keeper_manifest.cli.main; "
        "dt_ms = (time.perf_counter() - t0) * 1000; "
        "km = [m for m in sys.modules if m == 'keeper_manifest' or m.startswith('keeper_manifest.')]; "
        "cmd_mods = [m for m in km if '.cmd_' in m or m.endswith(('._precommit', '._run', '.discover'))]; "
        "print(json.dumps({'ms': round(dt_ms, 2), 'km_count': len(km), 'total': len(sys.modules), 'cmd_mods': cmd_mods}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env=_SUBPROCESS_ENV,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    data = json.loads(proc.stdout.strip())
    assert data["cmd_mods"] == [], f"Unexpected eager subcommand imports: {data['cmd_mods']}"
    assert data["km_count"] < 150, f"Expected <150 keeper_manifest modules, got {data}"
    cli_budget_ms = 2000.0 if os.name == "nt" else 500.0
    assert data["ms"] < cli_budget_ms, f"Expected <{cli_budget_ms}ms cold import, got {data}"


def test_help_lists_all_expected_commands_without_importing_subcommands() -> None:
    script = (
        "import importlib, json, sys; "
        "from click.testing import CliRunner; "
        "cli_main = importlib.import_module('keeper_manifest.cli.main'); "
        "res = CliRunner().invoke(cli_main.main, ['--help']); "
        "km = [m for m in sys.modules if m == 'keeper_manifest' or m.startswith('keeper_manifest.')]; "
        "cmd_mods = [m for m in km if '.cmd_' in m or m.endswith(('._precommit', '._run', '.discover'))]; "
        "print(json.dumps({'exit_code': res.exit_code, 'output': res.output, 'keys': sorted(cli_main.main.commands), 'cmd_mods': cmd_mods}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env=_SUBPROCESS_ENV,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    data = json.loads(proc.stdout.strip())
    assert data["exit_code"] == 0, data["output"]
    assert data["cmd_mods"] == [], f"Help eagerly imported commands: {data['cmd_mods']}"
    assert set(data["keys"]) == _EXPECTED_COMMANDS
    for name in _EXPECTED_COMMANDS:
        assert name in data["output"], f"Missing command {name!r} in --help output"


def test_all_registered_cli_commands_and_legacy_symbols_resolve() -> None:
    cli_main = importlib.import_module("keeper_manifest.cli.main")
    reg = importlib.import_module("keeper_manifest.cli.command_registration")

    assert set(cli_main.main.commands) == _EXPECTED_COMMANDS
    for name in sorted(cli_main.main.commands):
        cmd = cli_main.main.commands[name]
        assert cmd.name == name or callable(cmd), f"Command {name!r} resolved to unexpected {cmd!r}"

    for sym in sorted(reg.LAZY_SYMBOL_SPECS):
        value = getattr(cli_main, sym)
        assert value is not None, f"Legacy symbol {sym!r} resolved to None"

    # Verify --help continues to render cleanly after commands are resolved.
    result = CliRunner().invoke(cli_main.main, ["--help"])
    assert result.exit_code == 0
    for name in _EXPECTED_COMMANDS:
        assert name in result.output


def test_core_pep562_exports_and_non_shadowing() -> None:
    core = importlib.import_module("keeper_manifest.core")
    assert callable(core.redact), "core.redact must resolve to the function, not submodule"
    assert callable(core.safe_text), "core.safe_text must resolve to the function, not submodule"

    core_dir = set(dir(core))
    for name in core.__all__:
        assert name in core_dir, f"{name!r} missing from dir(keeper_manifest.core)"
        val = getattr(core, name)
        assert val is not None, f"core.{name} resolved to None unexpectedly"

    # Unknown attributes still raise AttributeError.
    try:
        _ = getattr(core, "_does_not_exist_opt3_sentinel")
    except AttributeError:
        pass
    else:
        raise AssertionError("Expected AttributeError for unknown core attribute")


def test_core_optional_import_fallback_semantics() -> None:
    core = importlib.import_module("keeper_manifest.core")
    assert core._optional_fallback("IDENTITY_FAMILY") == "keeper-integrations-identity.v1"
    assert core._optional_fallback("DEFAULT_PREDICATES") == ()
    assert core._optional_fallback("compute_identity_diff") is None

    stub_cls = core._optional_fallback("IdentityManifestV1")
    assert isinstance(stub_cls, type)
    assert stub_cls.__name__ == "IdentityManifestV1"

    err_cls = core._optional_fallback("SpiffeRuntimeError")
    assert issubclass(err_cls, Exception)
    assert err_cls.message == ""
    assert err_cls.next_action is None


def test_core_cold_import_module_budget() -> None:
    script = (
        "import json, sys, time; "
        "t0 = time.perf_counter(); "
        "import keeper_manifest.core; "
        "dt_ms = (time.perf_counter() - t0) * 1000; "
        "km = [m for m in sys.modules if m == 'keeper_manifest' or m.startswith('keeper_manifest.')]; "
        "print(json.dumps({'ms': round(dt_ms, 2), 'km_count': len(km)}))"
    )
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env=_SUBPROCESS_ENV,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    _ = time.perf_counter() - t0
    data = json.loads(proc.stdout.strip())
    assert data["km_count"] < 75, f"Expected <75 km modules on core import, got {data}"
    core_budget_ms = 1500.0 if os.name == "nt" else 400.0
    assert data["ms"] < core_budget_ms, f"Expected <{core_budget_ms}ms core import, got {data}"
