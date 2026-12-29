"""Tests for `keeper-manifest doctor` CLI command."""

from __future__ import annotations

import os

from click.testing import CliRunner

from keeper_manifest.cli.main import EXIT_OK, main


def _run(env: dict[str, str] | None = None):
    runner = CliRunner(env=env)
    return runner.invoke(main, ["doctor"], catch_exceptions=False)


def test_doctor_exits_zero_on_supported_python():
    """On Python >=3.11 (CI always uses >=3.11) doctor must return EXIT_OK."""
    result = _run()
    assert result.exit_code == EXIT_OK


def test_doctor_output_contains_python_version():
    result = _run()
    assert "Python" in result.output or "python" in result.output


def test_doctor_output_contains_status_column():
    """Output must have ok or fail status indicators."""
    result = _run()
    assert "ok" in result.output or "fail" in result.output or "unknown" in result.output


def test_doctor_mentions_keeper_email_env():
    result = _run(env={})
    assert "KEEPER_EMAIL" in result.output


def test_doctor_shows_set_when_keeper_email_provided():
    result = _run(env={"KEEPER_EMAIL": "test@example.com"})
    assert "✓" in result.output or "set" in result.output.lower()


def test_doctor_shows_keeper_manifest_preview_off_when_not_set():
    env_without_preview = {k: v for k, v in os.environ.items() if k != "KEEPER_MANIFEST_PREVIEW"}
    runner = CliRunner(env={**env_without_preview, "KEEPER_MANIFEST_PREVIEW": ""})
    result = runner.invoke(main, ["doctor"], catch_exceptions=False)
    assert "KEEPER_MANIFEST_PREVIEW" in result.output
    assert "off" in result.output.lower() or "○" in result.output


def test_doctor_shows_keeper_manifest_preview_on_when_set():
    result = _run(env={"KEEPER_MANIFEST_PREVIEW": "1"})
    assert "KEEPER_MANIFEST_PREVIEW" in result.output
    assert "on" in result.output.lower() or "✓" in result.output


def test_km14_doctor_agrees_with_capability_profile_probes_and_family_registry(
    monkeypatch,
) -> None:
    """KM-14/KM-30: doctor reports canonical 58-family registry and uses CapabilityProfile probes."""
    from keeper_manifest.core.capabilities import CapabilityProfile, family_lane_counts
    from keeper_manifest.providers import commander_version

    # Even if files exist on disk, when CapabilityProfile reports capabilities absent, doctor
    # must agree with CapabilityProfile rather than raw file-presence checks.
    empty_profile = CapabilityProfile(
        provider="commander",
        package_version="18.1.11",
        version_tuple=(18, 1, 11),
        sdk_capabilities=frozenset({"sdk_installed"}),
    )
    monkeypatch.setattr(
        commander_version,
        "build_commander_capability_profile",
        lambda provider="commander": empty_profile,
    )
    degraded_res = _run()
    assert degraded_res.exit_code == EXIT_OK
    assert "58" in degraded_res.output
    assert "pam cnapp (KC-1290)" in degraded_res.output
    assert "missing" in degraded_res.output.lower()

    # Restore real pinned SDK profile: all 4 probed surfaces and 58-family lane summary match.
    monkeypatch.undo()
    live_res = _run()
    assert live_res.exit_code == EXIT_OK
    counts = family_lane_counts()
    assert counts["total"] == 58
    assert "58" in live_res.output
    for expected_label in (
        "pam cnapp (KC-1290)",
        "notification-center (KA-7597)",
        "cyberark-import (KC-1246)",
        "nhi-report (KPAM-1776)",
    ):
        assert expected_label in live_res.output


def test_km14_doctor_separates_binary_diagnostic_and_enforces_sdk_version_window(
    monkeypatch,
) -> None:
    """KM-14: doctor treats keeper binary as diagnostic only and fails out-of-window/missing SDK."""
    from keeper_manifest.core.capabilities import CapabilityProfile
    from keeper_manifest.providers import commander_version

    # 1. Missing Python SDK (0.0.0) with standalone binary 18.1.11 on PATH must STILL fail doctor.
    missing_sdk_profile = CapabilityProfile(
        provider="commander",
        package_version="0.0.0",
        version_tuple=(0, 0, 0),
        sdk_capabilities=frozenset(),
        binary_version="18.1.11",
    )
    monkeypatch.setattr(
        commander_version,
        "build_commander_capability_profile",
        lambda provider="commander": missing_sdk_profile,
    )
    res_missing = _run()
    assert res_missing.exit_code != EXIT_OK
    assert "keeper CLI binary" in res_missing.output
    assert "diagnostic" in res_missing.output.lower()
    assert "missing" in res_missing.output.lower()

    # 2. Out-of-window Python SDK (19.0.0) with binary 18.1.11 on PATH must fail doctor as unsupported.
    unsupported_sdk_profile = CapabilityProfile(
        provider="commander",
        package_version="19.0.0",
        version_tuple=(19, 0, 0),
        sdk_capabilities=frozenset(),
        binary_version="18.1.11",
    )
    monkeypatch.setattr(
        commander_version,
        "build_commander_capability_profile",
        lambda provider="commander": unsupported_sdk_profile,
    )
    res_unsup = _run()
    assert res_unsup.exit_code != EXIT_OK
    assert "unsupported" in res_unsup.output.lower()
    assert "keeper CLI binary" in res_unsup.output
    assert "diagnostic" in res_unsup.output.lower()


def test_c2b_cap02_doctor_reports_unimportable_sdk_when_metadata_exists_but_import_fails(
    monkeypatch,
) -> None:
    """C2B-CAP-02: When dist metadata exists (18.2.2) but keepercommander import fails, doctor must not claim healthy SDK."""
    from importlib import metadata

    from keeper_manifest.providers import commander_version

    assert metadata.version("keepercommander") == "18.2.2"
    real_import = commander_version.import_commander_module

    def _broken_import(name: str):
        if name == "keepercommander" or name.startswith("keepercommander."):
            raise ImportError("broken C extension")
        return real_import(name)

    monkeypatch.setattr(commander_version, "import_commander_module", _broken_import)
    broken_profile = commander_version.build_commander_capability_profile("commander")
    assert "sdk_installed" not in broken_profile.sdk_capabilities
    assert broken_profile.supports_family("keeper-vault.v1", "plan") is False

    res = _run()
    assert res.exit_code != EXIT_OK
    assert "✓ ok" not in "".join(
        line for line in res.output.splitlines() if "keepercommander" in line
    )
    assert "(in-process SDK)" not in res.output
    assert "✗ fail" in res.output
    lower_out = res.output.lower()
    assert "import failed" in lower_out or "unavailable" in lower_out

    # Positive control: restore real import, strip KEEPER_EMAIL/KEEPER_TOTP_SECRET -> EXIT_OK and healthy in-process SDK.
    monkeypatch.undo()
    stripped_env = {
        k: v for k, v in os.environ.items() if k not in {"KEEPER_EMAIL", "KEEPER_TOTP_SECRET"}
    }
    stripped_env["KEEPER_EMAIL"] = ""
    stripped_env["KEEPER_TOTP_SECRET"] = ""
    ok_res = _run(env=stripped_env)
    assert ok_res.exit_code == EXIT_OK
    assert "18.2.2 (in-process SDK)" in ok_res.output


def test_doctor_survives_cp1252_stdout_encoding() -> None:
    """`keeper-manifest doctor` must emit ASCII status fallbacks instead of crashing on cp1252."""
    import subprocess
    import sys

    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    proc = subprocess.run(
        [sys.executable, "-m", "keeper_manifest.cli.main", "doctor"],
        env=env,
        capture_output=True,
        text=True,
        encoding="cp1252",
        check=False,
        timeout=30,
    )
    assert proc.returncode == EXIT_OK, f"stderr={proc.stderr!r}\nstdout={proc.stdout!r}"
    assert "UnicodeEncodeError" not in proc.stderr
    assert "[OK]" in proc.stdout
    assert "✓" not in proc.stdout
    assert "✗" not in proc.stdout
    assert "○" not in proc.stdout
