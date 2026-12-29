"""Tests for keeper_manifest.cli.cmd_snapshot - compliance evidence snapshot."""

from __future__ import annotations

import json

import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.cmd_snapshot import (
    _build_metadata,
    _run_discover,
    build_sarif_bundle,
    build_snapshot_bundle,
)

# ---------------------------------------------------------------------------
# Internal unit helpers
# ---------------------------------------------------------------------------


def _fake_unmanaged() -> dict[str, list[dict]]:
    return {
        "machine": [{"uid": "MACH01", "title": "prod-bastion"}],
        "database": [{"uid": "DB01", "title": "prod-postgres"}],
    }


# ---------------------------------------------------------------------------
# Test 1: JSON output structure
# ---------------------------------------------------------------------------


def test_snapshot_json_output_structure() -> None:
    """Snapshot JSON bundle has the expected top-level keys and correct types."""
    meta = _build_metadata("acme-corp")
    unmanaged = _fake_unmanaged()
    bundle = build_snapshot_bundle(unmanaged, meta)

    assert bundle["schema"] == "compliance-snapshot.v1"
    assert isinstance(bundle["metadata"], dict)
    assert isinstance(bundle["summary"], dict)
    assert bundle["summary"]["total_unmanaged"] == 2
    assert bundle["summary"]["resource_types_scanned"] == 2
    assert isinstance(bundle["unmanaged_resources"], dict)
    assert "machine" in bundle["unmanaged_resources"]
    assert "database" in bundle["unmanaged_resources"]


# ---------------------------------------------------------------------------
# Test 2: YAML output
# ---------------------------------------------------------------------------


def test_snapshot_yaml_output_round_trips() -> None:
    """Snapshot YAML round-trips back to the same structure as JSON."""
    meta = _build_metadata("yaml-tenant")
    unmanaged = _fake_unmanaged()
    bundle = build_snapshot_bundle(unmanaged, meta)

    dumped = yaml.dump(bundle, default_flow_style=False, sort_keys=False)
    loaded = yaml.safe_load(dumped)

    assert loaded["schema"] == "compliance-snapshot.v1"
    assert loaded["metadata"]["tenant"] == "yaml-tenant"
    assert loaded["summary"]["total_unmanaged"] == 2
    assert "machine" in loaded["unmanaged_resources"]


def test_snapshot_cmd_yaml_flag(monkeypatch) -> None:
    """CLI --format yaml emits valid YAML with the schema key."""
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_snapshot._collect_unmanaged",
        lambda _types: _fake_unmanaged(),
    )
    result = CliRunner().invoke(main, ["snapshot", "--format", "yaml"], catch_exceptions=False)
    assert result.exit_code in (0, 2), result.output
    loaded = yaml.safe_load(result.output)
    assert loaded["schema"] == "compliance-snapshot.v1"


# ---------------------------------------------------------------------------
# Test 3: SARIF format
# ---------------------------------------------------------------------------


def test_snapshot_sarif_structure() -> None:
    """SARIF bundle is valid SARIF 2.1.0 with correct tool.driver and results."""
    meta = _build_metadata("sarif-tenant")
    unmanaged = _fake_unmanaged()
    sarif = build_sarif_bundle(unmanaged, meta)

    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    runs = sarif["runs"]
    assert len(runs) == 1
    run = runs[0]

    driver = run["tool"]["driver"]
    assert driver["name"] == "keeper-manifest"
    assert len(driver["rules"]) == 1
    assert driver["rules"][0]["id"] == "KM001"

    results = run["results"]
    assert len(results) == 2
    for r in results:
        assert r["ruleId"] == "KM001"
        assert "message" in r
        assert r["level"] == "warning"
        assert "resource_type" in r["properties"]

    props = run["properties"]
    assert props["tenant"] == "sarif-tenant"


def test_snapshot_cmd_sarif_flag(monkeypatch) -> None:
    """CLI --format sarif emits valid JSON that parses as SARIF 2.1.0."""
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_snapshot._collect_unmanaged",
        lambda _types: _fake_unmanaged(),
    )
    result = CliRunner().invoke(main, ["snapshot", "--format", "sarif"], catch_exceptions=False)
    assert result.exit_code in (0, 2), result.output
    sarif = json.loads(result.output)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "KM001"


# ---------------------------------------------------------------------------
# Test 4: Metadata fields
# ---------------------------------------------------------------------------


def test_snapshot_metadata_fields() -> None:
    """Metadata contains all required fields: tenant, timestamp, version, family_count."""
    meta = _build_metadata("meta-tenant")
    assert "keeper_manifest_version" in meta
    assert meta["keeper_manifest_version"]  # non-empty
    assert "family_count" in meta
    assert isinstance(meta["family_count"], int)
    assert meta["family_count"] > 0  # at least one family registered
    assert "timestamp" in meta
    assert meta["timestamp"]  # non-empty ISO-8601 string
    assert "tenant" in meta
    assert meta["tenant"] == "meta-tenant"


def test_snapshot_metadata_tenant_env(monkeypatch) -> None:
    """--tenant env var KEEPER_MANIFEST_TENANT is picked up automatically."""
    monkeypatch.setenv("KEEPER_MANIFEST_TENANT", "env-tenant")
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_snapshot._collect_unmanaged",
        lambda _types: {},
    )
    result = CliRunner().invoke(main, ["snapshot", "--format", "json"], catch_exceptions=False)
    assert result.exit_code == 0, result.output
    bundle = json.loads(result.output)
    assert bundle["metadata"]["tenant"] == "env-tenant"


# ---------------------------------------------------------------------------
# Test: clean exit (no unmanaged) → exit code 0
# ---------------------------------------------------------------------------


def test_snapshot_cmd_clean_exits_zero(monkeypatch) -> None:
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_snapshot._collect_unmanaged",
        lambda _types: {},
    )
    result = CliRunner().invoke(main, ["snapshot", "--format", "json"], catch_exceptions=False)
    assert result.exit_code == 0
    bundle = json.loads(result.output)
    assert bundle["summary"]["total_unmanaged"] == 0


# ---------------------------------------------------------------------------
# Test: unmanaged resources → exit code 2
# ---------------------------------------------------------------------------


def test_snapshot_cmd_unmanaged_exits_two(monkeypatch) -> None:
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_snapshot._collect_unmanaged",
        lambda _types: _fake_unmanaged(),
    )
    result = CliRunner().invoke(main, ["snapshot", "--format", "json"], catch_exceptions=False)
    assert result.exit_code == 2


# ---------------------------------------------------------------------------
# Test: write to --output file
# ---------------------------------------------------------------------------


def test_snapshot_cmd_output_file(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_snapshot._collect_unmanaged",
        lambda _types: _fake_unmanaged(),
    )
    out = tmp_path / "snapshot.json"
    result = CliRunner().invoke(
        main,
        ["snapshot", "--format", "json", "--output", str(out)],
        catch_exceptions=False,
    )
    assert result.exit_code == 2
    assert out.exists()
    bundle = json.loads(out.read_text())
    assert bundle["schema"] == "compliance-snapshot.v1"


# ---------------------------------------------------------------------------
# Test: _run_discover silently returns [] on keeper not found
# ---------------------------------------------------------------------------


def test_run_discover_preserves_discovery_failure(monkeypatch) -> None:
    import pytest

    from keeper_manifest.core.errors import CapabilityError

    def fail():
        raise CapabilityError(reason="folder discovery unavailable")

    monkeypatch.setattr("keeper_manifest.cli.cmd_snapshot._snapshot_rows", fail)
    with pytest.raises(CapabilityError, match="folder discovery unavailable"):
        _run_discover("machine")


def test_snapshot_cmd_output_mode_owner_only_under_open_umask_rt32(monkeypatch, tmp_path) -> None:
    """Regression test for RT-32: snapshot output must be 0o600 even under umask(0o000)."""
    import os
    import stat

    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_snapshot._collect_unmanaged",
        lambda _types: _fake_unmanaged(),
    )
    out = tmp_path / "snapshot-rt32.json"
    old_umask = os.umask(0o000)
    try:
        result = CliRunner().invoke(
            main,
            ["snapshot", "--format", "json", "--output", str(out)],
            catch_exceptions=False,
        )
    finally:
        os.umask(old_umask)
    assert result.exit_code == 2
    assert out.exists()
    if os.name == "posix":
        mode = stat.S_IMODE(out.stat().st_mode)
        assert (mode & 0o077) == 0, f"expected owner-only mode, got {oct(mode)}"
        assert mode == 0o600

        # Symlinked --output must be refused without modifying target.
        target = tmp_path / "target.json"
        target.write_text("keep\n", encoding="utf-8")
        sym = tmp_path / "sym-snapshot.json"
        sym.symlink_to(target)
        res_sym = CliRunner().invoke(
            main,
            ["snapshot", "--format", "json", "--output", str(sym)],
            catch_exceptions=False,
        )
        assert res_sym.exit_code == 1
        assert target.read_text(encoding="utf-8") == "keep\n"
