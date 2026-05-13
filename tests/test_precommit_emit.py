"""Tests for ``keeper-manifest pre-commit emit-manifest`` — shape, validate round-trip."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli._precommit.emit import (
    EXIT_OK,
    _build_manifest,
    _parse_locations,
    _validate_round_trip,
)
from keeper_manifest.cli._precommit.group import precommit_group

# ---------------------------------------------------------------------------
# Unit tests: _parse_locations
# ---------------------------------------------------------------------------


def test_parse_single_location() -> None:
    result = _parse_locations("src/config.py:42")
    assert result == [("src/config.py", 42)]


def test_parse_multiple_locations() -> None:
    result = _parse_locations("src/config.py:42,deploy/env.sh:7")
    assert result == [("src/config.py", 42), ("deploy/env.sh", 7)]


def test_parse_location_strips_whitespace() -> None:
    result = _parse_locations("  src/config.py:42 , deploy/env.sh:7  ")
    assert result == [("src/config.py", 42), ("deploy/env.sh", 7)]


def test_parse_location_raises_on_bad_input() -> None:
    import click

    with pytest.raises(click.BadParameter):
        _parse_locations("not-valid-location")


# ---------------------------------------------------------------------------
# Unit tests: _build_manifest
# ---------------------------------------------------------------------------


def test_build_manifest_structure() -> None:
    manifest = _build_manifest([("src/config.py", 42)])
    assert manifest["schema"] == "keeper-vault.v1"
    assert len(manifest["records"]) == 1


def test_build_manifest_resource_fields() -> None:
    manifest = _build_manifest([("src/config.py", 42)])
    record = manifest["records"][0]
    assert "uid_ref" in record
    assert "title" in record
    assert "type" in record
    assert record["type"] == "login"
    assert "fields" in record
    assert len(record["fields"]) >= 1


def test_build_manifest_multiple_locations() -> None:
    manifest = _build_manifest([("a.py", 1), ("b.py", 2), ("c.py", 3)])
    assert len(manifest["records"]) == 3
    uid_refs = [r["uid_ref"] for r in manifest["records"]]
    assert len(set(uid_refs)) == 3  # all unique


def test_build_manifest_uid_ref_contains_line_info() -> None:
    manifest = _build_manifest([("src/app.py", 99)])
    uid_ref = manifest["records"][0]["uid_ref"]
    assert "line99" in uid_ref or "99" in uid_ref


# ---------------------------------------------------------------------------
# Unit tests: _validate_round_trip
# ---------------------------------------------------------------------------


def test_validate_round_trip_clean_manifest() -> None:
    manifest = _build_manifest([("src/config.py", 42)])
    errors = _validate_round_trip(manifest)
    assert errors == []


def test_validate_round_trip_good_manifest_passes() -> None:
    manifest = _build_manifest([("a.py", 1)])
    assert _validate_round_trip(manifest) == []


def test_validate_round_trip_schema_field_checked() -> None:
    manifest = _build_manifest([("a.py", 1)])
    assert manifest.get("schema") == "keeper-vault.v1"


# ---------------------------------------------------------------------------
# CLI integration tests
# ---------------------------------------------------------------------------


def _run_emit(locations: str, extra_args: list[str] | None = None) -> tuple[int, str]:
    runner = CliRunner()
    result = runner.invoke(precommit_group, ["emit-manifest", locations] + (extra_args or []))
    return result.exit_code, result.output


def test_cli_emit_outputs_valid_yaml() -> None:
    code, output = _run_emit("src/config.py:42")
    assert code == EXIT_OK
    parsed = yaml.safe_load(output)
    assert parsed is not None
    assert parsed["schema"] == "keeper-vault.v1"


def test_cli_emit_single_location_one_resource() -> None:
    code, output = _run_emit("src/config.py:42")
    assert code == EXIT_OK
    parsed = yaml.safe_load(output)
    assert len(parsed["records"]) == 1


def test_cli_emit_multiple_locations_multiple_resources() -> None:
    code, output = _run_emit("a.py:1,b.py:2,c.py:3")
    assert code == EXIT_OK
    parsed = yaml.safe_load(output)
    assert len(parsed["records"]) == 3


def test_cli_emit_to_file(tmp_path: Path) -> None:
    out = str(tmp_path / "manifest.yaml")
    code, _output = _run_emit("src/config.py:42", ["--out", out])
    assert code == EXIT_OK
    assert Path(out).exists()
    parsed = yaml.safe_load(Path(out).read_text())
    assert parsed["schema"] == "keeper-vault.v1"


def test_cli_emit_invalid_location_fails() -> None:
    code, _output = _run_emit("not-a-valid-location")
    assert code != EXIT_OK


def test_cli_emit_empty_locations_fails() -> None:
    code, _output = _run_emit(",,,")
    assert code != EXIT_OK


def test_cli_emit_yaml_round_trips_cleanly() -> None:
    """Emitted YAML must survive a safe_load/dump/safe_load cycle without loss."""
    code, output = _run_emit("secrets/env.sh:7")
    assert code == EXIT_OK
    first_load = yaml.safe_load(output)
    second_load = yaml.safe_load(yaml.dump(first_load))
    assert first_load["schema"] == second_load["schema"]
    assert len(first_load["records"]) == len(second_load["records"])
