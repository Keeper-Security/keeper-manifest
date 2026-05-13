"""Path B regression pins for the real D1 keeperCMD fixture.

These tests intentionally reference the sibling demo checkout when present.
They are skipped elsewhere and xfail known D1 contract gaps so the current
suite stays green while preserving the exact blockers found in R29 preflight.
"""

from __future__ import annotations

import csv
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from keeper_manifest.cli.audit_chain import verify_audit_log

EXPECTED_D1_RECORDS = 1079
DEFAULT_D1_FIXTURE = Path(os.environ.get("KEEPER_MANIFEST_D1_FIXTURE", ""))


def _d1_fixture() -> Path:
    raw = os.environ.get("KEEPER_MANIFEST_D1_FIXTURE", str(DEFAULT_D1_FIXTURE))
    if not raw:
        pytest.skip("KEEPER_MANIFEST_D1_FIXTURE not set")
    path = Path(raw)
    if not (path / "manifest.csv").exists():
        pytest.skip(f"D1 fixture not present: {path}")
    return path


def _run_import(*extra_args: str) -> subprocess.CompletedProcess[str]:
    fixture = _d1_fixture()
    repo_root = Path(__file__).resolve().parents[2]
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest.cli",
            "import-from-keepercmd",
            str(fixture),
            *extra_args,
        ],
        cwd=repo_root,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )


def _paired_count(output: str) -> int | None:
    for line in output.splitlines():
        if "paired (adoption candidates)" not in line:
            continue
        numbers = re.findall(r"\d+", line)
        if numbers:
            return int(numbers[-1])
    return None


def test_d1_fixture_record_artifacts_baseline() -> None:
    fixture = _d1_fixture()
    records_export_count = len(list((fixture / "records_export").glob("*.json")))
    records_import = json.loads((fixture / "records_import.json").read_text(encoding="utf-8"))

    assert records_export_count == EXPECTED_D1_RECORDS
    assert len(records_import["records"]) == EXPECTED_D1_RECORDS


def test_d1_audit_chain_accepts_keepercmd_zero_genesis_prev_hash() -> None:
    verify_audit_log(_d1_fixture() / "audit.log")


@pytest.mark.xfail(
    reason="D1 manifest.csv is three-column and currently yields 0 paired records",
    strict=True,
)
def test_d1_exact_path_b_preflight_passes_and_finds_1079_records() -> None:
    result = _run_import("--dry-run")

    assert result.returncode == 0, result.stdout[:1000]
    assert _paired_count(result.stdout) == EXPECTED_D1_RECORDS


def test_d1_sha256sum_bare_record_names_resolve_under_records_export() -> None:
    result = _run_import("--dry-run", "--skip-audit-verify")

    assert result.returncode == 0, result.stdout[:1000]
    assert "file not found" not in result.stdout


@pytest.mark.xfail(
    reason="D1 manifest.csv has source_uid,target_uid,title only; current spec requires status/type/timestamp",
    strict=True,
)
def test_d1_three_column_manifest_rows_are_paired_records() -> None:
    result = _run_import("--dry-run", "--skip-audit-verify", "--skip-sha256")

    assert result.returncode == 0, result.stdout[:1000]
    assert _paired_count(result.stdout) == EXPECTED_D1_RECORDS
    assert "no paired records to adopt" not in result.stdout


@pytest.mark.xfail(
    reason="D1 manifest.csv is missing status/type/timestamp and has 1078 data rows vs 1079 record artifacts",
    strict=True,
)
def test_d1_manifest_csv_shape_matches_output_contract() -> None:
    fixture = _d1_fixture()
    with (fixture / "manifest.csv").open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)

    assert reader.fieldnames == ["source_uid", "target_uid", "title", "type", "status", "timestamp"]
    assert len(rows) == EXPECTED_D1_RECORDS


@pytest.mark.xfail(
    reason="D1 inventory.json lacks schema_version; _contract_version optional/required timing needs Bob confirmation",
    strict=True,
)
def test_d1_inventory_declares_schema_and_contract_versions() -> None:
    fixture = _d1_fixture()
    inventory = json.loads((fixture / "inventory.json").read_text(encoding="utf-8"))

    assert inventory["schema_version"] in {"1.0", "1.1"}
    assert inventory["_contract_version"] in {"1.0", "1.1"}
