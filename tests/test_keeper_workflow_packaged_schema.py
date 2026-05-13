"""Regression: packaged keeper-workflow.v1 JSON Schema matches CLI validation."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY, WORKFLOW_FAMILY, load_schema_for_family

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_keeper_workflow_family_registered() -> None:
    assert WORKFLOW_FAMILY in SCHEMA_RESOURCE_BY_FAMILY
    schema = load_schema_for_family(WORKFLOW_FAMILY)
    props = schema.get("properties") or {}
    assert props.get("schema", {}).get("const") == WORKFLOW_FAMILY


def test_craig_workflow_manifest_validates() -> None:
    manifest = REPO_ROOT / ".internal" / "craig-review" / "manifests" / "05-keeper-workflow.yaml"
    if not manifest.is_file():
        pytest.skip("craig-review demo package not checked out")
    result = subprocess.run(
        [sys.executable, "-m", "keeper_manifest.cli", "validate", str(manifest)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout


def test_example_keeper_workflow_validates() -> None:
    manifest = REPO_ROOT / "examples" / "workflow" / "keeper-workflow.yaml"
    result = subprocess.run(
        [sys.executable, "-m", "keeper_manifest.cli", "validate", str(manifest)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout
