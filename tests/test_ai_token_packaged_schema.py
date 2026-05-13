"""Regression: packaged ai-token.v1 JSON Schema matches CLI validation."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from keeper_manifest.core.schema import AI_TOKEN_FAMILY, SCHEMA_RESOURCE_BY_FAMILY, load_schema_for_family

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_ai_token_family_registered() -> None:
    assert AI_TOKEN_FAMILY in SCHEMA_RESOURCE_BY_FAMILY
    schema = load_schema_for_family(AI_TOKEN_FAMILY)
    props = schema.get("properties") or {}
    assert props.get("schema", {}).get("const") == AI_TOKEN_FAMILY


def test_craig_ai_token_manifest_validates() -> None:
    manifest = REPO_ROOT / ".internal" / "craig-review" / "manifests" / "06-ai-token-broker.yaml"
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
