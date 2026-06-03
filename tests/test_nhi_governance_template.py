"""Regression: packaged nhi-agent.v1 schema must validate public templates."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_nhi_governance_template_validates() -> None:
    manifest = REPO_ROOT / "examples" / "templates" / "nhi-governance.yaml"
    result = subprocess.run(
        [sys.executable, "-m", "keeper_manifest.cli", "validate", str(manifest)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout


def test_nhi_smoke_minimal_validates() -> None:
    manifest = REPO_ROOT / "examples" / "nhi" / "smoke-minimal.yaml"
    result = subprocess.run(
        [sys.executable, "-m", "keeper_manifest.cli", "validate", str(manifest)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout
