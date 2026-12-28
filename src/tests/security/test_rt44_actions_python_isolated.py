"""Security regression tests for RT-44 (isolated python3 -I -P in actions and workflows)."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGETS = (
    ".github/actions/keeper-manifest/action.yml",
    ".github/actions/keeper-manifest-plan/action.yml",
    ".github/actions/keeper-manifest-drift/action.yml",
    ".github/workflows/keeper-manifest-plan-on-pr.yml",
    ".github/workflows/secret-scan.yml",
    ".github/workflows/release-please.yml",
    ".github/workflows/commander-bump.yml",
    ".github/workflows/keeper-manifest-sbom-pipeline.yml",
)


def test_rt44_all_heredoc_python_invocations_use_isolated_mode() -> None:
    bare_re = re.compile(r"\bpython3\s+-(?![IP]\b)")
    for rel in _TARGETS:
        path = _REPO_ROOT / rel
        text = path.read_text(encoding="utf-8")
        parsed = yaml.safe_load(text)
        assert isinstance(parsed, dict), f"{rel} failed YAML parse"
        matches = [
            f"{rel}:{idx}:{line.strip()}"
            for idx, line in enumerate(text.splitlines(), 1)
            if bare_re.search(line)
        ]
        assert not matches, f"Found unisolated python3 - in {matches}"
        assert "python3 -I -P -" in text, f"Expected python3 -I -P - in {rel}"
