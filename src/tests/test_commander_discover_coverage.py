"""Coverage for Commander apply/discover method parity."""

from __future__ import annotations

import re
from pathlib import Path


def test_commander_apply_methods_have_provider_discover_counterparts() -> None:
    repo = Path(__file__).resolve().parents[2]
    apply_methods: set[str] = set()
    discover_methods: set[str] = set()

    for path in (repo / "src/keeper_manifest/providers/_commander_mixins").glob("*.py"):
        text = path.read_text()
        apply_methods.update(re.findall(r"def (apply_[A-Za-z0-9_]+)_plan\(", text))

    for path in (repo / "src/keeper_manifest/providers").rglob("*.py"):
        text = path.read_text()
        discover_methods.update(re.findall(r"def (discover_[A-Za-z0-9_]+)\(", text))

    missing = []
    for method in sorted(apply_methods):
        expected = f"discover_{method.removeprefix('apply_')}"
        if not any(discover.startswith(expected) for discover in discover_methods):
            missing.append(method)

    assert missing == []
