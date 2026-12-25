"""Regression test: every relative link in user-facing docs must resolve.

Narrowly checks the human-facing entry points (README, the docs/
landing pages, the GitHub Action README) so first-time readers do not
hit 404s.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
REPO_ROOT = Path(__file__).resolve().parents[2]

ENTRY_POINT_DOCS = (
    "README.md",
    "docs/index.md",
    "docs/start/QUICK_START.md",
    "docs/start/INSTALLATION.md",
    ".github/actions/keeper-manifest/README.md",
)


def _broken_links(rel_path: str) -> list[str]:
    p = REPO_ROOT / rel_path
    if not p.is_file():
        return [f"missing entry-point document: {rel_path}"]
    text = p.read_text(encoding="utf-8")
    broken: list[str] = []
    for m in LINK_RE.finditer(text):
        target = m.group(2).split("#", 1)[0].strip()
        if not target:
            continue
        if target.startswith(("http://", "https://", "mailto:", "tel:")):
            continue
        candidate = (p.parent / target).resolve()
        if not candidate.exists():
            broken.append(target)
    return broken


@pytest.mark.parametrize("doc", ENTRY_POINT_DOCS)
def test_entry_point_doc_has_no_broken_relative_links(doc: str) -> None:
    """Every entry-point doc must have zero unresolved relative links."""
    broken = _broken_links(doc)
    assert not broken, f"{doc} has {len(broken)} broken relative link(s):\n  - " + "\n  - ".join(
        broken
    )


def test_missing_entrypoint_is_a_failure() -> None:
    assert _broken_links("does-not-exist.md") == ["missing entry-point document: does-not-exist.md"]
