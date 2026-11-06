"""Committed live-proof helpers (strict JSON, template invariants)."""

from __future__ import annotations

import json
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
_LIVE_PROOF = _REPO / "docs" / "live-proof"


def test_vault_sanitized_template_is_strict_json() -> None:
    if not _LIVE_PROOF.is_dir():
        return
    path = _LIVE_PROOF / "keeper-vault.v1.sanitized.template.json"
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    assert data.get("template") is True
    assert data.get("family") == "keeper-vault.v1"


def test_docs_live_proof_json_files_parse() -> None:
    """Local mirror of CI ``schema-validate`` RFC 8259 check for this directory."""
    if not _LIVE_PROOF.is_dir():
        return
    for path in sorted(_LIVE_PROOF.glob("*.json")):
        json.loads(path.read_text(encoding="utf-8"))


def test_live_proof_dir_has_readme() -> None:
    """docs/live-proof must contain a README so the directory is self-documenting."""
    if not _LIVE_PROOF.is_dir():
        return
    assert (_LIVE_PROOF / "README.md").is_file()


def test_sanitized_jsons_contain_family_key() -> None:
    """Every *.sanitized.json in live-proof must contain a 'family' key."""
    if not _LIVE_PROOF.is_dir():
        return
    for path in sorted(_LIVE_PROOF.glob("*.sanitized.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        assert "family" in data, f"{path.name} missing 'family' key"


def test_sanitized_jsons_family_values_are_known_prefixes() -> None:
    """Every live-proof sanitized JSON must have a family starting with 'keeper-'."""
    if not _LIVE_PROOF.is_dir():
        return
    for path in sorted(_LIVE_PROOF.glob("*.sanitized.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        family = data.get("family", "")
        assert family.startswith("keeper-"), (
            f"{path.name}: expected family starting with 'keeper-', got {family!r}"
        )
