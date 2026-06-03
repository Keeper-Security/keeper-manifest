"""Regression tests for YAML alias-bomb protection in manifest loading."""

from __future__ import annotations

import pytest

from keeper_manifest.core.manifest import read_manifest_document_string


def test_alias_bomb_rejected() -> None:
    raw = "schema: keeper-vault.v1\nbase: &alias shared-value\naliases:\n" + "".join(
        "  - *alias\n" for _ in range(101)
    )

    with pytest.raises(ValueError, match="101 aliases"):
        read_manifest_document_string(raw, suffix=".yaml")


def test_normal_aliases_allowed() -> None:
    raw = "schema: keeper-vault.v1\nbase: &alias shared-value\naliases:\n" + "".join(
        "  - *alias\n" for _ in range(5)
    )

    document = read_manifest_document_string(raw, suffix=".yaml")

    assert document["aliases"] == ["shared-value"] * 5
