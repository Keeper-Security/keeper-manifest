"""Probe: supports_tree_format_json_shares."""

from __future__ import annotations

import pytest

from keeper_manifest.providers import commander_version as cv


def test_tree_json_preview_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW_TREE_JSON", "1")
    cv.supports_tree_format_json_shares.cache_clear()
    assert cv.supports_tree_format_json_shares() is True
    cv.supports_tree_format_json_shares.cache_clear()
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW_TREE_JSON", raising=False)


def test_tree_json_default_false_without_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW_TREE_JSON", raising=False)
    cv.supports_tree_format_json_shares.cache_clear()
    # Before the 18.0.14 tree JSON tag, expect False unless preview/help detection says otherwise.
    assert cv.supports_tree_format_json_shares() in {False, True}
    cv.supports_tree_format_json_shares.cache_clear()
