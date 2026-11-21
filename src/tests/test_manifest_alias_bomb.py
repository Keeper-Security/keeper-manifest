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


def test_km08_cyclic_and_chained_aliases_fail_with_manifest_or_schema_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.errors import ManifestError, SchemaError
    from keeper_manifest.core.manifest_validate import _validate_parse_depth

    cyclic = "schema: keeper-vault.v1\nrecords: &loop [*loop]\n"
    with pytest.raises((ManifestError, SchemaError)):
        read_manifest_document_string(cyclic, suffix=".yaml")

    loop_list: list[object] = []
    loop_list.append(loop_list)
    with pytest.raises((ManifestError, SchemaError)):
        _validate_parse_depth({"schema": "keeper-vault.v1", "records": loop_list})

    monkeypatch.setenv("KEEPER_MANIFEST_MAX_PARSE_DEPTH", "8")
    chained = (
        "schema: keeper-vault.v1\n"
        "a0: &a0\n  leaf: val\n"
        + "".join(f"a{i}: &a{i}\n  child: *a{i - 1}\n" for i in range(1, 12))
        + "shallow: *a0\n"
        + "deep: *a11\n"
    )
    with pytest.raises((ManifestError, SchemaError)):
        read_manifest_document_string(chained, suffix=".yaml")
