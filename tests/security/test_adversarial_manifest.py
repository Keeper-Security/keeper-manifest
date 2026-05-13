"""Adversarial manifest parser tests for resource limits and injection strings."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from keeper_manifest.core.errors import ManifestError, SchemaError
from keeper_manifest.core.manifest import (
    load_declarative_manifest_string,
    read_manifest_document,
    read_manifest_document_string,
)


def test_manifest_rejects_top_level_list_type_confusion() -> None:
    with pytest.raises(SchemaError, match="mapping"):
        read_manifest_document_string('["not", "a", "manifest"]', suffix=".json")


def test_manifest_rejects_deep_json_resource_exhaustion(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_PARSE_DEPTH", "4")
    nested = {"schema": "keeper-vault.v1", "records": []}
    for _ in range(8):
        nested = {"wrap": nested}

    with pytest.raises(ManifestError, match="parse depth"):
        read_manifest_document_string(json.dumps(nested), suffix=".json")


def test_manifest_file_size_guard_rejects_large_string(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", "32")
    manifest = tmp_path / "large.json"
    manifest.write_text(
        json.dumps({"schema": "keeper-vault.v1", "name": "x" * 128}), encoding="utf-8"
    )

    with pytest.raises(ManifestError, match="exceeding"):
        read_manifest_document(manifest)


def test_json_injection_like_title_remains_plain_string() -> None:
    title = 'login"}, {"uid_ref": "evil", "type": "login", "title": "owned'
    doc = read_manifest_document_string(
        json.dumps(
            {
                "schema": "keeper-vault.v1",
                "records": [{"uid_ref": "safe", "type": "login", "title": title}],
            }
        ),
        suffix=".json",
    )

    assert doc["records"][0]["title"] == title
    assert len(doc["records"]) == 1


def test_shell_metacharacters_in_title_parse_without_execution() -> None:
    title = "$(touch /tmp/keeper-manifest-owned); `whoami`; && rm -rf /"
    doc = read_manifest_document_string(
        json.dumps(
            {
                "schema": "keeper-vault.v1",
                "records": [{"uid_ref": "safe", "type": "login", "title": title}],
            }
        ),
        suffix=".json",
    )

    assert doc["records"][0]["title"] == title


def test_yaml_alias_resource_exhaustion_hits_depth_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_PARSE_DEPTH", "3")
    raw = """
a: &a ["lol", "lol", "lol"]
b: &b [*a, *a, *a]
c: &c [*b, *b, *b]
schema: keeper-vault.v1
records: *c
"""

    with pytest.raises(ManifestError, match="parse depth"):
        read_manifest_document_string(raw, suffix=".yaml")


def test_declarative_loader_rejects_records_dict_type_confusion() -> None:
    raw = "schema: keeper-vault.v1\nrecords:\n  uid_ref: not-a-list\n"

    with pytest.raises(SchemaError, match="type"):
        load_declarative_manifest_string(raw, suffix=".yaml")
