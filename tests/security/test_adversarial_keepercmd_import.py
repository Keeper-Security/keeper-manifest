"""Adversarial importer input tests: traversal, injection, and type confusion."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from keeper_manifest.cli.cmd_import_from_keepercmd import (
    _build_inventory_lookup,
    _collect_rows,
    _validate_sha256sum_path,
    _validate_source_uid,
)


@pytest.mark.parametrize(
    "source_uid",
    [
        "../escape",
        "/absolute/path",
        "record;rm -rf /",
        "record$(touch owned)",
        "record\x00nul",
        "a" * 65,
    ],
)
def test_source_uid_rejects_traversal_and_injection_strings(source_uid: str) -> None:
    with pytest.raises(ImportError):
        _validate_source_uid(source_uid)


@pytest.mark.parametrize(
    "file_path",
    [
        "../inventory.json",
        "/etc/passwd",
        "records_export/../../secret",
        "records_export/source.json\x00",
    ],
)
def test_sha256sum_paths_reject_escape_forms(tmp_path: Path, file_path: str) -> None:
    with pytest.raises(ImportError):
        _validate_sha256sum_path(tmp_path, file_path)


def test_collect_rows_rejects_non_mapping_row(tmp_path: Path) -> None:
    records_export = tmp_path / "records_export"
    records_export.mkdir()

    with pytest.raises(ImportError, match="mapping"):
        _collect_rows([["not", "a", "dict"]], records_export, False, Console(record=True))  # type: ignore[list-item]


def test_collect_rows_rejects_sql_like_source_uid(tmp_path: Path) -> None:
    records_export = tmp_path / "records_export"
    records_export.mkdir()
    rows = [
        {
            "source_uid": "SRC'; DROP TABLE records; --",
            "target_uid": "TGT",
            "title": "SQL-ish title",
            "type": "login",
            "status": "paired",
        }
    ]

    with pytest.raises(ImportError, match="invalid characters"):
        _collect_rows(rows, records_export, False, Console(record=True))


@pytest.mark.parametrize("payload", [["not", "object"], "string", 1])
def test_inventory_lookup_rejects_non_object_json(tmp_path: Path, payload: Any) -> None:
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ImportError, match="JSON object"):
        _build_inventory_lookup(inventory)


def test_inventory_lookup_rejects_non_object_entities(tmp_path: Path) -> None:
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"entities": ["not", "mapping"]}), encoding="utf-8")

    with pytest.raises(ImportError, match="entities"):
        _build_inventory_lookup(inventory)
