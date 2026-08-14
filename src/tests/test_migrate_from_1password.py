"""Tests for ``keeper-manifest migrate from-1password``."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main


def _write_1pux(path: Path, payload: dict) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("export.data", json.dumps(payload))


def test_from_1password_parses_login_item(tmp_path: Path) -> None:
    export = tmp_path / "export.1pux"
    out = tmp_path / "out"
    _write_1pux(
        export,
        {
            "accounts": [
                {
                    "vaults": [
                        {
                            "name": "Private",
                            "items": [
                                {
                                    "title": "Example Login",
                                    "categoryUuid": "LOGIN",
                                    "fields": [
                                        {"designation": "username", "value": "alice"},
                                        {"designation": "password", "value": "secret"},
                                    ],
                                }
                            ],
                        }
                    ]
                }
            ]
        },
    )

    result = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-1password",
            "--input",
            str(export),
            "--output",
            str(out),
            "--allow-plaintext-output",
        ],
    )

    assert result.exit_code == 0, result.output
    manifest = yaml.safe_load((out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert manifest["records"][0]["type"] == "login"
    assert manifest["records"][0]["title"] == "Example Login"
    assert [field["type"] for field in manifest["records"][0]["fields"]] == [
        "login",
        "password",
    ]


def test_from_1password_maps_field_types(tmp_path: Path) -> None:
    export = tmp_path / "export.1pux"
    out = tmp_path / "out"
    _write_1pux(
        export,
        {
            "accounts": [
                {
                    "vaults": [
                        {
                            "name": "Private",
                            "items": [
                                {"title": "Note", "categoryUuid": "SECURE_NOTE", "fields": []},
                                {"title": "Card", "categoryUuid": "CREDIT_CARD", "fields": []},
                                {"title": "Doc", "categoryUuid": "DOCUMENT", "fields": []},
                            ],
                        }
                    ]
                }
            ]
        },
    )

    result = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-1password",
            "--input",
            str(export),
            "--output",
            str(out),
            "--allow-plaintext-output",
        ],
    )

    assert result.exit_code == 0, result.output
    manifest = yaml.safe_load((out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert [record["type"] for record in manifest["records"]] == [
        "encryptedNotes",
        "bankCard",
        "file",
    ]


def test_from_1password_filters_by_vault_name(tmp_path: Path) -> None:
    export = tmp_path / "export.1pux"
    out = tmp_path / "out"
    _write_1pux(
        export,
        {
            "accounts": [
                {
                    "vaults": [
                        {"name": "Private", "items": [{"title": "Keep", "categoryUuid": "LOGIN"}]},
                        {"name": "Archive", "items": [{"title": "Skip", "categoryUuid": "LOGIN"}]},
                    ]
                }
            ]
        },
    )

    result = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-1password",
            "--input",
            str(export),
            "--vault",
            "Private",
            "--output",
            str(out),
            "--allow-plaintext-output",
        ],
    )

    assert result.exit_code == 0, result.output
    manifest = yaml.safe_load((out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert [record["title"] for record in manifest["records"]] == ["Keep"]
