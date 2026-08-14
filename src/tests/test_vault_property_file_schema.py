"""keeper-vault.v1 accepts Property File record type (AI-390 preview)."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema


def test_property_file_record_type_validates() -> None:
    schema_path = (
        Path(__file__).resolve().parents[2]
        / "src/keeper_manifest/core/schemas/keeper-vault/keeper-vault.v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    instance = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "keeper-vault:records:prop.demo",
                "title": "Demo property file",
                "type": "propertyFile",
            }
        ],
    }
    jsonschema.validate(instance=instance, schema=schema)
