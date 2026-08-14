"""IMP-02: MSP managed-company blocks accept operator notes."""

from __future__ import annotations

import pytest

import keeper_manifest.core.schema as schema_module
from keeper_manifest.core.schema import validate_manifest


@pytest.fixture(autouse=True)
def _clear_schema_cache() -> None:
    schema_module.load_schema_for_family.cache_clear()
    schema_module._get_cached_validator.cache_clear()
    yield
    schema_module.load_schema_for_family.cache_clear()
    schema_module._get_cached_validator.cache_clear()


def test_msp_environment_managed_company_accepts_notes_and_description() -> None:
    document = {
        "schema": "msp-environment.v1",
        "name": "msp-notes",
        "managed_companies": [
            {
                "name": "Acme Managed",
                "plan": "enterprise",
                "seats": 25,
                "notes": "Internal rollout owner: platform team.",
                "description": "Production managed company for Acme.",
            }
        ],
    }

    assert validate_manifest(document) == "msp-environment.v1"
