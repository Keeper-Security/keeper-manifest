"""Y₁.1 TDD: verify target_mc is accepted by keeper-ksm.v1 JSON Schema.

Tests call validate_manifest() which does JSON Schema validation against
ksm/ksm.v1.schema.json. No Pydantic model involved in these tests.
"""

from __future__ import annotations

import pytest

import keeper_manifest.core.schema as schema_module
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.schema import validate_manifest


@pytest.fixture(autouse=True)
def _clear_schema_cache() -> None:
    schema_module.load_schema_for_family.cache_clear()
    yield
    schema_module.load_schema_for_family.cache_clear()


KSM_FAMILY = "keeper-ksm.v1"


def _base() -> dict:
    return {"schema": KSM_FAMILY}


def test_schema_accepts_manifest_without_target_mc() -> None:
    """Backward compat: manifests without target_mc must still validate."""
    assert validate_manifest(_base()) == KSM_FAMILY


def test_schema_accepts_target_mc_integer() -> None:
    """Integer MC enterprise_id is the primary key format."""
    doc = {**_base(), "target_mc": 329108}
    assert validate_manifest(doc) == KSM_FAMILY


def test_schema_accepts_target_mc_string() -> None:
    """String MC name (case-insensitive in Commander) is also accepted."""
    doc = {**_base(), "target_mc": "acme-corp"}
    assert validate_manifest(doc) == KSM_FAMILY


def test_schema_accepts_target_mc_null() -> None:
    """Explicit null means MSP-parent scope (same as omitting the field)."""
    doc = {**_base(), "target_mc": None}
    assert validate_manifest(doc) == KSM_FAMILY


def test_schema_rejects_target_mc_empty_string() -> None:
    """Empty string is NOT a valid MC identifier."""
    with pytest.raises(SchemaError):
        validate_manifest({**_base(), "target_mc": ""})


def test_schema_rejects_target_mc_zero_integer() -> None:
    """Integer 0 is not a valid MC enterprise_id (minimum: 1)."""
    with pytest.raises(SchemaError):
        validate_manifest({**_base(), "target_mc": 0})


def test_schema_accepts_target_mc_with_apps() -> None:
    """target_mc coexists with apps[] block."""
    doc = {
        **_base(),
        "target_mc": 329108,
        "apps": [{"uid_ref": "my-app", "name": "My KSM App"}],
    }
    assert validate_manifest(doc) == KSM_FAMILY


def test_schema_accepts_target_mc_with_tokens() -> None:
    """target_mc coexists with tokens[] block."""
    doc = {
        **_base(),
        "target_mc": 329108,
        "apps": [{"uid_ref": "app1", "name": "App 1"}],
        "tokens": [
            {
                "uid_ref": "tok1",
                "name": "Token 1",
                "app_uid_ref": "keeper-ksm:apps:app1",
                "one_time": True,
            }
        ],
    }
    assert validate_manifest(doc) == KSM_FAMILY
