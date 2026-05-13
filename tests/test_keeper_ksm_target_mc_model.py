"""Y₁.2 TDD: verify target_mc is accepted by KsmManifestV1 Pydantic model.

Tests call load_ksm_manifest() which does JSON Schema + Pydantic validation.
"""
from __future__ import annotations

import pytest
import keeper_manifest.core.schema as schema_module
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.models_ksm import KSM_FAMILY, KsmManifestV1, load_ksm_manifest


@pytest.fixture(autouse=True)
def _clear_schema_cache() -> None:
    schema_module.load_schema_for_family.cache_clear()
    yield
    schema_module.load_schema_for_family.cache_clear()


def _base() -> dict:
    return {"schema": KSM_FAMILY}


def test_model_accepts_manifest_without_target_mc() -> None:
    """Backward compat: manifests without target_mc parse cleanly."""
    m = load_ksm_manifest(_base())
    assert isinstance(m, KsmManifestV1)
    assert m.target_mc is None


def test_model_accepts_target_mc_integer() -> None:
    m = load_ksm_manifest({**_base(), "target_mc": 329108})
    assert m.target_mc == 329108


def test_model_accepts_target_mc_string() -> None:
    m = load_ksm_manifest({**_base(), "target_mc": "acme-corp"})
    assert m.target_mc == "acme-corp"


def test_model_accepts_target_mc_null() -> None:
    m = load_ksm_manifest({**_base(), "target_mc": None})
    assert m.target_mc is None


def test_model_target_mc_default_is_none() -> None:
    """Default when not provided must be None (not 0, not '')."""
    m = KsmManifestV1.model_validate({"schema": KSM_FAMILY})
    assert m.target_mc is None


def test_model_target_mc_survives_round_trip() -> None:
    """model_dump() includes target_mc; model_validate() rebuilds it."""
    m = load_ksm_manifest({**_base(), "target_mc": 329108})
    dumped = m.model_dump(by_alias=True)
    assert dumped.get("target_mc") == 329108
    rebuilt = KsmManifestV1.model_validate(dumped)
    assert rebuilt.target_mc == 329108
