"""Y₃.2 TDD: owner_user_uid_ref field on keeper-ksm.v1 app rows (gap-D).

Tests cover JSON Schema, Pydantic model, and (where possible) diff-level checks.
"""

from __future__ import annotations

import pytest

import keeper_manifest.core.schema as schema_module
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.models_ksm import KSM_FAMILY, KsmManifestV1, load_ksm_manifest
from keeper_manifest.core.schema import validate_manifest


@pytest.fixture(autouse=True)
def _clear_schema_cache() -> None:
    schema_module.load_schema_for_family.cache_clear()
    yield
    schema_module.load_schema_for_family.cache_clear()


def _base_app(owner: str | None = "SENTINEL") -> dict:
    app: dict = {"uid_ref": "test-app", "name": "Test App"}
    if owner != "SENTINEL":
        app["owner_user_uid_ref"] = owner
    return app


def _doc(apps: list | None = None) -> dict:
    return {"schema": KSM_FAMILY, "apps": apps or [_base_app("SENTINEL")]}


# -----------------------------------------------------------------------
# Block A - JSON Schema validation
# -----------------------------------------------------------------------


def test_schema_accepts_app_without_owner_user_uid_ref() -> None:
    """Backward compat: app rows without owner_user_uid_ref still validate."""
    doc = {"schema": KSM_FAMILY, "apps": [{"uid_ref": "app1", "name": "App 1"}]}
    assert validate_manifest(doc) == KSM_FAMILY


def test_schema_accepts_app_with_owner_user_uid_ref_string() -> None:
    doc = {
        "schema": KSM_FAMILY,
        "apps": [_base_app("msp-target-admin-bootstrap:admin_bootstraps:corp-power-user")],
    }
    assert validate_manifest(doc) == KSM_FAMILY


def test_schema_accepts_app_with_owner_user_uid_ref_null() -> None:
    doc = {"schema": KSM_FAMILY, "apps": [_base_app(None)]}
    assert validate_manifest(doc) == KSM_FAMILY


def test_schema_rejects_owner_user_uid_ref_empty_string() -> None:
    doc = {"schema": KSM_FAMILY, "apps": [_base_app("")]}
    with pytest.raises(SchemaError):
        validate_manifest(doc)


# -----------------------------------------------------------------------
# Block B - Pydantic model
# -----------------------------------------------------------------------


def test_model_app_without_owner_defaults_to_none() -> None:
    m = load_ksm_manifest({"schema": KSM_FAMILY, "apps": [{"uid_ref": "a", "name": "A"}]})
    assert m.apps[0].owner_user_uid_ref is None


def test_model_app_with_owner_string() -> None:
    owner = "msp-target-admin-bootstrap:admin_bootstraps:corp-power-user"
    m = load_ksm_manifest(
        {"schema": KSM_FAMILY, "apps": [{"uid_ref": "a", "name": "A", "owner_user_uid_ref": owner}]}
    )
    assert m.apps[0].owner_user_uid_ref == owner


def test_model_app_with_owner_null() -> None:
    m = load_ksm_manifest(
        {"schema": KSM_FAMILY, "apps": [{"uid_ref": "a", "name": "A", "owner_user_uid_ref": None}]}
    )
    assert m.apps[0].owner_user_uid_ref is None


def test_model_round_trip_preserves_owner() -> None:
    owner = "msp-target-admin-bootstrap:admin_bootstraps:pam-operator"
    m = load_ksm_manifest(
        {"schema": KSM_FAMILY, "apps": [{"uid_ref": "b", "name": "B", "owner_user_uid_ref": owner}]}
    )
    dumped = m.model_dump()
    rebuilt = KsmManifestV1.model_validate(dumped)
    assert rebuilt.apps[0].owner_user_uid_ref == owner
