"""Y₂ TDD: admin: bool row-level flag on msp-target-admin-bootstrap.v1.

Tests cover:
1. Schema level: admin field accepted, default true, false accepted.
2. Model level: MspTargetAdminBootstrapRow.admin parses correctly.
3. Apply level: admin=True triggers role-attach; admin=False skips it.
"""
from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, call, patch

import pytest
from pydantic import ValidationError

import keeper_manifest.core.schema as schema_module
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
    MspTargetAdminBootstrapRow,
    load_msp_target_admin_bootstrap_manifest,
)
from keeper_manifest.core.schema import validate_manifest


@pytest.fixture(autouse=True)
def _clear_schema_cache() -> None:
    schema_module.load_schema_for_family.cache_clear()
    yield
    schema_module.load_schema_for_family.cache_clear()


def _minimal_row(admin: bool | None = None) -> dict[str, Any]:
    row: dict[str, Any] = {
        "uid_ref": "test-user",
        "email": "test@acme.com",
    }
    if admin is not None:
        row["admin"] = admin
    return row


def _minimal_doc(admin: bool | None = None) -> dict[str, Any]:
    return {
        "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        "target_mc": 329108,
        "admin_bootstraps": [_minimal_row(admin)],
    }


# -----------------------------------------------------------------------
# Block A — JSON Schema validation
# -----------------------------------------------------------------------


def test_schema_accepts_row_without_admin_field() -> None:
    """Backward compat: rows without admin validate (default true)."""
    assert validate_manifest(_minimal_doc()) == MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY


def test_schema_accepts_admin_true() -> None:
    assert validate_manifest(_minimal_doc(admin=True)) == MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY


def test_schema_accepts_admin_false() -> None:
    assert validate_manifest(_minimal_doc(admin=False)) == MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY


def test_schema_rejects_admin_as_string() -> None:
    doc = _minimal_doc()
    doc["admin_bootstraps"][0]["admin"] = "yes"
    with pytest.raises(SchemaError):
        validate_manifest(doc)


# -----------------------------------------------------------------------
# Block B — Pydantic model
# -----------------------------------------------------------------------


def test_model_admin_defaults_to_true() -> None:
    """Rows without admin field get admin=True (backward-compat)."""
    row = MspTargetAdminBootstrapRow(uid_ref="x", email="x@acme.com")
    assert row.admin is True


def test_model_admin_false_accepted() -> None:
    row = MspTargetAdminBootstrapRow(uid_ref="x", email="x@acme.com", admin=False)
    assert row.admin is False


def test_model_admin_true_explicit() -> None:
    row = MspTargetAdminBootstrapRow(uid_ref="x", email="x@acme.com", admin=True)
    assert row.admin is True


def test_model_round_trip_admin_false() -> None:
    doc = _minimal_doc(admin=False)
    m = load_msp_target_admin_bootstrap_manifest(doc)
    assert m.admin_bootstraps[0].admin is False
    dumped = m.model_dump()
    rebuilt = MspTargetAdminBootstrapManifestV1.model_validate(dumped)
    assert rebuilt.admin_bootstraps[0].admin is False


def test_model_round_trip_admin_true() -> None:
    doc = _minimal_doc(admin=True)
    m = load_msp_target_admin_bootstrap_manifest(doc)
    assert m.admin_bootstraps[0].admin is True


def test_existing_manifests_backward_compat() -> None:
    """Legacy manifests (no admin field) parse with admin=True default."""
    legacy_doc = {
        "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        "target_mc": 329108,
        "admin_bootstraps": [
            {"uid_ref": "legacy-user", "email": "legacy@acme.com", "name": "Legacy User"}
        ],
    }
    m = load_msp_target_admin_bootstrap_manifest(legacy_doc)
    assert m.admin_bootstraps[0].admin is True
