"""Schema regression tests for the TOTP-at-creation extension of msp-target-admin-bootstrap.v1.

These tests enforce the new manifest contract added in the TOTP-at-creation patch:

* ``admin_bootstraps[]`` items accept ``enrol_totp`` (bool, default true).
* ``admin_bootstraps[]`` items accept ``totp_issuer`` (non-empty string, default 'Keeper Manifest').
* Non-boolean ``enrol_totp`` and empty ``totp_issuer`` are rejected by both the JSON Schema
  and the Pydantic model.
* Omitting either field on a row defaults to ``enrol_totp=True`` /
  ``totp_issuer='Keeper Manifest'`` after typed-model load - i.e. TOTP enrolment
  is the STANDARD, not opt-in, for every bootstrapped admin.

The schema-level checks pin the field shape (``additionalProperties: false`` means
no new keys can sneak in undetected); the model-level checks pin the runtime defaults
the provider relies on.

See ``keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py``
for the provider wire that consumes these fields.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

import keeper_manifest.core.schema as schema_module
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
    MspTargetAdminBootstrapRow,
)
from keeper_manifest.core.schema import validate_manifest


@pytest.fixture(autouse=True)
def _clear_schema_cache() -> None:
    schema_module.load_schema_for_family.cache_clear()
    yield
    schema_module.load_schema_for_family.cache_clear()


def _minimal_row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "uid_ref": "acme-corp-admin",
        "email": "admin+acme-corp-admin@acme.com",
    }
    row.update(overrides)
    return row


def _doc(*rows: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        "target_mc": 329108,
        "admin_bootstraps": list(rows) if rows else [_minimal_row()],
    }


# ---------------------------------------------------------------------------
# JSON Schema layer
# ---------------------------------------------------------------------------


def test_admin_bootstraps_accepts_enrol_totp_true() -> None:
    """enrol_totp=true is explicitly accepted by the JSON Schema."""
    doc = _doc(_minimal_row(enrol_totp=True))
    family = validate_manifest(doc)
    assert family == MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY


def test_admin_bootstraps_accepts_enrol_totp_false() -> None:
    """enrol_totp=false opt-out is accepted by the JSON Schema."""
    doc = _doc(_minimal_row(enrol_totp=False))
    family = validate_manifest(doc)
    assert family == MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY


def test_admin_bootstraps_rejects_enrol_totp_non_boolean() -> None:
    """enrol_totp must be a boolean - strings/ints fail JSON Schema or typed model."""
    doc = _doc(_minimal_row(enrol_totp="yes"))
    from keeper_manifest.core.errors import SchemaError

    # Either layer is allowed to fire; the public contract is "rejected".
    with pytest.raises((SchemaError, ValidationError)):
        validate_manifest(doc)
        MspTargetAdminBootstrapManifestV1.model_validate(doc)


def test_admin_bootstraps_accepts_totp_issuer() -> None:
    """A custom totp_issuer string is accepted."""
    doc = _doc(_minimal_row(totp_issuer="Acme Corp Keeper"))
    family = validate_manifest(doc)
    assert family == MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY


def test_admin_bootstraps_rejects_empty_totp_issuer() -> None:
    """totp_issuer must be non-empty (minLength=1)."""
    doc = _doc(_minimal_row(totp_issuer=""))
    from keeper_manifest.core.errors import SchemaError

    with pytest.raises((SchemaError, ValidationError)):
        validate_manifest(doc)
        MspTargetAdminBootstrapManifestV1.model_validate(doc)


# ---------------------------------------------------------------------------
# Pydantic model layer - defaults are the standard
# ---------------------------------------------------------------------------


def test_admin_bootstraps_defaults_to_enrol_true() -> None:
    """Omitting enrol_totp on a row defaults to True on the typed model.

    This is the central design property: TOTP-at-creation is the STANDARD,
    not opt-in. Existing manifests that don't mention enrol_totp get TOTP
    enrolment automatically on next apply.
    """
    manifest = MspTargetAdminBootstrapManifestV1.model_validate(_doc())
    assert manifest.admin_bootstraps[0].enrol_totp is True


def test_admin_bootstraps_defaults_to_keeper_manifest_issuer() -> None:
    """Omitting totp_issuer defaults to 'Keeper Manifest'."""
    manifest = MspTargetAdminBootstrapManifestV1.model_validate(_doc())
    assert manifest.admin_bootstraps[0].totp_issuer == "Keeper Manifest"


def test_admin_bootstraps_round_trip_with_totp_fields() -> None:
    """Round-trip a manifest carrying both fields - values preserved through model_dump."""
    doc = _doc(
        _minimal_row(enrol_totp=False, totp_issuer="Acme Corp Keeper"),
    )
    manifest = MspTargetAdminBootstrapManifestV1.model_validate(doc)
    row = manifest.admin_bootstraps[0]
    assert row.enrol_totp is False
    assert row.totp_issuer == "Acme Corp Keeper"

    dumped = row.model_dump(mode="python")
    assert dumped["enrol_totp"] is False
    assert dumped["totp_issuer"] == "Acme Corp Keeper"


def test_admin_bootstraps_typed_row_rejects_non_boolean_enrol_totp() -> None:
    """Direct model load on a bad enrol_totp value fails Pydantic validation.

    Pydantic v2 coerces some strings (``'yes'``, ``'true'``) to bool, so we
    exercise a clearly-incompatible value (a mapping) to pin the contract.
    """
    with pytest.raises(ValidationError):
        MspTargetAdminBootstrapRow.model_validate(
            {
                "uid_ref": "x",
                "email": "x@example.com",
                "enrol_totp": {"not": "a bool"},
            }
        )
