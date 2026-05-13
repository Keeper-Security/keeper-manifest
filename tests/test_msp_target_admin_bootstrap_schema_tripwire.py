"""Tripwire tests for msp-target-admin-bootstrap.v1 schema markers.

L075 pattern: exact-equality assertions on doc-state literals with a
codifying-agent comment. These tests fail when the field changes, forcing
a deliberate decision rather than a silent passthrough.

See docs/lessons-drafts/L075-tripwire-literal-assertions.md.
"""

from __future__ import annotations

import pytest

import keeper_manifest.core.schema as schema_module
from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY, load_schema_for_family


@pytest.fixture(autouse=True)
def _clear_schema_cache() -> None:
    schema_module.load_schema_for_family.cache_clear()
    yield
    schema_module.load_schema_for_family.cache_clear()


def test_bootstrap_family_registered() -> None:
    """Registry entry exists and points at the expected resource path."""
    assert "msp-target-admin-bootstrap.v1" in SCHEMA_RESOURCE_BY_FAMILY
    assert (
        SCHEMA_RESOURCE_BY_FAMILY["msp-target-admin-bootstrap.v1"]
        == "msp-target-admin-bootstrap/msp-target-admin-bootstrap.v1.schema.json"
    )


def test_schema_marker_status() -> None:
    """Schema file is loadable and x-keeper-live-proof.status is locked.

    Tripwire: status advances only with deliberate G4 live-apply + NOOP
    replan evidence (see `.internal/audits/msp-target-admin-bootstrap-G4-live-apply-2026-05-14.md`).
    """
    blob = load_schema_for_family("msp-target-admin-bootstrap.v1")
    proof = blob.get("x-keeper-live-proof")
    assert isinstance(proof, dict), (
        "x-keeper-live-proof block is missing from msp-target-admin-bootstrap.v1 schema; "
        "it was present at ecadb52 — check for accidental removal"
    )
    # Tripwire literal — see docstring above for update instructions.
    assert proof.get("status") == "supported"  # G4 live apply 2026-05-14 (MSP lab)


def test_bootstrap_live_proof_has_evidence_list() -> None:
    """x-keeper-live-proof.evidence is a non-empty list."""
    blob = load_schema_for_family("msp-target-admin-bootstrap.v1")
    proof = blob.get("x-keeper-live-proof", {})
    evidence = proof.get("evidence", [])
    assert isinstance(evidence, list)
    assert len(evidence) >= 1, (
        "x-keeper-live-proof.evidence must have at least one entry; "
        "it had entries at ecadb52 — check for accidental pruning"
    )


def test_bootstrap_schema_last_verified() -> None:
    """x-keeper-live-proof.last_verified is set (basic non-regression check)."""
    blob = load_schema_for_family("msp-target-admin-bootstrap.v1")
    proof = blob.get("x-keeper-live-proof", {})
    last_verified = proof.get("last_verified")
    assert last_verified is not None, (
        "x-keeper-live-proof.last_verified is missing; it was '2026-05-14' at ecadb52"
    )
    assert isinstance(last_verified, str)
    assert len(last_verified) >= 8, f"Unexpected last_verified format: {last_verified!r}"
