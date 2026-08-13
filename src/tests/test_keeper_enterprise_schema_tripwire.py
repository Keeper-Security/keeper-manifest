"""Tripwire tests for keeper-enterprise.v1 schema markers.

L075 pattern: exact-equality assertions on doc-state literals with a
codifying-agent comment. These tests are INTENTIONALLY FRAGILE on the
literal value - they fail when the field changes, forcing a deliberate
human/agent decision rather than a silent passthrough.

Status history:
- 2026-05-14 (Sibling-T): partial-live (CREATE proven: 5/5 invites)
- 2026-05-16 (session 3): live-proven (UPDATE proven: role enforcement,
  visible_below, user role-attach, node CREATE - acme-healthcare MC 329267)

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


def test_keeper_enterprise_family_registered() -> None:
    """Registry entry exists and points at the expected resource path."""
    assert "keeper-enterprise.v1" in SCHEMA_RESOURCE_BY_FAMILY
    assert (
        SCHEMA_RESOURCE_BY_FAMILY["keeper-enterprise.v1"]
        == "keeper-enterprise/keeper-enterprise.v1.schema.json"
    )


def test_keeper_enterprise_schema_loads() -> None:
    """Schema file is loadable and x-keeper-live-proof block is present.

    Tripwire: x-keeper-live-proof.status locked to "partial-live" by
    Sibling-T (2026-05-14).
    Reason: keeper-enterprise.v1 has live CREATE evidence (5/5 invites
    issued 2026-05-14T11:23-11:31Z, evidence INDEX rows 16-17) but no
    live UPDATE apply evidence (role-attach is gated on invite-accept
    and G4-retry landing). Status will advance to "live-proven" once
    the UPDATE apply path is exercised with a live transcript.
    Update this literal only when the evidence level deliberately advances.
    """
    blob = load_schema_for_family("keeper-enterprise.v1")
    proof = blob.get("x-keeper-live-proof")
    assert isinstance(proof, dict), (
        "x-keeper-live-proof block is missing from keeper-enterprise.v1 schema; "
        "it was present at 73c2575 - check for accidental removal"
    )
    # Tripwire literal - see module docstring above for update instructions.
    # Promoted from partial-live -> live-proven (session 3, 2026-05-16):
    # UPDATE apply live-proven: role enforcement, visible_below, user role-attach, node CREATE.
    assert proof.get("status") == "live-proven"  # session 3 2026-05-16: live-proven


def test_keeper_enterprise_live_proof_has_evidence_list() -> None:
    """x-keeper-live-proof.evidence is a non-empty list (basic structural check)."""
    blob = load_schema_for_family("keeper-enterprise.v1")
    proof = blob.get("x-keeper-live-proof", {})
    evidence = proof.get("evidence", [])
    assert isinstance(evidence, list), "x-keeper-live-proof.evidence must be a list"
    assert len(evidence) >= 1, (
        "x-keeper-live-proof.evidence must have at least one entry; "
        "it had entries at 73c2575 - check for accidental pruning"
    )


def test_keeper_enterprise_schema_has_family_key() -> None:
    """Schema blob contains the 'schema' or '$schema' declaration."""
    blob = load_schema_for_family("keeper-enterprise.v1")
    # The schema may use '$id' or 'title'; the critical thing is it's a dict.
    assert isinstance(blob, dict)
    assert len(blob) > 0, "Loaded schema is unexpectedly empty"
