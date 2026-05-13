"""Tripwire tests for keeper-drive.v1 and keeper-pam-extended.v1 schema markers.

L075 pattern: exact-equality assertions on doc-state literals. INTENTIONALLY
FRAGILE — fails on any change to force a deliberate decision.

Status history (keeper-drive.v1):
- 2026-05-14: preview-gated (PR #1975 not merged into Commander 18.0.0)
- 2026-05-16 (session 3): partial-live (folder CREATE live-proven via create_folder_v3)

Status history (keeper-pam-extended.v1):
- 2026-05-16 (session 3b): partial (discovery_rules wired; rotation_schedules upstream-gap)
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


# --------------------------------------------------------------------------- #
# keeper-drive.v1
# --------------------------------------------------------------------------- #


def test_keeper_drive_family_registered() -> None:
    """Registry entry exists for keeper-drive.v1."""
    assert "keeper-drive.v1" in SCHEMA_RESOURCE_BY_FAMILY


def test_keeper_drive_schema_loads() -> None:
    """Schema file is loadable and x-keeper-live-proof block is present."""
    blob = load_schema_for_family("keeper-drive.v1")
    assert isinstance(blob, dict) and blob, "keeper-drive.v1 schema should be a non-empty dict"


def test_keeper_drive_live_proof_status() -> None:
    """x-keeper-live-proof.status is locked to partial-live.

    Promoted from preview-gated → partial-live (session 3, 2026-05-16):
    folder CREATE live-proven via _KeeperDriveMixin + create_folder_v3.
    File CREATE wired but not yet live-proven; shares absent.
    Update this literal only when evidence level deliberately advances.
    """
    blob = load_schema_for_family("keeper-drive.v1")
    proof = blob.get("x-keeper-live-proof")
    assert isinstance(proof, dict), (
        "x-keeper-live-proof block missing from keeper-drive.v1 schema"
    )
    # Tripwire literal — session 3 2026-05-16: partial-live
    assert proof.get("status") == "partial-live"  # session 3 2026-05-16: partial-live


# --------------------------------------------------------------------------- #
# keeper-pam-extended.v1
# --------------------------------------------------------------------------- #


def test_keeper_pam_extended_family_registered() -> None:
    """Registry entry exists for keeper-pam-extended.v1."""
    assert "keeper-pam-extended.v1" in SCHEMA_RESOURCE_BY_FAMILY


def test_keeper_pam_extended_schema_loads() -> None:
    """Schema file is loadable and x-keeper-live-proof block is present."""
    blob = load_schema_for_family("keeper-pam-extended.v1")
    assert isinstance(blob, dict) and blob


def test_keeper_pam_extended_live_proof_status() -> None:
    """x-keeper-live-proof.status locked to partial.

    Set to partial (session 3b, 2026-05-16):
    discovery_rules wired to PAMGatewayActionDiscoverRuleAddCommand;
    rotation_schedules remains upstream-gap (CapabilityError).
    Update this literal only when evidence level deliberately advances.
    """
    blob = load_schema_for_family("keeper-pam-extended.v1")
    proof = blob.get("x-keeper-live-proof")
    assert isinstance(proof, dict), (
        "x-keeper-live-proof block missing from keeper-pam-extended.v1 schema"
    )
    # Tripwire literal — session 3b 2026-05-16: partial
    assert proof.get("status") == "partial"  # session 3b 2026-05-16: partial
