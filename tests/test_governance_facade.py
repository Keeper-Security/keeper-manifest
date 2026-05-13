"""Tests for keeper_manifest.governance engine façade.

Verifies that the façade re-exports the expected public symbols and
that the governance package is importable without touching live tenant.
"""
import pytest


def test_governance_package_importable():
    from keeper_manifest import governance  # noqa: F401


def test_blast_radius_importable():
    from keeper_manifest.governance.blast_radius import blast_radius
    assert callable(blast_radius)


def test_policy_check_importable():
    from keeper_manifest.governance.policy_check import policy_check
    assert callable(policy_check)


def test_proposals_importable():
    from keeper_manifest.governance.proposals import (
        propose_offboard,
        propose_revoke,
        propose_rotation,
    )
    assert callable(propose_offboard)
    assert callable(propose_revoke)
    assert callable(propose_rotation)


def test_refusal_importable():
    from keeper_manifest.governance.refusal import RefusalRow, evaluate_refusal_pack
    assert RefusalRow is not None
    assert callable(evaluate_refusal_pack)


def test_audit_log_importable():
    from keeper_manifest.governance.audit_log import build_audit_entry
    assert callable(build_audit_entry)


def test_governance_docstring_distinguishes_from_core_model():
    """The façade __init__ must document the naming distinction."""
    import keeper_manifest.governance as gov
    assert gov.__doc__ is not None
    assert "core.governance" in gov.__doc__ or "ownership-transfer" in gov.__doc__.lower()


def test_no_apply_in_governance():
    """The governance package must not expose any apply/mutate entry."""
    import keeper_manifest.governance as gov
    public_api = [name for name in dir(gov) if not name.startswith('_')]
    for name in public_api:
        assert 'apply' not in name.lower(), (
            f"governance façade exposes '{name}' which looks like a mutating op; "
            "governance is read+propose only"
        )
