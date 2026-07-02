"""Governance ENGINE façade for keeper-manifest (read + propose only).

This package re-exports the governance engine symbols from the substrate
modules (keeper_manifest.core.refusal, keeper_manifest.core.diff, etc.)
under a stable, discoverable namespace.

**Naming note**: Do NOT confuse this with keeper_manifest.core.governance,
which is the G4a OWNERSHIP-TRANSFER DATA MODEL (GovernanceTransfer class).
That module is at a different import path and serves a different purpose.
This package is the AI-agent / CLI governance ENGINE — blast-radius graphs,
refusal-pack evaluation, and read+propose operations.

All symbols re-exported here are READ+PROPOSE ONLY. No apply, no mutation.
"""

from __future__ import annotations

from keeper_manifest.governance.audit_log import build_audit_entry
from keeper_manifest.governance.blast_radius import blast_radius
from keeper_manifest.governance.policy_check import policy_check
from keeper_manifest.governance.proposals import (
    propose_offboard,
    propose_revoke,
    propose_rotation,
)
from keeper_manifest.governance.refusal import RefusalRow, evaluate_refusal_pack

__all__ = [
    "RefusalRow",
    "blast_radius",
    "build_audit_entry",
    "evaluate_refusal_pack",
    "policy_check",
    "propose_offboard",
    "propose_revoke",
    "propose_rotation",
]
