"""Proposal generators for the governance engine.

Exposes propose_rotation, propose_revoke, propose_offboard as
read+propose operations: they build a plan dict and an unsigned receipt
but never apply changes to tenant state.

The substrate does not include propose_* functions; this module
provides the canonical implementations that the per-family mixin
wrappers delegate to.
"""

from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger(__name__)


def propose_rotation(
    record_uid: str,
    manifest_data: dict[str, Any],
    reason: str = "",
) -> dict[str, Any]:
    """Generate a rotation proposal for a record.

    Returns a dict with 'plan' (action description) and 'receipt'
    (sha256 + timestamp + signed_by_server: false).
    Never applies.

    Args:
        record_uid: The uid_ref of the record to rotate.
        manifest_data: The loaded manifest dict.
        reason: Human-readable reason for the rotation.

    Returns:
        dict with keys: plan, receipt, applied.
    """
    from keeper_manifest.governance._receipt import build_receipt

    blast = _summarise_blast_radius(record_uid, manifest_data)
    plan = {
        "record_uid": record_uid,
        "action": "rotate",
        "reason": reason,
        "blast_radius_summary": blast,
    }
    return {
        "plan": plan,
        "receipt": build_receipt("propose_rotation", {"record_uid": record_uid, "reason": reason}),
        "applied": False,
    }


def propose_revoke(
    principal_uid: str,
    manifest_data: dict[str, Any],
    reason: str = "",
) -> dict[str, Any]:
    """Generate a grant-revoke proposal for a principal.

    Returns a dict with 'plan' and 'receipt'.
    Never applies.

    Args:
        principal_uid: The uid_ref of the principal whose grant to revoke.
        manifest_data: The loaded manifest dict.
        reason: Human-readable reason for the revocation.

    Returns:
        dict with keys: plan, receipt, applied.
    """
    from keeper_manifest.governance._receipt import build_receipt

    plan = {
        "principal_uid": principal_uid,
        "action": "revoke",
        "reason": reason,
    }
    return {
        "plan": plan,
        "receipt": build_receipt(
            "propose_revoke",
            {"principal_uid": principal_uid, "reason": reason},
        ),
        "applied": False,
    }


def propose_offboard(
    principal_uid: str,
    manifest_data: dict[str, Any],
) -> dict[str, Any]:
    """Generate a cascading offboard proposal.

    Proposes revoking all grants held by the principal and disabling the
    principal account.  Returns a dict with 'plan' and 'receipt'.
    Never applies.

    Args:
        principal_uid: The uid_ref of the principal to offboard.
        manifest_data: The loaded manifest dict.

    Returns:
        dict with keys: plan, receipt, applied.
    """
    from keeper_manifest.governance._receipt import build_receipt

    # Grants live at the top-level "grants:" array, not inside each principal dict.
    # Filter by principal_uid_ref to find all records this principal holds access to.
    all_grants: list[Any] = manifest_data.get("grants", []) or []
    grants = [
        g for g in all_grants if isinstance(g, dict) and g.get("principal_uid_ref") == principal_uid
    ]
    affected_records = [g["record_uid_ref"] for g in grants if g.get("record_uid_ref")]

    plan = {
        "principal_uid": principal_uid,
        "action": "offboard",
        "revoke_grants": grants,
        "affected_records": affected_records,
        "disable_principal": True,
    }
    return {
        "plan": plan,
        "receipt": build_receipt("propose_offboard", {"principal_uid": principal_uid}),
        "applied": False,
        "affected_records": affected_records,
    }


def _summarise_blast_radius(
    record_uid: str,
    manifest_data: dict[str, Any],
) -> dict[str, Any]:
    """Return a compact blast-radius summary (used inside proposals)."""
    try:
        from keeper_manifest.governance.blast_radius import blast_radius

        br = blast_radius(record_uid, manifest_data)
        return {
            "downstream_count": len(br.get("downstream_records", [])),
            "principal_count": len(br.get("principals", [])),
            "edge_count": len(br.get("edges", [])),
        }
    except Exception as exc:  # noqa: BLE001 - intentional broad catch: optional blast-radius fallback
        log.warning("blast_radius failed for %s: %s: %s", record_uid, type(exc).__name__, exc)
        return {
            "downstream_count": 0,
            "principal_count": 0,
            "edge_count": 0,
            "blast_radius_unavailable": True,
            "error": type(exc).__name__,
        }
