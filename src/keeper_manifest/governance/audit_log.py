"""Audit log helpers for the governance engine.

Builds structured audit log entries anchored with unsigned receipts.
Read+propose only - audit entries describe what was proposed or
observed; they do not apply changes.
"""

from __future__ import annotations

from typing import Any

from keeper_manifest.governance._receipt import build_receipt


def build_audit_entry(
    verb: str,
    actor: str,
    target: str,
    outcome: str,
    detail: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a structured audit log entry with a receipt anchor.

    Args:
        verb: Action verb (e.g. 'rotate', 'revoke', 'offboard', 'check').
        actor: Identity performing the action (uid_ref or agent name).
        target: Record or principal uid_ref being acted upon.
        outcome: Result string (e.g. 'proposed', 'refused', 'ok').
        detail: Optional extra context dict.

    Returns:
        dict with keys: audit_entry, receipt.
    """
    inputs: dict[str, Any] = {
        "verb": verb,
        "actor": actor,
        "target": target,
        "outcome": outcome,
    }
    if detail:
        inputs["detail"] = detail
    return {
        "audit_entry": inputs,
        "receipt": build_receipt(f"audit.{verb}", inputs),
    }
