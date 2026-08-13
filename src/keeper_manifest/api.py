"""Public Python API for keeper-manifest.

This module re-exports the Tier-1 surface from keeper_manifest.shim.
Import from here for a stable, versioned interface.

keeper_manifest.shim is retained for backward compatibility.
"""

from __future__ import annotations

from keeper_manifest.shim import (  # noqa: F401
    adopt,
    apply,
    audit_explain,
    bundle,
    diff,
    drift_watch,
    plan,
    rehearse_report,
)

__all__ = [
    "adopt",
    "apply",
    "audit_explain",
    "bundle",
    "diff",
    "drift_watch",
    "plan",
    "rehearse_report",
]
