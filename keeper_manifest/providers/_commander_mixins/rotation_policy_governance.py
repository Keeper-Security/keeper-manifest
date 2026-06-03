"""Governance thin wrappers for rotation-policy.v1.

Read+propose only — wraps core governance engine, returns Proposal dict.
No mutation of tenant state; does not call any apply path.

rotation-policy.v1 governance exposes propose_rotation as the primary
verb: given a record uid and the manifest, it surfaces the current
rotation policy schedule and blast-radius before committing.
"""

from __future__ import annotations

from typing import Any


class RotationPolicyGovernanceMixin:
    """Per-family governance verbs for rotation-policy.v1.

    Mixin that adds propose_rotation to the rotation-policy provider.
    Read+propose only; delegates to governance proposals engine.
    """

    def propose_rotation(
        self,
        record_uid: str,
        manifest_data: dict[str, Any],
        reason: str = "",
    ) -> dict[str, Any]:
        """Propose a rotation cycle for a record governed by a rotation policy. Read+propose only.

        Surfaces the rotation policy schedule, blast-radius, and an
        unsigned receipt in the returned Proposal dict.

        Args:
            record_uid: The uid_ref of the record to rotate.
            manifest_data: The loaded manifest dict (includes rotation_settings).
            reason: Human-readable override reason (e.g. 'emergency-breach').

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_rotation

        return propose_rotation(record_uid, manifest_data, reason=reason)
