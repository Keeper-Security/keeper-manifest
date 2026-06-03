"""Governance thin wrappers for keeper-pam-extended.v1.

Read+propose only — wraps core governance engine, returns Proposal dict.
No mutation of tenant state; does not call any apply path.

keeper-pam-extended.v1 governance wraps PAM tunnel / connection-profile
credential rotation proposals, surfacing blast-radius to the caller
before any apply decision is made.
"""

from __future__ import annotations

from typing import Any


class KeeperPamExtendedGovernanceMixin:
    """Per-family governance verbs for keeper-pam-extended.v1.

    Mixin that adds propose_rotation to the PAM extended provider.
    Read+propose only; delegates to governance proposals engine.
    """

    def propose_rotation(
        self,
        record_uid: str,
        manifest_data: dict[str, Any],
        reason: str = "",
    ) -> dict[str, Any]:
        """Propose credential rotation for a PAM-extended record. Read+propose only.

        Returns the blast-radius summary alongside the proposal so the
        caller can review impact before any apply step.

        Args:
            record_uid: The uid_ref of the PAM record to rotate.
            manifest_data: The loaded manifest dict.
            reason: Human-readable reason.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_rotation

        return propose_rotation(record_uid, manifest_data, reason=reason)
