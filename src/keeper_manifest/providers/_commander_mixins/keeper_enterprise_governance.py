"""Governance thin wrappers for keeper-enterprise.v1.

Read+propose only - wraps core governance engine, returns Proposal dict.
No mutation of tenant state; does not call any apply path.

keeper-enterprise.v1 governance verbs focus on principal lifecycle:
propose_offboard for full user removal, propose_revoke for targeted
grant removal.
"""

from __future__ import annotations

from typing import Any


class KeeperEnterpriseGovernanceMixin:
    """Per-family governance verbs for keeper-enterprise.v1.

    Mixin that adds propose_* methods to the enterprise provider.
    These are read+propose only: they delegate to the governance
    proposals engine and return a Proposal dict.
    """

    def propose_offboard(
        self,
        principal_uid: str,
        manifest_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Propose full offboard for an enterprise user. Read+propose only.

        Proposes revoking all grants and disabling the enterprise account.

        Args:
            principal_uid: The uid_ref of the enterprise user to offboard.
            manifest_data: The loaded manifest dict.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_offboard

        return propose_offboard(principal_uid, manifest_data)

    def propose_revoke(
        self,
        principal_uid: str,
        manifest_data: dict[str, Any],
        reason: str = "",
    ) -> dict[str, Any]:
        """Propose grant revocation for an enterprise principal. Read+propose only.

        Args:
            principal_uid: The uid_ref of the enterprise user.
            manifest_data: The loaded manifest dict.
            reason: Human-readable reason.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_revoke

        return propose_revoke(principal_uid, manifest_data, reason=reason)
