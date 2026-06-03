"""Governance thin wrappers for keeper-vault.v1.

Read+propose only — wraps core governance engine, returns Proposal dict.
No mutation of tenant state; does not call any apply path.
"""

from __future__ import annotations

from typing import Any


class KeeperVaultGovernanceMixin:
    """Per-family governance verbs for keeper-vault.v1.

    Mixin that adds propose_* methods to the vault provider.  These are
    read+propose only: they delegate to keeper_manifest.governance.proposals
    and return a Proposal dict.  They never call apply or mutate state.
    """

    def propose_rotation(
        self,
        record_uid: str,
        manifest_data: dict[str, Any],
        reason: str = "",
    ) -> dict[str, Any]:
        """Propose rotation for a vault record. Read+propose only.

        Args:
            record_uid: The uid_ref of the vault record to rotate.
            manifest_data: The loaded manifest dict.
            reason: Human-readable reason for the rotation.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_rotation

        return propose_rotation(record_uid, manifest_data, reason=reason)

    def propose_revoke(
        self,
        principal_uid: str,
        manifest_data: dict[str, Any],
        reason: str = "",
    ) -> dict[str, Any]:
        """Propose grant revocation for a principal. Read+propose only.

        Args:
            principal_uid: The uid_ref of the principal whose grant to revoke.
            manifest_data: The loaded manifest dict.
            reason: Human-readable reason.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_revoke

        return propose_revoke(principal_uid, manifest_data, reason=reason)

    def propose_offboard(
        self,
        principal_uid: str,
        manifest_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Propose full offboard (revoke all grants + disable principal). Read+propose only.

        Args:
            principal_uid: The uid_ref of the principal to offboard.
            manifest_data: The loaded manifest dict.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_offboard

        return propose_offboard(principal_uid, manifest_data)
