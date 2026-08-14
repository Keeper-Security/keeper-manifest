"""Governance thin wrappers for msp-environment.v1.

Read+propose only - wraps core governance engine, returns Proposal dict.
No mutation of tenant state; does not call any apply path.

msp-environment.v1 governance verbs cover credential rotation within
MSP-managed environments and targeted grant revocation across the
MC (Managed Company) boundary.
"""

from __future__ import annotations

from typing import Any


class MspEnvironmentGovernanceMixin:
    """Per-family governance verbs for msp-environment.v1.

    Mixin that adds propose_* methods to the MSP environment provider.
    Read+propose only; delegates to governance proposals engine.
    """

    def propose_rotation(
        self,
        record_uid: str,
        manifest_data: dict[str, Any],
        reason: str = "",
    ) -> dict[str, Any]:
        """Propose credential rotation in an MSP-managed environment. Read+propose only.

        Args:
            record_uid: The uid_ref of the record to rotate.
            manifest_data: The loaded manifest dict (may span MC boundary).
            reason: Human-readable reason.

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
        """Propose grant revocation in an MSP-managed environment. Read+propose only.

        Args:
            principal_uid: The uid_ref of the principal whose grant to revoke.
            manifest_data: The loaded manifest dict.
            reason: Human-readable reason.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_revoke

        return propose_revoke(principal_uid, manifest_data, reason=reason)
