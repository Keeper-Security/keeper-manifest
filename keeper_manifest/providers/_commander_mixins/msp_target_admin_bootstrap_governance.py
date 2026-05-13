"""msp-target-admin-bootstrap.v1 governance wrapper (live read + propose).

Schema and models carry an explicit ``admin`` flag on bootstrap rows; proposal
paths surface it for callers.

Read+propose only — wraps core governance engine, returns Proposal dict.
No mutation of tenant state; does not call any apply path.
"""
from __future__ import annotations

from typing import Any


class MspTargetAdminBootstrapGovernanceMixin:
    """Live governance verbs for msp-target-admin-bootstrap.v1 (admin bootstrap records).

    Mixin that adds propose_* methods to the bootstrap provider.  These are
    read+propose only: they delegate to keeper_manifest.governance.proposals
    and return a Proposal dict.  They never call apply or mutate state.

    manifest_data is optional; when None, falls back to self._manifest_data
    (set by the provider at construction), then to an empty dict.
    """

    def propose_rotation(
        self,
        record_uid: str,
        manifest_data: dict[str, Any] | None = None,
        reason: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Propose rotation for a bootstrap record. Read+propose only.

        For bootstrap records, surfaces the admin flag in the
        proposal metadata so callers can distinguish admin vs non-admin records
        without re-reading the manifest.

        Args:
            record_uid: The uid_ref of the bootstrap record to rotate.
            manifest_data: The loaded manifest dict (optional).
            reason: Human-readable reason for the rotation.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
            Includes 'is_admin_record' when the record carries an admin flag.
        """
        from keeper_manifest.governance.proposals import propose_rotation

        md: dict[str, Any] = (
            manifest_data if manifest_data is not None
            else getattr(self, "_manifest_data", {}) or {}
        )
        proposal = propose_rotation(record_uid, md, reason=reason)
        # Surface admin flag from the manifest record when present.
        records: list[dict[str, Any]] = md.get("records", [])
        rec = next((r for r in records if r.get("uid_ref") == record_uid), {})
        if rec.get("admin") is not None:
            proposal["is_admin_record"] = bool(rec.get("admin", False))
        return proposal

    def propose_revoke(
        self,
        principal_uid: str,
        manifest_data: dict[str, Any] | None = None,
        reason: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Propose grant revocation for a principal. Read+propose only.

        Args:
            principal_uid: The uid_ref of the principal whose grant to revoke.
            manifest_data: The loaded manifest dict (optional).
            reason: Human-readable reason.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_revoke

        md: dict[str, Any] = (
            manifest_data if manifest_data is not None
            else getattr(self, "_manifest_data", {}) or {}
        )
        return propose_revoke(principal_uid, md, reason=reason)

    def propose_offboard(
        self,
        principal_uid: str,
        manifest_data: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Propose full offboard (revoke all grants + disable principal). Read+propose only.

        Args:
            principal_uid: The uid_ref of the principal to offboard.
            manifest_data: The loaded manifest dict (optional).

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_offboard

        md: dict[str, Any] = (
            manifest_data if manifest_data is not None
            else getattr(self, "_manifest_data", {}) or {}
        )
        return propose_offboard(principal_uid, md)
