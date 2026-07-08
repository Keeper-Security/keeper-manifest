"""Shared tiny helpers re-used across _commander_mixins modules.

All functions use deferred imports to avoid circular-import issues
(the mixin modules are imported by commander_cli.py).
"""

from __future__ import annotations

from datetime import UTC
from typing import Any


def _ensure_keepercommander_version_for_apply() -> None:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    _cli_m._ensure_keepercommander_version_for_apply()


def _hydrate_enterprise_session(params: Any) -> None:
    """Populate ``params.enterprise`` via Commander when the session lacks it."""
    if isinstance(getattr(params, "enterprise", None), dict):
        return
    from keepercommander import api  # noqa: PLC0415

    api.query_enterprise(params)


def utc_timestamp() -> str:
    """Return current UTC time as an ISO-8601 string."""
    from datetime import datetime  # noqa: PLC0415

    return datetime.now(UTC).isoformat()


class GovernanceProposalsMixin:
    """Mixin providing ``propose_revoke`` and ``propose_offboard`` to governance mixin classes.

    Concrete classes must expose ``self._manifest_data`` (a ``dict`` or ``None``).
    """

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
        from keeper_manifest.governance.proposals import propose_revoke  # noqa: PLC0415

        md: dict[str, Any] = (
            manifest_data
            if manifest_data is not None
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
        from keeper_manifest.governance.proposals import propose_offboard  # noqa: PLC0415

        md: dict[str, Any] = (
            manifest_data
            if manifest_data is not None
            else getattr(self, "_manifest_data", {}) or {}
        )
        return propose_offboard(principal_uid, md)
