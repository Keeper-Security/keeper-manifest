"""Shared tiny helpers re-used across _commander_mixins modules.

All functions use deferred imports to avoid circular-import issues
(the mixin modules are imported by commander_cli.py).
"""

from __future__ import annotations

import time
from datetime import UTC
from typing import Any

_SYNC_DOWN_TS_ATTR = "_km_last_sync_down_ts"
_ENTERPRISE_QUERY_TS_ATTR = "_km_last_enterprise_query_ts"


def _ensure_keepercommander_version_for_apply() -> None:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    _cli_m._ensure_keepercommander_version_for_apply()


def _hydrate_enterprise_session(
    params: Any,
    *,
    force: bool = False,
    ttl_seconds: float | None = None,
) -> None:
    """Populate ``params.enterprise`` via Commander when the session lacks it or TTL expired."""
    enterprise = getattr(params, "enterprise", None)
    if not force and isinstance(enterprise, dict):
        if ttl_seconds is None:
            return
        last_ts = getattr(params, _ENTERPRISE_QUERY_TS_ATTR, None)
        if isinstance(last_ts, (int, float)) and (time.monotonic() - last_ts) < ttl_seconds:
            return
    from keepercommander import api  # noqa: PLC0415

    api.query_enterprise(params)
    try:
        setattr(params, _ENTERPRISE_QUERY_TS_ATTR, time.monotonic())
    except (AttributeError, TypeError):
        pass


def _invalidate_enterprise_session_cache(params: Any) -> None:
    """Invalidate cached enterprise session state after a mutating operation."""
    try:
        setattr(params, _ENTERPRISE_QUERY_TS_ATTR, None)
    except (AttributeError, TypeError):
        pass


def _coalesced_sync_down(
    params: Any,
    *,
    api_mod: Any = None,
    force: bool = False,
    ttl_seconds: float = 5.0,
) -> bool:
    """Run ``api.sync_down(params)`` at most once per ``ttl_seconds`` unless ``force=True``.

    Returns ``True`` if ``sync_down`` executed, or ``False`` if coalesced.
    """
    now = time.monotonic()
    if not force and ttl_seconds > 0:
        last_ts = getattr(params, _SYNC_DOWN_TS_ATTR, None)
        if isinstance(last_ts, (int, float)) and (now - last_ts) < ttl_seconds:
            return False
    if api_mod is None:
        from keepercommander import api as api_mod  # noqa: PLC0415
    if hasattr(api_mod, "sync_down"):
        api_mod.sync_down(params)
    try:
        setattr(params, _SYNC_DOWN_TS_ATTR, time.monotonic())
    except (AttributeError, TypeError):
        pass
    return True


def _invalidate_sync_down_cache(params: Any) -> None:
    """Clear the coalesced ``sync_down`` timestamp on ``params`` after mutations."""
    try:
        setattr(params, _SYNC_DOWN_TS_ATTR, None)
    except (AttributeError, TypeError):
        pass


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
