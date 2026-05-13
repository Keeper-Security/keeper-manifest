"""Shared tiny helpers re-used across _commander_mixins modules.

All functions use deferred imports to avoid circular-import issues
(the mixin modules are imported by commander_cli.py).
"""

from __future__ import annotations

from datetime import UTC


def _ensure_keepercommander_version_for_apply() -> None:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    _cli_m._ensure_keepercommander_version_for_apply()


def utc_timestamp() -> str:
    """Return current UTC time as an ISO-8601 string."""
    from datetime import datetime  # noqa: PLC0415

    return datetime.now(UTC).isoformat()
