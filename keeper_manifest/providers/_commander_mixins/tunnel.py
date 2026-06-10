"""Mixin wrapper for ``keeper-tunnel.v1`` Commander integration."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.tunnel import (
    TunnelHandler,
    _change_payload,
    _command_class,
    _connection_command_kwargs,
    _on_off,
    _payload_value,
    _plan_changes,
    _tunnel_command_kwargs,
    _tunnel_record_uid,
    importlib,
)


class _TunnelMixin:
    """Compatibility surface for keeper-tunnel.v1 Commander methods."""

    if TYPE_CHECKING:

        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Callable[[], Any]) -> Any: ...

    def _tunnel_handler(self) -> TunnelHandler:
        refresh = (
            self._with_keeper_session_refresh
            if hasattr(self, "_with_keeper_session_refresh")
            else None
        )
        return TunnelHandler(
            get_keeper_params=lambda: self._get_keeper_params(),
            with_keeper_session_refresh=refresh,
        )

    def discover_tunnel_m(self, manifest_source: Any) -> dict[str, Any]:
        return self._tunnel_handler().discover_tunnel_m(manifest_source)

    def apply_tunnel_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return self._tunnel_handler().apply_tunnel_m_plan(plan, dry_run=dry_run)

    def discover_tunnel_configs(self, manifest_source: Any) -> dict[str, Any]:
        return self._tunnel_handler().discover_tunnel_configs(manifest_source)


__all__ = [
    "_TunnelMixin",
    "_change_payload",
    "_command_class",
    "_connection_command_kwargs",
    "_on_off",
    "_payload_value",
    "_plan_changes",
    "_tunnel_command_kwargs",
    "_tunnel_record_uid",
    "importlib",
]
