"""Mixin wrapper for ``gateway-ha.v1`` Commander integration."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.gateway_ha import (
    _COMMAND,
    _UNSUPPORTED_NEXT_ACTION,
    _UPGRADE_NEXT_ACTION,
    GatewayHaHandler,
    _argv,
    _change_payload,
    _gateway_selector,
    _max_instances,
    _plan_changes,
    _unsupported_field,
    importlib,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)


class _GatewayHaMixin:
    """Compatibility surface for Commander gateway HA methods."""

    if TYPE_CHECKING:

        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Callable[[], Any]) -> Any: ...

    def _gateway_ha_handler(self) -> GatewayHaHandler:
        refresh = (
            self._with_keeper_session_refresh
            if hasattr(self, "_with_keeper_session_refresh")
            else None
        )
        return GatewayHaHandler(
            get_keeper_params=self._get_keeper_params,
            with_keeper_session_refresh=refresh,
            ensure_keepercommander_version_for_apply=_ensure_keepercommander_version_for_apply,
        )

    def discover_gateway_ha(self, manifest_source: Any) -> dict[str, Any]:
        return self._gateway_ha_handler().discover_gateway_ha(manifest_source)

    def apply_gateway_ha_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return self._gateway_ha_handler().apply_gateway_ha_plan(plan, dry_run=dry_run)


__all__ = [
    "_COMMAND",
    "_UNSUPPORTED_NEXT_ACTION",
    "_UPGRADE_NEXT_ACTION",
    "_GatewayHaMixin",
    "_argv",
    "_change_payload",
    "_ensure_keepercommander_version_for_apply",
    "_gateway_selector",
    "_max_instances",
    "_plan_changes",
    "_unsupported_field",
    "importlib",
]
