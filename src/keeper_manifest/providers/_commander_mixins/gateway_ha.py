"""Mixin wrapper for ``gateway-ha.v1`` Commander integration."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.interfaces import ApplyOutcome, ObservedSnapshot
from keeper_manifest.core.planner import Plan, PreparedPlan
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
        invalidate_fn = getattr(self, "_invalidate_pam_gateway_rows_cache", None)
        ctx_fn = getattr(self, "_context_identity_for_params", None)
        sync_fn = getattr(self, "_ensure_vault_synced", None)
        return GatewayHaHandler(
            get_keeper_params=self._get_keeper_params,
            with_keeper_session_refresh=refresh,
            ensure_keepercommander_version_for_apply=_ensure_keepercommander_version_for_apply,
            invalidate_gateway_cache=invalidate_fn if callable(invalidate_fn) else None,
            resolve_context=ctx_fn if callable(ctx_fn) else None,
            ensure_vault_synced=sync_fn if callable(sync_fn) else None,
        )

    def _discover_gateway_ha_snapshot(
        self,
        manifest_source: Any,
        *,
        ttl_seconds: float | None = 300.0,
    ) -> ObservedSnapshot[dict[str, Any]]:
        handler = self._gateway_ha_handler()
        now_mono = time.monotonic()
        try:
            snap = handler.discover_gateway_ha_snapshot(
                manifest_source,
                context=None,
                observed_at_monotonic=now_mono,
                ttl_seconds=ttl_seconds,
            )
        except Exception:
            self._last_gateway_ha_observation = handler._last_observation
            raise
        if snap.context is None:
            ctx_fn = getattr(self, "_context_identity_for_params", None)
            bound_ctx = ctx_fn(getattr(self, "_keeper_params", None)) if callable(ctx_fn) else None
            snap = ObservedSnapshot(
                items=snap.items,
                status=snap.status,
                verified_empty=snap.verified_empty,
                context=bound_ctx,
                observed_at_monotonic=snap.observed_at_monotonic,
                ttl_seconds=snap.ttl_seconds,
                reason=snap.reason,
                degraded_sources=snap.degraded_sources,
                source=snap.source,
            )
        self._last_gateway_ha_observation = snap
        return snap

    def discover_gateway_ha(self, manifest_source: Any) -> dict[str, Any]:
        return dict(self._discover_gateway_ha_snapshot(manifest_source).items)

    def prepare_gateway_ha_plan(self, plan: Plan, *, dry_run: bool = False) -> PreparedPlan:
        """Validate whole-plan gateway observation and return frozen prepared intent."""
        return self._gateway_ha_handler().prepare_gateway_ha_plan(plan, dry_run=dry_run)

    def apply_gateway_ha_plan(
        self,
        plan: Plan | PreparedPlan,
        *,
        dry_run: bool = False,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        return self._gateway_ha_handler().apply_gateway_ha_plan(
            plan, dry_run=dry_run, checkpoint=checkpoint
        )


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
