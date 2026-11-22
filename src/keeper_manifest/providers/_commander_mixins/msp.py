"""Mixin wrapper - msp resource family of _MspMixin.

Compatibility surface only: the Commander-touching logic lives in
:mod:`keeper_manifest.providers._commander_handlers.msp`. The mixin
keeps every historical method name on ``CommanderCliProvider`` (all
public/private, preserving the characterization surface) and wires the
handler with provider-bound callables so monkeypatched provider methods
keep working.

Module-level threading state is imported from the handler module and
re-exported here for any legacy import paths.

Private implementation module. Not a public API.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.msp import (
    _MSP_CONTEXT_LOCK,  # noqa: F401 - re-exported for backward compat
    _MSP_THREAD_LOCAL,  # noqa: F401 - re-exported for backward compat
    MspHandler,
)

if TYPE_CHECKING:
    pass


class _MspMixin:
    """Method carrier - msp resource family (delegates to MspHandler)."""

    if TYPE_CHECKING:
        # Instance attrs
        _keeper_params: Any

        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _invalidate_keeper_params(self) -> None: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (pam_core)
        def discover_managed_companies(self, *a: Any, **kw: Any) -> Any: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _msp_handler(self) -> MspHandler:
        """Build an MspHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time - class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.
        """
        return MspHandler(
            get_keeper_params=lambda: self._get_keeper_params(),
            with_keeper_session_refresh=lambda fn: self._with_keeper_session_refresh(fn),
            discover_managed_companies=lambda: self.discover_managed_companies(),
            invalidate_keeper_params=lambda: self._invalidate_keeper_params(),
        )

    # ------------------------------------------------------------------
    # Delegating methods (Commander-touching logic lives in the handler)
    # ------------------------------------------------------------------

    def discover_msp(self, manifest_source: Any) -> list[dict[str, Any]]:  # noqa: ARG002
        """Alias: delegate to discover_managed_companies for MSP families."""
        return self.discover_managed_companies()

    def _with_mc_context(self, mc: str | int, fn: Callable[[Any], Any]) -> Any:
        """Run ``fn(mc_params)`` with the Commander session switched to a managed company."""
        return self._msp_handler().with_mc_context(mc, fn)

    def apply_msp_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``msp-environment.v1`` managed-company changes via Commander."""
        return self._msp_handler().apply_msp_plan(plan, dry_run=dry_run)


__all__ = [
    "_MSP_CONTEXT_LOCK",
    "_MSP_THREAD_LOCAL",
    "MspHandler",
    "_MspMixin",
]
