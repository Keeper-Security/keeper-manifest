"""Mixin wrapper - rotation resource family of _RotationMixin.

Compatibility surface only: the Commander-touching logic lives in
:mod:`keeper_manifest.providers._commander_handlers.rotation`. The mixin
keeps every historical method name on ``CommanderCliProvider`` (all public,
preserving the characterization surface) and wires the handler with
provider-bound callables so monkeypatched provider methods keep working.

``importlib`` and ``_ensure_keepercommander_version_for_apply`` are exposed
as module-level names so existing test monkeypatches continue to work:

* ``monkeypatch.setattr(rotation_mixin, "_ensure_keepercommander_version_for_apply", ...)``
* ``monkeypatch.setattr(rotation_mixin.importlib, "import_module", ...)``

Private implementation module. Not a public API.
"""

from __future__ import annotations

import importlib  # noqa: F401 - tests monkeypatch rotation_mixin.importlib.import_module
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.rotation import (
    _SCHEDULE_ALIAS,
    RotationHandler,
    _encode_router_uid,
    _normalise_rotation_readback,
    _rotation_readback_enabled,
    _rotation_readback_schedule_type,
    _sync_down_with_rotation_cache_stash,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

if TYPE_CHECKING:
    pass


class _RotationMixin:
    """Method carrier - rotation resource family (delegates to RotationHandler)."""

    if TYPE_CHECKING:
        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        def discover_privileged_access(self, manifest_source: Any) -> dict[str, Any]: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _rotation_handler(self) -> RotationHandler:
        """Build a RotationHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time - class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.
        """
        return RotationHandler(
            get_keeper_params=lambda: self._get_keeper_params(),
            with_keeper_session_refresh=lambda fn: self._with_keeper_session_refresh(fn),
            discover_privileged_access=lambda ms: self.discover_privileged_access(ms),
            ensure_keepercommander_version_for_apply=(
                lambda: _ensure_keepercommander_version_for_apply()
            ),
        )

    # ------------------------------------------------------------------
    # Delegating methods (Commander-touching logic lives in the handler)
    # ------------------------------------------------------------------

    def apply_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``rotation-policy.v1`` rows through ``pam rotation edit``."""
        return self._rotation_handler().apply_rotation_plan(plan, dry_run=dry_run)

    def discover_pam_extended(self, manifest_source: Any) -> dict[str, Any]:
        """Return PAM extended configuration (session policies, approval gates)."""
        return self._rotation_handler().discover_pam_extended(manifest_source)

    def apply_pam_extended_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply extended PAM manifest discovery rules through Commander."""
        return self._rotation_handler().apply_pam_extended_plan(plan, dry_run=dry_run)

    def discover_rotation_schedules(self, manifest_source: Any) -> dict[str, Any]:
        """List every tenant rotation schedule via the PAM router primitive."""
        return self._rotation_handler().discover_rotation_schedules(manifest_source)

    def discover_rotation_policies(self, manifest_source: Any) -> dict[str, Any]:
        """Return live rotation policy info keyed by record_uid string."""
        return self._rotation_handler().discover_rotation_policies(manifest_source)


__all__ = [
    "_SCHEDULE_ALIAS",
    "RotationHandler",
    "_RotationMixin",
    "_encode_router_uid",
    "_ensure_keepercommander_version_for_apply",
    "_normalise_rotation_readback",
    "_rotation_readback_enabled",
    "_rotation_readback_schedule_type",
    "_sync_down_with_rotation_cache_stash",
]
