"""Mixin wrapper - keeper-integrations-* Commander apply wiring.

Compatibility surface only: the Commander-touching logic lives in
:mod:`keeper_manifest.providers._commander_handlers.integrations`. The mixin
keeps every historical method name on ``CommanderCliProvider`` and wires the
handler with provider-bound callables so monkeypatched provider methods keep
working.

``_ensure_keepercommander_version_for_apply`` and ``_ensure_enterprise_loaded``
are exposed as module-level names so existing test monkeypatches continue to work:

* ``monkeypatch.setattr(integrations_mixin, "_ensure_keepercommander_version_for_apply", ...)``
* ``monkeypatch.setattr("keeper_manifest.providers._commander_mixins.integrations._ensure_keepercommander_version_for_apply", ...)``
* ``monkeypatch.setattr("keeper_manifest.providers._commander_mixins.integrations._ensure_enterprise_loaded", ...)``

The handler receives these via late-binding lambdas so patches on the mixin
module names stay effective at call time.

Private implementation module. Not a public API.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.integrations import (
    IntegrationsHandler,
    _boolish,
    _discover_command_rows,
    _event_types_from_readback,
    _expiry_days_to_expires,
    _find_desired_by_name,
    _first_present,
    _index_rows,
    _manifest_rows,
    _normalise_command_rows,
    _normalise_events_alert_row,
    _normalise_scim_row,
    _result_id,
    _roles_from_readback,
    _run_command,
    _string_or_none,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

if TYPE_CHECKING:
    from keeper_manifest.core.diff import Change


# ---------------------------------------------------------------------------
# Module-level helpers - tests monkeypatch these names directly
# ---------------------------------------------------------------------------


def _ensure_enterprise_loaded(provider: Any) -> None:
    """Load enterprise data into KeeperParams via Commander API.

    Kept as a module-level function (not moved into the handler) so that
    ``monkeypatch.setattr("keeper_manifest.providers._commander_mixins.integrations._ensure_enterprise_loaded", ...)``
    patches land on the callable used by the handler at runtime.
    """
    try:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            import_commander_module,
        )

        _api = import_commander_module("keepercommander.api")
    except ImportError as exc:
        from keeper_manifest.core.errors import CapabilityError  # noqa: PLC0415

        raise CapabilityError(
            reason="keeper-integrations-identity.v1 sso-cloud requires keepercommander enterprise API",
            next_action="upgrade keepercommander to a version that ships sso-cloud commands",
        ) from exc

    def _run() -> Any:
        return _api.query_enterprise(provider._get_keeper_params(), force=True)

    provider._with_keeper_session_refresh(_run)


class _IntegrationsMixin:
    """Method carrier - integrations resource families (delegates to IntegrationsHandler)."""

    if TYPE_CHECKING:
        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        def _apply_enterprise_api_key_create(
            self, change: Change, *, dry_run: bool
        ) -> ApplyOutcome: ...
        def _apply_enterprise_api_key_delete(
            self, change: Change, *, dry_run: bool
        ) -> ApplyOutcome: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _integrations_handler(self) -> IntegrationsHandler:
        """Build an IntegrationsHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time - class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.

        ``_ensure_keepercommander_version_for_apply`` and
        ``_ensure_enterprise_loaded`` are captured as late-binding lambdas that
        look up the current module-level name at call time, so test monkeypatches
        on the mixin module names stay effective.
        """
        import keeper_manifest.providers._commander_mixins.integrations as _self_module  # noqa: PLC0415

        return IntegrationsHandler(
            get_keeper_params=lambda: self._get_keeper_params(),
            with_keeper_session_refresh=lambda fn: self._with_keeper_session_refresh(fn),
            ensure_keepercommander_version_for_apply=(
                lambda: _self_module._ensure_keepercommander_version_for_apply()
            ),
            ensure_enterprise_loaded=(lambda: _self_module._ensure_enterprise_loaded(self)),
            apply_enterprise_api_key_create=(
                lambda change, dry_run: self._apply_enterprise_api_key_create(
                    change, dry_run=dry_run
                )
            ),
            apply_enterprise_api_key_delete=(
                lambda change, dry_run: self._apply_enterprise_api_key_delete(
                    change, dry_run=dry_run
                )
            ),
            apply_manifest_path=lambda: getattr(self, "_apply_manifest_path", None),
        )

    # ------------------------------------------------------------------
    # Delegating public methods (characterization contract)
    # ------------------------------------------------------------------

    def discover_events_configuration(self, manifest_source: Any) -> dict[str, Any]:
        """Return live integrations-events state: audit-alert routes + API keys."""
        return self._integrations_handler().discover_events_configuration(manifest_source)

    def discover_identity_configuration(self, manifest_source: Any) -> dict[str, Any]:
        """Return live integrations-identity state: SCIM endpoints + API keys."""
        return self._integrations_handler().discover_identity_configuration(manifest_source)

    def apply_events_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply event routes via audit-alert and API keys via Enterprise Public API."""
        return self._integrations_handler().apply_events_plan(plan, dry_run=dry_run)

    def apply_identity_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply identity integrations via domain, SCIM, API key, and Automator commands."""
        return self._integrations_handler().apply_identity_plan(plan, dry_run=dry_run)


__all__ = [
    "IntegrationsHandler",
    "_IntegrationsMixin",
    "_boolish",
    "_discover_command_rows",
    "_ensure_enterprise_loaded",
    "_ensure_keepercommander_version_for_apply",
    "_event_types_from_readback",
    "_expiry_days_to_expires",
    "_find_desired_by_name",
    "_first_present",
    "_index_rows",
    "_manifest_rows",
    "_normalise_command_rows",
    "_normalise_events_alert_row",
    "_normalise_scim_row",
    "_result_id",
    "_roles_from_readback",
    "_run_command",
    "_string_or_none",
]
