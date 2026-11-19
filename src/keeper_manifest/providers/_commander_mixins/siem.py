"""Mixin wrapper for ``keeper-siem.v1`` Commander audit-alert integration."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.provider_routes import bind_provider_overrides
from keeper_manifest.providers._commander_handlers.siem import (
    _AUDIT_ALERTS_MODULE,
    _NEXT_ACTION,
    SiemHandler,
    _alert_create_kwargs,
    _alert_target,
    _alert_update_kwargs,
    _audit_events_from_filter,
    _desired_alert_name,
    _discover_alert_rows,
    _ensure_enterprise_loaded,
    _find_existing_alert,
    _frequency_to_manifest,
    _list_existing_alerts,
    _manifest_alert_uid_refs,
    _normalise_live_alert,
    _normalise_live_alert_from_settings,
    _normalise_live_alert_with_manifest_uid,
    _plan_changes,
    _recipient_kwargs,
    _recipient_payloads,
    _recipients_from_alert,
    _siem_dry_run_outcome,
    _sink_to_alert_change,
    importlib,
)


class _SiemMixin:
    """Compatibility surface for SIEM audit-alert methods."""

    if TYPE_CHECKING:

        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any) -> Any: ...

    def _siem_handler(self) -> SiemHandler:
        return bind_provider_overrides(
            SiemHandler(get_keeper_params=lambda: self._get_keeper_params()), self, _SiemMixin
        )

    def apply_siem_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return self._siem_handler().apply_siem_plan(plan, dry_run=dry_run)

    def _apply_siem_alert(self, mod: Any, params: Any, change: Change) -> list[ApplyOutcome]:
        return self._siem_handler().apply_siem_alert(mod, params, change)

    def _delete_siem_alert(self, mod: Any, params: Any, change: Change) -> ApplyOutcome:
        return self._siem_handler().delete_siem_alert(mod, params, change)

    def _apply_siem_sink(
        self,
        mod: Any,
        params: Any,
        change: Change,
        *,
        dry_run: bool,
    ) -> list[ApplyOutcome]:
        return self._siem_handler().apply_siem_sink(mod, params, change, dry_run=dry_run)

    def discover_siem_alerts(self, manifest_source: Any) -> dict[str, Any]:
        return self._siem_handler().discover_siem_alerts(manifest_source)


__all__ = [
    "_AUDIT_ALERTS_MODULE",
    "_NEXT_ACTION",
    "_SiemMixin",
    "_alert_create_kwargs",
    "_alert_target",
    "_alert_update_kwargs",
    "_audit_events_from_filter",
    "_desired_alert_name",
    "_discover_alert_rows",
    "_ensure_enterprise_loaded",
    "_find_existing_alert",
    "_frequency_to_manifest",
    "_list_existing_alerts",
    "_manifest_alert_uid_refs",
    "_normalise_live_alert",
    "_normalise_live_alert_from_settings",
    "_normalise_live_alert_with_manifest_uid",
    "_plan_changes",
    "_recipient_kwargs",
    "_recipient_payloads",
    "_recipients_from_alert",
    "_siem_dry_run_outcome",
    "_sink_to_alert_change",
    "importlib",
]
