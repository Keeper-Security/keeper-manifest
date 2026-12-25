"""Mixin wrapper for ``keeper-automator.v1`` Commander integration."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.provider_routes import bind_provider_overrides
from keeper_manifest.providers._commander_handlers.automator import (
    _AUTOMATOR_MODULE,
    _RESOURCE_TYPE,
    AutomatorHandler,
    _automator_plan_changes,
    _normalise_list_result,
    _normalise_row,
    importlib,
)
from keeper_manifest.providers._commander_handlers.automator import (
    _run_command as _handler_run_command,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)


class _AutomatorMixin:
    """Compatibility surface for keeper-automator.v1 lifecycle methods."""

    if TYPE_CHECKING:

        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...

    def _automator_handler(self) -> AutomatorHandler:
        return bind_provider_overrides(
            AutomatorHandler(
                get_keeper_params=self._get_keeper_params,
                with_keeper_session_refresh=self._with_keeper_session_refresh,
                ensure_keepercommander_version_for_apply=_ensure_keepercommander_version_for_apply,
            ),
            self,
            _AutomatorMixin,
        )

    def discover_automators(self) -> list[dict[str, Any]]:
        return self._automator_handler().discover_automators()

    def apply_automator_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        return self._automator_handler().apply_automator_plan(plan, dry_run=dry_run)

    def _apply_automator_create(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        return self._automator_handler().apply_automator_create(change, dry_run=dry_run)

    def _apply_automator_update(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        return self._automator_handler().apply_automator_update(change, dry_run=dry_run)

    def _apply_automator_delete(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        return self._automator_handler().apply_automator_delete(change, dry_run=dry_run)


def _run_command(
    provider: Any,
    *,
    command_name: str,
    kwargs: dict[str, Any],
    change: Change,
    failure_label: str,
) -> Any:
    return _handler_run_command(
        get_keeper_params=provider._get_keeper_params,
        with_keeper_session_refresh=provider._with_keeper_session_refresh,
        command_name=command_name,
        kwargs=kwargs,
        change=change,
        failure_label=failure_label,
    )


__all__ = [
    "_AUTOMATOR_MODULE",
    "_RESOURCE_TYPE",
    "_AutomatorMixin",
    "_automator_plan_changes",
    "_ensure_keepercommander_version_for_apply",
    "_normalise_list_result",
    "_normalise_row",
    "_run_command",
    "importlib",
]
