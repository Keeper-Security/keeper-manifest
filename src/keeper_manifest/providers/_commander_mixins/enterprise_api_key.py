"""Mixin wrapper for ``keeper-enterprise-api-key.v1`` Commander integration."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.provider_routes import bind_provider_overrides
from keeper_manifest.providers._commander_handlers.enterprise_api_key import (
    _TOKEN_REDACTED,
    EnterpriseApiKeyHandler,
    _api_key_plan_changes,
    _commander_roles,
    _delete_token_id,
    _first_value,
    _json_object,
    _json_value,
    _normalise_list_result,
    _normalise_row,
    _response_token_id,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)


class _EnterpriseApiKeyMixin:
    """Compatibility surface for Enterprise Public API key lifecycle."""

    if TYPE_CHECKING:

        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...

    def _enterprise_api_key_handler(self) -> EnterpriseApiKeyHandler:
        return bind_provider_overrides(
            EnterpriseApiKeyHandler(
                get_keeper_params=self._get_keeper_params,
                with_keeper_session_refresh=self._with_keeper_session_refresh,
                ensure_keepercommander_version_for_apply=_ensure_keepercommander_version_for_apply,
            ),
            self,
            _EnterpriseApiKeyMixin,
        )

    def discover_enterprise_api_keys(self) -> list[dict[str, Any]]:
        return self._enterprise_api_key_handler().discover_enterprise_api_keys()

    def apply_enterprise_api_key_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        return self._enterprise_api_key_handler().apply_enterprise_api_key_plan(
            plan,
            dry_run=dry_run,
        )

    def _apply_enterprise_api_key_create(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        return self._enterprise_api_key_handler().apply_enterprise_api_key_create(
            change,
            dry_run=dry_run,
        )

    def _apply_enterprise_api_key_delete(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        return self._enterprise_api_key_handler().apply_enterprise_api_key_delete(
            change,
            dry_run=dry_run,
        )


__all__ = [
    "_TOKEN_REDACTED",
    "_EnterpriseApiKeyMixin",
    "_api_key_plan_changes",
    "_commander_roles",
    "_delete_token_id",
    "_ensure_keepercommander_version_for_apply",
    "_first_value",
    "_json_object",
    "_json_value",
    "_normalise_list_result",
    "_normalise_row",
    "_response_token_id",
]
