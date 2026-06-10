"""Mixin wrapper for ``keeper-email.v1`` outbound email config wiring."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.email_config import (
    EmailConfigHandler,
    _email_plan_changes,
    _extract_secret_from_record,
    _load_email_config_rows,
    _normalise_email_config_row,
    _record_uid_from_secret_ref,
)


class _EmailConfigMixin:
    """Compatibility surface for Commander email-config methods."""

    if TYPE_CHECKING:

        def _get_keeper_params(self) -> Any: ...
        def _run_cmd(self, args: list[str]) -> str: ...

    def _email_config_handler(self) -> EmailConfigHandler:
        return EmailConfigHandler(
            run_cmd=self._run_cmd,
            get_keeper_params=self._get_keeper_params,
        )

    def discover_email_configs(self, manifest_source: Any) -> dict[str, Any]:
        return self._email_config_handler().discover_email_configs(manifest_source)

    def apply_email_config_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        return self._email_config_handler().apply_email_config_plan(plan, dry_run=dry_run)

    def _resolve_email_secret_ref(self, secret_ref: str) -> str:
        return self._email_config_handler().resolve_email_secret_ref(secret_ref)


__all__ = [
    "_EmailConfigMixin",
    "_email_plan_changes",
    "_extract_secret_from_record",
    "_load_email_config_rows",
    "_normalise_email_config_row",
    "_record_uid_from_secret_ref",
]
