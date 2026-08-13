"""Mixin wrapper - keeper-drive.v1 resource family of _KeeperDriveMixin.

Compatibility surface only: the Commander-touching logic lives in
:mod:`keeper_manifest.providers._commander_handlers.keeper_drive`. The mixin
keeps every historical method name on ``CommanderCliProvider`` (all public,
preserving the characterization surface) and wires the handler with
provider-bound callables so monkeypatched provider methods keep working.

Private implementation module. Not a public API.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.keeper_drive import (
    _FILE_TYPE,
    _FOLDER_TYPE,
    _KEEPER_DRIVE_FAMILY,
    _PERMISSION_ROLE_NAMES,
    _PERMISSION_ROLE_TYPES,
    _ROLE_TYPE_TO_PERMISSION,
    _SHARE_TYPE,
    KeeperDriveHandler,
    _identifier_candidates,
    _is_folder_key_missing_error,
    _item_value,
    _manifest_items,
    _matching_record_access,
    _namespaced_ref,
    _permission_from_access_role,
    _permission_to_commander_role,
    _record_accesses_by_uid,
    _remember_created_uid,
    _resolve_keeper_drive_folder_uid,
    _resolve_keeper_drive_record_uid,
    _resolve_uid_from_run_cache,
    _share_result_message,
    _share_result_success,
    _share_result_summary,
    _sync_after_folder_create,
)

if TYPE_CHECKING:
    pass


class _KeeperDriveMixin:
    """Method carrier - keeper-drive.v1 resource family (delegates to KeeperDriveHandler)."""

    if TYPE_CHECKING:
        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _keeper_drive_handler(self) -> KeeperDriveHandler:
        """Build a KeeperDriveHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time - class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.
        """
        return KeeperDriveHandler(
            get_keeper_params=lambda: self._get_keeper_params(),
        )

    # ------------------------------------------------------------------
    # Delegating methods (Commander-touching logic lives in the handler)
    # ------------------------------------------------------------------

    def discover_keeper_drive_m(self, manifest_source: Any) -> dict[str, Any]:
        """Alias: delegate to discover_keeper_drive for keeper-drive.v1."""
        return self.discover_keeper_drive(manifest_source)

    def apply_keeper_drive_m_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply a keeper-drive.v1 plan using Commander nested share folder helpers."""
        return self._keeper_drive_handler().apply_keeper_drive_m_plan(plan, dry_run=dry_run)

    def discover_keeper_drive(self, manifest_source: Any) -> dict[str, Any]:
        """Return manifest-scoped Keeper Drive readback for plan/re-plan."""
        return self._keeper_drive_handler().discover_keeper_drive(manifest_source)


__all__ = [
    "_FILE_TYPE",
    "_FOLDER_TYPE",
    "_KEEPER_DRIVE_FAMILY",
    "_PERMISSION_ROLE_NAMES",
    "_PERMISSION_ROLE_TYPES",
    "_ROLE_TYPE_TO_PERMISSION",
    "_SHARE_TYPE",
    "KeeperDriveHandler",
    "_KeeperDriveMixin",
    "_identifier_candidates",
    "_is_folder_key_missing_error",
    "_item_value",
    "_manifest_items",
    "_matching_record_access",
    "_namespaced_ref",
    "_permission_from_access_role",
    "_permission_to_commander_role",
    "_record_accesses_by_uid",
    "_remember_created_uid",
    "_resolve_keeper_drive_folder_uid",
    "_resolve_keeper_drive_record_uid",
    "_resolve_uid_from_run_cache",
    "_share_result_message",
    "_share_result_success",
    "_share_result_summary",
    "_sync_after_folder_create",
]
