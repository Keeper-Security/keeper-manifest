"""Compatibility shim for privileged-access discovery and apply helpers.

The implementation now lives in
:mod:`keeper_manifest.providers._commander_handlers.privileged_access`.
All historical helper and entrypoint names are re-exported here so existing
callers and tests continue to work unchanged.
"""

from __future__ import annotations

from keeper_manifest.providers._commander_handlers.privileged_access import (
    _PRIVILEGED_ACCESS_COMMAND_MODULE,
    _UPGRADE_KEEPERCOMMANDER,
    PrivilegedAccessHandler,
    _collect_privileged_rows,
    _ensure_keepercommander_version_for_apply,
    _merge_privileged_row,
    _privileged_access_command_rows,
    _privileged_access_config_uid,
    _privileged_access_config_uids,
    _privileged_access_desired_refs,
    _privileged_access_dry_run_outcome,
    _privileged_access_empty_state,
    _privileged_access_first,
    _privileged_access_full_group_ref,
    _privileged_access_full_user_ref,
    _privileged_access_group_name,
    _privileged_access_group_ref,
    _privileged_access_idp_user_id,
    _privileged_access_keeper_uid,
    _privileged_access_merge_user,
    _privileged_access_norm,
    _privileged_access_rows_from_command_output,
    _privileged_access_rows_from_value,
    _privileged_access_user_list_unimplemented,
    _privileged_access_user_name,
    _privileged_access_user_ref,
    apply_privileged_access_plan,
    apply_privileged_group_membership,
    apply_privileged_user,
    discover_privileged_access,
)

__all__ = [
    "PrivilegedAccessHandler",
    "_PRIVILEGED_ACCESS_COMMAND_MODULE",
    "_UPGRADE_KEEPERCOMMANDER",
    "_collect_privileged_rows",
    "_ensure_keepercommander_version_for_apply",
    "_merge_privileged_row",
    "_privileged_access_command_rows",
    "_privileged_access_config_uid",
    "_privileged_access_config_uids",
    "_privileged_access_desired_refs",
    "_privileged_access_dry_run_outcome",
    "_privileged_access_empty_state",
    "_privileged_access_first",
    "_privileged_access_full_group_ref",
    "_privileged_access_full_user_ref",
    "_privileged_access_group_name",
    "_privileged_access_group_ref",
    "_privileged_access_idp_user_id",
    "_privileged_access_keeper_uid",
    "_privileged_access_merge_user",
    "_privileged_access_norm",
    "_privileged_access_rows_from_command_output",
    "_privileged_access_rows_from_value",
    "_privileged_access_user_list_unimplemented",
    "_privileged_access_user_name",
    "_privileged_access_user_ref",
    "apply_privileged_access_plan",
    "apply_privileged_group_membership",
    "apply_privileged_user",
    "discover_privileged_access",
]
