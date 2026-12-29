"""Commander-backed provider.

:public: ``CommanderCliProvider`` is public via :mod:`keeper_manifest.providers`.
:internal: Module-level helper functions/constants are implementation details.

Wraps Commander via subprocess for simple commands and direct in-process
command classes for PAM commands that need the logged-in session. This provider
is the production path today: Commander already implements record I/O, rotation
wiring, KSM binding, gateway registration, and share graph, so we reuse it
instead of re-implementing.

Commands used:
    keeper pam project import --file <manifest>.pam_import.json
    keeper pam project extend --file <manifest>.pam_import.json
    keeper ls <folder_uid> --format json
    keeper get <uid> --format json
    keeper rm <uid>
    keeper-vault.v1: in-process ``RecordAddCommand`` (record-add) for ``login``
    and L2 typed-record creates; ``RecordEditCommand`` merges manifest drift
    into existing v3 JSON then :meth:`_write_marker` refreshes ownership metadata;
    same ``ls`` / ``get`` discover path filters to manifest-owned rows.
    keeper-vault-sharing.v1 (provider helpers): ``mkdir -uf``, ``mkdir -sf``,
    ``mv --user-folder/--shared-folder``, ``rmdir -f``, ``share-record``,
    ``share-folder``, and ``get <shared_folder_uid> --format json``.

The provider:
    1. Lists the target folder (if configured) and fetches each record.
    2. Decodes ownership markers from the custom field.
    3. Applies PAM plans by writing a temp ``pam_import`` JSON document and
       invoking ``keeper pam project import`` or ``extend``. Applies vault
       vault plans via record-add + marker writes (see :meth:`_apply_vault_plan`).
    4. Deletes records via ``keeper rm <uid>``; ``compute_diff`` restricts
       deletes to records whose ownership marker matches ``MANAGER_NAME``.
"""

from __future__ import annotations

import logging
import os
import subprocess  # noqa: F401
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.boundaries.exec import resolve_safe_keeper_executable
from keeper_manifest.core.errors import CapabilityError, CollisionError
from keeper_manifest.core.interfaces import Provider
from keeper_manifest.core.metadata import utc_timestamp  # noqa: F401

try:
    from keeper_manifest.core.domains.policy.models_policy import (
        POLICY_FAMILY,
        policy_upstream_gap_reasons,
    )
except ImportError:
    POLICY_FAMILY = "keeper-policy.v1"  # type: ignore[assignment]

    def policy_upstream_gap_reasons(*_: object, **__: object) -> list:  # type: ignore[misc]
        return []


from keeper_manifest.core.normalize import (
    pam_multiconfiguration_gap_reason,
    to_pam_import_json,  # noqa: F401
)
from keeper_manifest.providers._commander.provider_helpers import (  # noqa: F401
    _PAM_EXTENDED_FAMILY,
    _TRUTHY_ENV_VALUES,
    _all_plan_changes,
    _append_option,
    _append_ref,
    _append_repeated,
    _argv_value,
    _as_mapping,
    _checkpoint_manifest_hash,
    _checkpoint_manifest_max_bytes,
    _checkpoint_uid,
    _commander_mc_dict_to_sdk_row,
    _commander_on_off,
    _contains_key,
    _desired_identity,
    _dict_items,
    _ensure_pam_workflow_config_commands_available,
    _env_falsey,
    _env_float,
    _env_int,
    _env_truthy,
    _first_non_empty,
    _first_present,
    _has_nested_user_rotation,
    _has_resource_rotation,
    _has_top_level_user_rotation,
    _index_live_records_for_title_matching,
    _inverse_on_off,
    _is_keeper_fill_change,
    _is_retryable_keeper_session_error,
    _is_retryable_keeper_session_text,
    _live_keeper_uid_for_manifest_uid_ref,
    _live_matches_by_identity,
    _manifest_dict,
    _manifest_parent_resource_for_nested_user,
    _manifest_resources_by_ref,
    _manifest_source_dict,
    _manifest_source_is_epm,
    _manifest_source_is_epm_policy,
    _manifest_source_is_gateway_ha,
    _manifest_source_is_pam_extended,
    _manifest_source_is_privileged_access,
    _manifest_source_is_saas_rotation,
    _manifest_source_is_sharing,
    _manifest_source_is_vault,
    _manifest_source_is_workflow,
    _model_dump_dict,
    _nested_rotation_user_targets,
    _NestedRotationUserTargets,
    _non_empty_str,
    _on_off,
    _plan_changes,
    _ref_leaf,
    _reject_top_level_user_rotation,
    _resolve_nested_pam_user_live,
    _service_mode_failure_reason,
    _service_mode_output,
    _service_mode_status,
    _source_dict,
    _truthy,
    manifest_source_schema,
)
from keeper_manifest.providers._commander_cli_builders import (
    _CONNECTION_TUNING_CONNECTION_KEYS as _CONNECTION_TUNING_CONNECTION_KEYS,
)
from keeper_manifest.providers._commander_cli_builders import (
    _CONNECTION_TUNING_OPTION_KEYS as _CONNECTION_TUNING_OPTION_KEYS,
)
from keeper_manifest.providers._commander_cli_builders import (
    _EXTEND_HANDLED_CONNECTION_KEYS as _EXTEND_HANDLED_CONNECTION_KEYS,
)
from keeper_manifest.providers._commander_cli_builders import (
    _EXTEND_HANDLED_RBI_CONNECTION_KEYS as _EXTEND_HANDLED_RBI_CONNECTION_KEYS,
)
from keeper_manifest.providers._commander_cli_builders import (
    _RBI_TUNING_CONNECTION_KEYS as _RBI_TUNING_CONNECTION_KEYS,
)
from keeper_manifest.providers._commander_cli_builders import (
    _RBI_TUNING_OPTION_KEYS as _RBI_TUNING_OPTION_KEYS,
)
from keeper_manifest.providers._commander_cli_builders import (
    _VAULT_UID_RE as _VAULT_UID_RE,
)
from keeper_manifest.providers._commander_cli_builders import (
    _build_pam_connection_ai_argv as _build_pam_connection_ai_argv,
)
from keeper_manifest.providers._commander_cli_builders import (
    _build_pam_connection_edit_argv as _build_pam_connection_edit_argv,
)
from keeper_manifest.providers._commander_cli_builders import (
    _build_pam_rbi_edit_argv as _build_pam_rbi_edit_argv,
)
from keeper_manifest.providers._commander_cli_builders import (
    _build_pam_rotation_edit_args as _build_pam_rotation_edit_args,
)
from keeper_manifest.providers._commander_cli_builders import (
    _db_proxy_post_import_argvs as _db_proxy_post_import_argvs,
)
from keeper_manifest.providers._commander_cli_builders import (
    _db_proxy_tunnel_settings_for_uid_ref as _db_proxy_tunnel_settings_for_uid_ref,
)
from keeper_manifest.providers._commander_cli_builders import (
    _has_post_import_tuning_fields as _has_post_import_tuning_fields,
)
from keeper_manifest.providers._commander_cli_builders import (
    _needs_post_import_tuning_on_create as _needs_post_import_tuning_on_create,
)
from keeper_manifest.providers._commander_cli_builders import (
    _pam_database_db_proxy_apply_gate as _pam_database_db_proxy_apply_gate,
)
from keeper_manifest.providers._commander_cli_builders import (
    _pam_nested_rotation_schedule_argv as _pam_nested_rotation_schedule_argv,
)
from keeper_manifest.providers._commander_cli_builders import (
    _post_import_tuning_uid_refs as _post_import_tuning_uid_refs,
)
from keeper_manifest.providers._commander_cli_builders import (
    _preview_post_import_tuning_argvs as _preview_post_import_tuning_argvs,
)
from keeper_manifest.providers._commander_cli_builders import (
    _preview_ref as _preview_ref,
)
from keeper_manifest.providers._commander_cli_builders import (
    _preview_rotation_admin_uid as _preview_rotation_admin_uid,
)
from keeper_manifest.providers._commander_cli_builders import (
    _preview_rotation_argvs_by_ref as _preview_rotation_argvs_by_ref,
)
from keeper_manifest.providers._commander_cli_builders import (
    _resolve_post_import_tuning_argvs as _resolve_post_import_tuning_argvs,
)
from keeper_manifest.providers._commander_cli_builders import (
    _resolve_post_import_tuning_refs as _resolve_post_import_tuning_refs,
)
from keeper_manifest.providers._commander_cli_builders import (
    _RotationRefResolver as _RotationRefResolver,
)
from keeper_manifest.providers._commander_cli_builders import (
    build_pam_rotation_edit_argvs as build_pam_rotation_edit_argvs,
)
from keeper_manifest.providers._commander_cli_builders import (
    build_pam_user_saas_plugin_remove_argvs as build_pam_user_saas_plugin_remove_argvs,
)
from keeper_manifest.providers._commander_cli_builders import (
    build_pam_user_saas_plugin_set_entries as build_pam_user_saas_plugin_set_entries,
)
from keeper_manifest.providers._commander_cli_builders import (
    build_post_import_tuning_argvs as build_post_import_tuning_argvs,
)
from keeper_manifest.providers.pam_workflow_argv import build_pam_workflow_apply_argvs

ConflictError = CollisionError

_SILENT_FAIL_COMMANDS = {
    ("pam", "project", "import"),
    ("pam", "project", "extend"),
    ("pam", "project", "export"),
    ("pam", "connection", "edit"),
    ("pam", "rbi", "edit"),
    ("compliance", "report"),
    ("ls",),
    ("get",),
    ("record-update",),
    ("rm",),
}

# ── CONSTANTS ────────────────────────────────────────────────────────────────────
LOGGER = logging.getLogger(__name__)
_COMPLIANCE_EMPTY_CACHE_MARKERS = (
    "Cache last update: NONE",
    "compliance-report --rebuild",
    "to build the cache",
)
_SILENT_FAIL_MARKERS = (
    "Project name is required",
    "No such folder or record",
    "cannot be resolved",
    *_COMPLIANCE_EMPTY_CACHE_MARKERS,
)
_SERVICE_MODE_DONE_STATUSES = {"completed", "complete", "success", "succeeded", "done", ""}
_SERVICE_MODE_FAIL_STATUSES = {"failed", "failure", "error", "expired", "cancelled", "canceled"}
_IN_PROCESS_VAULT_COMMANDS = {
    "mkdir",
    "mv",
    "record-update",
    "rmdir",
    "rm",
    "share-folder",
    "share-record",
}
_IN_PROCESS_SHARE_FAILURE_MARKERS = (
    "Please repeat this command when invitation is accepted",
    "not found",
)
# In-process PAM import / marker writes require a floor documented in docs/COMMANDER.md.
_MIN_KEEPERCOMMANDER_VERSION = (18, 0, 0)
_MSP_APPLY_UNSUPPORTED_REASON = (
    "MSP managed-company apply is not implemented on CommanderCliProvider "
    "(Commander: `msp-add` / `msp-update` / `msp-remove`; see docs/COMMANDER.md)"
)
_MSP_CREATE_ONLY_UNSUPPORTED_REASON = (
    "CommanderCliProvider MSP apply only supports managed-company create/update/delete via "
    "`msp-add`, `msp-update`, and `msp-remove`; import marker writes remain unsupported"
)
_MSP_MANAGED_COMPANY_RESOURCE_TYPES = {"managed_company", "managedCompany"}
_ENTERPRISE_CONFIG_RESOURCE_TYPES = {
    "enterprise_config",
    "enterprise_policy",
    "enterprise_security_policy",
    "enterprise_password_rules",
    "enterprise_2fa_policy",
    "enterprise_sharing_policy",
}
_ENTERPRISE_CONFIG_UNSUPPORTED_REASON = (
    "keeper-enterprise.v1 enterprise-config policy writes are not implemented: "
    "Commander 18.0.0 exposes `enterprise-info` as a read-only report and has no "
    "`enterprise-info edit` / `enterprise-info set` writer"
)
_GOVERNANCE_FOLDER_TRANSFER_UNSUPPORTED_REASON = (
    "Governance folder ownership transfer is not implemented: Commander 18.0.0 has "
    "`share-folder` permission edits but no `share-folder transfer-ownership` or "
    "`keeper transfer` folder-owner command"
)
_KSM_APP_RESOURCE_TYPE = "ksm_app"
_KSM_CLIENT_RESOURCE_TYPE = "ksm_client"
_KSM_RECORD_SHARE_RESOURCE_TYPE = "ksm_record_share"
_KSM_BLOCKS = ("apps", "tokens", "record_shares", "config_outputs")
_KSM_CREATE_ONLY_UNSUPPORTED_REASON = (
    "CommanderCliProvider KSM apply supports application create/delete/rename via "
    "`KSMCommand.add_new_v5_app` / `KSMCommand.remove_v5_app` / `KSMCommand.update_app` "
    "client create/delete via `KSMCommand.add_client` / `KSMCommand.remove_client`, and "
    "share create/update/delete via `KSMCommand.add_app_share` / "
    "`KSMCommand.update_app_share` / `KSMCommand.remove_share`; config outputs remain "
    "unsupported"
)


# ── LIVE RECORD HELPERS ───────────────────────────────────────────────────────


# ── COMMANDER PARAM HELPERS ───────────────────────────────────────────────────
def _semver_tuple_at_least(installed: tuple[int, ...], minimum: tuple[int, ...]) -> bool:
    span = max(len(installed), len(minimum))
    for i in range(span):
        a = installed[i] if i < len(installed) else 0
        b = minimum[i] if i < len(minimum) else 0
        if a > b:
            return True
        if a < b:
            return False
    return True


def _keepercommander_installed_tuple() -> tuple[int, ...]:
    from importlib.metadata import PackageNotFoundError, version

    try:
        raw = version("keepercommander")
    except PackageNotFoundError:
        return ()
    parts: list[int] = []
    for segment in raw.strip().split("."):
        digits = ""
        for ch in segment:
            if ch.isdigit():
                digits += ch
            else:
                break
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def _supports_rotation_info_json() -> bool:
    try:
        from .commander_version import supports_rotation_info_json
    except ImportError:
        return False
    return supports_rotation_info_json()


def _supports_secrets_manager_token_add() -> bool:
    try:
        from .commander_version import supports_secrets_manager_token_add
    except ImportError:
        return False
    return supports_secrets_manager_token_add()


def _supports_pam_project_export() -> bool:
    try:
        from .commander_version import supports_pam_project_export
    except ImportError:
        return False
    return supports_pam_project_export()


def _supports_pam_connection_ai() -> bool:
    try:
        from .commander_version import supports_pam_connection_ai
    except ImportError:
        return False
    return supports_pam_connection_ai()


def _ensure_keepercommander_version_for_apply() -> None:
    installed = _keepercommander_installed_tuple()
    if not installed:
        raise CapabilityError(
            reason="keepercommander Python package is not installed",
            next_action="pip install 'keepercommander>=18.0.0,<19'",
        )
    if installed[0] >= 19:
        iv = ".".join(str(x) for x in installed)
        raise CapabilityError(
            reason=(
                f"keepercommander {iv} exceeds the supported <19 major-version window for "
                "CommanderCliProvider in-process apply paths"
            ),
            next_action=(
                "pin within the supported window with pip install 'keepercommander>=18.0.0,<19'"
            ),
            context={"installed": installed, "max_exclusive": (19, 0, 0)},
        )
    if not _semver_tuple_at_least(installed, _MIN_KEEPERCOMMANDER_VERSION):
        iv = ".".join(str(x) for x in installed)
        mv = ".".join(str(x) for x in _MIN_KEEPERCOMMANDER_VERSION)
        raise CapabilityError(
            reason=(
                f"keepercommander {iv} is below the minimum {mv} required for "
                "CommanderCliProvider in-process apply paths"
            ),
            next_action=(
                "upgrade with pip install -U 'keepercommander>=18.0.0,<19' "
                "and read docs/capabilities/COMMANDER.md for the pin rationale"
            ),
            context={"installed": installed, "required": _MIN_KEEPERCOMMANDER_VERSION},
        )


def commander_capability_profile() -> Any:
    """Return runtime :class:`CapabilityProfile` probed from imported Commander SDK."""
    from .commander_version import build_commander_capability_profile

    return build_commander_capability_profile(provider="commander")


def _ensure_pam_connection_ai_available() -> None:
    """Fail closed when Commander lacks ``pam connection ai`` (18.0.9+)."""
    required = (18, 0, 9)
    _ensure_keepercommander_version_for_apply()
    installed = _keepercommander_installed_tuple()
    if not _semver_tuple_at_least(installed, required):
        iv = ".".join(str(x) for x in installed)
        raise CapabilityError(
            reason=(
                f"PAM connection AI is unavailable: keepercommander {iv} is below "
                "the minimum 18.0.9"
            ),
            next_action="upgrade with pip install -U 'keepercommander>=18.0.9,<19'",
            context={"installed": installed, "required": required},
        )
    if not _supports_pam_connection_ai():
        raise CapabilityError(
            reason=(
                "PAM connection AI is unavailable: keepercommander is missing "
                "PAMConnectionAiCommand parser support (requires 18.0.9+)"
            ),
            next_action="upgrade with pip install -U 'keepercommander>=18.0.9,<19'",
        )


_SHARING_RESOURCE_TYPES = {
    "sharing_folder",
    "sharing_shared_folder",
    "sharing_record_share",
    "sharing_share_folder",
}
_VAULT_SHARED_FOLDER_RESOURCE_TYPE = "shared_folder"
_SHARING_PAYLOAD_FIELD_LABEL = "keeper_declarative_payload"
_SHARING_MARKER_TITLE_PREFIX = "Keeper Manifest sharing marker"

_RESOURCE_ATTACHMENT_RESOURCE_TYPES = frozenset(
    {"pamMachine", "pamDatabase", "pamDirectory", "pamRemoteBrowser"}
)


# ── POST-IMPORT TUNING HELPERS ────────────────────────────────────────────────
_UNSUPPORTED_CAPABILITY_HINTS: tuple[tuple[str, str, str], ...] = (
    # (dotted manifest path fragment, human name, Commander hook the SDK
    # should eventually drive to fulfil this capability)
    (
        "default_rotation_schedule",
        "pam_configurations[].default_rotation_schedule",
        "no confirmed Commander CLI setter; pam rotation edit --schedule-config only reads config default",
    ),
    ("rotation_schedule", "rotation_schedule (embedded)", "pam rotation edit --schedulecron"),
)

_RBI_UPSTREAM_GAP_OPTION_FIELDS = frozenset(
    {
        "text_session_recording",
    }
)
_RBI_UPSTREAM_GAP_CONNECTION_FIELDS = frozenset(
    {
        "recording_include_keys",
    }
)


# ── CAPABILITY GAP DETECTION ──────────────────────────────────────────────────
def _detect_unsupported_capabilities(
    manifest: Any,
    *,
    allow_nested_rotation: bool = True,
) -> list[str]:
    """Return human-readable reasons the manifest exceeds this provider.

    Pure detector - does not raise. Returns a list of strings suitable for
    CONFLICT rows in a plan or for a late-apply CapabilityError. Handles
    both ``dict`` manifests (the provider's normalised form) and Pydantic
    ``Manifest`` instances (what the CLI has on hand before building a
    plan); callers pass whichever is convenient.
    """
    if manifest is None:
        return []
    if hasattr(manifest, "model_dump"):
        source = manifest.model_dump(mode="python", exclude_none=True)
    elif hasattr(manifest, "to_dict"):
        source = manifest.to_dict()
    elif isinstance(manifest, dict):
        source = manifest
    else:
        return []

    if source.get("schema") == "keeper-vault.v1" or source.get("vault_schema") == "keeper-vault.v1":
        return []

    if source.get("schema") == POLICY_FAMILY:
        try:
            from keeper_manifest.core.domains.policy.models_policy import policy_manifest_from_dict
        except ImportError:
            return [
                "keeper-policy.v1 is not implemented in this build (missing keeper_manifest.core.models_policy)"
            ]
        return policy_upstream_gap_reasons(policy_manifest_from_dict(source))

    if (
        source.get("schema") == _PAM_EXTENDED_FAMILY
        or source.get("pam_extended_schema") == _PAM_EXTENDED_FAMILY
    ):
        hits: list[str] = []
        for block in ("resources", "gateway_configs", "service_mappings"):
            if source.get(block):
                hits.append(
                    f"{block} is not implemented for extended PAM manifest Commander apply "
                    "(Commander hook: `pam extended` currently covers schedules and rules only)"
                )
        return hits

    hits = []

    if (multi_cfg_gap := pam_multiconfiguration_gap_reason(source)) is not None:
        hits.append(multi_cfg_gap)

    if _has_top_level_user_rotation(source):
        hits.append(
            "top-level users[].rotation_settings is not implemented for pamUser "
            "(Commander hook needs a parent resource; nest the pamUser under resources[].users[])"
        )
    if _has_resource_rotation(source):
        hits.append(
            "resources[].rotation_settings is not implemented "
            "(Commander hook for resource rotation requires a proven mapping)"
        )
    if _has_nested_user_rotation(source) and not allow_nested_rotation:
        hits.append(
            "resources[].users[].rotation_settings is disabled for this provider run "
            "(Commander hook: `pam rotation edit --record / --resource / --schedulecron / --on-demand`; "
            f"unset {_ROTATION_APPLY_ENV_VAR} or set {_ROTATION_APPLY_ENV_VAR}=1 to enable)"
        )

    hits.extend(_detect_rbi_upstream_gap_capabilities(source))

    for needle, human, hook in _UNSUPPORTED_CAPABILITY_HINTS:
        if _contains_key(source, needle):
            hits.append(f"{human} is not implemented (Commander hook: `{hook}`)")

    return hits


def _detect_rbi_upstream_gap_capabilities(source: Mapping[str, Any]) -> list[str]:
    hits: list[str] = []
    for resource in source.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        if resource.get("type") != "pamRemoteBrowser":
            continue
        pam_settings = _as_mapping(resource.get("pam_settings"))
        options = _as_mapping(pam_settings.get("options"))
        connection = _as_mapping(pam_settings.get("connection"))

        paths: list[str] = []
        for key in sorted(_RBI_UPSTREAM_GAP_OPTION_FIELDS):
            if key in options and options.get(key) is not None:
                paths.append(f"pam_settings.options.{key}")
        for key in sorted(_RBI_UPSTREAM_GAP_CONNECTION_FIELDS):
            if key in connection and connection.get(key) is not None:
                paths.append(f"pam_settings.connection.{key}")
        if not paths:
            continue

        ident = resource.get("uid_ref") or resource.get("title") or "<unknown>"
        hits.append(
            "upstream-gap: "
            f"pamRemoteBrowser '{ident}' declares unsupported RBI field(s): "
            f"{', '.join(paths)}; not implemented until `pam rbi` writer/readback proof "
            "is complete"
        )
    return hits


# Re-export per-family helpers (extraction round 2026-05-07; see _commander/__init__.py)
from keeper_manifest.providers._commander.enterprise import (  # noqa: F401, E402
    _ENTERPRISE_BLOCKS,
    _ENTERPRISE_STATUS,
    _enterprise_bool,
    _enterprise_clean,
    _enterprise_manifest_from_commander_payload,
    _enterprise_manifest_from_commander_rows,
    _enterprise_path_parts,
    _enterprise_ref,
    _enterprise_string_list,
    _enterprise_uid_ref,
    _enterprise_unique_lookup,
)
from keeper_manifest.providers._commander.epm import (  # noqa: F401, E402
    _EPM_VALID_CONTROLS,
    _EPM_VALID_POLICY_TYPES,
    _epm_controls,
    _epm_dry_run_outcome,
    _epm_policy_kwargs,
    _epm_policy_name,
    _epm_policy_target,
    _epm_policy_type,
)
from keeper_manifest.providers._commander.ksm import (  # noqa: F401, E402
    _KSM_UPSTREAM_GAP_NEXT_ACTIONS,
    _ksm_app_record_uid,
    _ksm_change_bool,
    _ksm_change_name,
    _ksm_client_app_uid,
    _ksm_client_identifiers,
    _ksm_create_result_uid,
    _ksm_plan_changes,
    _ksm_share_keeper_uids,
    _ksm_upstream_gap_next_action,
)
from keeper_manifest.providers._commander.msp import (  # noqa: F401, E402
    _MSP_UNLIMITED_SEATS,
    _msp_add_command_kwargs,
    _msp_addon_arg,
    _msp_addons_by_name,
    _msp_change_name,
    _msp_commander_seats,
    _msp_file_plan_display,  # deprecated alias kept for one cycle
    _msp_file_plan_slug,
    _msp_find_target,
    _msp_guard_update_name_collision,
    _msp_mc_id_from_payload,
    _msp_plan_changes,
    _msp_plan_slug_from_product_id,
    _msp_same_mc,
    _msp_target_mc,
    _msp_update_command_kwargs,
)
from keeper_manifest.providers._commander.pam_extended import (  # noqa: F401, E402
    _PAM_EXTENDED_CONFIG_KEYS,
    _PAM_EXTENDED_DISCOVERY_RULE,
    _PAM_EXTENDED_ROTATION_SCHEDULE,
    _PAM_EXTENDED_SUPPORTED_TYPES,
    _pam_extended_change_name,
    _pam_extended_clean_ref,
    _pam_extended_command_spec,
    _pam_extended_config_uid,
    _pam_extended_first_ref,
    _pam_extended_payload_value,
    _pam_extended_plan_changes,
    _pam_extended_rule_pattern,
    _pam_extended_rule_type,
    _pam_extended_schedule_cron,
)
from keeper_manifest.providers._commander.rotation import (  # noqa: F401, E402
    _ROTATION_APPLY_ENV_VAR,
    _rotation_admin_uid,
    _rotation_apply_is_enabled,
    _rotation_change_enabled,
    _rotation_change_record_uid,
    _rotation_command_kwargs,
    _rotation_commander_arg_list,
    _rotation_config_ref,
    _rotation_cron_from_string,
    _rotation_enabled_value,
    _rotation_plan_changes,
    _rotation_readback_rows,
    _rotation_schedule_args,
    _rotation_schedule_from_row,
    _rotation_settings_from_readback,
    _rotation_settings_from_row,
)
from keeper_manifest.providers._commander.saas import (  # noqa: F401, E402
    _plugins_removed,
    _saas_config_kwargs,
    _saas_dry_run_outcome,
    _saas_gateway,
    _saas_plugin_entry_as_dict,
    _saas_plugin_key,
    _saas_remove_kwargs,
    _saas_set_kwargs,
    _saas_update_kwargs,
    _saas_value,
)
from keeper_manifest.providers._commander.workflow import (  # noqa: F401, E402
    _workflow_approver_index,
    _workflow_approvers,
    _workflow_command_kwargs,
    _workflow_dry_run_outcome,
    _workflow_duration,
    _workflow_record,
    _workflow_string_list,
)
from keeper_manifest.providers._commander_mixins import (  # noqa: E402
    _AutomatorMixin,
    _ComplianceMixin,
    _EmailConfigMixin,
    _EnterpriseApiKeyMixin,
    _EnterpriseMixin,
    _GatewayHaMixin,
    _IntegrationsMixin,
    _KeeperDriveMixin,
    _KsmMixin,
    _MspMixin,
    _MspTargetAdminBootstrapMixin,
    _PamCoreMixin,
    _RotationMixin,
    _SharingMixin,
    _SiemMixin,
    _TransportMixin,
    _TunnelMixin,
    _VaultMixin,
    _WorkflowEpmMixin,
)
from keeper_manifest.providers._commander_mixins.adoption import (  # noqa: E402
    _AdoptionMixin,
)


class CommanderCliProvider(
    _TransportMixin,
    _KsmMixin,
    _PamCoreMixin,
    _VaultMixin,
    _SharingMixin,
    _MspMixin,
    _MspTargetAdminBootstrapMixin,
    _EnterpriseMixin,
    _AutomatorMixin,
    _EnterpriseApiKeyMixin,
    _GatewayHaMixin,
    _IntegrationsMixin,
    _EmailConfigMixin,
    _RotationMixin,
    _SiemMixin,
    _WorkflowEpmMixin,
    _KeeperDriveMixin,
    _TunnelMixin,
    _ComplianceMixin,
    _AdoptionMixin,
    Provider,
):
    """Commander-backed provider - see module docstring."""

    def __init__(
        self,
        *,
        keeper_bin: str | None = None,
        folder_uid: str | None = None,
        config_file: str | None = None,
        manifest_source: dict[str, Any] | None = None,
        manifest_name: str | None = None,
        keeper_password: str | None = None,
        apply_manifest_path: str | None = None,
        service_mode: bool | None = None,
        service_url: str | None = None,
        service_api_key: str | None = None,
        service_client: Any | None = None,
    ) -> None:
        self._bin = keeper_bin or os.environ.get("KEEPER_BIN", "keeper")
        self._folder_uid = folder_uid or os.environ.get("KEEPER_DECLARATIVE_FOLDER")
        self.last_resolved_folder_uid: str | None = None
        self.last_resolved_users_folder_uid: str | None = None
        from keeper_manifest.auth._config_probe import (  # noqa: PLC0415
            resolve_commander_config_env,
        )

        self._config = resolve_commander_config_env(config_file)
        if self._config:
            self._config = os.path.abspath(os.path.expanduser(self._config))
        # Commander's persistent-login still needs the master password on
        # subprocess invocation to unlock the local key; honor --batch-mode by
        # sourcing it from constructor or KEEPER_PASSWORD rather than prompting.
        self._password = keeper_password or os.environ.get("KEEPER_PASSWORD")
        self._manifest_source = manifest_source or {}
        self._apply_manifest_path = apply_manifest_path
        explicit_manifest_name = (
            manifest_name.strip()
            if isinstance(manifest_name, str) and manifest_name.strip()
            else None
        )
        self._manifest_name = explicit_manifest_name or self._manifest_name_from_source()
        # In-process Commander session - lazily established the first time a
        # subcommand can't run reliably via subprocess (e.g. `pam project
        # import` / `extend` hit persistent-login re-auth prompts in batch
        # mode). Params are cached for
        # the lifetime of the provider.
        self._keeper_params: Any | None = None
        self._last_in_process_params: Any | None = None
        self._stub_vault_sync_entry: tuple[Any, Any, float] | None = None
        self._active_prebatched_share_uids: frozenset[str] = frozenset()
        self._keeper_login_attempted = False
        self._session_generation: int = 0
        self._last_gateway_ha_observation: Any | None = None
        self._ksm_app_rows_cache: list[dict[str, str]] | None = None
        from keeper_manifest.providers._gateway.read_cache import (  # noqa: PLC0415
            ReadSnapshotCache,
        )

        self._read_cache = ReadSnapshotCache()
        self._service_mode = (
            _env_truthy(os.environ.get("KEEPER_SERVICE_MODE"))
            if service_mode is None
            else bool(service_mode)
        )
        self._service_url = service_url or os.environ.get(
            "KEEPER_SERVICE_URL", "http://localhost:4020"
        )
        self._service_api_key = (
            service_api_key
            if service_api_key is not None
            else os.environ.get("KEEPER_SERVICE_API_KEY")
        )
        self._service_timeout = _env_int("KEEPER_SERVICE_TIMEOUT", 300)
        self._service_start_timeout = _env_float("KEEPER_SERVICE_START_TIMEOUT", 15.0)
        self._service_autostart = not _env_falsey(os.environ.get("KEEPER_SERVICE_AUTOSTART"))
        self._service_client: Any | None = service_client
        self._service_ready = False

        try:
            if os.sep in self._bin or (os.altsep and os.altsep in self._bin):
                self._bin_path = resolve_safe_keeper_executable(
                    self._bin, explicit_operator_pin=True
                )
            else:
                self._bin_path = resolve_safe_keeper_executable(self._bin)
        except (FileNotFoundError, PermissionError, ValueError) as exc:
            self._bin_path = None
            if not self._service_mode:
                raise CapabilityError(
                    reason=f"keeper CLI not found or refused on PATH (looked up '{self._bin}'): {exc}",
                    next_action="install Keeper Commander in a trusted directory or set KEEPER_BIN",
                ) from exc
        if self._bin_path:
            self._bin = self._bin_path

    def commander_capability_profile(self) -> Any:
        """Return runtime :class:`CapabilityProfile` probed from imported Commander SDK."""
        return commander_capability_profile()

    def plan_sidecar_reconciliations(
        self,
        manifest: Any,
        live_records: Any,
        changes: Any,
    ) -> list[Any]:
        """Return read-only sidecar ``Change`` rows bound to source digests and target UIDs."""
        from keeper_manifest.providers._commander_handlers._vault_records import (  # noqa: PLC0415
            plan_sidecar_reconciliations_for_provider,
        )

        return plan_sidecar_reconciliations_for_provider(
            self,
            manifest,
            live_records,
            changes,
        )


__all__ = [
    "CommanderCliProvider",
    "build_pam_rotation_edit_argvs",
    "build_pam_workflow_apply_argvs",
    "build_post_import_tuning_argvs",
    "commander_capability_profile",
]
