"""Handler for the PAM-core Commander resource family.

Holds the Commander-touching discover/apply logic previously carried by
``keeper_manifest.providers._commander_mixins.pam_core._PamCoreMixin``.
All provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import tempfile
import time
from collections.abc import Callable
from typing import Any

from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.providers._commander_facade import (
    keeper_api_module as keeper_api_module,
)
from keeper_manifest.providers._commander_facade import (
    tunnel_get_keeper_tokens as tunnel_get_keeper_tokens,
)
from keeper_manifest.providers._commander_handlers._pam_core_apply import (
    _PamCoreApplyMixin,
)
from keeper_manifest.providers._commander_handlers._pam_core_discover import (
    _PamCoreDiscoverMixin,
)
from keeper_manifest.providers._commander_handlers._pam_core_extend import (
    _PamCoreExtendMixin,
)
from keeper_manifest.providers._commander_handlers._pam_core_gateway import (
    _PamCoreGatewayMixin,
)
from keeper_manifest.providers._commander_handlers._pam_core_helpers import (
    _DEFAULT_PAM_EXTEND_BATCH_SIZE,
    _PAM_EXTEND_BATCH_SIZE_ENV,
    _PAM_EXTEND_USERS_BATCH_SIZE,
    _SUBFOLDER_ENTRY_TYPES,
    _THROTTLE_ERROR_MARKERS,
    _VAULT_UID_22_RE,
    _disambiguate_post_apply_matches,
    _discover_folder_tree_in_memory,
    _is_default_provider_method,
    _is_default_run_cmd_fn,
    _is_default_write_marker_fn,
    _is_throttle_error,
    _manifest_subfolder_paths_by_ref,
    _pam_extend_batch_size,
    _resolve_target_folder_uid_from_cache,
)
from keeper_manifest.providers._commander_pace import (
    pace_before_commander_api as pace_before_commander_api,
)

# Re-exports for test monkeypatches and external imports
__all__ = [
    "PamCoreHandler",
    "_DEFAULT_PAM_EXTEND_BATCH_SIZE",
    "_PAM_EXTEND_BATCH_SIZE_ENV",
    "_PAM_EXTEND_USERS_BATCH_SIZE",
    "_SUBFOLDER_ENTRY_TYPES",
    "_THROTTLE_ERROR_MARKERS",
    "_VAULT_UID_22_RE",
    "_disambiguate_post_apply_matches",
    "_discover_folder_tree_in_memory",
    "_is_default_provider_method",
    "_is_default_run_cmd_fn",
    "_is_default_write_marker_fn",
    "_is_throttle_error",
    "_manifest_subfolder_paths_by_ref",
    "_pam_extend_batch_size",
    "_resolve_target_folder_uid_from_cache",
    "keeper_api_module",
    "pace_before_commander_api",
    "tempfile",
    "time",
    "tunnel_get_keeper_tokens",
]

RunCommander = Callable[[list[str]], str]
RunEnterpriseInfoCmd = Callable[..., str]
GetKeeperParams = Callable[[], Any]
InvalidateKeeperParams = Callable[[], None]
SessionRefresh = Callable[[Callable[[], Any]], Any]
McContext = Callable[..., Any]
GetManifestSource = Callable[[], dict[str, Any]]
GetOptionalStr = Callable[[], str | None]
SetOptionalStr = Callable[[str | None], None]
GetProviderAttr = Callable[[str], Any]
SetProviderAttr = Callable[[str, Any], None]
ResolveRef = Callable[..., str]
WriteMarker = Callable[[str, dict[str, Any]], bool]
DiscoverRecords = Callable[[], list[LiveRecord]]
BatchScope = Callable[[], Any]
ApplyVaultPlan = Callable[..., list[ApplyOutcome]]
GatewayRows = Callable[..., list[dict[str, str]]]
ConfigRows = Callable[..., list[dict[str, str]]]
NoArgNone = Callable[[], None]
BoolGate = Callable[[], bool]
DetectUnsupportedCapabilities = Callable[..., list[str]]
UtcTimestamp = Callable[[], str]
ToPamImportJson = Callable[[dict[str, Any]], dict[str, Any]]
PlanApply = Callable[..., list[Any]]
ManifestSourcePredicate = Callable[..., bool]


class PamCoreHandler(
    _PamCoreDiscoverMixin,
    _PamCoreGatewayMixin,
    _PamCoreApplyMixin,
    _PamCoreExtendMixin,
):
    """Commander plan/apply + discover helpers for ``pam-environment.v1``."""

    def __init__(
        self,
        *,
        # transport / session
        run_cmd: RunCommander,
        run_enterprise_info_cmd: RunEnterpriseInfoCmd,
        run_pam_gateway_in_process: RunCommander,
        get_keeper_params: GetKeeperParams,
        get_cached_keeper_params: GetKeeperParams,
        invalidate_keeper_params: InvalidateKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        with_mc_context: McContext,
        # provider state
        get_manifest_source: GetManifestSource,
        get_manifest_name: GetOptionalStr,
        get_apply_manifest_path: GetOptionalStr,
        set_folder_uid: SetOptionalStr,
        get_last_resolved_folder_uid: GetOptionalStr,
        set_last_resolved_folder_uid: SetOptionalStr,
        get_last_resolved_users_folder_uid: GetOptionalStr,
        set_last_resolved_users_folder_uid: SetOptionalStr,
        set_resolved_resources_folder_uid: SetOptionalStr,
        get_provider_attr: GetProviderAttr,
        set_provider_attr: SetProviderAttr,
        clear_pam_config_rows_cache: NoArgNone,
        # cross-mixin (vault / sharing)
        discover_folder_uids: Callable[[], list[str]],
        discover_sharing_rows: DiscoverRecords,
        apply_sharing_plan: PlanApply,
        apply_vault_plan: PlanApply,
        apply_rotation_settings: PlanApply,
        apply_rotation_scripts: PlanApply,
        apply_resource_attachments: PlanApply,
        apply_pam_user_saas_plugins: PlanApply,
        ensure_folder_exists: Callable[[str], None],
        ensure_shared_folder_exists: Callable[[str], None],
        write_marker: Callable[[str, dict[str, Any]], Any],
        # cross-mixin (ksm / sharing grants)
        share_folder_to_ksm_app: Callable[..., Any],
        share_folder_to_grantee: Callable[..., Any],
        gateway_bound_app_name: Callable[[dict[str, str]], tuple[str | None, str | None]],
        create_ksm_app: Callable[[str], str],
        ksm_app_rows: Callable[[], list[dict[str, str]]],
        ksm_app_marker: Callable[[str], dict[str, Any] | None],
        ksm_app_share_rows: Callable[..., list[dict[str, Any]]],
        # cross-mixin (workflow_epm family dispatch)
        manifest_source_is_ai_agent: ManifestSourcePredicate,
        manifest_source_is_nhi: ManifestSourcePredicate,
        apply_privileged_access_plan: PlanApply,
        apply_workflow_plan: PlanApply,
        apply_saas_rotation_plan: PlanApply,
        apply_pam_extended_plan: PlanApply,
        apply_epm_policy_plan: PlanApply,
        apply_ai_agent_plan: PlanApply,
        apply_nhi_plan: PlanApply,
        apply_gateway_ha_plan: PlanApply,
        # own-method seams (kept on the provider so monkeypatches win)
        manifest_has_resource_entries: BoolGate,
        discover: DiscoverRecords,
        discover_enterprise: Callable[..., dict[str, Any]],
        synthetic_reference_configuration_record: Callable[[], LiveRecord | None],
        keeper_uid_reference_pam_config_records: Callable[[], list[LiveRecord]],
        resolve_pam_configuration_keeper_uid: Callable[[LiveRecord, list[LiveRecord]], str | None],
        enrich_pam_remote_browser_dag_options: Callable[[list[LiveRecord]], None],
        enrich_pam_user_rotation_settings: Callable[[list[LiveRecord]], None],
        get_pam_rotation_state: Callable[[str], dict[str, Any]],
        pam_gateway_rows: GatewayRows,
        pam_config_rows: ConfigRows,
        apply_gateway_lifecycle_changes: Callable[..., list[ApplyOutcome]],
        apply_with_checkpoint: Callable[..., list[Any]],
        pam_gateway_new: Callable[..., str],
        pam_gateway_edit: Callable[..., str],
        pam_gateway_remove: Callable[[str], str],
        invalidate_pam_gateway_rows_cache: NoArgNone,
        resolve_pam_config_by_keeper_uid: Callable[[str], dict[str, str]],
        ensure_reference_project_scaffold: Callable[..., dict[str, str]],
        resolve_project_resources_folder: Callable[[str], str],
        pam_apply_manifest_shared_folder_permissions: Callable[..., None],
        all_gateways_reference_existing: BoolGate,
        existing_gateway_for_import_payload: Callable[..., dict[str, str] | None],
        resolve_reference_configuration: Callable[[dict[str, Any]], dict[str, str]],
        extend_config_name_for_create: Callable[[dict[str, Any]], str],
        resolve_reference_gateway: Callable[[dict[str, Any]], dict[str, str]],
        declared_managed_pam_configuration: Callable[[], dict[str, Any]],
        create_pam_configuration_for_existing_gateway: Callable[..., None],
        resolve_project_scaffold_folders: Callable[[str], dict[str, str]],
        pam_gateway_rows_with_params: Callable[[Any], list[dict[str, str]]],
        pam_gateway_cache_attr: Callable[[Any], str],
        pam_gateway_rows_from_payload: Callable[[Any], list[dict[str, str]]],
        # module gates (resolved from the wrapper module globals at call time)
        ensure_keepercommander_version_for_apply: NoArgNone,
        detect_unsupported_capabilities: DetectUnsupportedCapabilities,
        rotation_apply_is_enabled: BoolGate,
        utc_timestamp: UtcTimestamp,
        to_pam_import_json: ToPamImportJson,
        supports_pam_project_export: BoolGate,
        supports_rotation_info_json: BoolGate,
        refresh_tokenless_keeper_params: GetKeeperParams | None = None,
    ) -> None:
        self._run_cmd = run_cmd
        self._run_enterprise_info_cmd = run_enterprise_info_cmd
        self._run_pam_gateway_in_process = run_pam_gateway_in_process
        self._get_keeper_params = get_keeper_params
        self._get_cached_keeper_params = get_cached_keeper_params
        self._refresh_tokenless_keeper_params = (
            refresh_tokenless_keeper_params
            if refresh_tokenless_keeper_params is not None
            else get_keeper_params
        )
        self._invalidate_keeper_params = invalidate_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._with_mc_context = with_mc_context
        self._get_manifest_source = get_manifest_source
        self._get_manifest_name = get_manifest_name
        self._get_apply_manifest_path = get_apply_manifest_path
        self._set_folder_uid = set_folder_uid
        self._get_last_resolved_folder_uid = get_last_resolved_folder_uid
        self._set_last_resolved_folder_uid = set_last_resolved_folder_uid
        self._get_last_resolved_users_folder_uid = get_last_resolved_users_folder_uid
        self._set_last_resolved_users_folder_uid = set_last_resolved_users_folder_uid
        self._set_resolved_resources_folder_uid = set_resolved_resources_folder_uid
        self._get_provider_attr = get_provider_attr
        self._set_provider_attr = set_provider_attr
        self._clear_pam_config_rows_cache = clear_pam_config_rows_cache
        self._discover_folder_uids = discover_folder_uids
        self._discover_sharing_rows = discover_sharing_rows
        self._apply_sharing_plan = apply_sharing_plan
        self._apply_vault_plan = apply_vault_plan
        self._apply_rotation_settings = apply_rotation_settings
        self._apply_rotation_scripts = apply_rotation_scripts
        self._apply_resource_attachments = apply_resource_attachments
        self._apply_pam_user_saas_plugins = apply_pam_user_saas_plugins
        self._ensure_folder_exists = ensure_folder_exists
        self._ensure_shared_folder_exists = ensure_shared_folder_exists
        self._write_marker = write_marker
        self._share_folder_to_ksm_app = share_folder_to_ksm_app
        self._share_folder_to_grantee = share_folder_to_grantee
        self._gateway_bound_app_name = gateway_bound_app_name
        self._create_ksm_app = create_ksm_app
        self._ksm_app_rows = ksm_app_rows
        self._ksm_app_marker = ksm_app_marker
        self._ksm_app_share_rows = ksm_app_share_rows
        self._manifest_source_is_ai_agent = manifest_source_is_ai_agent
        self._manifest_source_is_nhi = manifest_source_is_nhi
        self._apply_privileged_access_plan = apply_privileged_access_plan
        self._apply_workflow_plan = apply_workflow_plan
        self._apply_saas_rotation_plan = apply_saas_rotation_plan
        self._apply_pam_extended_plan = apply_pam_extended_plan
        self._apply_epm_policy_plan = apply_epm_policy_plan
        self._apply_ai_agent_plan = apply_ai_agent_plan
        self._apply_nhi_plan = apply_nhi_plan
        self._apply_gateway_ha_plan = apply_gateway_ha_plan
        self._manifest_has_resource_entries = manifest_has_resource_entries
        self._discover = discover
        self._discover_enterprise = discover_enterprise
        self._synthetic_reference_configuration_record = synthetic_reference_configuration_record
        self._keeper_uid_reference_pam_config_records = keeper_uid_reference_pam_config_records
        self._resolve_pam_configuration_keeper_uid = resolve_pam_configuration_keeper_uid
        self._enrich_pam_remote_browser_dag_options = enrich_pam_remote_browser_dag_options
        self._enrich_pam_user_rotation_settings = enrich_pam_user_rotation_settings
        self._get_pam_rotation_state = get_pam_rotation_state
        self._pam_gateway_rows = pam_gateway_rows
        self._pam_config_rows = pam_config_rows
        self._apply_gateway_lifecycle_changes = apply_gateway_lifecycle_changes
        self._apply_with_checkpoint = apply_with_checkpoint
        self._pam_gateway_new = pam_gateway_new
        self._pam_gateway_edit = pam_gateway_edit
        self._pam_gateway_remove = pam_gateway_remove
        self._invalidate_pam_gateway_rows_cache = invalidate_pam_gateway_rows_cache
        self._resolve_pam_config_by_keeper_uid = resolve_pam_config_by_keeper_uid
        self._ensure_reference_project_scaffold = ensure_reference_project_scaffold
        self._resolve_project_resources_folder = resolve_project_resources_folder
        self._pam_apply_manifest_shared_folder_permissions = (
            pam_apply_manifest_shared_folder_permissions
        )
        self._all_gateways_reference_existing = all_gateways_reference_existing
        self._existing_gateway_for_import_payload = existing_gateway_for_import_payload
        self._resolve_reference_configuration = resolve_reference_configuration
        self._extend_config_name_for_create = extend_config_name_for_create
        self._resolve_reference_gateway = resolve_reference_gateway
        self._declared_managed_pam_configuration = declared_managed_pam_configuration
        self._create_pam_configuration_for_existing_gateway = (
            create_pam_configuration_for_existing_gateway
        )
        self._resolve_project_scaffold_folders = resolve_project_scaffold_folders
        self._pam_gateway_rows_with_params = pam_gateway_rows_with_params
        self._pam_gateway_cache_attr = pam_gateway_cache_attr
        self._pam_gateway_rows_from_payload = pam_gateway_rows_from_payload
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply
        self._detect_unsupported_capabilities = detect_unsupported_capabilities
        self._rotation_apply_is_enabled = rotation_apply_is_enabled
        self._utc_timestamp = utc_timestamp
        self._to_pam_import_json = to_pam_import_json
        self._supports_pam_project_export = supports_pam_project_export
        self._supports_rotation_info_json = supports_rotation_info_json
