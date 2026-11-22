"""Handler for the PAM-core Commander resource family.

Holds the Commander-touching discover/apply logic previously carried by
``keeper_manifest.providers._commander_mixins.pam_core._PamCoreMixin``.
All provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import tempfile
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import (
    CapabilityError,
    CollisionError,
    translates_commander_errors,
)
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.outcome_helpers import (
    assert_outcomes_postconditions,
    noop_outcome,
    outcome,
    reason_conflict_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.vault_models import (
    VAULT_SUPPORTED_RECORD_TYPES,
    normalize_vault_record_type,
)
from keeper_manifest.providers._commander.enterprise import (
    _enterprise_manifest_from_commander_rows,
)
from keeper_manifest.providers._commander.provider_helpers import (
    _pilot_observation,
    _pilot_project_batch,
    _pilot_row,
    _pilot_session,
)
from keeper_manifest.providers._commander.rotation import (
    _rotation_settings_from_readback,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _entry_uid_by_name,
    _field_drift,
    _has_existing,
    _load_json,
    _merge_rbi_dag_options_into_pam_settings,
    _normalize_subfolder_path,
    _payload_for_extend,
    _record_from_get,
    _reference_existing_pam_configs,
    _secret_str_unmask_default,
    _uses_reference_existing,
)
from keeper_manifest.providers._commander_facade import (
    commander_module,
    keeper_api_module,
    pam_gateway_list_command_class,
    tunnel_dag_class,
    tunnel_get_keeper_tokens,
)
from keeper_manifest.providers._commander_pace import pace_before_commander_api
from keeper_manifest.providers.commander_cli import (
    _KSM_APP_RESOURCE_TYPE,
    _KSM_BLOCKS,
    LOGGER,
    _checkpoint_manifest_hash,
    _checkpoint_uid,
    _commander_mc_dict_to_sdk_row,
    _db_proxy_post_import_argvs,
    _db_proxy_tunnel_settings_for_uid_ref,
    _ensure_pam_workflow_config_commands_available,
    _index_live_records_for_title_matching,
    _live_matches_by_identity,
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
    _nested_rotation_user_targets,
    _pam_database_db_proxy_apply_gate,
    _preview_post_import_tuning_argvs,
    _preview_rotation_argvs_by_ref,
    _resolve_post_import_tuning_argvs,
)

RunCommander = Callable[[list[str]], str]
RunEnterpriseInfoCmd = Callable[..., str]
GetKeeperParams = Callable[[], Any]
InvalidateKeeperParams = Callable[[], None]

_PAM_EXTEND_BATCH_SIZE_ENV = "KEEPER_MANIFEST_PAM_EXTEND_BATCH_SIZE"
_DEFAULT_PAM_EXTEND_BATCH_SIZE = 25
_PAM_EXTEND_USERS_BATCH_SIZE = 50
_VAULT_UID_22_RE = re.compile(r"^[A-Za-z0-9_\-]{22}$")
_THROTTLE_ERROR_MARKERS = ("403", "429", "too many requests", "rate limit", "throttl")
_SUBFOLDER_ENTRY_TYPES = frozenset({"folder", "shared_folder_folder", "shared_folder"})


def _pam_extend_batch_size() -> int:
    raw = os.environ.get(_PAM_EXTEND_BATCH_SIZE_ENV)
    if raw is None or not raw.strip():
        return _DEFAULT_PAM_EXTEND_BATCH_SIZE
    try:
        return max(0, int(raw.strip()))
    except ValueError:
        return _DEFAULT_PAM_EXTEND_BATCH_SIZE


def _is_throttle_error(exc: Exception) -> bool:
    text = f"{type(exc).__name__}: {exc}".lower()
    if isinstance(exc, CapabilityError):
        ctx = exc.context or {}
        text += " " + str(ctx.get("stderr") or "").lower()
        text += " " + str(ctx.get("stdout") or "").lower()
    return any(marker in text for marker in _THROTTLE_ERROR_MARKERS)


def _is_default_provider_method(bound_or_fn: Any, expected_func: Any) -> bool:
    if bound_or_fn is None:
        return False
    return getattr(bound_or_fn, "__func__", None) is expected_func


def _is_default_run_cmd_fn(run_cmd_attr: Any) -> bool:
    from keeper_manifest.providers._commander_mixins.transport import _TransportMixin

    return _is_default_provider_method(run_cmd_attr, _TransportMixin._run_cmd)


def _is_default_write_marker_fn(write_marker_attr: Any) -> bool:
    from keeper_manifest.providers._commander_mixins.vault import _VaultMixin

    return _is_default_provider_method(write_marker_attr, _VaultMixin._write_marker)


def _manifest_subfolder_paths_by_ref(manifest: Mapping[str, Any]) -> dict[str, str]:
    """Map each declared ``uid_ref`` to its effective relative ``subfolder_path``."""
    out: dict[str, str] = {}
    if not isinstance(manifest, Mapping):
        return out
    shared_folders = manifest.get("shared_folders")
    default_res_sub = ""
    default_usr_sub = ""
    if isinstance(shared_folders, Mapping):
        res_sf = shared_folders.get("resources")
        usr_sf = shared_folders.get("users")
        if isinstance(res_sf, Mapping):
            default_res_sub = _normalize_subfolder_path(res_sf.get("subfolder_path"))
        if isinstance(usr_sf, Mapping):
            default_usr_sub = _normalize_subfolder_path(usr_sf.get("subfolder_path"))
    for res in manifest.get("resources") or []:
        if not isinstance(res, Mapping):
            continue
        res_ref = str(res.get("uid_ref") or res.get("title") or "")
        res_sub = _normalize_subfolder_path(res.get("subfolder_path")) or default_res_sub
        if res_ref and res_sub:
            out[res_ref] = res_sub
        for usr in res.get("users") or []:
            if not isinstance(usr, Mapping):
                continue
            usr_ref = str(usr.get("uid_ref") or usr.get("title") or "")
            usr_sub = _normalize_subfolder_path(usr.get("subfolder_path")) or default_usr_sub
            if usr_ref and usr_sub:
                out[usr_ref] = usr_sub
    for usr in manifest.get("users") or []:
        if not isinstance(usr, Mapping):
            continue
        usr_ref = str(usr.get("uid_ref") or usr.get("title") or "")
        usr_sub = _normalize_subfolder_path(usr.get("subfolder_path")) or default_usr_sub
        if usr_ref and usr_sub:
            out[usr_ref] = usr_sub
    return out


def _resolve_target_folder_uid_from_cache(
    params: Any,
    root_folder_uid: str | None,
    subfolder_path: str,
) -> str | None:
    """Resolve ``root_folder_uid`` + relative ``subfolder_path`` via Commander folder caches."""
    if not root_folder_uid:
        return None
    norm = _normalize_subfolder_path(subfolder_path)
    if not norm:
        return root_folder_uid
    if params is None:
        return None
    from keeper_manifest.providers._commander.pam_fast_batch import (  # noqa: PLC0415
        _build_subfolder_index,
    )

    index = _build_subfolder_index(params)
    current = root_folder_uid
    for seg in norm.split("/"):
        nxt = index.get((current, seg))
        if not nxt:
            return None
        current = nxt
    return current


def _disambiguate_post_apply_matches(
    matches: list[LiveRecord],
    *,
    change: Change,
    expected_folder_uid: str | None = None,
    created_uid: str | None = None,
) -> list[LiveRecord]:
    """Narrow duplicate-title post-apply matches using unambiguous signals (P6).

    Order of preference:
      0. Known exact keeper_uid (from fast-batch creation or UPDATE change).
      1. Existing ownership marker whose ``uid_ref == change.uid_ref``.
      2. Matching target ``folder_uid`` (resolves cross-folder duplicate titles).
      3. Single unmarked newly created record when all other candidates carry
         markers owned by different ``uid_ref`` handles.

    If multiple unmarked or ambiguous candidates remain, returns the original
    list unchanged so the caller still raises :class:`CollisionError`.
    """
    if len(matches) <= 1:
        return matches

    exact_uid = created_uid or (change.keeper_uid or "")
    if exact_uid:
        uid_hits = [m for m in matches if m.keeper_uid == exact_uid]
        if len(uid_hits) == 1:
            return uid_hits

    if change.uid_ref:
        marker_hits = [m for m in matches if (m.marker or {}).get("uid_ref") == change.uid_ref]
        if len(marker_hits) == 1:
            return marker_hits

    candidates = list(matches)
    if expected_folder_uid:
        folder_hits = [m for m in candidates if m.folder_uid == expected_folder_uid]
        if len(folder_hits) == 1:
            return folder_hits
        if folder_hits:
            candidates = folder_hits

    if change.uid_ref:
        other_marked = [
            m
            for m in candidates
            if (m.marker or {}).get("uid_ref") and (m.marker or {}).get("uid_ref") != change.uid_ref
        ]
        if other_marked:
            unmarked = [m for m in candidates if not m.marker]
            if len(unmarked) == 1:
                return unmarked

    return matches


def _discover_folder_tree_in_memory(
    params: Any,
    root_folder_uids: list[str],
) -> list[LiveRecord] | None:
    """Fast-path recursive folder discover using synced ``params`` caches (zero per-record RPCs).

    Returns ``None`` if caches are incomplete so the caller cleanly falls back to
    Commander ``ls`` / ``get`` commands.
    """
    rec_cache = getattr(params, "record_cache", None)
    subfolder_records = getattr(params, "subfolder_record_cache", None)
    subfolder_cache = getattr(params, "subfolder_cache", None)
    if (
        not isinstance(rec_cache, Mapping)
        or not rec_cache
        or not isinstance(subfolder_records, Mapping)
        or not isinstance(subfolder_cache, Mapping)
    ):
        return None
    if not any(uid in subfolder_records or uid in subfolder_cache for uid in root_folder_uids):
        return None

    # Build parent -> child folder index once so BFS traversal is O(F).
    # Commander stores top-level `shared_folder_folder` entries in `subfolder_cache`
    # with `parent_uid=None` and links them via `shared_folder_uid` (and also lists
    # child UIDs under `folder_cache[uid].subfolders`). Read all three so nested
    # shared-folder subtrees are never skipped.
    children_by_parent: dict[str, list[str]] = {}
    for sf_uid, sf_node in subfolder_cache.items():
        if not sf_uid:
            continue
        sf_uid_s = str(sf_uid)
        parent = (
            sf_node.get("parent_uid")
            if isinstance(sf_node, Mapping)
            else getattr(sf_node, "parent_uid", None)
        )
        if not parent:
            parent = (
                sf_node.get("shared_folder_uid")
                if isinstance(sf_node, Mapping)
                else getattr(sf_node, "shared_folder_uid", None)
            )
        if parent and str(parent) != sf_uid_s:
            children_by_parent.setdefault(str(parent), []).append(sf_uid_s)

    folder_cache = getattr(params, "folder_cache", None)
    if isinstance(folder_cache, Mapping):
        for f_uid, f_node in folder_cache.items():
            if not f_uid:
                continue
            f_uid_s = str(f_uid)
            subfolders = (
                f_node.get("subfolders")
                if isinstance(f_node, Mapping)
                else getattr(f_node, "subfolders", None)
            )
            if isinstance(subfolders, (list, set, tuple)):
                bucket = children_by_parent.setdefault(f_uid_s, [])
                for child_uid in subfolders:
                    child_s = str(child_uid or "")
                    if child_s and child_s != f_uid_s and child_s not in bucket:
                        bucket.append(child_s)

    records: list[LiveRecord] = []
    seen_uids: set[str] = set()
    visited_folders: set[str] = set()
    queue: deque[str] = deque(root_folder_uids)

    while queue:
        fuid = queue.popleft()
        if not fuid or fuid in visited_folders:
            continue
        visited_folders.add(fuid)

        for child_uid in children_by_parent.get(fuid, ()):
            if child_uid not in visited_folders:
                queue.append(child_uid)

        for rec_uid_raw in subfolder_records.get(fuid) or ():
            rec_uid = str(rec_uid_raw)
            if not rec_uid or rec_uid in seen_uids:
                continue
            seen_uids.add(rec_uid)
            cached = rec_cache.get(rec_uid)
            if not isinstance(cached, Mapping):
                return None
            raw_data = cached.get("data_unencrypted")
            if raw_data is None:
                return None
            try:
                decoded = (
                    raw_data.decode("utf-8")
                    if isinstance(raw_data, (bytes, bytearray))
                    else str(raw_data)
                )
                parsed = json.loads(decoded)
            except Exception:
                return None
            if not isinstance(parsed, dict):
                return None
            item: dict[str, Any] = {
                "record_uid": rec_uid,
                "title": parsed.get("title") or "",
                "type": parsed.get("type") or "",
                "fields": parsed.get("fields") or [],
                "custom": parsed.get("custom") or [],
            }
            if parsed.get("notes"):
                item["notes"] = parsed["notes"]
            listing_entry = {
                "uid": rec_uid,
                "type": "record",
                "name": item["title"],
                "folder_uid": fuid,
            }
            record = _record_from_get(item, listing_entry=listing_entry)
            if record is not None:
                records.append(record)
    records.sort(key=lambda r: (r.title.casefold(), r.keeper_uid))
    return records


SessionRefresh = Callable[[Callable[[], Any]], Any]
McContext = Callable[[Any, Callable[[Any], Any]], Any]
GetManifestSource = Callable[[], dict[str, Any]]
GetOptionalStr = Callable[[], "str | None"]
SetOptionalStr = Callable[["str | None"], None]
GetProviderAttr = Callable[[str], Any]
SetProviderAttr = Callable[[str, Any], None]
NoArgNone = Callable[[], None]
GatewayRows = Callable[[], "list[dict[str, str]]"]
ConfigRows = Callable[[], "list[dict[str, str]]"]
PlanApply = Callable[..., "list[ApplyOutcome]"]
ManifestSourcePredicate = Callable[[object], bool]
DiscoverRecords = Callable[[], "list[LiveRecord]"]
UtcTimestamp = Callable[[], str]
BoolGate = Callable[[], bool]
ToPamImportJson = Callable[[Any], dict[str, Any]]
DetectUnsupportedCapabilities = Callable[..., "list[str]"]


class PamCoreHandler:
    """Commander discover/apply for the PAM-core resource family.

    Cross-method dispatch routes through injected provider-bound callables
    so monkeypatched provider methods stay effective, mirroring the
    historical mixin's dynamic ``self`` dispatch.
    """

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
    ) -> None:
        self._run_cmd = run_cmd
        self._run_enterprise_info_cmd = run_enterprise_info_cmd
        self._run_pam_gateway_in_process = run_pam_gateway_in_process
        self._get_keeper_params = get_keeper_params
        self._get_cached_keeper_params = get_cached_keeper_params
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

    # ── DISCOVERY ───────────────────────────────────────────────────────────────
    @staticmethod
    @contextlib.contextmanager
    def _discover_phase_span() -> Iterator[None]:
        span_cm: Any = None
        try:
            from keeper_manifest import _obs  # noqa: PLC0415

            span_fn = getattr(_obs, "phase_span", None)
            if callable(span_fn):
                span_cm = span_fn("discover")
        except Exception:  # noqa: BLE001
            span_cm = None
        if span_cm is None:
            yield
            return
        with span_cm:
            yield

    def discover(self) -> list[LiveRecord]:
        """Discover live records in the configured Commander folder scope."""
        with self._discover_phase_span():
            if _manifest_source_is_sharing(self._get_manifest_source()):
                return self._discover_sharing_rows()

            folder_uids = self._discover_folder_uids()
            if not folder_uids:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    reason=(
                        "CommanderCliProvider has no folder_uid for discover(); "
                        "pass an explicit folder_uid or run apply_plan() first so "
                        "the provider can resolve the project Resources folder"
                    ),
                    next_action="pass --folder-uid (or KEEPER_DECLARATIVE_FOLDER), or call apply_plan() first",
                )

            records: list[LiveRecord] = []
            seen_uids: set[str] = set()
            active_params_fast = self._get_cached_keeper_params() or self._get_provider_attr(
                "_last_in_process_params"
            )
            in_memory_records: list[LiveRecord] | None = None
            if (
                active_params_fast is not None
                and not bool(self._get_provider_attr("_service_mode"))
                and not _manifest_source_is_vault(self._get_manifest_source())
                and _is_default_run_cmd_fn(self._get_provider_attr("_run_cmd"))
            ):
                from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                    _is_live_commander_params,
                )
                from keeper_manifest.providers._commander_pace import (  # noqa: PLC0415
                    sync_down_coalesced,
                )

                if _is_live_commander_params(active_params_fast):
                    ctx_fn = self._get_provider_attr("_context_identity_for_params")
                    ctx = ctx_fn(active_params_fast) if callable(ctx_fn) else None
                    try:
                        sync_down_coalesced(active_params_fast, context=ctx)
                    except Exception:
                        # Fall back to standard ls/get error-handling path on sync failure.
                        active_params_fast = None
                if active_params_fast is not None:
                    in_memory_records = _discover_folder_tree_in_memory(
                        active_params_fast, folder_uids
                    )

            if in_memory_records is not None:
                records.extend(in_memory_records)
            else:
                folder_queue: deque[str] = deque(folder_uids)
                visited_folders: set[str] = set()
                while folder_queue:
                    folder_uid = folder_queue.popleft()
                    if not folder_uid or folder_uid in visited_folders:
                        continue
                    visited_folders.add(folder_uid)
                    payload = self._run_cmd(["ls", folder_uid, "--format", "json"])
                    entries = _load_json(payload, command="ls --format json")
                    if not isinstance(entries, list):
                        raise CapabilityError.from_command(
                            family="pam-environment.v1",
                            command="ls --format json",
                            reason="Commander returned non-array JSON from `ls --format json`",
                            next_action=(
                                "upgrade Commander to >= 18.0 or verify the folder UID is accessible"
                            ),
                        )
                    folder_records: list[tuple[str, dict[str, Any]]] = []
                    for entry in entries:
                        if not isinstance(entry, dict):
                            continue
                        entry_type = str(entry.get("type") or "")
                        entry_uid = entry.get("uid")
                        if entry_type in _SUBFOLDER_ENTRY_TYPES:
                            if entry_uid:
                                sub_uid = str(entry_uid)
                                if sub_uid not in visited_folders:
                                    folder_queue.append(sub_uid)
                            continue
                        if entry_type != "record" or not entry_uid:
                            continue
                        keeper_uid = str(entry_uid)
                        if keeper_uid in seen_uids:
                            continue
                        seen_uids.add(keeper_uid)
                        listing_entry = dict(entry)
                        listing_entry.setdefault("folder_uid", folder_uid)
                        folder_records.append((keeper_uid, listing_entry))

                    prebatched_for_folder: frozenset[str] = frozenset()
                    active_params = self._get_cached_keeper_params() or self._get_provider_attr(
                        "_last_in_process_params"
                    )
                    if (
                        folder_records
                        and active_params is not None
                        and not bool(self._get_provider_attr("_service_mode"))
                    ):
                        rec_cache = getattr(active_params, "record_cache", None)
                        if isinstance(rec_cache, dict):
                            uids_missing_shares = [
                                uid
                                for uid, _ in folder_records
                                if isinstance(rec_cache.get(uid), dict)
                                and "shares" not in rec_cache[uid]
                            ]
                            if uids_missing_shares:
                                try:
                                    api = keeper_api_module()
                                    get_shares_fn = getattr(api, "get_record_shares", None)
                                    if callable(get_shares_fn):
                                        pace_before_commander_api()
                                        get_shares_fn(active_params, uids_missing_shares)
                                        prebatched_for_folder = frozenset(uids_missing_shares)
                                except CapabilityError:
                                    raise
                                except Exception as exc:
                                    raise CapabilityError.from_command(
                                        family="pam-environment.v1",
                                        command="get --format json",
                                        exc=exc,
                                        reason=(
                                            f"in-process keeper get failed: "
                                            f"{type(exc).__name__}: {exc}"
                                        ),
                                        next_action="inspect the Commander output above and retry",
                                    ) from exc

                    self._set_provider_attr("_active_prebatched_share_uids", prebatched_for_folder)
                    try:
                        for keeper_uid, listing_entry in folder_records:
                            item_payload = self._run_cmd(["get", keeper_uid, "--format", "json"])
                            item = _load_json(item_payload, command="get --format json")
                            if not isinstance(item, dict):
                                raise CapabilityError.from_command(
                                    family="pam-environment.v1",
                                    command="get --format json",
                                    reason=(
                                        "Commander returned non-object JSON from `get --format json`"
                                    ),
                                    next_action=(
                                        "upgrade Commander to >= 18.0 or check that the record UID "
                                        "is correct"
                                    ),
                                )
                            record = _record_from_get(item, listing_entry=listing_entry)
                            if record is not None:
                                records.append(record)
                    finally:
                        self._set_provider_attr("_active_prebatched_share_uids", frozenset())
            if _manifest_source_is_vault(self._get_manifest_source()):
                records = [
                    r
                    for r in records
                    if normalize_vault_record_type(r.resource_type) in VAULT_SUPPORTED_RECORD_TYPES
                ]
            elif (config_record := self._synthetic_reference_configuration_record()) is not None:
                records.append(config_record)
            # Inject LiveRecords for pam_configurations with mode=reference_existing + keeper_uid.
            # These do not require a gateway scaffolding pass - the UID is provided directly.
            existing_config_uids = {r.keeper_uid for r in records}
            existing_uid_refs = {(r.marker or {}).get("uid_ref") for r in records if r.marker}
            for ref_rec in self._keeper_uid_reference_pam_config_records():
                ref_marker_uid = (ref_rec.marker or {}).get("uid_ref")
                if (
                    ref_rec.keeper_uid not in existing_config_uids
                    and ref_marker_uid not in existing_uid_refs
                ):
                    records.append(ref_rec)
                    existing_config_uids.add(ref_rec.keeper_uid)
                    if ref_marker_uid:
                        existing_uid_refs.add(ref_marker_uid)
            if any(r.resource_type == "pamRemoteBrowser" for r in records):
                if (
                    self._get_cached_keeper_params() is None
                    and self._manifest_has_resource_entries()
                ):
                    try:
                        self._get_keeper_params()
                    except CapabilityError:
                        # Subprocess-only discover remains valid; TunnelDAG merge is best-effort.
                        pass
            if self._get_cached_keeper_params() is not None:
                self._enrich_pam_remote_browser_dag_options(records)
            self._enrich_pam_user_rotation_settings(records)
            return records

    def discover_managed_companies(self) -> list[dict[str, Any]]:
        """Load managed companies via in-process ``api.query_enterprise`` (MSP admin)."""
        try:
            # Probe the parent package first: the historical code used
            # ``from keepercommander import api`` whose failure mode keyed
            # off the top-level package import.
            commander_module("keepercommander")
            api = keeper_api_module()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                exc=exc,
                reason=f"MSP discover requires keepercommander: {exc.reason}",
                next_action="pip install 'keepercommander>=18.0.0,<19'",
            ) from exc

        def _run_discover() -> list[dict[str, Any]]:
            params = self._get_keeper_params()
            api.query_enterprise(params)
            ent = getattr(params, "enterprise", None) or {}
            raw = ent.get("managed_companies")
            if not isinstance(raw, list):
                return []
            rows: list[dict[str, Any]] = []
            for mc in raw:
                if not isinstance(mc, dict):
                    continue
                try:
                    rows.append(_commander_mc_dict_to_sdk_row(mc))
                except (KeyError, TypeError, ValueError):
                    continue
            rows.sort(key=lambda r: str(r["name"]).casefold())
            return rows

        @translates_commander_errors(
            action_name="MSP managed-company discover",
            family="pam-environment.v1",
            next_action="ensure MSP admin session; run `keeper msp-down` then retry",
        )
        def _execute_discover() -> list[dict[str, Any]]:
            return self._with_keeper_session_refresh(_run_discover)

        return _execute_discover()

    def discover_ksm_state(self) -> dict[str, list[dict[str, Any]]]:
        """Load SDK-owned KSM applications from Commander app-list output."""
        source = self._get_manifest_source() or {}
        target_mc = (
            source.get("target_mc")
            if isinstance(source, Mapping)
            else getattr(source, "target_mc", None)
        )
        if target_mc is not None:
            from keeper_manifest.providers._commander_handlers.ksm import (
                assert_isolated_mc_ksm_session,
            )

            try:
                parent_params = self._get_keeper_params()
            except Exception:  # noqa: BLE001
                parent_params = None

            def _scoped(mc_params: Any) -> dict[str, list[dict[str, Any]]]:
                assert_isolated_mc_ksm_session(target_mc, parent_params, mc_params)
                prev_get = self._get_keeper_params
                self._get_keeper_params = lambda: mc_params
                try:
                    return self._discover_ksm_state_inner()
                finally:
                    self._get_keeper_params = prev_get

            return self._with_mc_context(target_mc, _scoped)
        return self._discover_ksm_state_inner()

    def _discover_ksm_state_inner(self) -> dict[str, list[dict[str, Any]]]:
        state: dict[str, list[dict[str, Any]]] = {block: [] for block in _KSM_BLOCKS}
        rows = self._ksm_app_rows()
        manifest_name = self._get_manifest_name()
        for row in rows:
            app_uid = row.get("app_uid") or ""
            if not app_uid:
                continue
            marker = self._ksm_app_marker(app_uid)
            if not marker:
                continue
            if marker.get("resource_type") != _KSM_APP_RESOURCE_TYPE:
                continue
            if manifest_name and marker.get("manifest") != manifest_name:
                continue
            uid_ref = marker.get("uid_ref")
            if not isinstance(uid_ref, str) or not uid_ref:
                continue
            title = row.get("app_title") or uid_ref
            state["apps"].append(
                {
                    "uid_ref": uid_ref,
                    "name": title,
                    "keeper_uid": app_uid,
                    "scopes": [],
                    "allowed_ips": [],
                }
            )
            state["record_shares"].extend(self._ksm_app_share_rows(app_uid, app_uid_ref=uid_ref))
        return state

    def discover_enterprise(self, *, mc_params: Any | None = None) -> dict[str, Any]:
        """Load enterprise nodes/users/roles/teams via Commander ``enterprise-info``.

        When ``mc_params`` is provided (typically by
        ``discover_enterprise_for_target_mc`` via ``_with_mc_context`` for
        ``keeper-enterprise.v1`` manifests with ``target_mc`` set), the
        in-process ``EnterpriseInfoCommand`` runs against the
        managed-company-scoped ``KeeperParams`` so plan-time discover
        sees the MC tenant's enterprise tree, not the MSP parent's.
        Without ``mc_params`` the call uses MSP-direct/cached params,
        preserving the legacy contract for non-target_mc paths.
        """

        def rows(args: list[str], *, command: str) -> list[dict[str, Any]]:
            # Pass ``mc_params`` only when set so legacy monkeypatched callers
            # (older tests + plain MSP-direct discover paths) keep their original
            # ``(args, *, command)`` signature contract. The transport mixin's
            # default ``mc_params=None`` resolves to ``self._get_keeper_params()``,
            # so omitting the kwarg is equivalent.
            if mc_params is not None:
                raw = self._run_enterprise_info_cmd(args, command=command, mc_params=mc_params)
            else:
                raw = self._run_enterprise_info_cmd(args, command=command)
            payload = _load_json(raw, command=command)
            if not isinstance(payload, list):
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    command=command,
                    reason=f"Commander returned non-array JSON from `{command}`",
                    next_action="upgrade Commander to a version with enterprise-info JSON list output",
                )
            return [dict(row) for row in payload if isinstance(row, Mapping)]

        try:
            node_rows = rows(
                ["enterprise-info", "-n", "-v", "--format", "json"],
                command="enterprise-info -n -v --format json",
            )
            if not node_rows:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    command="enterprise-info -n -v --format json",
                    reason="Commander enterprise-info returned no node rows",
                    next_action="run `keeper enterprise-info -n -v --format json` and confirm admin access",
                )
            user_rows = rows(
                ["enterprise-info", "-u", "-v", "--format", "json"],
                command="enterprise-info -u -v --format json",
            )
            role_rows = rows(
                [
                    "enterprise-info",
                    "-r",
                    "-v",
                    "--format",
                    "json",
                    "--columns",
                    "visible_below,default_role,admin,node,user_count,users,team_count,teams",
                ],
                command="enterprise-info -r -v --format json",
            )
            team_rows = rows(
                [
                    "enterprise-info",
                    "-t",
                    "-v",
                    "--format",
                    "json",
                    "--columns",
                    "restricts,node,user_count,users,role_count,roles",
                ],
                command="enterprise-info -t -v --format json",
            )
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                command="enterprise-info",
                exc=exc,
                reason=f"enterprise-info discover failed: {type(exc).__name__}: {exc}",
                next_action="ensure enterprise admin session; run `keeper enterprise-info` then retry",
            ) from exc

        alias_rows: list[dict[str, Any]] = []
        try:
            from keeper_manifest.providers._commander.enterprise import (
                _apply_enterprise_ownership_markers,
                _enterprise_aliases_from_params,
                _enterprise_role_enforcements_from_params,
                _enterprise_role_managed_nodes_and_privileges_from_params,
            )

            params = mc_params if mc_params is not None else self._get_keeper_params()
            # Build a temporary users projection so aliases can resolve emails.
            provisional = _enterprise_manifest_from_commander_rows(
                nodes=node_rows,
                users=user_rows,
                roles=role_rows,
                teams=team_rows,
            )
            alias_rows = _enterprise_aliases_from_params(
                params, users=list(provisional.get("users") or [])
            )
            # Mirror aliases onto users[].aliases for user-row NOOP/UPDATE diffs.
            aliases_by_user: dict[str, list[str]] = {}
            for alias in alias_rows:
                user_ref = str(alias.get("user_uid_ref") or "")
                email = str(alias.get("email") or "")
                if user_ref and email:
                    aliases_by_user.setdefault(user_ref, []).append(email)
            for user in provisional.get("users") or []:
                if not isinstance(user, dict):
                    continue
                uref = f"keeper-enterprise:users:{user.get('uid_ref')}"
                extras = aliases_by_user.get(uref) or []
                if extras:
                    user["aliases"] = sorted(set(extras))
            provisional["aliases"] = alias_rows

            role_enfs = _enterprise_role_enforcements_from_params(params)
            if role_enfs:
                enf_rows: list[dict[str, Any]] = []
                for role in provisional.get("roles") or []:
                    if not isinstance(role, dict):
                        continue
                    k_uid = str(role.get("keeper_uid") or "")
                    u_ref = str(role.get("uid_ref") or "")
                    matched_enfs = role_enfs.get(k_uid) or role_enfs.get(u_ref)
                    if matched_enfs:
                        role["enforcements"] = dict(matched_enfs)
                        if u_ref:
                            enf_rows.append(
                                {
                                    "uid_ref": f"enforcement.{u_ref}",
                                    "role_uid_ref": f"keeper-enterprise:roles:{u_ref}",
                                    "enforcements": dict(matched_enfs),
                                }
                            )
                if enf_rows:
                    provisional["enforcements"] = enf_rows
            role_admin_attrs = _enterprise_role_managed_nodes_and_privileges_from_params(params)
            if role_admin_attrs:
                for role in provisional.get("roles") or []:
                    if not isinstance(role, dict):
                        continue
                    k_uid = str(role.get("keeper_uid") or "")
                    u_ref = str(role.get("uid_ref") or "")
                    matched_admin = role_admin_attrs.get(k_uid) or role_admin_attrs.get(u_ref)
                    if matched_admin:
                        if "managed_node_uid_refs" in matched_admin:
                            role["managed_node_uid_refs"] = list(
                                matched_admin["managed_node_uid_refs"]
                            )
                        if "cascade_node_management" in matched_admin:
                            role["cascade_node_management"] = bool(
                                matched_admin["cascade_node_management"]
                            )
                        if "privileges" in matched_admin:
                            role["privileges"] = list(matched_admin["privileges"])
            manifest_name = str(self._get_manifest_name() or "keeper-enterprise")
            # PY-11: Cold CLI `plan --allow-delete` only queries enterprise state and
            # leaves `params.record_cache` empty, so `_load_enterprise_ownership_index`
            # cannot see its own vault sidecar (`km_sidecar_index::enterprise::...`).
            # Hydrate `record_cache` once on live authenticated sessions before reading
            # ownership markers.
            if not getattr(params, "record_cache", None) and getattr(params, "session_token", None):
                try:
                    import keepercommander.api as _kc_api  # type: ignore[import-not-found]

                    _kc_api.sync_down(params)
                except Exception:  # noqa: BLE001 - best-effort sidecar cache hydration
                    pass
            _apply_enterprise_ownership_markers(provisional, params, manifest_name)
            return provisional
        except Exception:  # noqa: BLE001 - best-effort alias readback
            return _enterprise_manifest_from_commander_rows(
                nodes=node_rows,
                users=user_rows,
                roles=role_rows,
                teams=team_rows,
                aliases=alias_rows,
            )

    def discover_enterprise_for_target_mc(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Discover enterprise tree, optionally inside a managed-company switch context.

        See the wrapper mixin docstring for the full target_mc framing
        contract; behaviour is unchanged from the historical mixin.
        """
        if target_mc and not dry_run:
            return self._with_mc_context(
                target_mc,
                lambda mc_params: self._discover_enterprise(mc_params=mc_params),
            )
        return self._discover_enterprise()

    # ── LIVE READBACK ENRICHMENT ──────────────────────────────────────────────────
    def enrich_pam_remote_browser_dag_options(self, records: list[LiveRecord]) -> None:
        """Merge DAG ``allowedSettings`` into discovered RBI ``pam_settings.options``.

        Commander's ``pam rbi edit --remote-browser-isolation`` persists the RBI
        toggle on the resource vertex as ``allowedSettings.connections``; session
        recording uses ``allowedSettings.sessionRecording``. When an in-process
        ``KeeperParams`` session exists (for example after apply), map those
        tri-states back onto manifest-shaped ``pam_settings.options`` so smoke
        verify and re-plan can see post-tuning state without direct DAG writes
        from the SDK. ``discover`` may call ``_get_keeper_params`` once when RBI
        records are present and ``manifest_source`` lists resources so
        ``pam_configuration_uid_ref`` can resolve for TunnelDAG.
        """
        try:
            # Historical ``from ... import`` raised ImportError both for a
            # missing module and a missing attribute; the facade raises
            # CapabilityError for both, so the best-effort skip is preserved.
            get_keeper_tokens = tunnel_get_keeper_tokens()
            tunnel_dag_cls = tunnel_dag_class()
        except CapabilityError:
            return
        params = self._get_cached_keeper_params()
        if params is None:
            return
        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(
            params
        )
        tdag_cache: dict[str, Any] = {}
        for live in records:
            if live.resource_type != "pamRemoteBrowser":
                continue
            cfg_uid = self._resolve_pam_configuration_keeper_uid(live, records)
            if not cfg_uid:
                continue
            if cfg_uid not in tdag_cache:
                tdag_cache[cfg_uid] = tunnel_dag_cls(
                    params,
                    encrypted_session_token,
                    encrypted_transmission_key,
                    cfg_uid,
                    transmission_key=transmission_key,
                )
            tdag = tdag_cache[cfg_uid]
            if tdag is None or not getattr(tdag.linking_dag, "has_graph", False):
                continue
            rid = str(live.keeper_uid)
            connections = tdag.get_resource_setting(rid, "allowedSettings", "connections")
            session_rec = tdag.get_resource_setting(rid, "allowedSettings", "sessionRecording")
            ps = live.payload.setdefault("pam_settings", {})
            _merge_rbi_dag_options_into_pam_settings(
                ps, connections=connections, session_recording=session_rec
            )

    def enrich_pam_user_rotation_settings(self, records: list[LiveRecord]) -> None:
        """Attach Commander rotation readback to discovered nested ``pamUser`` rows."""
        source = _manifest_source_dict(self._get_manifest_source())
        targets = _nested_rotation_user_targets(source)
        if not targets.refs and not targets.titles:
            return

        for live in records:
            if live.resource_type != "pamUser":
                continue
            marker_ref = None
            if isinstance(live.marker, dict):
                marker_ref = live.marker.get("uid_ref")
            if marker_ref not in targets.refs and live.title not in targets.titles:
                continue
            rotation_settings = self._get_pam_rotation_state(str(live.keeper_uid))
            if rotation_settings:
                live.payload["rotation_settings"] = rotation_settings

    def get_pam_rotation_state(self, uid: str) -> dict[str, Any]:
        """Return Commander rotation settings for a PAM user record."""
        if not self._supports_rotation_info_json():
            return {}
        raw = self._run_cmd(["pam", "rotation", "info", "--record-uid", uid, "--format", "json"])
        data = _load_json(raw, command="pam rotation info --record-uid <uid> --format json")
        return _rotation_settings_from_readback(data, uid=uid)

    def check_tenant_bindings(self, manifest: Any = None) -> list[str]:
        """Stage-5 online checks: verify every declared binding resolves.

        See the wrapper mixin docstring for the full stage-5 contract;
        behaviour is unchanged from the historical mixin.
        """

        def _as_list(value: Any, attr: str) -> list[Any]:
            if value is None:
                return []
            if hasattr(value, attr):
                return list(getattr(value, attr))
            if isinstance(value, dict):
                return list(value.get(attr) or [])
            return []

        source: Any = manifest if manifest is not None else self._get_manifest_source()
        gateways = _as_list(source, "gateways")
        pam_configs = _as_list(source, "pam_configurations")

        def _get(item: Any, key: str) -> Any:
            if hasattr(item, key):
                return getattr(item, key)
            if isinstance(item, dict):
                return item.get(key)
            return None

        if not gateways and not pam_configs:
            return []

        try:
            gateway_rows = self._pam_gateway_rows()
        except (CapabilityError, OSError) as exc:
            return [f"could not list tenant gateways: {exc}"]
        try:
            config_rows = self._pam_config_rows()
        except (CapabilityError, OSError) as exc:
            return [f"could not list tenant PAM configurations: {exc}"]

        live_gateways_by_name: dict[str, dict[str, str]] = {
            row["gateway_name"]: row for row in gateway_rows if row.get("gateway_name")
        }
        live_gateways_by_uid: dict[str, dict[str, str]] = {
            row["gateway_uid"]: row for row in gateway_rows if row.get("gateway_uid")
        }
        live_configs_by_title: dict[str, dict[str, str]] = {
            row["config_name"]: row for row in config_rows if row.get("config_name")
        }

        gateway_uid_by_ref: dict[str, str] = {}
        issues: list[str] = []

        for gateway in gateways:
            mode = _get(gateway, "mode") or "reference_existing"
            name = _get(gateway, "name") or ""
            uid_ref = _get(gateway, "uid_ref") or ""
            keeper_uid = _get(gateway, "keeper_uid") or ""
            if mode != "reference_existing":
                continue
            if keeper_uid:
                # UID-based bypass for cross-enterprise gateways that are invisible
                # to the authenticating user's pam gateway list (BUG-34).
                row = live_gateways_by_uid.get(keeper_uid)
                if row is not None:
                    gateway_uid_by_ref[uid_ref] = row["gateway_uid"]
                else:
                    # Not in pam gateway list (cross-enterprise) - store the declared
                    # UID directly so downstream config associations still work.
                    gateway_uid_by_ref[uid_ref] = keeper_uid
                continue
            row = live_gateways_by_name.get(name)
            if row is None:
                issues.append(
                    f"gateway '{name}' (uid_ref={uid_ref}) not found on tenant; "
                    "check the enterprise's `pam gateway list --format json` output"
                )
                continue
            gateway_uid_by_ref[uid_ref] = row["gateway_uid"]
            declared_app = _get(gateway, "ksm_application_name")
            if declared_app:
                actual_app, binding_issue = self._gateway_bound_app_name(row)
                if actual_app and declared_app != actual_app:
                    issues.append(
                        f"gateway '{name}' declares ksm_application_name='{declared_app}' "
                        f"but tenant has it bound to '{actual_app}'"
                    )
                elif binding_issue:
                    issues.append(
                        f"gateway '{name}' declares ksm_application_name='{declared_app}' "
                        f"but the tenant binding could not be verified: {binding_issue}"
                    )

        for config in pam_configs:
            if _get(config, "mode") == "reference_existing":
                continue  # pre-existing config provided via keeper_uid - not health-checked
            title = _get(config, "title")
            uid_ref = _get(config, "uid_ref") or ""
            if not title:
                continue
            row = live_configs_by_title.get(title)
            if row is None:
                issues.append(
                    f"pam_configuration '{title}' (uid_ref={uid_ref}) not found on tenant; "
                    "declare a matching title or create the configuration in Keeper first"
                )
                continue
            if not row.get("shared_folder_uid"):
                issues.append(
                    f"pam_configuration '{title}' has no shared_folder on tenant - "
                    "apply cannot write resources without a bound shared folder"
                )
            gateway_ref = _get(config, "gateway_uid_ref")
            if gateway_ref:
                expected_gateway_uid = gateway_uid_by_ref.get(gateway_ref)
                actual_gateway_uid = row.get("gateway_uid") or ""
                if (
                    expected_gateway_uid
                    and actual_gateway_uid
                    and expected_gateway_uid != actual_gateway_uid
                ):
                    issues.append(
                        f"pam_configuration '{title}' declares gateway_uid_ref='{gateway_ref}' "
                        f"(uid={expected_gateway_uid}) but tenant pairs it with gateway uid "
                        f"'{actual_gateway_uid}'"
                    )

        return issues

    def apply_gateway_lifecycle_changes(
        self,
        plan: Plan,
        changes: list[Change],
        *,
        dry_run: bool,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        """Apply gateway create/update/delete changes outside PAM project import."""
        session = _pilot_session(self)
        if session is not None and not dry_run:
            checkpoint = session.checkpoint
        outcomes: list[ApplyOutcome] = []
        for change in changes:
            if session is not None and not dry_run:
                if change.kind is ChangeKind.CREATE:
                    raise CapabilityError(
                        reason="token/config-only gateway creation lacks a scoped stable UID ownership contract (no native controller UID binding); refusing before app/gateway effects"
                    )
                if change.kind is ChangeKind.UPDATE and not any(
                    (change.after or {}).get(k) for k in ("name", "node_id")
                ):
                    outcomes.append(
                        noop_outcome(change, {"reason": "no gateway edit fields changed"})
                    )
                    continue
            with _pilot_row(
                self, change, outcomes, dry_run=dry_run, observer=self._observe_journal_row
            ):
                payload = change.after if change.kind is not ChangeKind.DELETE else change.before
                name = str(payload.get("name") or change.title or change.uid_ref or "")
                ck_uid = str(change.uid_ref or name)
                if checkpoint and not dry_run and ck_uid and checkpoint.is_applied(ck_uid):
                    LOGGER.info("apply checkpoint: skipping gateway uid_ref=%s", ck_uid)
                    outcomes.append(
                        outcome(
                            change, change.kind.value, {"checkpoint_skipped": True}, uid_ref=ck_uid
                        )
                    )
                    continue
                if change.kind is ChangeKind.CREATE:
                    ksm_app_name = str(payload.get("ksm_application_name") or "")
                    if not ksm_app_name:
                        raise CapabilityError.from_command(
                            family="pam-environment.v1",
                            command="PAMCreateGatewayCommand",
                            reason="gateway mode:create requires ksm_application_name",
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="set gateways[].ksm_application_name before apply",
                        )
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "create",
                                {
                                    "dry_run": True,
                                    "commander_argv": [
                                        "pam",
                                        "gateway",
                                        "new",
                                        "--name",
                                        name,
                                        "--application",
                                        ksm_app_name,
                                        "--return_value",
                                    ],
                                    "marker_written": False,
                                },
                            )
                        )
                        continue
                    existing_ksm_app = next(
                        (
                            row
                            for row in self._ksm_app_rows()
                            if str(row.get("app_title") or "").casefold() == ksm_app_name.casefold()
                        ),
                        None,
                    )
                    if existing_ksm_app is None:
                        LOGGER.info(
                            "Auto-creating KSM application '%s' for gateway '%s'",
                            ksm_app_name,
                            name,
                        )
                        self._create_ksm_app(ksm_app_name)
                    self._pam_gateway_new(
                        name,
                        ksm_app_name,
                        node_id=payload.get("node_id"),
                    )
                    self._invalidate_pam_gateway_rows_cache()
                    outcomes.append(
                        outcome(
                            change,
                            "create",
                            {
                                "dry_run": False,
                                "manager_marker": "not-applicable",
                                "one_time_token_returned": True,  # nosec B105
                                "manifest": plan.manifest_name,
                            },
                        )
                    )
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        assert_outcomes_postconditions(outcomes, dry_run=dry_run)
                        checkpoint.record_outcome(outcomes[-1])
                    continue

                if change.kind is ChangeKind.UPDATE:
                    gateway = change.keeper_uid or name
                    new_name = change.after.get("name")
                    node_id = change.after.get("node_id")
                    if dry_run:
                        details: dict[str, Any] = {"dry_run": True}
                        argv = ["pam", "gateway", "edit", "--gateway", gateway]
                        if new_name:
                            argv += ["--name", str(new_name)]
                        if node_id:
                            argv += ["--node-id", str(node_id)]
                        details["commander_argv"] = argv
                        outcomes.append(outcome(change, "update", details))
                        continue
                    if not new_name and not node_id:
                        outcomes.append(
                            noop_outcome(change, {"reason": "no gateway edit fields changed"})
                        )
                        continue
                    self._pam_gateway_edit(
                        gateway=gateway,
                        name=str(new_name) if new_name else None,
                        node_id=str(node_id) if node_id else None,
                    )
                    outcomes.append(outcome(change, "update", {"dry_run": False}))
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        assert_outcomes_postconditions(outcomes, dry_run=dry_run)
                        checkpoint.record_outcome(outcomes[-1])
                    continue

                if change.kind is ChangeKind.DELETE:
                    gateway = change.keeper_uid or name
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {
                                    "dry_run": True,
                                    "commander_argv": [
                                        "pam",
                                        "gateway",
                                        "remove",
                                        "--gateway",
                                        gateway,
                                    ],
                                },
                            )
                        )
                        continue
                    self._pam_gateway_remove(gateway)
                    outcomes.append(outcome(change, "delete", {"dry_run": False, "removed": True}))
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        assert_outcomes_postconditions(outcomes, dry_run=dry_run)
                        checkpoint.record_outcome(outcomes[-1])
                    continue

                outcomes.append(
                    noop_outcome(change, {"reason": change.reason or "non-actionable gateway row"})
                )
        return outcomes

    def _fresh_gateway_rows(self) -> list[dict[str, str]]:
        """Expire both observation caches while retaining provider/MC forwarding."""
        self._invalidate_pam_gateway_rows_cache()
        helper = commander_module("keepercommander.commands.pam.gateway_helper")
        helper.invalidate_gateway_cache()
        return self._pam_gateway_rows()

    @staticmethod
    def _relation_uid(value: Any) -> str:
        utils = commander_module("keepercommander.utils")
        try:
            raw = value if isinstance(value, bytes) else utils.base64_url_decode(value)
            if not isinstance(raw, bytes) or len(raw) != 16:
                raise ValueError("UID must contain 16 bytes")
            canonical = str(utils.base64_url_encode(raw))
            if isinstance(value, str) and value != canonical:
                raise ValueError("UID is not canonical")
            return canonical
        except Exception as exc:
            raise CapabilityError(reason="PAM relationship lacks a valid exact native UID") from exc

    def _relation_target(self, ref: str, namespace: str, *, preflight: bool) -> str | None:
        session = _pilot_session(self)
        prefix = namespace + ":"
        from keeper_manifest.core.apply_state import KNOWN_REF_PREFIXES

        local_ref = ref.removeprefix(prefix)
        if not ref.startswith(prefix) and any(
            ref.startswith(known) for known in KNOWN_REF_PREFIXES
        ):
            raise CapabilityError(reason="PAM relationship reference has an unadmitted namespace")
        if session is not None and session.registry is not None:
            view = session.registry.for_scope(session.context, namespace)
            resolved = view.resolve_ref(ref)
            if resolved != ref:
                return self._relation_uid(resolved)
        block = "pam_configurations" if namespace == "keeper-pam:configs" else "gateways"
        declarations = [
            row
            for row in self._get_manifest_source().get(block, [])
            if row.get("uid_ref") == local_ref
        ]
        if len(declarations) != 1:
            raise CapabilityError(reason="PAM relationship reference is unresolved or ambiguous")
        declaration = declarations[0]
        if declaration.get("mode") == "reference_existing" and declaration.get("keeper_uid"):
            return self._relation_uid(declaration["keeper_uid"])
        plan = getattr(self, "_relationship_plan", None)
        changes = [
            row
            for row in (plan.changes if plan is not None else [])
            if row.uid_ref == local_ref
            and row.resource_type
            == ("pam_configuration" if block == "pam_configurations" else "gateway")
        ]
        if len(changes) == 1:
            if changes[0].keeper_uid:
                return self._relation_uid(changes[0].keeper_uid)
            if preflight and changes[0].kind is ChangeKind.CREATE:
                return None  # A same-batch producer is verified before its consumers.
        raise CapabilityError(reason="PAM relationship has no verified scoped target UID")

    def _configuration_controller(self, params: Any, config_uid: str) -> str:
        """Read the exact synced config facade, or its native controller endpoint."""
        keeper_api_module().sync_down(params)
        try:
            vault = commander_module("keepercommander.vault")
            record = vault.KeeperRecord.load(params, config_uid)
            if isinstance(record, vault.TypedRecord) and record.record_uid == config_uid:
                facade_module = commander_module("keepercommander.commands.pam.config_facades")
                facade = facade_module.PamConfigurationRecordFacade()
                facade.record = record
                if facade.controller_uid:
                    return self._relation_uid(facade.controller_uid)
        except Exception:
            # An unavailable record read is not authority; try the exact native endpoint.
            pass
        try:
            helper = commander_module("keepercommander.commands.pam.config_helper")
            utils = commander_module("keepercommander.utils")
            response = helper.configuration_controller_get(
                params, utils.base64_url_decode(config_uid)
            )
            return self._relation_uid(response.controllerUid)
        except Exception as exc:
            raise CapabilityError(
                reason="authoritative PAM configuration controller is unavailable"
            ) from exc

    def _project_relationships(
        self, change: Any, uid: str, *, session: Any, preflight: bool = False
    ) -> tuple[bool, dict[str, Any]]:
        payload = change.after or {}
        config_ref = payload.get("pam_configuration_uid_ref")
        gateway_ref = (
            payload.get("gateway_uid_ref") if change.resource_type == "pam_configuration" else None
        )
        if (
            not config_ref
            and not gateway_ref
            and change.kind is ChangeKind.UPDATE
            and change.uid_ref
        ):
            fn = getattr(self, "_get_manifest_source", None)
            raw_src = fn() if callable(fn) else None
            src = raw_src if isinstance(raw_src, Mapping) else {}
            local_uid_ref = (
                str(change.uid_ref)
                .removeprefix("keeper-pam:configs:")
                .removeprefix("keeper-pam:resources:")
            )
            block = (
                "pam_configurations" if change.resource_type == "pam_configuration" else "resources"
            )
            matches = [
                row
                for row in (src.get(block) or [])
                if isinstance(row, Mapping)
                and row.get("uid_ref") in {change.uid_ref, local_uid_ref}
            ]
            if len(matches) == 1:
                if change.resource_type == "pam_configuration":
                    gateway_ref = matches[0].get("gateway_uid_ref")
                else:
                    config_ref = matches[0].get("pam_configuration_uid_ref")
        if not config_ref and not gateway_ref:
            return True, {}
        if session is not None:
            session._assert_identity()
            if callable(session._runtime_resolver) and session.runtime_context is not None:
                if session._runtime_resolver() != session.runtime_context:
                    raise CapabilityError(reason="PAM relationship preparation context changed")
        params = self._get_keeper_params()
        proof: dict[str, Any] = {}
        desired = True
        if config_ref:
            expected_config = self._relation_target(
                str(config_ref), "keeper-pam:configs", preflight=preflight
            )
            dag_class = tunnel_dag_class()
            tokens = tunnel_get_keeper_tokens()(params)
            if expected_config is not None:
                try:
                    dag = dag_class(
                        params,
                        tokens[0],
                        tokens[1],
                        expected_config,
                        is_config=True,
                        transmission_key=tokens[2],
                    )
                    graph = dag.linking_dag
                    if not graph.has_graph:
                        graph.load()  # Constructor logs load errors; a direct read must surface them.
                    config_vertex = graph.get_vertex_by_uid(expected_config)
                    graph_available = bool(
                        graph.has_graph
                        and config_vertex
                        and dag.record.record_uid == expected_config
                    )
                    if not graph_available and not (preflight and change.kind is ChangeKind.CREATE):
                        raise CapabilityError(
                            reason="authoritative expected PAM configuration graph is unavailable"
                        )
                    if not preflight:
                        resource_uid = self._relation_uid(uid)
                        member = bool(
                            graph_available
                            and graph.get_vertex_by_uid(resource_uid)
                            and dag.resource_belongs_to_config(resource_uid)
                        )
                        proof["resource_to_configuration"] = {
                            "configuration_uid": expected_config,
                            "resource_uid": resource_uid,
                            "member": member,
                        }
                        desired = desired and member
                except Exception as exc:
                    raise CapabilityError(
                        reason="authoritative PAM resource membership is unavailable"
                    ) from exc
            elif not preflight:
                raise CapabilityError(reason="new PAM configuration has not been verified")
        if gateway_ref:
            expected_gateway = self._relation_target(
                str(gateway_ref), "keeper-pam:gateways", preflight=preflight
            )
            if uid:
                config_uid = self._relation_uid(uid)
                controller = self._configuration_controller(params, config_uid)
                if not preflight:
                    proof["configuration_to_gateway"] = {
                        "configuration_uid": config_uid,
                        "controller_uid": controller,
                    }
                    desired = desired and expected_gateway == controller
            elif not preflight:
                raise CapabilityError(reason="PAM configuration returned no stable UID")
            else:
                # A new configuration need not exist yet, but its native read capability must.
                helper = commander_module("keepercommander.commands.pam.config_helper")
                if not callable(helper.configuration_controller_get):
                    raise CapabilityError(
                        reason="native PAM controller read capability is unavailable"
                    )
        return desired, proof

    def _journal_preobserve(self, change: Any) -> Any:
        self._journal_prior: Any = None
        if change.resource_type != "gateway":
            if change.kind is ChangeKind.DELETE:
                params = self._get_keeper_params()
                keeper_api_module().sync_down(params)
                cache = getattr(params, "record_cache", None)
                if not isinstance(cache, dict) or change.keeper_uid not in cache:
                    raise CapabilityError(
                        reason="PAM delete lacks authoritative exact UID cache readback; refusing before effects"
                    )
            matches = [
                r
                for r in self._discover()
                if r.keeper_uid == change.keeper_uid
                and r.marker
                and r.marker.get("uid_ref") == change.uid_ref
                and r.marker.get("manifest") == getattr(self, "_journal_manifest_name", "")
            ]
            if len(matches) != 1:
                raise CapabilityError(reason="PAM resource lacks fresh exact scoped ownership")
            self._journal_prior = matches[0]
            return
        if change.kind in {ChangeKind.UPDATE, ChangeKind.DELETE}:
            gateway_matches = [
                r
                for r in self._fresh_gateway_rows()
                if str(r.get("gateway_uid") or "") == str(change.keeper_uid or "")
            ]
            if len(gateway_matches) != 1:
                raise CapabilityError(reason="PAM gateway journal target lacks a fresh stable UID")
            self._journal_prior = gateway_matches[0]

    def _observe_journal_row(self, change: Any, result: Any) -> Any:
        if change.resource_type != "gateway":
            return self._observe_project_row(change, result, session=_pilot_session(self))
        uid = result.keeper_uid or change.keeper_uid or ""
        if not uid:
            raise CapabilityError(
                reason="PAM lifecycle returned no stable UID; manual verification required"
            )
        rows = self._fresh_gateway_rows()
        matches = [r for r in rows if str(r.get("gateway_uid") or "") == uid]
        prior = getattr(self, "_journal_prior", None)
        owned = bool(prior and str(prior.get("gateway_uid")) == uid)
        if change.kind is ChangeKind.DELETE:
            desired = not matches
        else:
            row = matches[0] if len(matches) == 1 else None
            desired = bool(
                row
                and all(
                    row.get({"name": "gateway_name"}.get(k, k)) == v
                    for k, v in (change.after or {}).items()
                    if k not in {"uid_ref", "mode"}
                )
            )
        from dataclasses import replace

        result = replace(result, keeper_uid=uid)
        return _pilot_observation(
            _pilot_session(self), change, result, rows, owned=owned, desired=desired
        )

    def _observe_project_row(self, change: Any, result: Any, *, session: Any) -> Any:
        if change.kind is ChangeKind.DELETE:
            params = self._get_keeper_params()
            keeper_api_module().sync_down(params)
            cache = getattr(params, "record_cache", None)
            prior = getattr(self, "_journal_prior", None)
            owned = bool(prior and prior.keeper_uid == result.keeper_uid)
            return _pilot_observation(
                session,
                change,
                result,
                list(cache or {}),
                owned=owned,
                desired=isinstance(cache, dict) and result.keeper_uid not in cache,
            )
        batch_rows = getattr(self, "_batch_observed_rows", None)
        if batch_rows is not None:
            rows = list(batch_rows)
        else:
            keeper_api_module().sync_down(self._get_keeper_params())
            rows = self._discover()
        matches = [r for r in rows if r.keeper_uid == result.keeper_uid]
        row = matches[0] if len(matches) == 1 else None
        owned = bool(
            row
            and row.marker
            and row.marker.get("uid_ref") == change.uid_ref
            and row.marker.get("manifest") == getattr(self, "_journal_manifest_name", "")
        )
        payload = change.after or {}
        desired = bool(
            row
            and row.title == payload.get("title", row.title)
            and row.resource_type == payload.get("type", change.resource_type)
            and row.payload.get("type", row.resource_type)
            == payload.get("type", change.resource_type)
            and not _field_drift(payload, row.payload)
        )
        relationships_match, relationship_proof = self._project_relationships(
            change, result.keeper_uid, session=session
        )
        evidence_rows: list[Any] = list(rows)
        if relationship_proof:
            evidence_rows.append({"native_relationships": relationship_proof})
        return _pilot_observation(
            session,
            change,
            result,
            evidence_rows,
            owned=owned,
            desired=desired and relationships_match,
        )

    # ── APPLY: TOP-LEVEL DISPATCH ────────────────────────────────────────────────
    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply a plan through the manifest-family-specific Commander path."""
        self._journal_manifest_name = plan.manifest_name
        self._relationship_plan = plan
        session = _pilot_session(self)
        checkpoint: ApplyCheckpoint | None = (
            session.checkpoint if session is not None and not dry_run else None
        )
        manifest_apply_path = self._get_apply_manifest_path()
        if checkpoint is None and not dry_run and manifest_apply_path:
            checkpoint = ApplyCheckpoint.load_or_create(
                manifest_apply_path, _checkpoint_manifest_hash(manifest_apply_path)
            )

        # ── VAULT AND SHARING DISPATCH ─────────────────────────────────
        if _manifest_source_is_vault(self._get_manifest_source()):
            applied = self._apply_vault_plan(plan, dry_run=dry_run, checkpoint=checkpoint)
            assert_outcomes_postconditions(applied, dry_run=dry_run)
            if checkpoint and not dry_run:
                checkpoint.clear()
            return applied
        if _manifest_source_is_sharing(self._get_manifest_source()):
            applied = self._apply_sharing_plan(plan, dry_run=dry_run, checkpoint=checkpoint)
            assert_outcomes_postconditions(applied, dry_run=dry_run)
            if checkpoint and not dry_run:
                checkpoint.clear()
            return applied

        # ── OTHER FAMILY DISPATCH ──────────────────────────────────────
        if _manifest_source_is_privileged_access(self._get_manifest_source()):
            return self._apply_with_checkpoint(
                self._apply_privileged_access_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_workflow(self._get_manifest_source()):
            return self._apply_with_checkpoint(
                self._apply_workflow_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_saas_rotation(self._get_manifest_source()):
            return self._apply_with_checkpoint(
                self._apply_saas_rotation_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_pam_extended(self._get_manifest_source()):
            return self._apply_with_checkpoint(
                self._apply_pam_extended_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_epm(self._get_manifest_source()) or _manifest_source_is_epm_policy(
            self._get_manifest_source()
        ):
            return self._apply_with_checkpoint(
                self._apply_epm_policy_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if self._manifest_source_is_ai_agent(plan):
            return self._apply_with_checkpoint(
                self._apply_ai_agent_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if self._manifest_source_is_nhi(plan):
            return self._apply_with_checkpoint(
                self._apply_nhi_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_gateway_ha(self._get_manifest_source()):
            return self._apply_with_checkpoint(
                self._apply_gateway_ha_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )

        # ── PAM CORE DISPATCH ──────────────────────────────────────────
        # Last-line defence - CLI should have surfaced these as conflicts
        # already (see unsupported_capabilities on the wrapper mixin). If an
        # SDK caller bypasses the CLI and hands us a plan directly, we still
        # refuse.
        hits = self._detect_unsupported_capabilities(
            self._get_manifest_source(),
            allow_nested_rotation=self._rotation_apply_is_enabled(),
        )
        if hits:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                reason="manifest declares capabilities the CommanderCliProvider does not implement yet: "
                + "; ".join(hits),
                next_action=(
                    "remove the declarations, or drive the Commander hook manually before "
                    "re-running apply."
                ),
            )

        self._ensure_keepercommander_version_for_apply()

        outcomes: list[ApplyOutcome] = []
        creates_updates = [
            c for c in plan.ordered() if c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
        ]
        gateway_creates_updates = [
            change for change in creates_updates if change.resource_type == "gateway"
        ]
        pam_creates_updates = [
            change for change in creates_updates if change.resource_type != "gateway"
        ]
        gateway_deletes = [change for change in plan.deletes if change.resource_type == "gateway"]
        deletes = [change for change in plan.deletes if change.resource_type != "gateway"]

        if gateway_creates_updates:
            outcomes.extend(
                self._apply_gateway_lifecycle_changes(
                    plan,
                    gateway_creates_updates,
                    dry_run=dry_run,
                    checkpoint=checkpoint,
                )
            )

        if pam_creates_updates:
            if not dry_run:
                for change in pam_creates_updates:
                    self._project_relationships(
                        change, change.keeper_uid or "", session=session, preflight=True
                    )
            with _pilot_project_batch(self, plan, pam_creates_updates, outcomes, dry_run=dry_run):
                self._apply_pam_import_or_extend(
                    plan,
                    pam_creates_updates,
                    dry_run=dry_run,
                    checkpoint=checkpoint,
                    outcomes=outcomes,
                )

        if gateway_deletes:
            outcomes.extend(
                self._apply_gateway_lifecycle_changes(
                    plan,
                    gateway_deletes,
                    dry_run=dry_run,
                    checkpoint=checkpoint,
                )
            )

        for change in deletes:
            with _pilot_row(
                self, change, outcomes, dry_run=dry_run, observer=self._observe_journal_row
            ):
                ck_uid = _checkpoint_uid(change)
                if checkpoint and not dry_run and ck_uid and checkpoint.is_applied(ck_uid):
                    LOGGER.info("apply checkpoint: skipping delete uid_ref=%s", ck_uid)
                    outcomes.append(
                        outcome(change, "delete", {"checkpoint_skipped": True}, uid_ref=ck_uid)
                    )
                    continue
                if not change.keeper_uid:
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "skipped": True,
                                "reason": "no keeper_uid on delete change",
                                "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                            },
                        )
                    )
                    continue

                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "dry_run": True,
                                "keeper_uid": change.keeper_uid,
                                "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                            },
                            keeper_uid=change.keeper_uid,
                        )
                    )
                    continue

                del_outcome = ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid,
                    action="delete",
                    details={
                        "keeper_uid": change.keeper_uid,
                        "removed": False,
                        "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                    },
                )
                outcomes.append(del_outcome)
                try:
                    self._run_cmd(["rm", "--force", change.keeper_uid])
                except CapabilityError:
                    raise
                del_outcome.details["removed"] = True
                if checkpoint and ck_uid:
                    assert_outcomes_postconditions(outcomes, dry_run=dry_run)
                    checkpoint.record_outcome(del_outcome)

        # ── FALLTHROUGH ────────────────────────────────────────────────
        for change in plan.conflicts:
            outcomes.append(reason_conflict_outcome(change))
        for change in plan.noops:
            outcomes.append(noop_outcome(change, {}))
        assert_outcomes_postconditions(outcomes, dry_run=dry_run)
        if checkpoint and not dry_run:
            checkpoint.clear()
        return outcomes

    # ── APPLY: PAM PROJECT SCAFFOLD ─────────────────────────────────────────────

    def _apply_pam_import_or_extend(
        self,
        plan: Plan,
        pam_creates_updates: list[Change],
        *,
        dry_run: bool,
        checkpoint: ApplyCheckpoint | None,
        outcomes: list[ApplyOutcome],
    ) -> None:
        _pam_database_db_proxy_apply_gate(
            self._get_manifest_source(),
            pam_creates_updates,
            dry_run=dry_run,
        )
        rotation_preview_argvs = (
            _preview_rotation_argvs_by_ref(self._get_manifest_source())
            if dry_run and self._rotation_apply_is_enabled()
            else {}
        )
        payload = self._to_pam_import_json(self._get_manifest_source())
        has_pam_configuration_create = any(
            change.resource_type == "pam_configuration" and change.kind is ChangeKind.CREATE
            for change in pam_creates_updates
        )
        all_gateways_reference_existing = self._all_gateways_reference_existing()
        existing_gateway_for_create = (
            self._existing_gateway_for_import_payload(
                payload,
                require_existing=all_gateways_reference_existing,
            )
            if has_pam_configuration_create
            else None
        )
        secure_dir = tempfile.mkdtemp(prefix=".km-pam-")
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, dir=secure_dir
        ) as handle:
            temp_path = Path(handle.name)
            try:
                cmd = [
                    "pam",
                    "project",
                    "import"
                    if has_pam_configuration_create
                    else "extend"
                    if _has_existing(pam_creates_updates)
                    else "import",
                ]
                synthetic_config = None
                created_reference_config = False
                if ref_pam_cfgs := _reference_existing_pam_configs(self._get_manifest_source()):
                    # Direct keeper_uid reference: use pam project extend against the existing config.
                    # Strip the reference_existing entry from the import payload so Commander
                    # doesn't try to create a new PAM configuration.
                    ref_cfg_info = self._resolve_pam_config_by_keeper_uid(
                        ref_pam_cfgs[0]["keeper_uid"]
                    )
                    synthetic_config = ref_cfg_info
                    payload.pop("pam_configuration", None)
                    # Prefer the PAM config's EXISTING folder names (derived from pam config list)
                    # over the manifest-name-based ones. Using the wrong folder names in
                    # pam project extend causes resources to be created in an unlinked folder
                    # that Commander cannot reconcile back to the PAM project.
                    src_sf = self._get_manifest_source().get("shared_folders")
                    src_res_sf = src_sf.get("resources") if isinstance(src_sf, Mapping) else None
                    src_usr_sf = src_sf.get("users") if isinstance(src_sf, Mapping) else None
                    manifest_res_uid = (
                        str(src_res_sf.get("keeper_uid") or src_res_sf.get("folder_uid") or "")
                        if isinstance(src_res_sf, Mapping)
                        else ""
                    )
                    manifest_usr_uid = (
                        str(src_usr_sf.get("keeper_uid") or src_usr_sf.get("folder_uid") or "")
                        if isinstance(src_usr_sf, Mapping)
                        else ""
                    )
                    manifest_res_name = (
                        str(src_res_sf.get("name") or "") if isinstance(src_res_sf, Mapping) else ""
                    )
                    manifest_usr_name = (
                        str(src_usr_sf.get("name") or "") if isinstance(src_usr_sf, Mapping) else ""
                    )
                    existing_res = (
                        manifest_res_name
                        or ref_cfg_info.get("existing_resources_folder_title")
                        or ""
                    )
                    existing_usr = (
                        manifest_usr_name or ref_cfg_info.get("existing_users_folder_title") or ""
                    )
                    existing_res_uid = (
                        manifest_res_uid or ref_cfg_info.get("existing_resources_folder_uid") or ""
                    )
                    existing_usr_uid = (
                        manifest_usr_uid or ref_cfg_info.get("existing_users_folder_uid") or ""
                    )
                    res_folder = existing_res or f"{plan.manifest_name} - Resources"
                    usr_folder = existing_usr or f"{plan.manifest_name} - Users"
                    if not dry_run:
                        if existing_res_uid and existing_usr_uid:
                            self._set_folder_uid(existing_res_uid)
                            self._set_last_resolved_folder_uid(existing_res_uid)
                            self._set_resolved_resources_folder_uid(existing_res_uid)
                            self._set_last_resolved_users_folder_uid(existing_usr_uid)
                            payload = _payload_for_extend(
                                payload,
                                resources_folder_name=res_folder,
                                users_folder_name=usr_folder,
                            )
                        else:
                            scaffold = self._ensure_reference_project_scaffold(
                                project_name=plan.manifest_name,
                                gateway_app_uid=ref_cfg_info["app_uid"],
                                existing_resources_folder_name=existing_res or None,
                                existing_users_folder_name=existing_usr or None,
                            )
                            self._invalidate_keeper_params()
                            self._set_folder_uid(scaffold["resources_uid"])
                            self._set_last_resolved_folder_uid(scaffold["resources_uid"])
                            self._set_last_resolved_users_folder_uid(scaffold["users_uid"])
                            payload = _payload_for_extend(
                                payload,
                                resources_folder_name=scaffold["resources_name"],
                                users_folder_name=scaffold["users_name"],
                            )
                    else:
                        payload = _payload_for_extend(
                            payload,
                            resources_folder_name=res_folder,
                            users_folder_name=usr_folder,
                        )
                    cmd = [
                        "pam",
                        "project",
                        "extend",
                        "--config",
                        ref_cfg_info["config_name"],
                        "--file",
                    ]
                elif (
                    _uses_reference_existing(self._get_manifest_source())
                    or existing_gateway_for_create is not None
                ):
                    try:
                        synthetic_config = self._resolve_reference_configuration(payload)
                    except CapabilityError:
                        if not has_pam_configuration_create:
                            raise
                        config_name = self._extend_config_name_for_create(payload)
                        if not dry_run:
                            gateway_row = (
                                existing_gateway_for_create
                                or self._resolve_reference_gateway(payload)
                            )
                            scaffold = self._ensure_reference_project_scaffold(
                                project_name=plan.manifest_name,
                                gateway_app_uid=gateway_row["app_uid"],
                            )
                            self._invalidate_keeper_params()
                            self._set_folder_uid(scaffold["resources_uid"])
                            self._set_last_resolved_folder_uid(scaffold["resources_uid"])
                            self._set_last_resolved_users_folder_uid(scaffold["users_uid"])
                            self._create_pam_configuration_for_existing_gateway(
                                gateway=gateway_row,
                                shared_folder_uid=scaffold["resources_uid"],
                            )
                            self._clear_pam_config_rows_cache()
                            synthetic_config = self._resolve_reference_configuration(payload)
                            created_reference_config = True
                            payload = _payload_for_extend(
                                payload,
                                resources_folder_name=scaffold["resources_name"],
                                users_folder_name=scaffold["users_name"],
                            )
                            cmd = [
                                "pam",
                                "project",
                                "extend",
                                "--config",
                                synthetic_config["config_name"],
                                "--file",
                            ]
                        else:
                            payload = _payload_for_extend(
                                payload,
                                resources_folder_name=f"{plan.manifest_name} - Resources",
                                users_folder_name=f"{plan.manifest_name} - Users",
                            )
                            synthetic_config = None
                            cmd = [
                                "pam",
                                "project",
                                "extend",
                                "--config",
                                config_name,
                                "--file",
                            ]
                    if synthetic_config is not None and not created_reference_config:
                        if not dry_run:
                            scaffold = self._ensure_reference_project_scaffold(
                                project_name=plan.manifest_name,
                                gateway_app_uid=synthetic_config["app_uid"],
                            )
                            # Scaffold uses subprocess `keeper` while earlier stage-5
                            # work may have warmed in-process KeeperParams. Idle or
                            # alternate sessions can leave cached params stale for the
                            # graph-heavy `pam project extend` call (session_token_expired).
                            self._invalidate_keeper_params()
                            self._set_folder_uid(scaffold["resources_uid"])
                            self._set_last_resolved_folder_uid(scaffold["resources_uid"])
                            self._set_last_resolved_users_folder_uid(scaffold["users_uid"])
                            payload = _payload_for_extend(
                                payload,
                                resources_folder_name=scaffold["resources_name"],
                                users_folder_name=scaffold["users_name"],
                            )
                        else:
                            payload = _payload_for_extend(
                                payload,
                                resources_folder_name=f"{plan.manifest_name} - Resources",
                                users_folder_name=f"{plan.manifest_name} - Users",
                            )
                        cmd = [
                            "pam",
                            "project",
                            "extend",
                            "--config",
                            synthetic_config["config_name"],
                            "--file",
                        ]
                os.chmod(temp_path, 0o600)
                json.dump(payload, handle, indent=2, default=_secret_str_unmask_default)
            except Exception:
                temp_path.unlink(missing_ok=True)
                raise
        fast_batch_markers_embedded = False
        fast_batch_created_uids: dict[str, str] = {}
        try:
            extend_folder_args: list[str] = []
            if cmd[:3] == ["pam", "project", "import"]:
                cmd += ["--file", str(temp_path)]
                cmd += ["--name", plan.manifest_name]
            else:
                cmd.append(str(temp_path))
                from keeper_manifest.providers.commander_version import (  # noqa: PLC0415
                    supports_pam_project_extend_folders,
                )

                if supports_pam_project_extend_folders():
                    src = self._get_manifest_source()
                    shared_folders = src.get("shared_folders") if isinstance(src, Mapping) else None
                    res_sf = (
                        shared_folders.get("resources")
                        if isinstance(shared_folders, Mapping)
                        else None
                    )
                    usr_sf = (
                        shared_folders.get("users") if isinstance(shared_folders, Mapping) else None
                    )
                    res_uid_ref = (
                        str(res_sf.get("uid_ref") or "") if isinstance(res_sf, Mapping) else ""
                    )
                    usr_uid_ref = (
                        str(usr_sf.get("uid_ref") or "") if isinstance(usr_sf, Mapping) else ""
                    )
                    ext_res_folder = (
                        (src.get("resources_folder") if isinstance(src, Mapping) else None)
                        or (
                            (res_sf.get("keeper_uid") or res_sf.get("folder_uid"))
                            if isinstance(res_sf, Mapping)
                            else None
                        )
                        or (res_uid_ref if _VAULT_UID_22_RE.fullmatch(res_uid_ref) else None)
                        or self._get_last_resolved_folder_uid()
                    )
                    ext_usr_folder = (
                        (src.get("users_folder") if isinstance(src, Mapping) else None)
                        or (
                            (usr_sf.get("keeper_uid") or usr_sf.get("folder_uid"))
                            if isinstance(usr_sf, Mapping)
                            else None
                        )
                        or (usr_uid_ref if _VAULT_UID_22_RE.fullmatch(usr_uid_ref) else None)
                        or self._get_last_resolved_users_folder_uid()
                    )
                    # Commander's `--resources-folder` / `--users-folder` strips every
                    # per-record `folder_path` for that role (`_drop_folder_paths`).
                    # Omit the CLI override for a role whenever any entry declares a
                    # `subfolder_path`, letting per-record `folder_path` route records
                    # into their nested subfolders (P3).
                    src_resources = (src.get("resources") or []) if isinstance(src, Mapping) else []
                    src_users = (src.get("users") or []) if isinstance(src, Mapping) else []
                    has_res_subfolder = bool(
                        isinstance(res_sf, Mapping)
                        and _normalize_subfolder_path(res_sf.get("subfolder_path"))
                    ) or any(
                        isinstance(r, Mapping)
                        and bool(_normalize_subfolder_path(r.get("subfolder_path")))
                        for r in src_resources
                    )
                    has_usr_subfolder = (
                        bool(
                            isinstance(usr_sf, Mapping)
                            and _normalize_subfolder_path(usr_sf.get("subfolder_path"))
                        )
                        or any(
                            isinstance(u, Mapping)
                            and bool(_normalize_subfolder_path(u.get("subfolder_path")))
                            for u in src_users
                        )
                        or any(
                            isinstance(u, Mapping)
                            and bool(_normalize_subfolder_path(u.get("subfolder_path")))
                            for r in src_resources
                            if isinstance(r, Mapping)
                            for u in (r.get("users") or [])
                        )
                    )
                    if ext_res_folder and not has_res_subfolder:
                        extend_folder_args += ["--resources-folder", str(ext_res_folder)]
                    if ext_usr_folder and not has_usr_subfolder:
                        extend_folder_args += ["--users-folder", str(ext_usr_folder)]
                    cmd += extend_folder_args
            if dry_run:
                cmd.append("--dry-run")

            # Optional native fast-batch engine (KEEPER_MANIFEST_PAM_FAST_BATCH=1) for
            # bulk pure-CREATE PAM imports when folders & config UID are resolved.
            from keeper_manifest.providers._commander.pam_fast_batch import (  # noqa: PLC0415
                apply_pam_fast_batch,
                is_pam_fast_batch_enabled,
            )

            fast_batch_create_refs = {
                c.uid_ref
                for c in pam_creates_updates
                if c.kind is ChangeKind.CREATE
                and c.resource_type != "pam_configuration"
                and c.uid_ref
            }
            use_fast_batch = (
                not dry_run
                and is_pam_fast_batch_enabled()
                and cmd[:3] == ["pam", "project", "extend"]
                and bool(synthetic_config and synthetic_config.get("config_uid"))
                and bool(self._get_last_resolved_folder_uid())
                and bool(self._get_last_resolved_users_folder_uid())
                and bool(fast_batch_create_refs)
                and all(
                    c.kind is ChangeKind.CREATE or c.resource_type == "pam_configuration"
                    for c in pam_creates_updates
                )
                and _is_default_run_cmd_fn(self._get_provider_attr("_run_cmd"))
            )
            if use_fast_batch:
                params = self._get_keeper_params()
                existing_user_uids = {
                    c.uid_ref: c.keeper_uid
                    for c in plan.changes
                    if c.resource_type in {"pamUser", "login"} and c.uid_ref and c.keeper_uid
                }
                fb_summary = apply_pam_fast_batch(
                    params,
                    self._get_manifest_source(),
                    manifest_name=plan.manifest_name,
                    config_uid=str(synthetic_config["config_uid"]),  # type: ignore[index]
                    resources_folder_uid=str(self._get_last_resolved_folder_uid()),
                    users_folder_uid=str(self._get_last_resolved_users_folder_uid()),
                    timestamp=self._utc_timestamp(),
                    create_uid_refs=fast_batch_create_refs,
                    existing_user_uids_by_ref=existing_user_uids,
                )
                raw_created_map = fb_summary.get("created_uids_by_ref")
                if isinstance(raw_created_map, Mapping):
                    fast_batch_created_uids = {
                        str(k): str(v) for k, v in raw_created_map.items() if k and v
                    }
                fast_batch_markers_embedded = True
            else:
                raw_pam_data = payload.get("pam_data")
                pam_data_section: Mapping[str, Any] = (
                    raw_pam_data if isinstance(raw_pam_data, Mapping) else {}
                )
                raw_resources = pam_data_section.get("resources")
                extend_resources: list[Any] = (
                    raw_resources if isinstance(raw_resources, list) else []
                )
                raw_users = pam_data_section.get("users")
                extend_users: list[Any] = raw_users if isinstance(raw_users, list) else []
                batch_size = _pam_extend_batch_size()
                if (
                    not dry_run
                    and cmd[:3] == ["pam", "project", "extend"]
                    and batch_size > 0
                    and len(extend_resources) > batch_size
                ):
                    self._run_chunked_pam_project_extend(
                        base_cmd=cmd[: cmd.index("--file") + 1],
                        trailing_args=extend_folder_args,
                        users=extend_users,
                        resources=extend_resources,
                        secure_dir=secure_dir,
                        resource_batch_size=batch_size,
                    )
                else:
                    self._run_cmd(cmd)
            if not dry_run:
                for _tunnel_argv in _db_proxy_post_import_argvs(
                    self._get_manifest_source(), pam_creates_updates, dry_run=False
                ):
                    self._run_cmd(_tunnel_argv)
            if not dry_run and not synthetic_config:
                self._resolve_project_resources_folder(plan.manifest_name)
            if not dry_run:
                # Wire `shared_folders.{resources,users}.permissions[]`
                # through to `share-folder grant`. Schema-defined since
                # the v1 PAM manifest shipped but provider had no caller -
                # the array round-tripped through the Pydantic model and
                # disappeared. Closing the gap here means a single apply
                # of `02-pam-environment.yaml` (or any pam-env manifest
                # with declared per-user grants) reaches a steady state
                # without an out-of-band `keeper share-folder grant` step.
                self._pam_apply_manifest_shared_folder_permissions(
                    resources_uid=self._get_last_resolved_folder_uid(),
                    users_uid=self._get_last_resolved_users_folder_uid(),
                )
            if created_reference_config:
                synthetic_config = None
            for change in pam_creates_updates:
                _keeper_uid = ""
                if synthetic_config and change.resource_type == "pam_configuration":
                    _keeper_uid = synthetic_config["config_uid"]
                details: dict[str, Any] = {"dry_run": dry_run}
                if dry_run:
                    preview_argvs = _preview_post_import_tuning_argvs(
                        change, self._get_manifest_source()
                    )
                    if preview_argvs:
                        details["post_import_tuning_argvs"] = preview_argvs
                        details["post_import_tuning_dry_run"] = True
                    rotation_argvs = rotation_preview_argvs.get(change.uid_ref or change.title)
                    if rotation_argvs:
                        details["rotation_argvs"] = rotation_argvs
                        details["rotation_dry_run"] = True
                    if change.resource_type == "pamDatabase":
                        _ts = _db_proxy_tunnel_settings_for_uid_ref(
                            self._get_manifest_source(), change.uid_ref or ""
                        )
                        if _ts and _ts.get("db_proxy_enabled"):
                            details["db_proxy_note"] = (
                                "tunnel_settings.db_proxy_enabled=True; "
                                "after apply run: pam tunnel edit "
                                "<tunnel-record-uid> --keeper-db-proxy on"
                            )
                outcomes.append(
                    outcome(
                        change,
                        change.kind.value,
                        details,
                        keeper_uid=_keeper_uid or change.keeper_uid or "",
                    )
                )
        finally:
            temp_path.unlink(missing_ok=True)
            shutil.rmtree(secure_dir, ignore_errors=True)

        if not dry_run:
            try:
                live_records = self._discover()
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"discover() after pam import/extend failed: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc
            live_by_key, live_by_title = _index_live_records_for_title_matching(live_records)

            now = self._utc_timestamp()
            # outcomes is built by iterating creates_updates in the same
            # order above, so lengths must match - strict=True turns any
            # future drift into a loud failure rather than a silent
            # mis-association of markers to changes.
            pam_outcomes_start = len(outcomes) - len(pam_creates_updates)
            pam_outcomes = outcomes[pam_outcomes_start:]
            can_batch_markers = (
                not fast_batch_markers_embedded
                and len(pam_creates_updates) > 1
                and _is_default_write_marker_fn(self._get_provider_attr("_write_marker"))
                and (
                    self._get_cached_keeper_params() is not None
                    or self._get_provider_attr("_last_in_process_params") is not None
                )
            )
            pending_batch_markers: list[tuple[int, Change, LiveRecord, dict[str, Any]]] = []
            subfolders_by_ref = _manifest_subfolder_paths_by_ref(self._get_manifest_source())
            active_folder_params = self._get_cached_keeper_params() or self._get_provider_attr(
                "_last_in_process_params"
            )
            live_by_uid = {rec.keeper_uid: rec for rec in live_records}

            for offset, (change, _apc_outcome) in enumerate(
                zip(pam_creates_updates, pam_outcomes, strict=True)
            ):
                outcome_idx = pam_outcomes_start + offset
                try:
                    if synthetic_config and change.resource_type == "pam_configuration":
                        cfg_uid = synthetic_config["config_uid"]
                        _apc_outcome.details.update(
                            {
                                "marker_written": True,
                                "keeper_uid": cfg_uid,
                                "verified": True,
                                "reused_existing": True,
                            }
                        )
                        outcomes[outcome_idx] = replace(_apc_outcome, keeper_uid=cfg_uid)
                        continue
                    created_uid = (
                        fast_batch_created_uids.get(change.uid_ref) if change.uid_ref else None
                    )
                    exact_matches = live_by_key.get((change.resource_type, change.title), [])
                    matches = exact_matches or _live_matches_by_identity(
                        live_by_key=live_by_key,
                        live_by_title=live_by_title,
                        resource_type=change.resource_type,
                        title=change.title,
                    )
                    if created_uid and created_uid in live_by_uid:
                        matches = [live_by_uid[created_uid]]
                    elif len(matches) > 1:
                        is_user_type = change.resource_type in {"pamUser", "login"}
                        root_fuid = (
                            self._get_last_resolved_users_folder_uid()
                            if is_user_type
                            else self._get_last_resolved_folder_uid()
                        )
                        change_sub = (
                            subfolders_by_ref.get(change.uid_ref or "", "")
                            if change.uid_ref
                            else ""
                        )
                        expected_fuid = _resolve_target_folder_uid_from_cache(
                            active_folder_params, root_fuid, change_sub
                        )
                        matches = _disambiguate_post_apply_matches(
                            matches,
                            change=change,
                            expected_folder_uid=expected_fuid,
                            created_uid=created_uid,
                        )
                    if len(matches) > 1:
                        match_label = (
                            f"{change.resource_type} records" if exact_matches else "records"
                        )
                        raise CollisionError(
                            reason=(
                                f"live tenant has {len(matches)} {match_label} titled "
                                f"'{change.title}' after apply"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action=(
                                "rename duplicates or add ownership markers so matching "
                                "is unambiguous"
                            ),
                            context={"live_identifiers": [live.keeper_uid for live in matches]},
                        )
                    if not matches:
                        _apc_outcome.details.update(
                            {
                                "marker_written": False,
                                "reason": "record not found after apply",
                            }
                        )
                        continue

                    live = matches[0]
                    post_import_argvs = _resolve_post_import_tuning_argvs(
                        self._get_manifest_source(),
                        plan=plan,
                        live_records=live_records,
                        changes=[change],
                    ).get(change.uid_ref or "", [])
                    for argv in post_import_argvs:
                        if len(argv) >= 2 and argv[0] == "pam" and argv[1] == "workflow":
                            _ensure_pam_workflow_config_commands_available()
                        self._run_cmd(argv)
                    marker = encode_marker(
                        uid_ref=change.uid_ref or change.title,
                        manifest=plan.manifest_name,
                        resource_type=change.resource_type,
                        last_applied_at=now,
                    )
                    if fast_batch_markers_embedded:
                        _apc_outcome.details.update(
                            {
                                "marker_written": True,
                                "keeper_uid": live.keeper_uid,
                            }
                        )
                    elif can_batch_markers:
                        pending_batch_markers.append((outcome_idx, change, live, marker))
                        _apc_outcome.details["keeper_uid"] = live.keeper_uid
                    else:
                        self._write_marker(live.keeper_uid, marker)
                        _apc_outcome.details.update(
                            {
                                "marker_written": True,
                                "keeper_uid": live.keeper_uid,
                            }
                        )
                    if post_import_argvs:
                        _apc_outcome.details["post_import_tuning_argvs"] = post_import_argvs
                        _apc_outcome.details["post_import_tuning_executed"] = True
                    drift = _field_drift(change.after or {}, live.payload)
                    if (
                        change.resource_type == "pamRemoteBrowser"
                        and change.kind is ChangeKind.UPDATE
                        and "url" in drift
                        and (change.after or {}).get("url")
                    ):
                        new_url = str((change.after or {})["url"])
                        self._run_cmd(
                            ["record-update", "--record", live.keeper_uid, f"rbiUrl={new_url}"]
                        )
                        drift = dict(drift)
                        drift.pop("url", None)
                        _apc_outcome.details["rbi_url_updated"] = new_url
                    if drift:
                        _apc_outcome.details["field_drift"] = drift
                    else:
                        _apc_outcome.details["verified"] = True
                    outcomes[outcome_idx] = replace(_apc_outcome, keeper_uid=live.keeper_uid)
                except CapabilityError as exc:
                    _apc_outcome.details["apply_failed"] = True
                    _apc_outcome.details["apply_failure_reason"] = exc.reason
                    if exc.next_action:
                        _apc_outcome.details["apply_failure_next_action"] = exc.next_action
                    raise CapabilityError.from_command(
                        family="pam-environment.v1",
                        exc=exc,
                        reason=(
                            f"apply stopped mid-batch while processing "
                            f"{change.resource_type} uid_ref={change.uid_ref!r}: {exc.reason}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action=exc.next_action,
                        context={**exc.context, "partial_outcomes": list(outcomes)},
                    ) from exc

            if pending_batch_markers:
                from keeper_manifest.providers._commander_handlers.vault import (  # noqa: PLC0415
                    VaultHandler,
                )

                marker_handler = VaultHandler.for_marker_writes(
                    get_keeper_params=self._get_keeper_params,
                    with_keeper_session_refresh=self._with_keeper_session_refresh,
                    get_manifest_name=self._get_manifest_name,
                )
                try:
                    written_map = marker_handler.write_markers_batch(
                        [(live.keeper_uid, marker) for _, _, live, marker in pending_batch_markers]
                    )
                except CapabilityError as exc:
                    raise CapabilityError.from_command(
                        family="pam-environment.v1",
                        exc=exc,
                        reason=f"batched ownership marker write failed: {exc.reason}",
                        next_action=exc.next_action,
                        context={**exc.context, "partial_outcomes": list(outcomes)},
                    ) from exc
                for outcome_idx, _change, live, _marker in pending_batch_markers:
                    outcomes[outcome_idx].details["marker_written"] = bool(
                        written_map.get(live.keeper_uid, True)
                    )

            try:
                outcomes.extend(self._apply_rotation_settings(plan, live_records))
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"rotation apply failed after resource writes: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc

            try:
                outcomes.extend(self._apply_rotation_scripts(live_records))
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"rotation script attach failed: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc

            try:
                outcomes.extend(self._apply_resource_attachments(live_records))
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"resource attachment upload failed: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc

            try:
                outcomes.extend(self._apply_pam_user_saas_plugins(plan, live_records))
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    exc=exc,
                    reason=f"pamUser saas_plugins apply failed: {exc.reason}",
                    next_action=exc.next_action,
                    context={**exc.context, "partial_outcomes": list(outcomes)},
                ) from exc

    def _run_chunked_pam_project_extend(
        self,
        *,
        base_cmd: list[str],
        trailing_args: list[str],
        users: list[Any],
        resources: list[Any],
        secure_dir: str,
        resource_batch_size: int,
        users_batch_size: int = _PAM_EXTEND_USERS_BATCH_SIZE,
        max_retries: int = 4,
    ) -> None:
        """Execute large ``pam project extend`` payloads in adaptive chunks with throttle retry.

        Phase 1 imports top-level users (50/chunk) so every ``launch_credentials`` /
        ``autofill_credentials`` title resolves cleanly when Phase 2 imports resources
        (``resource_batch_size``/chunk, default 25). Transient 403/429 throttle errors
        back off exponentially (2s, 4s, 8s, 16s).
        """
        chunks: list[tuple[str, dict[str, Any]]] = []
        if users:
            for offset in range(0, len(users), max(1, users_batch_size)):
                chunks.append(
                    (
                        f"users[{offset}:{offset + users_batch_size}]",
                        {
                            "pam_data": {
                                "users": users[offset : offset + users_batch_size],
                                "resources": [],
                            }
                        },
                    )
                )
        for offset in range(0, len(resources), max(1, resource_batch_size)):
            chunks.append(
                (
                    f"resources[{offset}:{offset + resource_batch_size}]",
                    {
                        "pam_data": {
                            "users": [],
                            "resources": resources[offset : offset + resource_batch_size],
                        }
                    },
                )
            )

        for idx, (label, chunk_payload) in enumerate(chunks, start=1):
            chunk_path = Path(secure_dir) / f"extend-chunk-{idx}.json"
            with chunk_path.open("w", encoding="utf-8") as handle:
                os.chmod(chunk_path, 0o600)
                json.dump(chunk_payload, handle, indent=2, default=_secret_str_unmask_default)
            chunk_cmd = [*base_cmd, str(chunk_path), *trailing_args]
            try:
                attempt = 0
                while True:
                    try:
                        self._run_cmd(chunk_cmd)
                        break
                    except CapabilityError as exc:
                        if attempt >= max_retries or not _is_throttle_error(exc):
                            if idx > 1:
                                raise CapabilityError.from_command(
                                    family="pam-environment.v1",
                                    exc=exc,
                                    reason=(
                                        f"chunked pam project extend failed at chunk {idx}/{len(chunks)} "
                                        f"({label}): {exc.reason}"
                                    ),
                                    next_action=(
                                        exc.next_action
                                        or "re-run apply with --adopt to attach markers to records created in earlier chunks"
                                    ),
                                    context={
                                        **exc.context,
                                        "partial_extend_chunks_completed": idx - 1,
                                        "total_extend_chunks": len(chunks),
                                    },
                                ) from exc
                            raise
                        delay = float(2 ** (attempt + 1))
                        LOGGER.warning(
                            "pam project extend chunk %d/%d (%s) throttled (%s); retrying in %.1fs",
                            idx,
                            len(chunks),
                            label,
                            exc.reason,
                            delay,
                        )
                        time.sleep(delay)
                        attempt += 1
            finally:
                chunk_path.unlink(missing_ok=True)

    def ensure_reference_project_scaffold(
        self,
        *,
        project_name: str,
        gateway_app_uid: str,
        existing_resources_folder_name: str | None = None,
        existing_users_folder_name: str | None = None,
    ) -> dict[str, str]:
        """Create or locate PAM project shared folders and share them with the gateway KSM app.

        When ``existing_resources_folder_name`` / ``existing_users_folder_name`` are
        supplied (derived from the PAM config's pre-existing shared folder titles via
        ``_resolve_pam_config_by_keeper_uid``), those folder names are used directly and
        the scaffold lookup is performed against the PAM environment's existing folder
        tree rather than inventing a new ``project_name``-based path. This prevents
        a case where resources would be written to an unlinked folder and ``pam project extend``
        silently ignores them.

        Folder names containing ``/`` (e.g. ``OT/Manufacturing - Core PAM - Resources``)
        are escaped as ``//`` in Commander path strings per Commander's convention.
        """
        root_name = "PAM Environments"

        def _escape_folder_name(name: str) -> str:
            """Escape literal '/' in a folder name component for use in Commander paths."""
            return name.replace("/", "//")

        if existing_resources_folder_name and existing_users_folder_name:
            # Use the existing PAM project folder structure - avoid creating orphaned folders.
            # The existing folders live under PAM Environments/<base_project>/; discover the
            # parent by stripping the " - Resources" suffix from the existing folder name.
            base_name = existing_resources_folder_name.replace(" - Resources", "").strip()
            project_path = f"{root_name}/{_escape_folder_name(base_name)}"
            resources_name = existing_resources_folder_name
            users_name = existing_users_folder_name
        else:
            project_path = f"{root_name}/{project_name}"
            resources_name = f"{project_name} - Resources"
            users_name = f"{project_name} - Users"

        resources_path = f"{project_path}/{_escape_folder_name(resources_name)}"
        users_path = f"{project_path}/{_escape_folder_name(users_name)}"

        self._ensure_folder_exists(root_name)
        self._ensure_folder_exists(project_path)
        self._ensure_shared_folder_exists(resources_path)
        self._ensure_shared_folder_exists(users_path)

        project_entries = _load_json(
            self._run_cmd(["ls", "--format", "json", project_path]),
            command=f"ls --format json {project_path}",
        )
        resources_uid = _entry_uid_by_name(project_entries, resources_name)
        users_uid = _entry_uid_by_name(project_entries, users_name)
        if not resources_uid or not users_uid:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                command="ls --format json",
                reason=f"Commander did not return the shared folders for {project_path}",
                next_action=f'inspect `keeper ls --format json "{project_path}"` and confirm scaffold creation succeeded',
            )

        if gateway_app_uid:
            self._share_folder_to_ksm_app(folder_uid=resources_uid, app_uid=gateway_app_uid)
            self._share_folder_to_ksm_app(folder_uid=users_uid, app_uid=gateway_app_uid)
        self._set_folder_uid(resources_uid)
        self._set_last_resolved_folder_uid(resources_uid)
        self._set_resolved_resources_folder_uid(resources_uid)
        self._set_last_resolved_users_folder_uid(users_uid)
        return {
            "resources_uid": resources_uid,
            "users_uid": users_uid,
            "resources_name": resources_name,
            "users_name": users_name,
            # Escaped names for use in pam-project-extend JSON payloads.
            # PAMProjectExtendCommand.split_folder_path() also interprets '/'
            # as a path separator, so folder names containing a literal '/'
            # (e.g. "OT/Manufacturing - Core PAM - Resources") must be escaped
            # to "OT//Manufacturing - Core PAM - Resources" in folder_path fields.
            "resources_name_escaped": _escape_folder_name(resources_name),
            "users_name_escaped": _escape_folder_name(users_name),
        }

    def pam_apply_manifest_shared_folder_permissions(
        self, *, resources_uid: str | None, users_uid: str | None
    ) -> None:
        """Apply manifest-declared per-user grants on the PAM project shared folders.

        See the wrapper mixin docstring for the full schema wire-through
        contract; behaviour is unchanged from the historical mixin. A single
        failing grant emits a WARN and continues - apply does not abort
        because one bad row should not undo the other declarative grants or
        the gateway scaffold.
        """
        blocks = self._get_manifest_source().get("shared_folders") or {}
        if not isinstance(blocks, Mapping):
            return
        for kind, folder_uid in (("resources", resources_uid), ("users", users_uid)):
            block = blocks.get(kind)
            if not folder_uid or not isinstance(block, Mapping):
                continue
            permissions = block.get("permissions") or []
            if not isinstance(permissions, list):
                continue
            for perm in permissions:
                if not isinstance(perm, Mapping):
                    continue
                name = str(perm.get("name") or "").strip()
                if not name:
                    continue
                try:
                    self._share_folder_to_grantee(
                        shared_folder_uid=folder_uid,
                        grantee_kind="user",
                        identifier=name,
                        manage_records=bool(perm.get("manage_records")),
                        manage_users=bool(perm.get("manage_users")),
                    )
                except CapabilityError as exc:
                    LOGGER.warning(
                        "pam-environment: share-folder grant to '%s' on %s folder %s failed: %s",
                        name,
                        kind,
                        folder_uid,
                        exc,
                    )

    # ── APPLY: REFERENCE RESOLUTION ────────────────────────────────────────────
    def create_pam_configuration_for_existing_gateway(
        self,
        *,
        gateway: dict[str, str],
        shared_folder_uid: str,
    ) -> None:
        """Create the declared PAM config without creating a duplicate gateway."""
        config = self._declared_managed_pam_configuration()
        title = str(config.get("title") or config.get("uid_ref") or "").strip()
        environment = str(config.get("environment") or "").strip()
        if not title or not environment:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                command="pam config new",
                reason="pam_configuration create requires title and environment",
                next_action="set pam_configurations[].title and pam_configurations[].environment",
            )
        argv = [
            "pam",
            "config",
            "new",
            "--environment",
            environment,
            "--title",
            title,
            "--gateway",
            gateway["gateway_uid"],
            "--shared-folder",
            shared_folder_uid,
        ]
        option_flags = {
            "connections": "--connections",
            "tunneling": "--tunneling",
            "rotation": "--rotation",
            "remote_browser_isolation": "--remote-browser-isolation",
            "graphical_session_recording": "--connections-recording",
            "text_session_recording": "--typescript-recording",
            "ai_threat_detection": "--ai-threat-detection",
            "ai_terminate_session_on_detection": "--ai-terminate-session-on-detection",
        }
        options = config.get("options") or {}
        if isinstance(options, Mapping):
            for key, flag in option_flags.items():
                value = options.get(key)
                if value:
                    argv.extend([flag, str(value)])
        field_flags = {
            "network_id": "--network-id",
            "network_cidr": "--network-cidr",
            "aws_id": "--aws-id",
            "aws_access_key_id": "--access-key-id",
            "aws_secret_access_key": "--access-secret-key",  # nosec B105
            "az_entra_id": "--azure-id",
            "az_client_id": "--client-id",
            "az_client_secret": "--client-secret",  # nosec B105
            "az_subscription_id": "--subscription_id",
            "az_tenant_id": "--tenant-id",
            "dom_domain_id": "--domain-id",
            "dom_hostname": "--domain-hostname",
            "dom_port": "--domain-port",
            "dom_network_cidr": "--domain-network-cidr",
            "dom_administrative_credential_uid_ref": "--domain-admin",
            "dom_user_match": "--domain-user-match",
            "oci_id": "--oci-id",
            "oci_admin_id": "--oci-admin-id",
            "oci_admin_public_key": "--oci-admin-public-key",
            "oci_admin_private_key": "--oci-admin-private-key",
            "oci_tenancy": "--oci-tenancy",
            "oci_region": "--oci-region",
            "gcp_id": "--gcp-id",
            "gcp_service_account_key": "--service-account-key",
            "gcp_google_admin_email": "--google-admin-email",
            "github_id": "--github-id",
            "personal_access_token": "--personal-access-token",  # nosec B105
            "github_base_url": "--github-base-url",
            "hashicorp_id": "--hashicorp-id",
            "vault_base_url": "--vault-base-url",
            "vault_token": "--vault-token",  # nosec B105
            "vault_namespace": "--vault-namespace",
            "vault_mount_path": "--vault-mount-path",
        }
        for key, flag in field_flags.items():
            value = config.get(key)
            if value not in (None, ""):
                argv.extend([flag, str(value)])
        for key, flag in (
            ("aws_region_names", "--region-name"),
            ("az_resource_groups", "--resource-group"),
            ("gcp_region_names", "--gcp-region"),
            ("port_mapping", "--port-mapping"),
        ):
            values = config.get(key) or []
            if isinstance(values, list):
                for value in values:
                    argv.extend([flag, str(value)])
        for key, flag in (
            ("dom_use_ssl", "--domain-use-ssl"),
            ("dom_scan_dc_cidr", "--domain-scan-dc-cidr"),
        ):
            value = config.get(key)
            if value is not None:
                argv.extend([flag, "true" if bool(value) else "false"])
        schedule = config.get("default_rotation_schedule")
        if isinstance(schedule, Mapping) and schedule.get("cron"):
            argv.extend(["--schedule", str(schedule["cron"])])
        self._run_cmd(argv)

    def pam_gateway_rows_with_params(self, params: Any) -> list[dict[str, str]]:
        """Return gateway rows using MC-scoped KeeperParams from _with_mc_context."""

        @translates_commander_errors(
            action_name="pam_gateway_rows_with_params",
            family="pam-environment.v1",
            command="pam gateway list",
            next_action="check managed-company context and retry",
        )
        def _execute_gateway_list() -> Any:
            api = keeper_api_module()
            gateway_list_command_cls = pam_gateway_list_command_class()

            api.sync_down(params)
            try:
                api.query_enterprise(params)
            except Exception:  # noqa: BLE001 - intentional broad catch: best-effort enterprise warmup
                pass
            return gateway_list_command_cls().execute(params, format="json")

        raw = _execute_gateway_list()
        data = _load_json(
            raw if isinstance(raw, str) else "",
            command="pam gateway list --format json",
        )
        return self._pam_gateway_rows_from_payload(data)

    def pam_gateway_rows(self) -> list[dict[str, str]]:
        """Return PAM gateway rows using Commander's JSON output.

        Response: ``{"gateways": [{gateway_uid, gateway_name, ksm_app_uid,
        status, ...}, ...]}``.

        Results are cached per session to avoid repeated network calls between
        the plan and apply phases (which can cause timeout failures).
        """
        target_mc = self._get_manifest_source().get("target_mc")
        cache_attr = self._pam_gateway_cache_attr(target_mc)
        cached = self._get_provider_attr(cache_attr)
        if cached is not None:
            return cached  # type: ignore[no-any-return]

        if target_mc:
            rows = self._with_mc_context(
                target_mc,
                self._pam_gateway_rows_with_params,
            )
            self._set_provider_attr(cache_attr, rows)
            return rows  # type: ignore[no-any-return]

        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                raw = self._run_cmd(["pam", "gateway", "list", "--format", "json"])
                data = _load_json(raw, command="pam gateway list --format json")
                rows = self._pam_gateway_rows_from_payload(data)
                self._set_provider_attr(cache_attr, rows)
                return rows
            except Exception as exc:  # noqa: BLE001 - intentional broad catch: PAM gateway discovery fallback
                last_exc = exc
                LOGGER.warning(
                    "_pam_gateway_rows attempt %d failed: %s - retrying", attempt + 1, exc
                )

        raise CapabilityError.from_command(
            family="pam-environment.v1",
            command="pam gateway list",
            reason=f"pam gateway list failed after 3 attempts: {last_exc}",
            next_action="check network connectivity and retry",
        )

    def pam_config_rows(self) -> list[dict[str, str]]:
        """Return PAM configuration rows using Commander's JSON output.

        Commander release `18.0.0+` exposes ``pam config list --format json``
        (``keepercommander/commands/discoveryrotation.py`` L1729-1967).
        Response: ``{"configurations": [{uid, config_name, config_type,
        shared_folder: {name, uid}, gateway_uid, resource_record_uids,
        ...}, ...]}``.

        Results are cached per session to avoid repeated network calls.
        """
        cached = self._get_provider_attr("_pam_config_rows_cache")
        if cached is not None:
            return cached  # type: ignore[no-any-return]

        raw = self._run_cmd(["pam", "config", "list", "--format", "json"])
        data = _load_json(raw, command="pam config list --format json")
        if isinstance(data, dict):
            items = data.get("configurations") or []
        else:
            items = []
        rows: list[dict[str, str]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            sf = item.get("shared_folder") or {}
            rows.append(
                {
                    "config_uid": str(item.get("uid") or ""),
                    "config_name": str(item.get("config_name") or ""),
                    "gateway_uid": str(item.get("gateway_uid") or ""),
                    "shared_folder_title": str(sf.get("name") or "")
                    if isinstance(sf, dict)
                    else "",
                    "shared_folder_uid": str(sf.get("uid") or "") if isinstance(sf, dict) else "",
                }
            )
        self._set_provider_attr("_pam_config_rows_cache", rows)
        return rows

    # ── PROJECT EXPORT / SCAFFOLD READBACK ──────────────────────────────────────
    def try_native_pam_project_export(
        self,
        project_uid: str,
        *,
        owned_only: bool = False,
    ) -> dict[str, Any] | None:
        """Try Commander's native PAM project export command."""
        if not self._supports_pam_project_export():
            return None
        try:
            from keeper_manifest.providers.commander_version import supports_export_owned_only

            cmd = ["pam", "project", "export", "--project-uid", project_uid]
            if owned_only and supports_export_owned_only():
                cmd.append("--owned-only")
            raw = self._run_cmd(cmd)
            data = _load_json(
                raw,
                command="pam project export --project-uid <uid>",
            )
            if not isinstance(data, dict):
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    command="pam project export",
                    reason="Commander returned non-object JSON from `pam project export`",
                    next_action=(
                        "install or align to a Commander build with structured PAM project export "
                        "(18.0.3 or newer)"
                    ),
                )
            LOGGER.debug("using native PAM project export path for project %s", project_uid)
            return data
        except (CapabilityError, OSError, ValueError):
            LOGGER.debug(
                "native PAM project export failed; falling back to synthesized path",
                exc_info=True,
            )
            return None

    def synthesise_pam_project_export(self, project_uid: str) -> dict[str, Any]:
        """Synthesize PAM project export JSON from folder listing records."""
        entries = _load_json(
            self._run_cmd(["ls", "--format", "json", project_uid]),
            command=f"ls --format json {project_uid}",
        )
        if not isinstance(entries, list):
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                command="ls --format json",
                reason="Commander returned non-array JSON from project folder `ls`",
                next_action="inspect `keeper ls --format json <project_uid>` and retry",
            )
        records: list[dict[str, Any]] = []
        for entry in entries:
            if not isinstance(entry, Mapping) or entry.get("type") != "record":
                continue
            uid = str(entry.get("uid") or "")
            if not uid:
                continue
            payload = _load_json(
                self._run_cmd(["get", uid, "--format", "json"]),
                command=f"get {uid} --format json",
            )
            if isinstance(payload, dict):
                records.append(payload)
        return {"records": records}

    def resolve_project_scaffold_folders(self, project_name: str) -> dict[str, str]:
        """Resolve and cache PAM project resources/users shared folder UIDs."""
        # Commander's `ls <path>` returns the CHILDREN of that path, not the
        # path entry itself. So `ls "PAM Environments"` already gives us the
        # project folders directly - no extra layer to strip.
        project_entries = _load_json(
            self._run_cmd(["ls", "--format", "json", "PAM Environments"]),
            command="ls --format json PAM Environments",
        )
        project_uid = _entry_uid_by_name(project_entries, project_name)
        if not project_uid:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                command="ls --format json",
                reason=f"Commander did not return project folder '{project_name}' under PAM Environments",
                next_action='inspect `keeper ls --format json "PAM Environments"` and confirm import created the project folder',
            )

        resources_entries = _load_json(
            self._run_cmd(["ls", "--format", "json", project_uid]),
            command=f"ls --format json {project_uid}",
        )
        resources_name = f"{project_name} - Resources"
        resources_uid = _entry_uid_by_name(resources_entries, resources_name)
        if not resources_uid:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                command="ls --format json",
                reason=f"Commander did not return resources folder '{resources_name}' under project '{project_name}'",
                next_action=f"inspect `keeper ls --format json {project_uid}` and confirm import created the Resources folder",
            )
        self._set_folder_uid(resources_uid)
        self._set_last_resolved_folder_uid(resources_uid)
        self._set_resolved_resources_folder_uid(resources_uid)
        users_name = f"{project_name} - Users"
        users_uid = _entry_uid_by_name(resources_entries, users_name)
        self._set_last_resolved_users_folder_uid(users_uid)
        return {
            "resources_uid": resources_uid,
            "users_uid": users_uid or "",
        }

    # ── GATEWAY LIFECYCLE ──────────────────────────────────────────────────────
    def pam_gateway_new(
        self,
        name: str,
        ksm_app_name: str,
        node_id: str | None = None,
    ) -> str:
        """Create a PAM gateway and optionally assign its enterprise node."""
        # BUG-14 FIX: use --config-init b64 so Commander uses
        # DISCOVERY_AND_ROTATION_CONTROLLER client type internally via
        # gateway_helper.create_gateway.  Without --config-init the raw OTT
        # (US:xxx) is returned, but using --config-init b64 we get the
        # base64-encoded JSON that Docker/Podman containers expect as
        # GATEWAY_CONFIG.  Containers initialised with a plain
        # secrets-manager-client-add token (no controller type) always
        # receive HTTP 401 from keepersecurity.com.
        args = [
            "pam",
            "gateway",
            "new",
            "--name",
            name,
            "--application",
            ksm_app_name,
            "--config-init",
            "b64",
            "--return_value",
        ]
        result = self._run_pam_gateway_in_process(args)
        if node_id:
            self._pam_gateway_edit(gateway=name, node_id=node_id)
        return result

    def pam_gateway_edit(
        self,
        *,
        gateway: str,
        name: str | None = None,
        node_id: str | None = None,
    ) -> str:
        """Edit a PAM gateway's name or enterprise node."""
        args = ["pam", "gateway", "edit", "--gateway", gateway]
        if name:
            args += ["--name", name]
        if node_id:
            args += ["--node-id", node_id]
        return self._run_pam_gateway_in_process(args)

    def pam_gateway_remove(self, gateway: str) -> str:
        """Remove a PAM gateway by name or UID."""
        return self._run_pam_gateway_in_process(["pam", "gateway", "remove", "--gateway", gateway])


__all__ = ["PamCoreHandler"]
