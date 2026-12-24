"""Plan application and project import/extend mixin for PamCoreHandler."""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import (
    CapabilityError,
    CollisionError,
    OwnershipError,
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
from keeper_manifest.providers._commander.provider_helpers import (
    _pilot_project_batch,
    _pilot_row,
    _pilot_session,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _assert_pam_scaffold_shared_folder,
    _field_drift,
    _has_existing,
    _normalize_subfolder_path,
    _pam_shared_folder_owner_uids,
    _payload_for_extend,
    _reference_existing_pam_configs,
    _secret_str_unmask_default,
    _uses_reference_existing,
)
from keeper_manifest.providers._commander_facade import keeper_vault_module
from keeper_manifest.providers._commander_handlers._pam_core_helpers import (
    _VAULT_UID_22_RE,
    _disambiguate_post_apply_matches,
    _is_default_run_cmd_fn,
    _is_default_write_marker_fn,
    _manifest_subfolder_paths_by_ref,
    _pam_extend_batch_size,
    _resolve_target_folder_uid_from_cache,
)
from keeper_manifest.providers._commander_handlers._pam_record_updates import (
    assert_update_targets_owned,
    pam_record_update_rows,
    run_pam_project_update,
    with_generated_passwords,
)
from keeper_manifest.providers.commander_cli import (
    LOGGER,
    _checkpoint_manifest_hash,
    _checkpoint_uid,
    _db_proxy_post_import_argvs,
    _db_proxy_tunnel_settings_for_uid_ref,
    _ensure_pam_workflow_config_commands_available,
    _index_live_records_for_title_matching,
    _live_matches_by_identity,
    _manifest_source_is_epm,
    _manifest_source_is_epm_policy,
    _manifest_source_is_gateway_ha,
    _manifest_source_is_pam_extended,
    _manifest_source_is_privileged_access,
    _manifest_source_is_saas_rotation,
    _manifest_source_is_sharing,
    _manifest_source_is_vault,
    _manifest_source_is_workflow,
    _pam_database_db_proxy_apply_gate,
    _preview_post_import_tuning_argvs,
    _preview_rotation_argvs_by_ref,
    _resolve_post_import_tuning_argvs,
)


def _advance_verified_runtime_context(
    owner: Any,
    *,
    prev_folder_uid: Any = None,
    had_prev_folder_uid: bool = False,
) -> None:
    """Re-bind runtime_context after an intentional scaffold session refresh."""
    session = _pilot_session(owner)
    if session is None or not callable(getattr(session, "_runtime_resolver", None)):
        return
    set_fuid = getattr(owner, "_set_folder_uid", None)
    get_attr = getattr(owner, "_get_provider_attr", None)
    cur_fuid = get_attr("_folder_uid") if had_prev_folder_uid and callable(get_attr) else None
    old_runtime = session.runtime_context
    if had_prev_folder_uid and callable(set_fuid):
        set_fuid(prev_folder_uid)
    try:
        owner._get_keeper_params()
        session._assert_identity()
        new_runtime = session._runtime_resolver()
    finally:
        if had_prev_folder_uid and callable(set_fuid):
            set_fuid(cur_fuid)
    session.runtime_context = new_runtime
    journal_ctxs = getattr(getattr(session, "journal", None), "_runtime_contexts", None)
    if isinstance(journal_ctxs, dict) and old_runtime is not None:
        for op_id, recorded in list(journal_ctxs.items()):
            if recorded == old_runtime:
                journal_ctxs[op_id] = new_runtime


def _require_pam_config_uid(cfg: Mapping[str, Any] | None, *, dry_run: bool) -> str:
    """Return the verified PAM configuration UID; refuse name-only live extension."""
    uid = str((cfg or {}).get("config_uid") or "").strip()
    if uid:
        return uid
    if dry_run:
        return str((cfg or {}).get("config_name") or "").strip()
    raise CapabilityError(
        reason="PAM project extend requires a verified configuration UID; refusing name-only extension",
        next_action="pin an explicit PAM configuration keeper_uid or rediscover the config row",
    )


def _assert_pam_record_owned_for_delete(params: Any, keeper_uid: str) -> None:
    """Sync and reprove exact native record ownership before deleting a PAM record."""
    api = _runtime_pam_core().keeper_api_module()
    api.sync_down(params)
    cache = getattr(params, "record_cache", None)
    if not isinstance(cache, Mapping) or keeper_uid not in cache:
        raise CapabilityError(
            reason="PAM delete lacks authoritative exact UID cache readback; refusing before effects"
        )
    owners = getattr(params, "record_owner_cache", None)
    if (
        not isinstance(owners, Mapping)
        or getattr(owners.get(keeper_uid), "owner", None) is not True
    ):
        raise OwnershipError(
            reason="PAM delete native record ownership is unproven; refusing before effects"
        )


def _runtime_pam_core() -> Any:
    from keeper_manifest.providers._commander_handlers import pam_core

    return pam_core


class _PamCoreApplyMixin:
    """Plan application and project import/extend methods for PamCoreHandler."""

    _all_gateways_reference_existing: Any
    _apply_ai_agent_plan: Any
    _apply_epm_policy_plan: Any
    _apply_gateway_ha_plan: Any
    _apply_gateway_lifecycle_changes: Any
    _apply_nhi_plan: Any
    _apply_pam_extended_plan: Any
    _apply_pam_user_saas_plugins: Any
    _apply_privileged_access_plan: Any
    _apply_resource_attachments: Any
    _apply_rotation_scripts: Any
    _apply_rotation_settings: Any
    _apply_saas_rotation_plan: Any
    _apply_sharing_plan: Any
    _apply_vault_plan: Any
    _apply_with_checkpoint: Any
    _apply_workflow_plan: Any
    _clear_pam_config_rows_cache: Any
    _create_pam_configuration_for_existing_gateway: Any
    _detect_unsupported_capabilities: Any
    _discover: Any
    _ensure_keepercommander_version_for_apply: Any
    _ensure_reference_project_scaffold: Any
    _existing_gateway_for_import_payload: Any
    _extend_config_name_for_create: Any
    _get_apply_manifest_path: Any
    _get_cached_keeper_params: Any
    _get_keeper_params: Any
    _get_last_resolved_folder_uid: Any
    _get_last_resolved_users_folder_uid: Any
    _get_manifest_name: Any
    _get_manifest_source: Any
    _get_provider_attr: Any
    _invalidate_keeper_params: Any
    _journal_manifest_name: Any
    _manifest_source_is_ai_agent: Any
    _manifest_source_is_nhi: Any
    _observe_journal_row: Any
    _pam_apply_manifest_shared_folder_permissions: Any
    _pam_scaffold_folders: Any
    _project_relationships: Any
    _relationship_plan: Any
    _resolve_pam_config_by_keeper_uid: Any
    _resolve_project_resources_folder: Any
    _resolve_reference_configuration: Any
    _resolve_reference_gateway: Any
    _rotation_apply_is_enabled: Any
    _run_chunked_pam_project_extend: Any
    _run_cmd: Any
    _set_folder_uid: Any
    _set_last_resolved_folder_uid: Any
    _set_last_resolved_users_folder_uid: Any
    _set_resolved_resources_folder_uid: Any
    _share_folder_to_ksm_app: Any
    _to_pam_import_json: Any
    _utc_timestamp: Any
    _with_keeper_session_refresh: Any
    _write_marker: Any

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
                    get_params = getattr(self, "_get_keeper_params", None)
                    get_attr = getattr(self, "_get_provider_attr", None)
                    run_cmd_attr = get_attr("_run_cmd") if callable(get_attr) else None
                    if callable(get_params):
                        delete_params = get_params()
                        _assert_pam_record_owned_for_delete(delete_params, change.keeper_uid)
                        if run_cmd_attr is not None and _is_default_run_cmd_fn(run_cmd_attr):
                            from keeper_manifest.providers._commander import (  # noqa: PLC0415
                                transport_helpers as _th_mod,
                            )

                            rm_cmd = _th_mod._make_vault_command_instance("rm")
                            rm_parsed = vars(
                                rm_cmd.get_parser().parse_args(["--force", change.keeper_uid])
                            )
                            rm_cmd.execute(delete_params, **rm_parsed)
                        else:
                            self._run_cmd(["rm", "--force", change.keeper_uid])
                    else:
                        raise CapabilityError(
                            reason="PAM delete requires an authenticated session to prove native ownership"
                        )
                except (CapabilityError, OwnershipError):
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

    def _update_existing_pam_records(
        self,
        plan: Plan,
        changes: list[Change],
        config: Mapping[str, Any] | None,
    ) -> None:
        """Write changed fields to owned PAM records by UID, without creating any."""
        rows = pam_record_update_rows(changes)
        if not rows:
            return
        if self._get_provider_attr("_service_mode"):
            raise CapabilityError(
                reason="changing existing PAM records is not supported in Commander Service Mode",
                next_action="apply this change with local --provider commander",
            )
        config_uid = str((config or {}).get("config_uid") or "") or next(
            (
                str(change.keeper_uid)
                for change in plan.changes
                if change.resource_type == "pam_configuration" and change.keeper_uid
            ),
            "",
        )
        runtime = _runtime_pam_core()
        assert_update_targets_owned(
            self._get_keeper_params(),
            rows,
            manifest_name=plan.manifest_name,
            api=runtime.keeper_api_module(),
            vault=keeper_vault_module(),
        )
        run_pam_project_update(
            self._run_cmd,
            rows,
            config_uid=_require_pam_config_uid({"config_uid": config_uid}, dry_run=False),
        )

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
        src = self._get_manifest_source()
        # Only the hand-off to Commander sees the generated values.
        import_source = src if dry_run else with_generated_passwords(src, pam_creates_updates)
        payload = self._to_pam_import_json(import_source)
        shared_folders = src.get("shared_folders") if isinstance(src, Mapping) else None
        res_sf = shared_folders.get("resources") if isinstance(shared_folders, Mapping) else None
        usr_sf = shared_folders.get("users") if isinstance(shared_folders, Mapping) else None
        src_resources = (src.get("resources") or []) if isinstance(src, Mapping) else []
        src_users = (src.get("users") or []) if isinstance(src, Mapping) else []
        has_res_subfolder = bool(
            isinstance(res_sf, Mapping) and _normalize_subfolder_path(res_sf.get("subfolder_path"))
        ) or any(
            isinstance(r, Mapping) and bool(_normalize_subfolder_path(r.get("subfolder_path")))
            for r in src_resources
        )
        has_usr_subfolder = (
            bool(
                isinstance(usr_sf, Mapping)
                and _normalize_subfolder_path(usr_sf.get("subfolder_path"))
            )
            or any(
                isinstance(u, Mapping) and bool(_normalize_subfolder_path(u.get("subfolder_path")))
                for u in src_users
            )
            or any(
                isinstance(u, Mapping) and bool(_normalize_subfolder_path(u.get("subfolder_path")))
                for r in src_resources
                if isinstance(r, Mapping)
                for u in (r.get("users") or [])
            )
        )
        if not dry_run and (has_res_subfolder or has_usr_subfolder):
            # The pinned Commander import/extend API routes folder_path by
            # KSM-app shared-folder *name* (last match wins) and its UID
            # overrides discard nested folder_path. Neither mode can bind a
            # nested destination to the verified scaffold UID. Refuse before
            # creating a config/scaffold or handing it a mutating command.
            raise CapabilityError(
                reason="PAM nested subfolder routing cannot be bound to a verified UID",
                next_action="remove subfolder_path until Commander supports UID-bound nested routing",
            )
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
        had_prev_folder_uid = False
        prev_folder_uid: Any = None
        get_attr = getattr(self, "_get_provider_attr", None)
        if callable(get_attr):
            prev_folder_uid = get_attr("_folder_uid")
            had_prev_folder_uid = True
        secure_dir = _runtime_pam_core().tempfile.mkdtemp(prefix=".km-pam-")
        with _runtime_pam_core().tempfile.NamedTemporaryFile(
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
                        if bool(existing_res_uid) != bool(existing_usr_uid):
                            raise OwnershipError(
                                reason="PAM scaffold has an incomplete explicit folder UID binding"
                            )
                        if existing_res_uid and existing_usr_uid:
                            # A configured UID bypasses name lookup, not ownership.
                            # Prove both before caching either or importing records.
                            params = self._get_keeper_params()
                            api = _runtime_pam_core().keeper_api_module()
                            api.sync_down(params)
                            if existing_res_uid == existing_usr_uid:
                                raise OwnershipError(
                                    reason="PAM scaffold resources and users must be distinct"
                                )
                            owner_uids = _pam_shared_folder_owner_uids(params, api)
                            for uid in (existing_res_uid, existing_usr_uid):
                                _assert_pam_scaffold_shared_folder(
                                    params,
                                    uid,
                                    owner_uids=owner_uids,
                                    allow_shared_members=True,
                                )
                            for uid in (existing_res_uid, existing_usr_uid):
                                LOGGER.info(
                                    "PAM selected folder_uid=%r type=shared_folder "
                                    "owner_proof=server_ownerAccountUid",
                                    uid,
                                )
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
                            _advance_verified_runtime_context(
                                self,
                                prev_folder_uid=prev_folder_uid,
                                had_prev_folder_uid=had_prev_folder_uid,
                            )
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
                        _require_pam_config_uid(ref_cfg_info, dry_run=dry_run),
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
                            _advance_verified_runtime_context(
                                self,
                                prev_folder_uid=prev_folder_uid,
                                had_prev_folder_uid=had_prev_folder_uid,
                            )
                            self._set_folder_uid(scaffold["resources_uid"])
                            self._set_last_resolved_folder_uid(scaffold["resources_uid"])
                            self._set_last_resolved_users_folder_uid(scaffold["users_uid"])
                            self._create_pam_configuration_for_existing_gateway(
                                gateway=gateway_row,
                                shared_folder_uid=scaffold["resources_uid"],
                                config_title=config_name,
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
                                _require_pam_config_uid(synthetic_config, dry_run=dry_run),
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
                            _advance_verified_runtime_context(
                                self,
                                prev_folder_uid=prev_folder_uid,
                                had_prev_folder_uid=had_prev_folder_uid,
                            )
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
                            _require_pam_config_uid(synthetic_config, dry_run=dry_run),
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
            if not dry_run:
                # Before extend: it matches by title, so a renamed record must
                # carry its new title already or extend creates a second one.
                self._update_existing_pam_records(plan, pam_creates_updates, synthetic_config)
            extend_folder_args: list[str] = []
            if cmd[:3] == ["pam", "project", "import"]:
                if not dry_run:
                    # Native import creates/reuses the same named tree. Refuse
                    # unsafe existing folders before handing it any mutations.
                    self._pam_scaffold_folders(
                        plan.manifest_name,
                        resources_name=f"{plan.manifest_name} - Resources",
                        users_name=f"{plan.manifest_name} - Users",
                        create=False,
                        allow_missing=True,
                    )
                cmd += ["--file", str(temp_path)]
                cmd += ["--name", plan.manifest_name]
            else:
                cmd.append(str(temp_path))
                from keeper_manifest.providers.commander_version import (  # noqa: PLC0415
                    supports_pam_project_extend_folders,
                )

                if supports_pam_project_extend_folders():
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
                    # UID overrides strip folder_path; only preview uses
                    # name-based nested paths, never a live mutation.
                    if ext_res_folder and not has_res_subfolder:
                        extend_folder_args += ["--resources-folder", str(ext_res_folder)]
                    if ext_usr_folder and not has_usr_subfolder:
                        extend_folder_args += ["--users-folder", str(ext_usr_folder)]
                    # Explicit shared_folders.{resources,users}.keeper_uid overrides may differ
                    # from the default scaffold folders shared during _ensure_reference_project_scaffold;
                    # share them with the gateway KSM app before `pam project extend` validates ownership.
                    if (
                        not dry_run
                        and synthetic_config is not None
                        and synthetic_config.get("app_uid")
                    ):
                        app_uid = str(synthetic_config["app_uid"])
                        if (
                            ext_res_folder
                            and not has_res_subfolder
                            and str(ext_res_folder)
                            != str(self._get_last_resolved_folder_uid() or "")
                        ):
                            self._share_folder_to_ksm_app(
                                folder_uid=str(ext_res_folder),
                                app_uid=app_uid,
                            )
                        if (
                            ext_usr_folder
                            and not has_usr_subfolder
                            and str(ext_usr_folder)
                            != str(self._get_last_resolved_users_folder_uid() or "")
                        ):
                            self._share_folder_to_ksm_app(
                                folder_uid=str(ext_usr_folder),
                                app_uid=app_uid,
                            )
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
                api = _runtime_pam_core().keeper_api_module()
                api.sync_down(params)
                fb_res_uid = str(self._get_last_resolved_folder_uid())
                fb_usr_uid = str(self._get_last_resolved_users_folder_uid())
                if fb_res_uid == fb_usr_uid:
                    raise OwnershipError(reason="PAM scaffold resources and users must be distinct")
                owner_uids = _pam_shared_folder_owner_uids(params, api)
                for _uid in (fb_res_uid, fb_usr_uid):
                    _assert_pam_scaffold_shared_folder(
                        params,
                        _uid,
                        owner_uids=owner_uids,
                        allow_shared_members=True,
                    )
                existing_user_uids = {
                    c.uid_ref: c.keeper_uid
                    for c in plan.changes
                    if c.resource_type in {"pamUser", "login"} and c.uid_ref and c.keeper_uid
                }
                fb_summary = apply_pam_fast_batch(
                    params,
                    import_source,
                    manifest_name=plan.manifest_name,
                    config_uid=str(synthetic_config["config_uid"]),  # type: ignore[index]
                    resources_folder_uid=fb_res_uid,
                    users_folder_uid=fb_usr_uid,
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
            if had_prev_folder_uid and callable(getattr(self, "_set_folder_uid", None)):
                self._set_folder_uid(prev_folder_uid)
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
            finally:
                if had_prev_folder_uid and callable(getattr(self, "_set_folder_uid", None)):
                    self._set_folder_uid(prev_folder_uid)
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
                    elif change.kind is ChangeKind.UPDATE and change.keeper_uid in live_by_uid:
                        matches = [live_by_uid[change.keeper_uid]]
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
