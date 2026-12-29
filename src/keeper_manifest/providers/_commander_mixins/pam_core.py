"""Mixin wrapper - pam_core resource family of _PamCoreMixin.

Compatibility surface only: the Commander-touching logic lives in
:mod:`keeper_manifest.providers._commander_handlers.pam_core`. The mixin
keeps every historical method name on ``CommanderCliProvider`` and wires
the handler with provider-bound callables so monkeypatched provider
methods keep working. Pure state/data helpers stay here as full
implementations because tests patch and call them on the provider class
directly.

Private implementation module. Not a public API.
"""

from __future__ import annotations

# ``tempfile`` is re-exported for the test contract: tests reach the temp-dir
# seam as ``pam_core.tempfile.mkdtemp`` (see test_commander_cli_cov_a).
import inspect
import tempfile  # noqa: F401
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core import outcome_helpers
from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.normalize import (
    PAM_MULTICONFIG_NEXT_ACTION,
    pam_multiconfiguration_gap_reason,
)
from keeper_manifest.core.outcome_helpers import assert_outcomes_postconditions
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.rotation import (
    _rotation_apply_is_enabled,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _entry_uid_by_name,
    _load_json,
    _pam_configuration_uid_ref,
    _reference_existing_pam_configs,
    _uses_reference_existing,
)
from keeper_manifest.providers._commander_handlers._pam_core_helpers import (
    _check_pam_config_gateway_linkage,
    _resolve_live_config_row,
    _resolve_live_gateway_row,
    _resolve_reference_gateway_and_config,
)
from keeper_manifest.providers._commander_handlers.pam_core import PamCoreHandler
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)
from keeper_manifest.providers.commander_cli import (
    LOGGER,
    _manifest_source_dict,
    _manifest_source_is_sharing,
    _manifest_source_is_vault,
)

_ORIGINAL_ASSERT_OUTCOMES_POSTCONDITIONS = assert_outcomes_postconditions

if TYPE_CHECKING:
    pass


# ── MODULE-LEVEL HELPERS ────────────────────────────────────────────────────────


def utc_timestamp() -> str:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m.utc_timestamp()  # type: ignore[no-any-return]


def to_pam_import_json(source: Any) -> dict[str, Any]:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m.to_pam_import_json(source)  # type: ignore[no-any-return]


def _detect_unsupported_capabilities(
    manifest: Any, *, allow_nested_rotation: bool = False
) -> list[str]:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m._detect_unsupported_capabilities(
        manifest, allow_nested_rotation=allow_nested_rotation
    )  # type: ignore[no-any-return]


def _supports_pam_project_export() -> bool:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m._supports_pam_project_export()  # type: ignore[no-any-return]


def _supports_rotation_info_json() -> bool:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m._supports_rotation_info_json()  # type: ignore[no-any-return]


class _PamCoreMixin:
    """Compatibility surface - pam_core resource family (delegates to PamCoreHandler)."""

    if TYPE_CHECKING:
        # Instance attrs
        _apply_manifest_path: str | None
        _folder_uid: str | None
        last_resolved_folder_uid: str | None
        last_resolved_users_folder_uid: str | None
        _resolved_resources_folder_uid: str | None
        _keeper_params: Any | None
        _manifest_name: str | None
        _manifest_source: dict[str, Any]

        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _refresh_tokenless_keeper_params(self) -> Any: ...
        def _invalidate_keeper_params(self) -> None: ...
        def _run_cmd(self, args: list[str]) -> str: ...
        def _run_enterprise_info_cmd(
            self,
            args: list[str],
            *,
            command: str,
            mc_params: Any | None = None,
        ) -> str: ...
        def _with_mc_context(self, mc: str | int, fn: Any) -> Any: ...
        def _run_pam_gateway_in_process(self, args: list[str]) -> str: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (vault)
        def _apply_pam_user_saas_plugins(self, *a: Any, **kw: Any) -> Any: ...
        def _apply_resource_attachments(self, *a: Any, **kw: Any) -> Any: ...
        def _apply_rotation_scripts(self, *a: Any, **kw: Any) -> Any: ...
        def _apply_rotation_settings(self, *a: Any, **kw: Any) -> Any: ...
        def _apply_vault_plan(self, *a: Any, **kw: Any) -> Any: ...
        def _discover_folder_uids(self, *a: Any, **kw: Any) -> Any: ...
        def _ensure_folder_exists(self, *a: Any, **kw: Any) -> Any: ...
        def _ensure_operator_project_folder(self, *, live: bool = False) -> str | None: ...
        def _ensure_shared_folder_exists(self, *a: Any, **kw: Any) -> Any: ...
        def _write_marker(self, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (sharing)
        def _apply_sharing_plan(self, *a: Any, **kw: Any) -> Any: ...
        def _discover_sharing_rows(self, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (ksm)
        def _gateway_bound_app_name(self, *a: Any, **kw: Any) -> Any: ...
        def _create_ksm_app(self, app_name: str) -> str: ...
        def _ksm_app_marker(self, *a: Any, **kw: Any) -> Any: ...
        def _ksm_app_rows(self) -> list[dict[str, str]]: ...
        def _ksm_app_share_rows(self, *a: Any, **kw: Any) -> Any: ...
        def _share_folder_to_ksm_app(self, *a: Any, **kw: Any) -> Any: ...
        def _share_folder_to_grantee(self, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (workflow_epm)
        def _manifest_source_is_ai_agent(self, plan: object) -> bool: ...
        def _manifest_source_is_nhi(self, plan: object) -> bool: ...
        def apply_ai_agent_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_epm_policy_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_gateway_ha_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_nhi_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_pam_extended_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_privileged_access_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_saas_rotation_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_workflow_plan(self, *a: Any, **kw: Any) -> Any: ...
        def discover_privileged_access(self, *a: Any, **kw: Any) -> Any: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _vault_handler(self) -> Any:
        from keeper_manifest.providers._commander.provider_helpers import _bind_pilot_handler

        return _bind_pilot_handler(getattr(super(), "_vault_handler")(), self)

    def _sharing_handler(self) -> Any:
        from keeper_manifest.providers._commander.provider_helpers import _bind_pilot_handler

        return _bind_pilot_handler(getattr(super(), "_sharing_handler")(), self)

    def _gateway_ha_handler(self) -> Any:
        from keeper_manifest.providers._commander.provider_helpers import _bind_pilot_handler

        return _bind_pilot_handler(getattr(super(), "_gateway_ha_handler")(), self)

    def _pam_core_handler(self) -> PamCoreHandler:
        """Build a PamCoreHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time - class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.
        Module-gate callables resolve their targets from THIS module's
        globals at call time so both ``pam_core_mixin.<name>`` and
        ``commander_cli.<name>`` monkeypatch routes keep working.
        """
        from keeper_manifest.providers._commander.provider_helpers import _bind_pilot_handler

        return _bind_pilot_handler(
            PamCoreHandler(
                run_cmd=lambda args: self._run_cmd(args),
                run_enterprise_info_cmd=(
                    lambda args, *, command, **kw: self._run_enterprise_info_cmd(
                        args, command=command, **kw
                    )
                ),
                run_pam_gateway_in_process=lambda args: self._run_pam_gateway_in_process(args),
                get_keeper_params=lambda: self._get_keeper_params(),
                get_cached_keeper_params=lambda: self._keeper_params,
                refresh_tokenless_keeper_params=lambda: self._refresh_tokenless_keeper_params(),
                invalidate_keeper_params=lambda: self._invalidate_keeper_params(),
                with_keeper_session_refresh=lambda fn: self._with_keeper_session_refresh(fn),
                with_mc_context=lambda mc, fn: self._with_mc_context(mc, fn),
                get_manifest_source=lambda: self._manifest_source,
                get_manifest_name=lambda: self._manifest_name,
                get_apply_manifest_path=lambda: getattr(self, "_apply_manifest_path", None),
                set_folder_uid=lambda uid: setattr(self, "_folder_uid", uid),
                get_last_resolved_folder_uid=lambda: self.last_resolved_folder_uid,
                set_last_resolved_folder_uid=(
                    lambda uid: setattr(self, "last_resolved_folder_uid", uid)
                ),
                get_last_resolved_users_folder_uid=lambda: self.last_resolved_users_folder_uid,
                set_last_resolved_users_folder_uid=(
                    lambda uid: setattr(self, "last_resolved_users_folder_uid", uid)
                ),
                set_resolved_resources_folder_uid=(
                    lambda uid: setattr(self, "_resolved_resources_folder_uid", uid)
                ),
                get_provider_attr=lambda name: getattr(self, name, None),
                set_provider_attr=lambda name, value: setattr(self, name, value),
                clear_pam_config_rows_cache=lambda: (
                    delattr(self, "_pam_config_rows_cache")
                    if hasattr(self, "_pam_config_rows_cache")
                    else None
                ),
                discover_folder_uids=lambda: self._discover_folder_uids(),
                discover_sharing_rows=lambda: self._discover_sharing_rows(),
                apply_sharing_plan=(
                    lambda plan, *, dry_run, checkpoint: self._apply_sharing_plan(
                        plan, dry_run=dry_run, checkpoint=checkpoint
                    )
                ),
                apply_vault_plan=(
                    lambda plan, *, dry_run, checkpoint: self._apply_vault_plan(
                        plan, dry_run=dry_run, checkpoint=checkpoint
                    )
                ),
                apply_rotation_settings=(
                    lambda plan, live_records, *, pre_existing_uids=frozenset(), created_uids_by_ref=None: (
                        self._apply_rotation_settings(
                            plan,
                            live_records,
                            pre_existing_uids=pre_existing_uids,
                            created_uids_by_ref=created_uids_by_ref,
                        )
                    )
                ),
                apply_rotation_scripts=(
                    lambda live_records: self._apply_rotation_scripts(live_records)
                ),
                apply_resource_attachments=(
                    lambda live_records: self._apply_resource_attachments(live_records)
                ),
                apply_pam_user_saas_plugins=(
                    lambda plan, live_records: self._apply_pam_user_saas_plugins(plan, live_records)
                ),
                ensure_folder_exists=lambda path: self._ensure_folder_exists(path),
                ensure_shared_folder_exists=lambda path: self._ensure_shared_folder_exists(path),
                write_marker=lambda keeper_uid, marker: self._write_marker(keeper_uid, marker),
                share_folder_to_ksm_app=lambda **kw: self._share_folder_to_ksm_app(**kw),
                share_folder_to_grantee=lambda **kw: self._share_folder_to_grantee(**kw),
                gateway_bound_app_name=lambda row: self._gateway_bound_app_name(row),
                create_ksm_app=lambda app_name: self._create_ksm_app(app_name),
                ksm_app_rows=lambda: self._ksm_app_rows(),
                ksm_app_marker=lambda app_uid: self._ksm_app_marker(app_uid),
                ksm_app_share_rows=(
                    lambda app_uid, *, app_uid_ref: self._ksm_app_share_rows(
                        app_uid, app_uid_ref=app_uid_ref
                    )
                ),
                manifest_source_is_ai_agent=lambda plan: self._manifest_source_is_ai_agent(plan),
                manifest_source_is_nhi=lambda plan: self._manifest_source_is_nhi(plan),
                apply_privileged_access_plan=(
                    lambda plan, *, dry_run: self.apply_privileged_access_plan(
                        plan, dry_run=dry_run
                    )
                ),
                apply_workflow_plan=(
                    lambda plan, *, dry_run: self.apply_workflow_plan(plan, dry_run=dry_run)
                ),
                apply_saas_rotation_plan=(
                    lambda plan, *, dry_run: self.apply_saas_rotation_plan(plan, dry_run=dry_run)
                ),
                apply_pam_extended_plan=(
                    lambda plan, *, dry_run: self.apply_pam_extended_plan(plan, dry_run=dry_run)
                ),
                apply_epm_policy_plan=(
                    lambda plan, *, dry_run: self.apply_epm_policy_plan(plan, dry_run=dry_run)
                ),
                apply_ai_agent_plan=(
                    lambda plan, *, dry_run: self.apply_ai_agent_plan(plan, dry_run=dry_run)
                ),
                apply_nhi_plan=lambda plan, *, dry_run: self.apply_nhi_plan(plan, dry_run=dry_run),
                apply_gateway_ha_plan=(
                    lambda plan, *, dry_run, checkpoint=None: self.apply_gateway_ha_plan(
                        plan, dry_run=dry_run, checkpoint=checkpoint
                    )
                ),
                manifest_has_resource_entries=lambda: self._manifest_has_resource_entries(),
                discover=lambda: self.discover(),
                discover_enterprise=lambda **kw: self.discover_enterprise(**kw),
                synthetic_reference_configuration_record=(
                    lambda: self._synthetic_reference_configuration_record()
                ),
                keeper_uid_reference_pam_config_records=(
                    lambda: self._keeper_uid_reference_pam_config_records()
                ),
                resolve_pam_configuration_keeper_uid=(
                    lambda live, records: self._resolve_pam_configuration_keeper_uid(live, records)
                ),
                enrich_pam_remote_browser_dag_options=(
                    lambda records: self._enrich_pam_remote_browser_dag_options(records)
                ),
                enrich_pam_user_rotation_settings=(
                    lambda records: self._enrich_pam_user_rotation_settings(records)
                ),
                get_pam_rotation_state=lambda uid: self._get_pam_rotation_state(uid),
                pam_gateway_rows=lambda: self._pam_gateway_rows(),
                pam_config_rows=lambda: self._pam_config_rows(),
                apply_gateway_lifecycle_changes=(
                    lambda plan, changes, *, dry_run, checkpoint=None: (
                        self._apply_gateway_lifecycle_changes(
                            plan, changes, dry_run=dry_run, checkpoint=checkpoint
                        )
                    )
                ),
                apply_with_checkpoint=(
                    lambda fn, plan, *, dry_run, checkpoint: self._apply_with_checkpoint(
                        fn, plan, dry_run=dry_run, checkpoint=checkpoint
                    )
                ),
                pam_gateway_new=(
                    lambda name, ksm_app_name, node_id=None: self._pam_gateway_new(
                        name, ksm_app_name, node_id=node_id
                    )
                ),
                pam_gateway_edit=(
                    lambda *, gateway, name=None, node_id=None: self._pam_gateway_edit(
                        gateway=gateway, name=name, node_id=node_id
                    )
                ),
                pam_gateway_remove=lambda gateway: self._pam_gateway_remove(gateway),
                invalidate_pam_gateway_rows_cache=(
                    lambda: self._invalidate_pam_gateway_rows_cache()
                ),
                resolve_pam_config_by_keeper_uid=(
                    lambda keeper_uid: self._resolve_pam_config_by_keeper_uid(keeper_uid)
                ),
                ensure_reference_project_scaffold=(
                    lambda **kw: self._ensure_reference_project_scaffold(**kw)
                ),
                resolve_project_resources_folder=(
                    lambda project_name: self._resolve_project_resources_folder(project_name)
                ),
                pam_apply_manifest_shared_folder_permissions=(
                    lambda *, resources_uid, users_uid: (
                        self._pam_apply_manifest_shared_folder_permissions(
                            resources_uid=resources_uid, users_uid=users_uid
                        )
                    )
                ),
                all_gateways_reference_existing=lambda: self._all_gateways_reference_existing(),
                existing_gateway_for_import_payload=(
                    lambda payload, *, require_existing: self._existing_gateway_for_import_payload(
                        payload, require_existing=require_existing
                    )
                ),
                resolve_reference_configuration=(
                    lambda payload: self._resolve_reference_configuration(payload)
                ),
                extend_config_name_for_create=(
                    lambda payload: self._extend_config_name_for_create(payload)
                ),
                resolve_reference_gateway=lambda payload: self._resolve_reference_gateway(payload),
                declared_managed_pam_configuration=(
                    lambda **kw: self._declared_managed_pam_configuration(**kw)
                ),
                create_pam_configuration_for_existing_gateway=(
                    lambda *, gateway, shared_folder_uid, config_title=None: (
                        self._create_pam_configuration_for_existing_gateway(
                            gateway=gateway,
                            shared_folder_uid=shared_folder_uid,
                            config_title=config_title,
                        )
                    )
                ),
                resolve_project_scaffold_folders=(
                    lambda project_name: self._resolve_project_scaffold_folders(project_name)
                ),
                pam_gateway_rows_with_params=(
                    lambda params: self._pam_gateway_rows_with_params(params)
                ),
                pam_gateway_cache_attr=lambda target_mc: self._pam_gateway_cache_attr(target_mc),
                pam_gateway_rows_from_payload=(
                    lambda data: self._pam_gateway_rows_from_payload(data)
                ),
                ensure_keepercommander_version_for_apply=(
                    lambda: _ensure_keepercommander_version_for_apply()
                ),
                detect_unsupported_capabilities=(
                    lambda manifest, *, allow_nested_rotation=False: (
                        _detect_unsupported_capabilities(
                            manifest, allow_nested_rotation=allow_nested_rotation
                        )
                    )
                ),
                rotation_apply_is_enabled=lambda: _rotation_apply_is_enabled(),
                utc_timestamp=lambda: utc_timestamp(),
                to_pam_import_json=lambda source: to_pam_import_json(source),
                supports_pam_project_export=lambda: _supports_pam_project_export(),
                supports_rotation_info_json=lambda: _supports_rotation_info_json(),
            ),
            self,
        )

    # ------------------------------------------------------------------
    # Pure state/data helpers (kept here: tests patch/call them on the class)
    # ------------------------------------------------------------------

    def _manifest_has_resource_entries(self) -> bool:
        """True when ``manifest_source`` includes a non-empty ``resources`` list."""
        ms = self._manifest_source
        if not isinstance(ms, dict):
            return False
        resources = ms.get("resources")
        return isinstance(resources, list) and bool(resources)

    def _manifest_name_from_source(self) -> str | None:
        """Return the manifest's declared project/name value."""
        name = self._manifest_source.get("name") or self._manifest_source.get("project")
        return str(name) if isinstance(name, str) and name.strip() else None

    def _resolve_pam_configuration_keeper_uid(
        self, live: LiveRecord, records: list[LiveRecord]
    ) -> str | None:
        """Resolve manifest ``pam_configuration_uid_ref`` to a live pam_configuration UID."""
        marker = live.marker or {}
        uid_ref = marker.get("uid_ref")
        if not isinstance(uid_ref, str) or not uid_ref.strip():
            return None
        ms = self._manifest_source
        if not isinstance(ms, dict):
            return None
        pam_cfg_ref: str | None = None
        for res in ms.get("resources") or []:
            if isinstance(res, dict) and res.get("uid_ref") == uid_ref:
                pref = res.get("pam_configuration_uid_ref")
                if isinstance(pref, str) and pref.strip():
                    pam_cfg_ref = pref.strip()
                break
        if not pam_cfg_ref:
            return None
        for lr in records:
            if lr.resource_type != "pam_configuration":
                continue
            m = lr.marker or {}
            if m.get("uid_ref") == pam_cfg_ref:
                return str(lr.keeper_uid)
        return None

    def _reference_existing_keeper_uid_plan_warnings(self, manifest: Any) -> list[str]:
        """Warn at plan time when a reference_existing config UID is not live."""
        source = _manifest_source_dict(manifest)
        ref_configs = _reference_existing_pam_configs(source)
        if not ref_configs:
            return []

        try:
            live_config_uids = {row.get("config_uid") for row in self._pam_config_rows()}
        except CapabilityError:
            return []

        warnings: list[str] = []
        for config in ref_configs:
            uid = str(config.get("keeper_uid") or "").strip()
            if not uid or uid in live_config_uids:
                continue
            title = str(config.get("title") or config.get("uid_ref") or uid)
            warnings.append(
                f"reference_existing config '{title}' specifies keeper_uid '{uid}' "
                "which does not exist in the live tenant. Plan will fail at apply."
            )
        return warnings

    def _apply_with_checkpoint(
        self,
        fn: Any,
        plan: Any,
        *,
        dry_run: bool,
        checkpoint: Any | None,
    ) -> list[Any]:
        """Forward supported checkpoint plumbing and clear only after postconditions."""
        parameters = inspect.signature(fn).parameters
        accepts_checkpoint = "checkpoint" in parameters or any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()
        )
        pre_applied_refs = (
            frozenset(e.uid_ref for e in getattr(checkpoint, "entries", ()))
            if checkpoint is not None
            else frozenset()
        )
        result = (
            fn(plan, dry_run=dry_run, checkpoint=checkpoint)
            if accepts_checkpoint
            else fn(plan, dry_run=dry_run)
        )
        check = assert_outcomes_postconditions
        if check is _ORIGINAL_ASSERT_OUTCOMES_POSTCONDITIONS:
            check = outcome_helpers.assert_outcomes_postconditions
        check(result, dry_run=dry_run)
        outcome_helpers.assert_plan_actionable_outcomes_complete(
            plan, result, dry_run=dry_run, pre_applied_uid_refs=pre_applied_refs
        )
        if checkpoint and not dry_run:
            checkpoint.clear()
        return result

    def _maybe_resolve_project_resources_folder(self, project_name: str) -> str | None:
        """Read-only resolution; cached/explicit identities still need native proof."""
        if _manifest_source_is_vault(self._manifest_source) or _manifest_source_is_sharing(
            self._manifest_source
        ):
            return None
        cached_uid = getattr(self, "_resolved_resources_folder_uid", None)
        if cached_uid or self.last_resolved_folder_uid:
            resources_uid = cached_uid or self.last_resolved_folder_uid
            self._validate_pam_discovery_folders(
                [uid for uid in (resources_uid, self.last_resolved_users_folder_uid) if uid]
            )
            self._folder_uid = resources_uid
            self.last_resolved_folder_uid = resources_uid
            self._resolved_resources_folder_uid = resources_uid
            return resources_uid

        # For reference_existing PAM configs the PAM project folder in "PAM Environments"
        # was created by Commander during pam project import and is named after the
        # PAM config (e.g., "Healthcare - Core PAM"), NOT after the manifest name
        # (e.g., "acme-demo-healthcare-pam"). Using the manifest name causes discover()
        # to silently find nothing, making every plan show all resources as CREATE even
        # after a successful apply. BUG-33 fix: resolve via the existing config folder.
        ref_cfgs = _reference_existing_pam_configs(self._manifest_source)
        if ref_cfgs:
            if len(ref_cfgs) != 1:
                raise OwnershipError(reason="ambiguous PAM discovery reference configuration")
            ref_cfg_info = self._resolve_pam_config_by_keeper_uid(ref_cfgs[0]["keeper_uid"])
            existing_res_uid = ref_cfg_info.get("existing_resources_folder_uid") or ""
            existing_usr_uid = ref_cfg_info.get("existing_users_folder_uid") or ""
            if existing_res_uid:
                self._validate_pam_discovery_folders(
                    [uid for uid in (existing_res_uid, existing_usr_uid) if uid]
                )
                self._folder_uid = existing_res_uid
                self.last_resolved_folder_uid = existing_res_uid
                self._resolved_resources_folder_uid = existing_res_uid
                self.last_resolved_users_folder_uid = existing_usr_uid or None
                return existing_res_uid
            existing_res = ref_cfg_info.get("existing_resources_folder_title") or ""
            if not existing_res:
                raise CapabilityError(reason="PAM discovery reference resources folder unavailable")
            base_name = existing_res.removesuffix(" - Resources").strip()
            return self._resolve_project_resources_folder(base_name)
        try:
            return self._resolve_project_resources_folder(project_name)
        except CapabilityError:
            return None

    def _synthetic_reference_configuration_record(self) -> LiveRecord | None:
        """Build a synthetic LiveRecord for a reused reference PAM configuration."""
        if (multi_cfg_gap := pam_multiconfiguration_gap_reason(self._manifest_source)) is not None:
            raise CapabilityError(
                reason=multi_cfg_gap,
                resource_type="pam_configuration",
                next_action=PAM_MULTICONFIG_NEXT_ACTION,
            )
        raw_configs = self._manifest_source.get("pam_configurations")
        if not _uses_reference_existing(self._manifest_source):
            return None
        if (
            not isinstance(raw_configs, list)
            or len(raw_configs) != 1
            or not isinstance(raw_configs[0], dict)
            or raw_configs[0].get("mode") != "reference_existing"
        ):
            return None
        sole_cfg = raw_configs[0]
        project_name = self._manifest_name
        if not project_name:
            return None
        if not self.last_resolved_folder_uid and not self._maybe_resolve_project_resources_folder(
            project_name
        ):
            return None

        payload = to_pam_import_json(self._manifest_source)
        try:
            config = self._resolve_reference_configuration(payload)
        except CapabilityError:
            return None
        declared_uid = str(sole_cfg.get("keeper_uid") or sole_cfg.get("config_uid") or "").strip()
        resolved_uid = str(config.get("config_uid") or "").strip()
        if declared_uid and resolved_uid != declared_uid:
            raise CapabilityError(
                reason=(
                    f"resolved PAM configuration UID '{resolved_uid}' does not match "
                    f"declared keeper_uid '{declared_uid}'"
                ),
                resource_type="pam_configuration",
                next_action="update keeper_uid or verify the live PAM configuration binding",
            )
        declared_title = str(sole_cfg.get("title") or "").strip()
        resolved_name = str(config.get("config_name") or "").strip()
        if declared_title and resolved_name != declared_title:
            raise CapabilityError(
                reason=(
                    f"resolved PAM configuration title '{resolved_name}' does not match "
                    f"declared title '{declared_title}'"
                ),
                resource_type="pam_configuration",
                next_action="update pam_configurations[].title to match the live PAM configuration",
            )
        uid_ref = _pam_configuration_uid_ref(self._manifest_source)
        marker = encode_marker(
            uid_ref=uid_ref or resolved_name,
            manifest=project_name,
            resource_type="pam_configuration",
        )
        # Reflect the manifest's declared fields onto the synthetic payload so
        # the planner's field diff treats a reused reference config as noop.
        # We don't actually own the record - we're just asserting the caller
        # declared it identically to what's already in the vault.
        declared: dict[str, Any] = {}
        for key, value in sole_cfg.items():
            if key in {"uid_ref", "mode"}:
                continue
            declared[key] = value
        declared.setdefault("title", resolved_name)
        return LiveRecord(
            keeper_uid=resolved_uid,
            title=resolved_name,
            resource_type="pam_configuration",
            folder_uid=None,
            payload=declared,
            marker=marker,
        )

    def _keeper_uid_reference_pam_config_records(self) -> list[LiveRecord]:
        """Build synthetic LiveRecords for pam_configurations with mode=reference_existing + keeper_uid.

        These entries declare a pre-existing PAM configuration by its Keeper UID so
        that industry manifests can reference it via uid_ref without the planner
        trying to create it. The LiveRecord anchors the uid_ref → keeper_uid mapping
        for any resources that use pam_configuration_uid_ref.
        """
        project_name = self._manifest_name or "unknown"
        records: list[LiveRecord] = []
        for cfg in _reference_existing_pam_configs(self._manifest_source):
            uid_ref = cfg.get("uid_ref") or ""
            title = cfg.get("title") or uid_ref
            keeper_uid = cfg["keeper_uid"]
            marker = encode_marker(
                uid_ref=uid_ref,
                manifest=project_name,
                resource_type="pam_configuration",
            )
            records.append(
                LiveRecord(
                    keeper_uid=keeper_uid,
                    title=title,
                    resource_type="pam_configuration",
                    folder_uid=None,
                    payload={"title": title, "keeper_uid": keeper_uid},
                    marker=marker,
                )
            )
        return records

    # ── APPLY: REFERENCE RESOLUTION (pure glue over provider methods) ──────────
    def _invalidate_pam_gateway_rows_cache(self) -> None:
        for attr in tuple(vars(self)):
            if attr.startswith("_pam_gateway_rows_cache"):
                delattr(self, attr)

    def _all_gateways_reference_existing(self) -> bool:
        gateways = self._manifest_source.get("gateways")
        if not isinstance(gateways, list) or not gateways:
            return False
        return all(
            isinstance(gateway, Mapping)
            and gateway.get("mode", "reference_existing") == "reference_existing"
            for gateway in gateways
        )

    def _declared_gateway_uid_for_import(self, payload: dict[str, Any]) -> str:
        config = payload.get("pam_configuration") or {}
        if not isinstance(config, Mapping):
            return ""
        direct_uid = str(config.get("gateway_uid") or "").strip()
        if direct_uid:
            return direct_uid
        gateway_name = str(config.get("gateway_name") or "").strip()
        gateways = self._manifest_source.get("gateways") or []
        matched_uids: list[str] = []
        matched_count = 0
        for gateway in gateways:
            if not isinstance(gateway, Mapping):
                continue
            if gateway_name and str(gateway.get("name") or "").strip() != gateway_name:
                continue
            matched_count += 1
            keeper_uid = str(gateway.get("keeper_uid") or "").strip()
            if keeper_uid and keeper_uid not in matched_uids:
                matched_uids.append(keeper_uid)
        if len(matched_uids) > 1:
            raise OwnershipError(
                reason=(
                    f"manifest declares conflicting keeper_uid values for gateway "
                    f"'{gateway_name}': {', '.join(matched_uids)}"
                ),
            )
        if gateway_name and matched_count > 1 and matched_uids:
            raise OwnershipError(
                reason=(
                    f"manifest declares multiple gateways named '{gateway_name}' "
                    f"({matched_count} entries); cannot safely infer keeper_uid"
                ),
            )
        return matched_uids[0] if matched_uids else ""

    def _existing_gateway_for_import_payload(
        self,
        payload: dict[str, Any],
        *,
        require_existing: bool,
    ) -> dict[str, str] | None:
        config = payload.get("pam_configuration") or {}
        if not isinstance(config, Mapping):
            return None
        gateway_uid = self._declared_gateway_uid_for_import(payload)
        gateway_name = str(config.get("gateway_name") or "").strip()
        if not gateway_uid and not gateway_name:
            return None
        gateway_rows = self._pam_gateway_rows()
        if gateway_uid:
            row = _resolve_live_gateway_row(gateway_rows, gateway_uid=gateway_uid)
            if row is not None:
                return row
            raise CapabilityError(
                reason=f"gateway_uid '{gateway_uid}' not found in `keeper pam gateway list`",
                next_action="register the gateway first or update the manifest to a live gateway UID",
            )
        row = _resolve_live_gateway_row(gateway_rows, gateway_name=gateway_name)
        if row is not None:
            return row
        if require_existing:
            raise CapabilityError(
                reason=f"reference-existing gateway '{gateway_name}' not found in `keeper pam gateway list`",
                next_action="update the manifest to a real gateway name/keeper_uid or create the gateway first",
            )
        return None

    def _extend_config_name_for_create(self, payload: dict[str, Any]) -> str:
        config = payload.get("pam_configuration") or {}
        if isinstance(config, Mapping):
            name = str(config.get("title") or "").strip()
            if name:
                return name
        declared = self._declared_managed_pam_configuration()
        name = str(declared.get("title") or declared.get("uid_ref") or "").strip()
        if name:
            return name
        raise CapabilityError(
            reason="pam_configuration create requires title for pam project extend",
            next_action="set pam_configurations[].title before apply",
        )

    def _resolve_reference_gateway(self, payload: dict[str, Any]) -> dict[str, str]:
        """Resolve a manifest-declared reference gateway to live row data."""
        config = payload.get("pam_configuration") or {}
        gateway_name = str(config.get("gateway_name") or "").strip()
        try:
            gateway_row = self._existing_gateway_for_import_payload(
                payload,
                require_existing=True,
            )
        except CapabilityError as exc:
            ident = self._declared_gateway_uid_for_import(payload) or gateway_name
            raise CapabilityError(
                reason=f"reference-existing gateway '{ident}' not found in `keeper pam gateway list`",
                next_action="update the manifest to a real gateway name/keeper_uid or create the gateway first",
            ) from exc
        if gateway_row is None:
            raise CapabilityError(
                reason="manifest does not declare a gateway for this PAM configuration",
                next_action="set pam_configurations[].gateway_uid_ref before apply",
            )
        return gateway_row

    def _declared_managed_pam_configuration(
        self,
        *,
        config_title: str | None = None,
        gateway_uid: str | None = None,
    ) -> dict[str, Any]:
        if (multi_cfg_gap := pam_multiconfiguration_gap_reason(self._manifest_source)) is not None:
            raise CapabilityError(
                reason=multi_cfg_gap,
                resource_type="pam_configuration",
                next_action=PAM_MULTICONFIG_NEXT_ACTION,
            )
        raw_configs = self._manifest_source.get("pam_configurations")
        configs = [
            config
            for config in (raw_configs or [])
            if isinstance(config, dict) and config.get("mode") != "reference_existing"
        ]
        if not configs:
            raise CapabilityError(
                reason="manifest has no managed pam_configuration to create",
                next_action="add pam_configurations[] with environment/title or use mode: reference_existing + keeper_uid",
            )
        sole = configs[0]
        if config_title:
            if str(sole.get("title") or sole.get("uid_ref") or "").strip() == config_title:
                return sole
            raise CapabilityError(
                reason=f"no managed pam_configuration matches title '{config_title}'",
                resource_type="pam_configuration",
                next_action="set pam_configurations[].title to match the target configuration",
            )
        if gateway_uid:
            declared_gw_uid = str(sole.get("gateway_uid") or "").strip()
            declared_gw_ref = str(sole.get("gateway_uid_ref") or "").strip()
            gw_uid_refs = {
                str(gw.get("uid_ref") or "").strip()
                for gw in (self._manifest_source.get("gateways") or [])
                if isinstance(gw, dict) and str(gw.get("keeper_uid") or "").strip() == gateway_uid
            }
            if declared_gw_uid == gateway_uid or (
                declared_gw_ref and declared_gw_ref in gw_uid_refs
            ):
                return sole
            if declared_gw_uid or declared_gw_ref:
                raise CapabilityError(
                    reason=f"no managed pam_configuration matches gateway '{gateway_uid}'",
                    resource_type="pam_configuration",
                    next_action="bind pam_configurations[].gateway_uid_ref to the target gateway",
                )
        return sole

    def _resolve_reference_configuration(self, payload: dict[str, Any]) -> dict[str, str]:
        """Resolve manifest-declared reference gateway/config names to live UIDs."""
        cfg = payload.get("pam_configuration") or {}
        if not isinstance(cfg, Mapping):
            cfg = {}
        config_uid = str(cfg.get("config_uid") or cfg.get("keeper_uid") or "").strip()
        config_name = str(cfg.get("title") or "").strip()
        gateway_name = str(cfg.get("gateway_name") or "").strip()
        gateway_uid = self._declared_gateway_uid_for_import(payload)
        declared_app_uid = str(cfg.get("app_uid") or cfg.get("ksm_app_uid") or "").strip()

        gateway_rows = self._pam_gateway_rows()
        config_rows = self._pam_config_rows()

        gateway_row, config_row = _resolve_reference_gateway_and_config(
            gateway_rows,
            config_rows,
            gateway_uid=gateway_uid,
            gateway_name=gateway_name,
            config_uid=config_uid,
            config_name=config_name,
            declared_app_uid=declared_app_uid,
        )

        if gateway_row is None:
            ident = gateway_uid or gateway_name
            if not ident:
                raise CapabilityError(
                    reason="manifest does not declare a gateway for this PAM configuration",
                    next_action="set pam_configurations[].gateway_uid_ref before apply",
                )
            raise CapabilityError(
                reason=f"reference-existing gateway '{ident}' not found in `keeper pam gateway list`",
                next_action="update the manifest to a real gateway name/keeper_uid or create the gateway first",
            )
        if config_row is None:
            raise CapabilityError(
                reason=(
                    f"reference-existing PAM configuration '{config_name or config_uid}' not found "
                    f"and no unique configuration was attached to gateway '{gateway_name or gateway_uid}'"
                ),
                next_action="update the manifest title or bind the gateway to exactly one PAM configuration",
            )
        return {
            "gateway_name": gateway_row["gateway_name"],
            "gateway_uid": gateway_row["gateway_uid"],
            "app_uid": gateway_row["app_uid"],
            "config_uid": config_row["config_uid"],
            "config_name": config_row["config_name"],
        }

    def _resolve_pam_config_by_keeper_uid(self, keeper_uid: str) -> dict[str, str]:
        """Resolve a PAM configuration to its live row data using its Keeper UID.

        Used when a manifest declares ``mode: reference_existing`` + ``keeper_uid``
        directly (no gateway name required). Returns the same shape dict as
        ``_resolve_reference_configuration`` so the apply flow can use ``pam project extend``.
        """
        gateway_rows = self._pam_gateway_rows()
        config_rows = self._pam_config_rows()
        config_row = _resolve_live_config_row(
            config_rows,
            config_uid=keeper_uid,
            label="pam_configuration",
        )
        if config_row is None:
            raise CapabilityError(
                reason=f"pam_configuration with keeper_uid='{keeper_uid}' not found in `keeper pam config list`",
                next_action=(
                    "ensure the PAM configuration exists and is accessible to the logged-in user; "
                    "run `keeper pam config list --format json` to inspect"
                ),
            )
        # Find the associated gateway for its app_uid (needed for scaffold sharing)
        gateway_uid = config_row.get("gateway_uid") or ""
        gateway_row = _resolve_live_gateway_row(
            gateway_rows,
            gateway_uid=gateway_uid,
            label="gateway",
        )
        if gateway_row is not None:
            linkage_issue = _check_pam_config_gateway_linkage(
                config_row,
                gateway_row,
                config_label=config_row.get("config_name") or keeper_uid,
            )
            if linkage_issue:
                raise OwnershipError(reason=linkage_issue)
        app_uid = gateway_row["app_uid"] if gateway_row else ""
        if not app_uid:
            LOGGER.warning(
                "pam_configuration keeper_uid='%s' has no linked gateway; "
                "shared folder KSM app sharing will be skipped",
                keeper_uid,
            )
        raw_sf_uid = config_row.get("shared_folder_uid", "") or ""
        raw_sf_title = config_row.get("shared_folder_title", "") or ""
        raw_sf_lower = raw_sf_title.lower()
        if raw_sf_lower.endswith(" - resources"):
            base_title = raw_sf_title[: -len(" - resources")]
            existing_resources_folder_title = raw_sf_title
            existing_users_folder_title = f"{base_title} - Users"
            existing_resources_folder_uid = raw_sf_uid
            existing_users_folder_uid = ""
            sibling_title = existing_users_folder_title
            primary_is_resources = True
        elif raw_sf_lower.endswith(" - users"):
            base_title = raw_sf_title[: -len(" - users")]
            existing_users_folder_title = raw_sf_title
            existing_resources_folder_title = f"{base_title} - Resources"
            existing_users_folder_uid = raw_sf_uid
            existing_resources_folder_uid = ""
            sibling_title = existing_resources_folder_title
            primary_is_resources = False
        else:
            existing_users_folder_uid = raw_sf_uid
            existing_users_folder_title = raw_sf_title
            existing_resources_folder_title = (
                raw_sf_title.replace(" - Users", " - Resources")
                if raw_sf_title.endswith(" - Users")
                else raw_sf_title.replace(" - users", " - Resources")
            )
            existing_resources_folder_uid = ""
            sibling_title = (
                existing_resources_folder_title
                if existing_resources_folder_title != raw_sf_title
                else ""
            )
            primary_is_resources = False

        if raw_sf_uid and sibling_title:
            try:
                folder_info = _load_json(
                    self._run_cmd(["get", raw_sf_uid, "--format", "json"]),
                    command=f"get {raw_sf_uid} --format json",
                )
                parent_uid = ""
                if isinstance(folder_info, dict):
                    parent = folder_info.get("folder") or {}
                    if isinstance(parent, dict):
                        parent_uid = str(parent.get("uid") or "")
                    if not parent_uid:
                        parent_uid = str(folder_info.get("parent_uid") or "")
                ls_cmd = (
                    ["ls", parent_uid, "--format", "json"]
                    if parent_uid
                    else ["ls", "--format", "json"]
                )
                siblings = _load_json(
                    self._run_cmd(ls_cmd),
                    command=" ".join(ls_cmd),
                )
                if isinstance(siblings, list):
                    sibling_uid = _entry_uid_by_name(siblings, sibling_title) or ""
                    if not sibling_uid:
                        sibling_lower = sibling_title.lower()
                        for entry in siblings:
                            if (
                                isinstance(entry, dict)
                                and str(entry.get("name") or "").lower() == sibling_lower
                                and entry.get("uid")
                            ):
                                sibling_uid = str(entry["uid"])
                                break
                    if sibling_uid:
                        if primary_is_resources:
                            existing_users_folder_uid = sibling_uid
                        else:
                            existing_resources_folder_uid = sibling_uid
            except CapabilityError:
                pass
        return {
            "gateway_name": gateway_row["gateway_name"] if gateway_row else "",
            "gateway_uid": gateway_uid,
            "app_uid": app_uid,
            "config_uid": config_row["config_uid"],
            "config_name": config_row["config_name"],
            # Include existing shared folder info so the apply flow can use the
            # PAM project's pre-existing folder names instead of inventing new ones
            # based on the manifest name. Handles both "... - Resources" and "... - Users"
            # symmetrically, including vault-root shared folders.
            "existing_users_folder_title": existing_users_folder_title,
            "existing_resources_folder_title": existing_resources_folder_title,
            "existing_users_folder_uid": existing_users_folder_uid,
            "existing_resources_folder_uid": existing_resources_folder_uid,
        }

    def _pam_gateway_cache_attr(self, target_mc: Any) -> str:
        if target_mc is None:
            return "_pam_gateway_rows_cache"
        suffix = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in str(target_mc))
        return f"_pam_gateway_rows_cache_{suffix}"

    def _pam_gateway_rows_from_payload(self, data: Any) -> list[dict[str, str]]:
        if isinstance(data, dict):
            items = data.get("gateways") or []
        else:
            items = []
        rows: list[dict[str, str]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            rows.append(
                {
                    "gateway_uid": str(item.get("gateway_uid") or ""),
                    "gateway_name": str(item.get("gateway_name") or ""),
                    "app_uid": str(item.get("ksm_app_uid") or item.get("app_uid") or ""),
                    "app_title": str(item.get("ksm_app_name") or item.get("app_title") or ""),
                    "status": str(item.get("status") or ""),
                }
            )
        return rows

    def _resolve_project_resources_folder(self, project_name: str) -> str:
        """Resolve and cache the resources shared folder UID for a PAM project."""
        return self._resolve_project_scaffold_folders(project_name)["resources_uid"]

    def _validate_pam_discovery_folders(self, folder_uids: list[str]) -> Any:
        return self._pam_core_handler().validate_pam_discovery_folders(folder_uids)

    # ------------------------------------------------------------------
    # Delegating methods (Commander-touching logic lives in the handler)
    # ------------------------------------------------------------------

    def discover(self) -> list[LiveRecord]:
        """Discover live records in the configured Commander folder scope."""
        return self._pam_core_handler().discover()

    def discover_trashed_records(self) -> list[dict[str, Any]]:
        """Return verified Keeper Trash entries; raise ``CapabilityError`` if unavailable."""
        return self._pam_core_handler().discover_trashed_records()

    def discover_managed_companies(self) -> list[dict[str, Any]]:
        """Load managed companies via in-process ``api.query_enterprise`` (MSP admin)."""
        return self._pam_core_handler().discover_managed_companies()

    def discover_ksm_state(self) -> dict[str, list[dict[str, Any]]]:
        """Load SDK-owned KSM applications from Commander app-list output."""
        return self._pam_core_handler().discover_ksm_state()

    def discover_enterprise(self, *, mc_params: Any | None = None) -> dict[str, Any]:
        """Load enterprise nodes/users/roles/teams via Commander ``enterprise-info``.

        When ``mc_params`` is provided (typically by
        :meth:`discover_enterprise_for_target_mc` via ``_with_mc_context``
        for ``keeper-enterprise.v1`` manifests with ``target_mc`` set), the
        in-process ``EnterpriseInfoCommand`` runs against the
        managed-company-scoped ``KeeperParams`` so plan-time discover
        sees the MC tenant's enterprise tree, not the MSP parent's.
        Without ``mc_params`` the call uses MSP-direct/cached params,
        preserving the legacy contract for non-target_mc paths.
        """
        return self._pam_core_handler().discover_enterprise(mc_params=mc_params)

    def discover_enterprise_for_target_mc(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Discover enterprise tree, optionally inside a managed-company switch context.

        Plan-path helper that mirrors :meth:`apply_enterprise_plan`'s
        ``target_mc`` framing for the read side. When ``target_mc`` is
        truthy and ``dry_run`` is ``False``, wraps the inner discover in
        ``self._with_mc_context(target_mc, ...)`` so plan-time
        ``EnterpriseInfoCommand`` runs against the managed-company
        tenant via switched session params. Without these conditions
        (``target_mc`` unset, or dry-run requested) the call falls
        through to the legacy MSP/direct-scoped
        :meth:`discover_enterprise` and ``SwitchToMcCommand`` is not
        invoked - matching the dry-run short-circuit semantics of
        :meth:`apply_enterprise_plan`.

        Closes the target_mc framing gap where plan-time discover ran at
        MSP-parent session scope instead of the MC tenant scope:
        without this wrap, plan-time discover ran at MSP-parent session
        scope regardless of ``manifest.target_mc``, producing
        false-CREATE risks (when an MC owns a user with the manifest's
        email) and unconditional MSP-parent skip-row noise.
        """
        return self._pam_core_handler().discover_enterprise_for_target_mc(
            target_mc, dry_run=dry_run
        )

    def unsupported_capabilities(self, manifest: Any = None) -> list[str]:
        """Enumerate manifest-declared capabilities this provider cannot drive.

        Called by the CLI at plan / dry-run / apply time. Each item becomes a
        CONFLICT row in the plan so ``plan == apply --dry-run == apply``
        (DELIVERY_PLAN.md L94). Previously this ran only inside ``apply_plan``
        as a late-apply guard, producing green plans followed by red applies
        for the same input.

        ``manifest`` argument is accepted for protocol parity; the provider
        introspects its own ``self._manifest_source`` in practice.
        """
        source = manifest if manifest is not None else self._manifest_source
        hits = _detect_unsupported_capabilities(
            source,
            allow_nested_rotation=_rotation_apply_is_enabled(),
        )
        if pam_multiconfiguration_gap_reason(_manifest_source_dict(source)) is None:
            hits.extend(self._reference_existing_keeper_uid_plan_warnings(source))
        return hits

    def _enrich_pam_remote_browser_dag_options(self, records: list[LiveRecord]) -> None:
        """Merge DAG ``allowedSettings`` into discovered RBI ``pam_settings.options``."""
        return self._pam_core_handler().enrich_pam_remote_browser_dag_options(records)

    def _enrich_pam_user_rotation_settings(self, records: list[LiveRecord]) -> None:
        """Attach Commander rotation readback to discovered nested ``pamUser`` rows."""
        return self._pam_core_handler().enrich_pam_user_rotation_settings(records)

    def _get_pam_rotation_state(self, uid: str) -> dict[str, Any]:
        """Return Commander rotation settings for a PAM user record."""
        return self._pam_core_handler().get_pam_rotation_state(uid)

    def check_tenant_bindings(self, manifest: Any = None) -> list[str]:
        """Stage-5 online checks: verify every declared binding resolves.

        For each ``reference_existing`` gateway, confirm a live gateway with
        that name exists. For each PAM configuration declared in the manifest,
        confirm a live PAM configuration with the same title resolves and
        carries a valid ``shared_folder_uid`` + ``gateway_uid`` pairing.
        When a ``gateway_uid_ref`` is declared on a PAM configuration, verify
        the live config is actually paired with that gateway. When a gateway
        declares ``ksm_application_name``, verify the tenant's bound KSM app
        matches it or report that the CLI output cannot prove the binding.

        Each returned string is a human-readable binding failure ready for
        ``click.echo(..., err=True)`` and maps 1:1 to a stage-5 violation
        documented in ``docs/VALIDATION_STAGES.md``. Returning ``[]`` means
        stage-5 passed.

        Accepts either the typed :class:`Manifest` (preferred; used by the
        CLI) or the raw manifest dict (for SDK callers bypassing typed
        loading). One round-trip to ``pam gateway list`` + ``pam config list``
        per call; no caching - validate is short-lived.
        """
        return self._pam_core_handler().check_tenant_bindings(manifest)

    def _apply_gateway_lifecycle_changes(
        self,
        plan: Plan,
        changes: list[Change],
        *,
        dry_run: bool,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        """Apply gateway create/update/delete changes outside PAM project import."""
        return self._pam_core_handler().apply_gateway_lifecycle_changes(
            plan, changes, dry_run=dry_run, checkpoint=checkpoint
        )

    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply a plan through the manifest-family-specific Commander path."""
        return self._pam_core_handler().apply_plan(plan, dry_run=dry_run)

    def _ensure_reference_project_scaffold(
        self,
        *,
        project_name: str,
        gateway_app_uid: str,
        existing_resources_folder_name: str | None = None,
        existing_users_folder_name: str | None = None,
    ) -> dict[str, str]:
        """Create or locate PAM project shared folders and share them with the gateway KSM app."""
        return self._pam_core_handler().ensure_reference_project_scaffold(
            project_name=project_name,
            gateway_app_uid=gateway_app_uid,
            existing_resources_folder_name=existing_resources_folder_name,
            existing_users_folder_name=existing_users_folder_name,
        )

    def _pam_apply_manifest_shared_folder_permissions(
        self, *, resources_uid: str | None, users_uid: str | None
    ) -> None:
        """Apply manifest-declared per-user grants on the PAM project shared folders.

        Reads ``shared_folders.{resources,users}.permissions[]`` from
        ``_manifest_source`` and grants each entry via
        ``share-folder -a grant -e <name> -f -p <manage_records> -o <manage_users>``.

        Schema vs provider gap: ``pam-environment.v1`` has shipped with
        ``shared_folder_block.permissions[]`` (each row carrying
        ``name`` / ``manage_users`` / ``manage_records`` / ``can_edit``
        / ``can_share``) since the v1 manifest landed, and the Pydantic model
        in ``core/models.py::SharedFolderBlock`` parses it without error.
        The provider scaffold (``_ensure_reference_project_scaffold``) only
        shared the folders with the gateway KSM app - the per-user grants
        round-tripped through the parser and were dropped. This method closes
        the wire-through.

        Scope:

        - ``manage_records`` and ``manage_users`` map to ``-p`` and ``-o`` on
          ``share-folder grant``.
        - ``can_edit`` and ``can_share`` are folder-default record permissions
          (``-d`` / ``-s``) - they live on the parent ``shared_folder_block``
          itself, NOT per-user, and are applied at folder-create time via
          ``_create_shared_folder``. Per-user record-permission overrides are
          not supported by Commander's ``share-folder grant`` for user
          grantees; if a manifest carries those fields on a permission row
          we accept them through validation (schema-defined) but do not act
          on them here - adding them would silently mislead the operator
          since Commander would reject the argv combination.
        - A single failing grant emits a WARN and continues - apply does not
          abort because one bad row should not undo the other declarative
          grants or the gateway scaffold.
        """
        return self._pam_core_handler().pam_apply_manifest_shared_folder_permissions(
            resources_uid=resources_uid, users_uid=users_uid
        )

    def _create_pam_configuration_for_existing_gateway(
        self,
        *,
        gateway: dict[str, str],
        shared_folder_uid: str,
        config_title: str | None = None,
    ) -> None:
        """Create the declared PAM config without creating a duplicate gateway."""
        return self._pam_core_handler().create_pam_configuration_for_existing_gateway(
            gateway=gateway,
            shared_folder_uid=shared_folder_uid,
            config_title=config_title,
        )

    def _pam_gateway_rows_with_params(self, params: Any) -> list[dict[str, str]]:
        """Return gateway rows using MC-scoped KeeperParams from _with_mc_context."""
        return self._pam_core_handler().pam_gateway_rows_with_params(params)

    def _pam_gateway_rows(self) -> list[dict[str, str]]:
        """Return PAM gateway rows using Commander's JSON output (cached per session)."""
        return self._pam_core_handler().pam_gateway_rows()

    def _pam_config_rows(self) -> list[dict[str, str]]:
        """Return PAM configuration rows using Commander's JSON output (cached per session)."""
        return self._pam_core_handler().pam_config_rows()

    def _try_native_pam_project_export(
        self,
        project_uid: str,
        *,
        owned_only: bool = False,
    ) -> dict[str, Any] | None:
        """Try Commander's native PAM project export command."""
        if owned_only:
            return self._pam_core_handler().try_native_pam_project_export(
                project_uid, owned_only=True
            )
        return self._pam_core_handler().try_native_pam_project_export(project_uid)

    def _synthesise_pam_project_export(self, project_uid: str) -> dict[str, Any]:
        """Synthesize PAM project export JSON from folder listing records."""
        return self._pam_core_handler().synthesise_pam_project_export(project_uid)

    def _resolve_project_scaffold_folders(self, project_name: str) -> dict[str, str]:
        """Resolve and cache PAM project resources/users shared folder UIDs."""
        return self._pam_core_handler().resolve_project_scaffold_folders(project_name)

    # ── GATEWAY LIFECYCLE ──────────────────────────────────────────────────────
    def _pam_gateway_new(
        self,
        name: str,
        ksm_app_name: str,
        node_id: str | None = None,
    ) -> str:
        """Create a PAM gateway and optionally assign its enterprise node."""
        return self._pam_core_handler().pam_gateway_new(name, ksm_app_name, node_id=node_id)

    def _pam_gateway_edit(
        self,
        *,
        gateway: str,
        name: str | None = None,
        node_id: str | None = None,
    ) -> str:
        """Edit a PAM gateway's name or enterprise node."""
        return self._pam_core_handler().pam_gateway_edit(
            gateway=gateway, name=name, node_id=node_id
        )

    def _pam_gateway_remove(self, gateway: str) -> str:
        """Remove a PAM gateway by name or UID."""
        return self._pam_core_handler().pam_gateway_remove(gateway)

    # ── PROJECT EXPORT ─────────────────────────────────────────────────────────
    def export_pam_project_json(self, project_uid: str) -> dict[str, Any]:
        """Return Commander-shaped PAM project JSON, preferring probed native export."""
        native = self._try_native_pam_project_export(project_uid)
        if native is not None:
            return native
        LOGGER.debug("using synthesized PAM project export path for project %s", project_uid)
        return self._synthesise_pam_project_export(project_uid)


_PAMCoreMixin = _PamCoreMixin


__all__ = [
    "PamCoreHandler",
    "_PAMCoreMixin",
    "_PamCoreMixin",
    "_detect_unsupported_capabilities",
    "_ensure_keepercommander_version_for_apply",
    "_rotation_apply_is_enabled",
    "_supports_pam_project_export",
    "_supports_rotation_info_json",
    "to_pam_import_json",
    "utc_timestamp",
]
