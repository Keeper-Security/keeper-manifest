"""Handler for the workflow/EPM resource family of CommanderCliProvider.

Holds the Commander-touching workflow/EPM logic previously carried by
``keeper_manifest.providers._commander_mixins.workflow_epm._WorkflowEpmMixin``.
All provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.outcome_helpers import (
    noop_outcome as _noop_outcome,
)
from keeper_manifest.core.outcome_helpers import (
    outcome as _outcome,
)
from keeper_manifest.core.outcome_helpers import (
    reason_conflict_outcome as _reason_conflict_outcome,
)
from keeper_manifest.core.outcome_helpers import (
    skipped_kind_outcome as _skipped_kind_outcome,
)

try:
    from keeper_manifest.core.domains.policy.models_policy import (
        AUDIT_POLICY,
        commander_enforcement_flags_for_policy,
        policy_role_identifier,
        policy_upstream_gap_reason,
    )
except ImportError:
    AUDIT_POLICY = "audit"  # type: ignore[assignment]

    def commander_enforcement_flags_for_policy(*_: object, **__: object) -> dict:  # type: ignore[misc]
        return {}

    def policy_role_identifier(*_: object, **__: object) -> str:  # type: ignore[misc]
        return ""

    def policy_upstream_gap_reason(*_: object, **__: object) -> str | None:  # type: ignore[misc]
        return None


from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.workflow import (
    _workflow_command_kwargs,
    _workflow_dry_run_outcome,
    _workflow_record,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_discover import (
    _WorkflowEpmDiscoverMixin,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _read_workflow_records as _read_workflow_records,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _remember_workflow_apply_result as _remember_workflow_apply_result,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _workflow_approver_conflict_outcome as _workflow_approver_conflict_outcome,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _workflow_approver_delta as _workflow_approver_delta,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _workflow_approver_post_pass as _workflow_approver_post_pass,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _workflow_approver_post_pass_outcome as _workflow_approver_post_pass_outcome,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _workflow_inline_approvers as _workflow_inline_approvers,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _workflow_post_pass_uid as _workflow_post_pass_uid,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _workflow_result_uid as _workflow_result_uid,
)
from keeper_manifest.providers._commander_handlers._workflow_epm_helpers import (
    _workflow_synthetic_readback as _workflow_synthetic_readback,
)
from keeper_manifest.providers._commander_handlers.privileged_access import (
    PrivilegedAccessHandler,
    _collect_privileged_rows,
    _merge_privileged_row,
    _normalize_privileged_resource_type,
    _privileged_bool,
    _privileged_dict,
    _privileged_int,
    _privileged_str_list,
)
from keeper_manifest.providers._commander_handlers.privileged_access import (
    apply_privileged_access_plan as _privileged_apply_access_plan,
)
from keeper_manifest.providers._commander_handlers.privileged_access import (
    apply_privileged_group_membership as _privileged_apply_group_membership,
)
from keeper_manifest.providers._commander_handlers.privileged_access import (
    apply_privileged_user as _privileged_apply_user,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_agent_kit_m_plan as _bridge_apply_agent_kit_m_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_agent_memory_policy_plan as _bridge_apply_agent_memory_policy_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_agentic_skill_policy_plan as _bridge_apply_agentic_skill_policy_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_ai_agent_plan as _bridge_apply_ai_agent_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_ai_policy_plan as _bridge_apply_ai_policy_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_ai_token_plan as _bridge_apply_ai_token_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_cloud_jit_plan as _bridge_apply_cloud_jit_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_cspm_plan as _bridge_apply_cspm_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_db_access_plan as _bridge_apply_db_access_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_itsm_gate_plan as _bridge_apply_itsm_gate_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_mcp_allowlist_plan as _bridge_apply_mcp_allowlist_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_mcp_binding_plan as _bridge_apply_mcp_binding_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_nhi_plan as _bridge_apply_nhi_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_pipeline_env_plan as _bridge_apply_pipeline_env_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_pqc_plan as _bridge_apply_pqc_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_secret_scanner_plan as _bridge_apply_secret_scanner_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_slack_gate_plan as _bridge_apply_slack_gate_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_spiffe_plan as _bridge_apply_spiffe_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_trust_chain_plan as _bridge_apply_trust_chain_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
    apply_epm_policy_plan as _epm_apply_policy_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_jit import (
    apply_jit_access_plan as _jit_apply_access_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_jit import (
    apply_jit_release_rotation as _jit_apply_release_rotation,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_jit import (
    apply_jit_user_deprovision as _jit_apply_user_deprovision,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_jit import (
    apply_jit_user_provision as _jit_apply_user_provision,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_jit import (
    apply_jit_workflow_gate as _jit_apply_workflow_gate,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_saas import (
    apply_saas_rotation_plan as _saas_apply_rotation_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_uss import (
    apply_secrets_sync_plan as _uss_apply_secrets_sync_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    apply_connection_profile_m_plan as _connection_apply_profile_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    apply_workflow_gate_plan as _workflow_apply_gate_plan,
)
from keeper_manifest.providers.commander_cli import (
    _ensure_keepercommander_version_for_apply as _ensure_keepercommander_version_for_apply,
)
from keeper_manifest.providers.commander_cli import (
    _plan_changes,
    _ref_leaf,
)

# ---------------------------------------------------------------------------
# Module-level constants (moved from mixin)
# ---------------------------------------------------------------------------

_WORKFLOW_COMMAND_MODULE = "keepercommander.commands.workflow.config_commands"
_WORKFLOW_RESOURCE_TYPES = {
    "workflow",
    "workflow_config",
    "keeper_workflow",
}

_WORKFLOW_COMMANDS = {
    ChangeKind.CREATE: ("create", "WorkflowCreateCommand", True),
    ChangeKind.UPDATE: ("update", "WorkflowUpdateCommand", False),
    ChangeKind.DELETE: ("delete", "WorkflowDeleteCommand", False),
}

_UPGRADE_KEEPERCOMMANDER = (
    "upgrade keepercommander to 18.0.0+ and verify Commander session permissions"
)

# ---------------------------------------------------------------------------
# Module-level helpers (moved from mixin)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Type aliases for injected callables
# ---------------------------------------------------------------------------

GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
GetManifestSource = Callable[[], Any]
GetWorkflowApplyResult = Callable[[], "dict | None"]
SetWorkflowApplyResult = Callable[[dict], None]
Discover = Callable[[], list[LiveRecord]]
ApplyRoleEnforcements = Callable[..., Any]
EnsureCommanderVersion = Callable[[], None]


class WorkflowEpmHandler(_WorkflowEpmDiscoverMixin):
    """Commander plan/apply + discover helpers for the workflow/EPM resource family.

    Cross-method dispatch routes through injected provider-bound callables so
    monkeypatched provider methods stay effective, mirroring the historical
    mixin's dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        get_manifest_source: GetManifestSource,
        get_workflow_apply_result: GetWorkflowApplyResult,
        set_workflow_apply_result: SetWorkflowApplyResult,
        discover: Discover,
        apply_role_enforcements: ApplyRoleEnforcements,
        ensure_commander_version: EnsureCommanderVersion,
        get_folder_uid: Callable[[], str | None] | None = None,
        get_policy_manifest_name: Callable[[], str | None] | None = None,
        get_manifest_name: Callable[[], str | None] | None = None,
        run_cmd: Callable[[list[str]], str] | None = None,
        ensure_vault_synced: Callable[..., Any] | None = None,
        ensure_enterprise_queried: Callable[..., Any] | None = None,
        with_mc_context: Callable[[Any, Callable[[Any], Any]], Any] | None = None,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._get_manifest_source = get_manifest_source
        self._get_workflow_apply_result = get_workflow_apply_result
        self._set_workflow_apply_result = set_workflow_apply_result
        self._discover = discover
        self._apply_role_enforcements = apply_role_enforcements
        self._ensure_commander_version = ensure_commander_version
        self._get_folder_uid = get_folder_uid
        self._get_policy_manifest_name = get_policy_manifest_name
        self._get_manifest_name = get_manifest_name
        self._run_cmd_fn = run_cmd
        self._ensure_vault_synced_fn = ensure_vault_synced
        self._ensure_enterprise_queried_fn = ensure_enterprise_queried
        self._with_mc_context = with_mc_context
        self._privileged_access_handler = PrivilegedAccessHandler(
            get_keeper_params=get_keeper_params,
            with_keeper_session_refresh=with_keeper_session_refresh,
            ensure_commander_version=ensure_commander_version,
        )

    @property
    def privileged_access_handler(self) -> PrivilegedAccessHandler:
        """Delegate handler for keeper-privileged-access.v1 operations."""
        return self._privileged_access_handler

    # ------------------------------------------------------------------ #
    # Satellite-compat accessors                                           #
    # Satellite modules (workflow_epm_workflow.py etc.) call provider.*   #
    # with these names - expose them as passthrough properties/methods.   #
    # ------------------------------------------------------------------ #

    @property
    def _manifest_source(self) -> Any:
        """Satellite compat: provider._manifest_source → handler callable."""
        return self._get_manifest_source()

    @property
    def _folder_uid(self) -> str | None:
        """Satellite compat: dynamic folder scope forwarded from CommanderCliProvider."""
        return self._get_folder_uid() if self._get_folder_uid is not None else None

    @property
    def _policy_manifest_name(self) -> str | None:
        """Satellite compat: policy manifest name forwarded from CommanderCliProvider."""
        return (
            self._get_policy_manifest_name() if self._get_policy_manifest_name is not None else None
        )

    @property
    def _manifest_name(self) -> str | None:
        """Satellite compat: manifest name forwarded from CommanderCliProvider."""
        return self._get_manifest_name() if self._get_manifest_name is not None else None

    def _run_cmd(self, args: list[str]) -> str:
        """Satellite compat: CLI command runner forwarded from CommanderCliProvider."""
        if self._run_cmd_fn is None:
            raise CapabilityError(
                reason="Commander CLI command runner is unavailable on this handler",
                next_action="use a configured CommanderCliProvider session",
            )
        return self._run_cmd_fn(args)

    def _ensure_vault_synced(self, params: Any = None, *, force: bool = False) -> Any:
        if self._ensure_vault_synced_fn is not None:
            return self._ensure_vault_synced_fn(params, force=force)
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _ensure_vault_session_synced,
        )

        target = self._get_keeper_params() if params is None else params
        _ensure_vault_session_synced(target, force=force)
        return target

    def _ensure_enterprise_queried(self, params: Any = None, *, force: bool = False) -> Any:
        if self._ensure_enterprise_queried_fn is not None:
            return self._ensure_enterprise_queried_fn(params, force=force)
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _ensure_enterprise_session_queried,
        )

        target = self._get_keeper_params() if params is None else params
        _ensure_enterprise_session_queried(target, force=force)
        return target

    # Apply helpers                                                        #
    # ------------------------------------------------------------------ #

    def apply_workflow_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-workflow.v1`` rows through Commander ``pam workflow`` verbs."""
        outcomes: list[ApplyOutcome] = []
        command_classes: dict[str, Any] = {}
        _WF_MOD = "keepercommander.commands.workflow.config_commands"
        source = self._get_manifest_source()

        # Ensure params.record_cache is populated before Commander resolves record UIDs
        def _synced_get_params() -> Any:
            from keeper_manifest.providers._commander_facade import (
                keeper_api_module,  # noqa: PLC0415
            )
            from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                _coalesced_sync_down,
            )

            _km_api = keeper_api_module()

            params = self._get_keeper_params()
            try:
                _coalesced_sync_down(params, api_mod=_km_api)
            except (PermissionError, OwnershipError):
                raise
            except (CapabilityError, AttributeError, TypeError, OSError):
                pass  # Mock params in unit tests won't support sync_down; non-fatal
            return params

        plan_changes = _plan_changes(plan)
        workflow_uid_by_ref: dict[str, str] = {}
        for _ch in plan_changes:
            if _ch.resource_type not in _WORKFLOW_RESOURCE_TYPES:
                continue
            uid = (
                _ch.keeper_uid
                or _ch.after.get("record_uid_ref")
                or _ch.after.get("resource_uid_ref")
                or _ch.after.get("pam_config_uid_ref")
                or _ch.before.get("record_uid_ref")
                or _ch.before.get("resource_uid_ref")
                or _ch.before.get("pam_config_uid_ref")
                or ""
            )
            if uid and _ch.uid_ref:
                record_uid = _ref_leaf(uid, "keeper-vault:records:")
                workflow_uid_by_ref[_ch.uid_ref] = record_uid
                workflow_uid_by_ref[f"keeper-workflow:workflows:{_ch.uid_ref}"] = record_uid

        for change in plan_changes:
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(_reason_conflict_outcome(change))
                continue

            if change.resource_type == "workflow_approver":
                parent_ref = str(
                    change.after.get("workflow_uid_ref")
                    or change.before.get("workflow_uid_ref")
                    or ""
                )
                record_uid = workflow_uid_by_ref.get(parent_ref, "")
                if not record_uid:
                    outcomes.append(
                        _noop_outcome(
                            change,
                            {
                                "reason": (
                                    "workflow_approver: parent workflow_config keeper_uid "
                                    "not resolved; apply the workflow_config first"
                                )
                            },
                        )
                    )
                    continue

                email = str(change.after.get("email") or change.before.get("email") or "")
                emails = [email] if email else []
                if not emails:
                    outcomes.append(
                        _noop_outcome(change, {"reason": "workflow_approver: no email on approver"})
                    )
                    continue

                if change.kind not in (ChangeKind.CREATE, ChangeKind.DELETE):
                    outcomes.append(_skipped_kind_outcome(change, dry_run))
                    continue

                kwargs = {"record": record_uid, "user": emails}
                action = "create" if change.kind is ChangeKind.CREATE else "delete"
                if dry_run:
                    outcomes.append(
                        _outcome(
                            change,
                            "would_apply",
                            {"dry_run": True, "would": action, "kwargs": kwargs},
                            keeper_uid=record_uid,
                        )
                    )
                    continue

                if change.kind is ChangeKind.CREATE:
                    _run_commander_verb(
                        self._with_keeper_session_refresh,
                        self._get_keeper_params,
                        command_module=_WF_MOD,
                        command_name="WorkflowAddApproversCommand",
                        kwargs=kwargs,
                        change=change,
                        cache=command_classes,
                        cache_key="add_approver",
                        failure_label="workflow approver add",
                        next_action=(
                            "upgrade keepercommander to 18.0.0+ with WorkflowAddApproversCommand"
                        ),
                    )
                else:
                    _run_commander_verb(
                        self._with_keeper_session_refresh,
                        self._get_keeper_params,
                        command_module=_WF_MOD,
                        command_name="WorkflowDeleteApproversCommand",
                        kwargs=kwargs,
                        change=change,
                        cache=command_classes,
                        cache_key="delete_approver",
                        failure_label="workflow approver delete",
                        next_action=(
                            "upgrade keepercommander to 18.0.0+ with WorkflowDeleteApproversCommand"
                        ),
                    )
                outcomes.append(
                    _outcome(change, action, {"dry_run": False, "kwargs": kwargs}, keeper_uid=email)
                )
                continue

            if change.resource_type not in {"workflow", "workflow_config", "keeper_workflow"}:
                details: dict[str, Any] = {"dry_run": dry_run, "skipped": change.resource_type}
                if change.reason is not None:
                    details["reason"] = change.reason
                outcomes.append(_noop_outcome(change, details))
                continue

            if change.kind is ChangeKind.CREATE:
                kwargs = _workflow_command_kwargs(change, source, include_defaults=True)
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, kwargs, "create"))
                    outcomes.extend(
                        _workflow_approver_post_pass(
                            self._with_keeper_session_refresh,
                            self._get_keeper_params,
                            command_module=_WF_MOD,
                            change=change,
                            source=source,
                            command_result=None,
                            dry_run=True,
                            cache=command_classes,
                        )
                    )
                    continue
                command_result = _run_commander_verb(
                    self._with_keeper_session_refresh,
                    _synced_get_params,
                    command_module=_WF_MOD,
                    command_name="WorkflowCreateCommand",
                    kwargs=kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="create",
                    failure_label="keeper-workflow.v1 create",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                _remember_workflow_apply_result(
                    self._get_workflow_apply_result,
                    self._set_workflow_apply_result,
                    change,
                    source,
                    command_result,
                )
                outcomes.append(
                    _outcome(
                        change,
                        "create",
                        {"dry_run": False, "kwargs": kwargs},
                        keeper_uid=str(kwargs["record"]),
                    )
                )
                outcomes.extend(
                    _workflow_approver_post_pass(
                        self._with_keeper_session_refresh,
                        self._get_keeper_params,
                        command_module=_WF_MOD,
                        change=change,
                        source=source,
                        command_result=command_result,
                        dry_run=False,
                        cache=command_classes,
                    )
                )
                continue

            if change.kind is ChangeKind.UPDATE:
                kwargs = _workflow_command_kwargs(change, source, include_defaults=False)
                kwargs.pop("approver", None)
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, kwargs, "update"))
                    outcomes.extend(
                        _workflow_approver_post_pass(
                            self._with_keeper_session_refresh,
                            self._get_keeper_params,
                            command_module=_WF_MOD,
                            change=change,
                            source=source,
                            command_result=None,
                            dry_run=True,
                            cache=command_classes,
                        )
                    )
                    continue
                command_result = _run_commander_verb(
                    self._with_keeper_session_refresh,
                    _synced_get_params,
                    command_module=_WF_MOD,
                    command_name="WorkflowUpdateCommand",
                    kwargs=kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="update",
                    failure_label="keeper-workflow.v1 update",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(
                    _outcome(
                        change,
                        "update",
                        {"dry_run": False, "kwargs": kwargs},
                        keeper_uid=str(kwargs["record"]),
                    )
                )
                outcomes.extend(
                    _workflow_approver_post_pass(
                        self._with_keeper_session_refresh,
                        self._get_keeper_params,
                        command_module=_WF_MOD,
                        change=change,
                        source=source,
                        command_result=command_result,
                        dry_run=False,
                        cache=command_classes,
                    )
                )
                continue

            if change.kind is ChangeKind.DELETE:
                kwargs = {"record": _workflow_record(change)}
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, kwargs, "delete"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh,
                    self._get_keeper_params,
                    command_module=_WF_MOD,
                    command_name="WorkflowDeleteCommand",
                    kwargs=kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="delete",
                    failure_label="keeper-workflow.v1 delete",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(
                    _outcome(
                        change,
                        "delete",
                        {"dry_run": False, "kwargs": kwargs},
                        keeper_uid=str(kwargs["record"]),
                    )
                )
                continue

            outcomes.append(_skipped_kind_outcome(change, dry_run))
        return outcomes

    def apply_workflow_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``workflow-gate.v1`` rows through Commander ``pam workflow`` verbs."""
        return _workflow_apply_gate_plan(self, plan, dry_run=dry_run)

    def apply_connection_profile_m_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Apply ``pam-connection-profile.v1`` rows through Commander connection edit."""
        return _connection_apply_profile_plan(self, plan, dry_run=dry_run)

    def apply_saas_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-saas-rotation.v1`` rows through Commander ``pam action saas``."""
        return _saas_apply_rotation_plan(self, plan, dry_run=dry_run)

    def apply_secrets_sync_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-secrets-sync.v1`` rows through Commander ``pam universal-sync-config``."""
        return _uss_apply_secrets_sync_plan(self, plan, dry_run=dry_run)

    def apply_epm_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``epm-policy.v1`` / policy rows from ``keeper-epm.v1`` through PEDM."""
        return _epm_apply_policy_plan(self, plan, dry_run=dry_run)

    def _resolve_and_verify_policy_role_target(
        self,
        plan: Plan,
        change: Change,
        payload: Mapping[str, Any],
    ) -> str:
        """Resolve native role_id and verify enterprise sidecar ownership (Vector #13)."""
        from keeper_manifest.core.domains.vault._diff_helpers import (  # noqa: PLC0415
            _owned_by_current_manifest,
        )
        from keeper_manifest.providers._commander.enterprise import (  # noqa: PLC0415
            _is_valid_enterprise_sidecar_entry,
            _load_enterprise_ownership_index,
        )
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            enterprise_role_command_class,
        )
        from keeper_manifest.providers._commander_handlers._enterprise_discover import (  # noqa: PLC0415
            _ensure_enterprise_snapshot_for_role_enforcement,
        )
        from keeper_manifest.providers._commander_handlers._enterprise_helpers import (  # noqa: PLC0415
            _live_role_displayname,
        )

        try:
            enterprise_role_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-role --enforcement",
                exc=exc,
                reason=f"Commander EnterpriseRoleCommand is unavailable: {exc}",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "`enterprise-role --enforcement`"
                ),
            ) from exc

        params = self._get_keeper_params()
        if self._ensure_enterprise_queried_fn is not None:
            self._ensure_enterprise_queried_fn(params)
        _ensure_enterprise_snapshot_for_role_enforcement(
            params,
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
        )
        ent = getattr(params, "enterprise", None)
        if not isinstance(ent, Mapping) or not isinstance(ent.get("roles"), list):
            raise CapabilityError(
                reason="enterprise role native ID readback is unavailable for policy apply",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
        live_roles = ent["roles"]
        if any(
            not isinstance(r, Mapping)
            or (r.get("data") is not None and not isinstance(r.get("data"), Mapping))
            for r in live_roles
        ):
            raise CapabilityError(
                reason="enterprise role native ID readback is malformed for policy apply",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )

        def _role_id_text(value: Any) -> str:
            if value is None or isinstance(value, bool):
                return ""
            return str(value).strip()

        explicit_role_id = _role_id_text(payload.get("role_id"))
        explicit_role_name = str(payload.get("role_name") or "").strip()
        raw_role_ref = str(payload.get("role_uid_ref") or "").strip()
        stripped_ref = raw_role_ref
        for prefix in ("keeper-enterprise:roles:", "enterprise:roles:"):
            if stripped_ref.startswith(prefix):
                stripped_ref = stripped_ref[len(prefix) :]
                break

        matched_role: Mapping[str, Any]
        if explicit_role_id:
            id_matches = [
                r for r in live_roles if _role_id_text(r.get("role_id")) == explicit_role_id
            ]
            if len(id_matches) != 1:
                raise CapabilityError(
                    reason=f"enterprise role native ID {explicit_role_id!r} is missing or ambiguous",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                )
            matched_role = id_matches[0]
            if explicit_role_name:
                live_disp = _live_role_displayname(matched_role)
                if live_disp.casefold() != explicit_role_name.casefold():
                    raise CapabilityError(
                        reason=(
                            f"enterprise role native ID {explicit_role_id!r} displayname "
                            f"{live_disp!r} does not match declared role_name {explicit_role_name!r}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                    )
        elif explicit_role_name:
            folded = explicit_role_name.casefold()
            name_matches = [r for r in live_roles if _live_role_displayname(r).casefold() == folded]
            if len(name_matches) != 1:
                raise CapabilityError(
                    reason=(
                        f"policy role_name {explicit_role_name!r} matched {len(name_matches)} "
                        "live roles (expected exactly 1)"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                )
            matched_role = name_matches[0]
            target_id_check = _role_id_text(matched_role.get("role_id"))
            if any(
                _role_id_text(r.get("role_id")) != target_id_check
                and _role_id_text(r.get("role_id")).casefold() == folded
                for r in live_roles
            ):
                raise CapabilityError(
                    reason=(
                        f"policy role_name {explicit_role_name!r} collides with another role's "
                        "native role_id"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                )
        else:
            id_matches = [r for r in live_roles if _role_id_text(r.get("role_id")) == stripped_ref]
            folded = stripped_ref.casefold()
            name_matches = [r for r in live_roles if _live_role_displayname(r).casefold() == folded]
            distinct_ids = {_role_id_text(r.get("role_id")) for r in (*id_matches, *name_matches)}
            if len(distinct_ids) != 1:
                raise CapabilityError(
                    reason=(
                        f"policy role reference {stripped_ref!r} did not resolve to a unique "
                        "live enterprise role"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                )
            matched_role = id_matches[0] if id_matches else name_matches[0]

        target_role_id = _role_id_text(matched_role.get("role_id"))
        if not target_role_id:
            raise CapabilityError(
                reason="resolved enterprise role has empty native role_id",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
        if any(
            _role_id_text(r.get("role_id")) != target_role_id
            and _live_role_displayname(r).casefold() == target_role_id.casefold()
            for r in live_roles
        ):
            raise CapabilityError(
                reason=(
                    f"enterprise role native ID {target_role_id!r} collides with another "
                    "role displayname"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )

        manifest_name = (
            str(
                self._policy_manifest_name
                or (self._get_manifest_name() if self._get_manifest_name is not None else None)
                or getattr(plan, "manifest_name", None)
                or ""
            ).strip()
            or "keeper-enterprise"
        )
        index = _load_enterprise_ownership_index(params, manifest_name)
        entry = (index.get("roles") or {}).get(target_role_id)
        if not _is_valid_enterprise_sidecar_entry(
            target_role_id,
            entry,
            block="roles",
            params=params,
            manifest_name=manifest_name,
        ):
            raise CapabilityError(
                reason=(
                    f"enterprise_role {target_role_id!r} is not owned by manifest "
                    f"{manifest_name!r} in enterprise ownership sidecar"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
        marker = entry.get("marker") if isinstance(entry, Mapping) else None
        if not _owned_by_current_manifest(
            marker,
            uid_ref=str((entry or {}).get("uid_ref") or target_role_id),
            manifest_name=manifest_name,
            resource_type="enterprise_role",
        ):
            raise CapabilityError(
                reason=(
                    f"enterprise_role {target_role_id!r} ownership marker does not match "
                    f"manifest {manifest_name!r}"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
        return target_role_id

    def apply_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-policy.v1`` rows through enterprise role enforcements."""
        outcomes: list[ApplyOutcome] = []
        for change in _plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(_reason_conflict_outcome(change))
                continue

            if change.resource_type == AUDIT_POLICY:
                reason = policy_upstream_gap_reason(change.resource_type, change.title) or (
                    "audit-policy is upstream-gap on Commander 18.0.0"
                )
                if dry_run:
                    outcomes.append(
                        _outcome(change, "conflict", {"dry_run": True, "reason": reason})
                    )
                    continue
                raise CapabilityError(
                    reason=reason,
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "use `keeper-manifest validate` / mock provider for audit-policy scaffolds "
                        "until Commander exposes an audit policy writer"
                    ),
                )

            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                outcomes.append(_skipped_kind_outcome(change, dry_run))
                continue

            payload = change.before if change.kind is ChangeKind.DELETE else change.after
            role_identifier = policy_role_identifier(payload)
            if not role_identifier:
                raise CapabilityError(
                    reason=f"{change.resource_type} requires role_uid_ref, role_id, or role_name",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "set role_uid_ref to the target enterprise role ref, or provide "
                        "role_id / role_name for Commander apply"
                    ),
                )
            enforcement_flags = commander_enforcement_flags_for_policy(
                change.resource_type,
                payload,
                remove=change.kind is ChangeKind.DELETE,
            )
            if dry_run:
                outcomes.append(
                    _outcome(
                        change,
                        change.kind.value,
                        {
                            "dry_run": True,
                            "role": role_identifier,
                            "enforcements": enforcement_flags,
                        },
                        keeper_uid=change.keeper_uid or role_identifier,
                    )
                )
                continue
            if not enforcement_flags:
                outcomes.append(
                    _noop_outcome(
                        change,
                        {"dry_run": False, "role": role_identifier, "skipped": "empty"},
                        keeper_uid=change.keeper_uid or role_identifier,
                    )
                )
                continue
            verified_role_id = self._resolve_and_verify_policy_role_target(plan, change, payload)
            self._apply_role_enforcements(verified_role_id, enforcement_flags)
            outcomes.append(
                _outcome(
                    change,
                    change.kind.value,
                    {
                        "dry_run": False,
                        "role": verified_role_id,
                        "enforcements": enforcement_flags,
                    },
                    keeper_uid=change.keeper_uid or verified_role_id,
                )
            )
        return outcomes

    def apply_jit_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Backward-compatible alias for ``jit-access.v1`` apply dispatch."""
        return self.apply_jit_access_plan(plan, dry_run=dry_run)

    def apply_jit_access_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply ``jit-access.v1`` via the current PAM workflow workaround."""
        return _jit_apply_access_plan(self, plan, dry_run=dry_run)

    def apply_privileged_access_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply keeper-privileged-access.v1 rows via Commander pam access verbs."""
        return _privileged_apply_access_plan(self, plan, dry_run=dry_run)

    def apply_ai_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-ai-policy.v1`` rows to PAM DAG via ``keeper_ai_settings``."""
        return _bridge_apply_ai_policy_plan(self, plan, dry_run=dry_run)

    def apply_cloud_jit_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``cloud-jit.v1`` policies via PAM privileged access + workflow gates."""
        return _bridge_apply_cloud_jit_plan(self, plan, dry_run=dry_run)

    def apply_itsm_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``itsm-approval-gate.v1`` via Commander ``pam workflow`` with ``require_ticket``."""
        return _bridge_apply_itsm_gate_plan(self, plan, dry_run=dry_run)

    def apply_slack_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``slack-approval-gate.v1`` via Commander ``pam workflow`` + ``AuditAlertAddCommand``."""
        return _bridge_apply_slack_gate_plan(self, plan, dry_run=dry_run)

    def apply_db_access_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``db-access-policy.v1`` via ``PAMConnectionEditCommand`` and ``pam workflow``."""
        return _bridge_apply_db_access_plan(self, plan, dry_run=dry_run)

    def apply_pipeline_env_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``pipeline-ephemeral-environment.v1`` via KSM client token + PAM workflow."""
        return _bridge_apply_pipeline_env_plan(self, plan, dry_run=dry_run)

    def apply_mcp_binding_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``mcp-secrets-binding.v1`` via ``KSMCommand.add_app_share`` / ``remove_share``."""
        return _bridge_apply_mcp_binding_plan(self, plan, dry_run=dry_run)

    def apply_spiffe_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``spiffe-binding.v1`` workload bindings via KSM client registration."""
        return _bridge_apply_spiffe_plan(self, plan, dry_run=dry_run)

    def apply_ai_token_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``ai-token.v1`` via KSM client token registration."""
        return _bridge_apply_ai_token_plan(self, plan, dry_run=dry_run)

    def apply_pqc_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``pqc-policy.v1`` via Commander bridge."""
        return _bridge_apply_pqc_plan(self, plan, dry_run=dry_run)

    def apply_trust_chain_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``ai-agent-trust-chain.v1`` via Commander bridge."""
        return _bridge_apply_trust_chain_plan(self, plan, dry_run=dry_run)

    def apply_cspm_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``cspm-remediation.v1`` via Commander bridge."""
        return _bridge_apply_cspm_plan(self, plan, dry_run=dry_run)

    def apply_secret_scanner_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``secret-scanner-bridge.v1`` via Commander bridge."""
        return _bridge_apply_secret_scanner_plan(self, plan, dry_run=dry_run)

    def apply_agent_kit_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-agent-kit.v1`` via Commander bridge."""
        return _bridge_apply_agent_kit_m_plan(self, plan, dry_run=dry_run)

    def apply_agentic_skill_policy_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Apply ``agentic-skill-policy.v1`` via Commander bridge."""
        return _bridge_apply_agentic_skill_policy_plan(self, plan, dry_run=dry_run)

    def apply_agent_memory_policy_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Apply ``agent-memory-policy.v1`` via Commander bridge."""
        return _bridge_apply_agent_memory_policy_plan(self, plan, dry_run=dry_run)

    def apply_mcp_allowlist_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``mcp-server-allowlist.v1`` via Commander bridge."""
        return _bridge_apply_mcp_allowlist_plan(self, plan, dry_run=dry_run)

    def apply_ai_agent_plan(self, _plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``ai-agent.v1`` via KSM client + scope share bridge when target fields exist."""
        outcomes = _bridge_apply_ai_agent_plan(self, _plan, dry_run=dry_run)
        if outcomes is not None:
            return outcomes
        raise CapabilityError(
            reason=(
                "ai-agent.v1 declarative apply is unavailable: the schema aligns with "
                "Keeper NHI / AI governance roadmap work, but Commander has no lifecycle writer yet."
            ),
            next_action="use validate/plan/mock apply now; recheck when the Keeper AI Agent lifecycle writer ships",
        )

    def apply_nhi_plan(self, _plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``nhi-agent.v1`` via KSM client + scope share bridge when target fields exist."""
        outcomes = _bridge_apply_nhi_plan(self, _plan, dry_run=dry_run)
        if outcomes is not None:
            return outcomes
        raise CapabilityError(
            reason=(
                "nhi-agent.v1 declarative apply is unavailable: the schema aligns with "
                "Keeper NHI roadmap work, but Commander has no lifecycle writer yet."
            ),
            next_action="use validate/plan/mock apply now; recheck when the Keeper NHI lifecycle writer ships",
        )

    # ------------------------------------------------------------------ #
    # Sub-dispatch helpers used by satellite modules (pass self as proxy)  #
    # ------------------------------------------------------------------ #

    def _apply_jit_workflow_gate(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        _jit_apply_workflow_gate(self, change, dry_run, command_classes, outcomes)

    def _apply_jit_user_provision(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        _jit_apply_user_provision(self, change, dry_run, command_classes, outcomes)

    def _apply_jit_user_deprovision(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        _jit_apply_user_deprovision(self, change, dry_run, command_classes, outcomes)

    def _apply_jit_release_rotation(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        _jit_apply_release_rotation(self, change, dry_run, command_classes, outcomes)

    def _apply_privileged_user(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        _privileged_apply_user(self, change, dry_run, command_classes, outcomes)

    def _apply_privileged_group_membership(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        _privileged_apply_group_membership(self, change, dry_run, command_classes, outcomes)

    def _manifest_source_is_ai_agent(self, plan: object) -> bool:
        """True when ``manifest_source`` declares the AI capability manifest schema."""
        src = self._get_manifest_source()
        if src is None:
            return False
        if hasattr(src, "model_dump"):
            data = src.model_dump(mode="python", exclude_none=True, by_alias=True)
        elif isinstance(src, dict):
            data = src
        else:
            data = {}
        return data.get("schema") == "ai-agent.v1"

    def _manifest_source_is_nhi(self, plan: object) -> bool:
        """True when ``manifest_source`` declares the NHI capability manifest schema."""
        src = self._get_manifest_source()
        if src is None:
            return False
        if hasattr(src, "model_dump"):
            data = src.model_dump(mode="python", exclude_none=True, by_alias=True)
        elif isinstance(src, dict):
            data = src
        else:
            data = {}
        return data.get("schema") == "nhi-agent.v1"


__all__ = [
    "PrivilegedAccessHandler",
    "WorkflowEpmHandler",
    "_collect_privileged_rows",
    "_merge_privileged_row",
    "_normalize_privileged_resource_type",
    "_privileged_bool",
    "_privileged_dict",
    "_privileged_int",
    "_privileged_str_list",
]
