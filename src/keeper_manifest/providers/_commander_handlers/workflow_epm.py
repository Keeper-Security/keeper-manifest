"""Handler for the workflow/EPM resource family of CommanderCliProvider.

Holds the Commander-touching workflow/EPM logic previously carried by
``keeper_manifest.providers._commander_mixins.workflow_epm._WorkflowEpmMixin``.
All provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import contextlib
import io
import json
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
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
    from keeper_manifest.core.models_policy import (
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
    _workflow_approver_index,
    _workflow_command_kwargs,
    _workflow_dry_run_outcome,
    _workflow_record,
    _workflow_string_list,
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
from keeper_manifest.providers._commander_handlers.privileged_access import (
    discover_privileged_access as _privileged_discover_access,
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
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_agent_kit_m as _bridge_discover_agent_kit_m,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_agent_memory_policy as _bridge_discover_agent_memory_policy,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_agentic_skill_policy as _bridge_discover_agentic_skill_policy,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_ai_agent as _bridge_discover_ai_agent,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_ai_policy as _bridge_discover_ai_policy,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_ai_token as _bridge_discover_ai_token,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_cloud_jit as _bridge_discover_cloud_jit,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_cspm as _bridge_discover_cspm,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_db_access as _bridge_discover_db_access,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_itsm_gate as _bridge_discover_itsm_gate,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_mcp_allowlist as _bridge_discover_mcp_allowlist,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_mcp_binding as _bridge_discover_mcp_binding,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_nhi as _bridge_discover_nhi,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_pipeline_env as _bridge_discover_pipeline_env,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_pqc as _bridge_discover_pqc,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_secret_scanner as _bridge_discover_secret_scanner,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_slack_gate as _bridge_discover_slack_gate,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_spiffe as _bridge_discover_spiffe,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    discover_trust_chain as _bridge_discover_trust_chain,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
    apply_epm_policy_plan as _epm_apply_policy_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
    discover_epm_policies as _epm_discover_policies,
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
from keeper_manifest.providers._commander_mixins.workflow_epm_jit import (
    discover_jit_dag_settings as _jit_discover_dag_settings,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_saas import (
    apply_saas_rotation_plan as _saas_apply_rotation_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_saas import (
    discover_saas_rotation as _saas_discover_rotation,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_uss import (
    apply_secrets_sync_plan as _uss_apply_secrets_sync_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_uss import (
    discover_secrets_sync as _uss_discover_secrets_sync,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    _workflow_gate_manifest_rows,
    _workflow_gate_record_uid,
    _workflow_manifest_record_uid,
    _workflow_manifest_rows,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    apply_connection_profile_m_plan as _connection_apply_profile_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    apply_workflow_gate_plan as _workflow_apply_gate_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    discover_connection_profile_m as _connection_discover_profile,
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


def _read_workflow_records(
    session_refresh_fn: Any,
    get_params_fn: Any,
    *,
    record_uids: list[str],
    params_override: Any | None,
    resource_type: str,
    failure_label: str,
    ensure_commander_version: Callable[[], None],
) -> dict[str, dict[str, Any]]:
    if not record_uids:
        return {}

    ensure_commander_version()
    try:
        from keepercommander.commands.workflow.config_commands import (  # noqa: PLC0415
            WorkflowReadCommand,
        )
    except ImportError as exc:
        raise CapabilityError.from_command(
            command="WorkflowReadCommand",
            exc=exc,
            reason=f"Commander WorkflowReadCommand is unavailable: {exc}",
            resource_type=resource_type,
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc

    def _run() -> dict[str, dict[str, Any]]:
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _ensure_vault_session_synced,
        )

        params = params_override if params_override is not None else get_params_fn()
        _ensure_vault_session_synced(params)
        discovered: dict[str, dict[str, Any]] = {}
        for record_uid in record_uids:
            buf_out = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf_out):
                    result = WorkflowReadCommand().execute(
                        params,
                        record=record_uid,
                        format="json",
                    )
            except Exception as _wf_exc:
                # Record not found → workflow doesn't exist yet → plan will show CREATE
                _exc_msg = str(_wf_exc).lower()
                if "not found" in _exc_msg or "record" in _exc_msg:
                    continue
                raise
            raw = buf_out.getvalue().strip()
            if not raw and result is not None:
                if isinstance(result, str):
                    raw = result.strip()
                elif isinstance(result, Mapping):
                    discovered[record_uid] = dict(result)
                    continue
                else:
                    raw = json.dumps(result)
            if not raw:
                continue
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise CapabilityError.from_command(
                    command="WorkflowReadCommand",
                    exc=exc,
                    reason=f"Commander WorkflowReadCommand returned non-JSON output: {exc.msg}",
                    resource_type=resource_type,
                    next_action=(
                        "run `pam workflow read --format json <record_uid>` "
                        "and verify Commander 18.0.0+"
                    ),
                    context={"record_uid": record_uid, "stdout": raw[:500]},
                ) from exc
            if not isinstance(parsed, dict):
                raise CapabilityError.from_command(
                    command="WorkflowReadCommand",
                    reason="Commander WorkflowReadCommand returned non-object JSON",
                    resource_type=resource_type,
                    next_action="upgrade keepercommander to 18.0.0+",
                    context={"record_uid": record_uid},
                )
            discovered[record_uid] = parsed
        return discovered

    try:
        return session_refresh_fn(_run)
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError.from_command(
            command="WorkflowReadCommand",
            exc=exc,
            reason=f"{failure_label} discovery failed: {type(exc).__name__}: {exc}",
            resource_type=resource_type,
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc


def _workflow_inline_approvers(payload: Mapping[str, Any], source: Any) -> list[str]:
    raw = payload.get("approvers") or []
    index = _workflow_approver_index(source)
    out: list[str] = []
    for item in _workflow_string_list(raw):
        approver = index.get(item, item)
        if approver and approver not in out:
            out.append(approver)
    return out


def _workflow_approver_delta(change: Change, source: Any) -> tuple[list[str], list[str]]:
    before = _workflow_inline_approvers(change.before, source)
    after = _workflow_inline_approvers(change.after, source)
    to_add = [approver for approver in after if approver not in before]
    to_remove = [approver for approver in before if approver not in after]
    return to_add, to_remove


def _workflow_result_uid(result: Any) -> str | None:
    if isinstance(result, Mapping):
        for key in ("record_uid", "workflow_uid", "keeper_uid"):
            value = result.get(key)
            if value not in (None, ""):
                return _ref_leaf(str(value), "keeper-vault:records:")
    return None


def _workflow_synthetic_readback(
    change: Change,
    source: Any,
    command_result: Any,
) -> dict[str, Any]:
    record_uid = _workflow_record(change)
    approver_index = _workflow_approver_index(source)
    approvers: list[str] = []
    for raw in (
        change.after.get("approvers"),
        change.after.get("approver"),
        change.after.get("approver_emails"),
        change.after.get("approver_uid_refs"),
    ):
        for item in _workflow_string_list(raw):
            leaf = _ref_leaf(str(item), "keeper-workflow:approvers:")
            value = approver_index.get(item) or approver_index.get(leaf) or item
            if value and value not in approvers:
                approvers.append(value)

    approvals = change.after.get("approvals_needed")
    if change.after.get("requires_approval") is False:
        approvals = 0
    elif approvals is None and approvers:
        approvals = len(approvers)

    parameters: dict[str, Any] = {}
    if approvals is not None:
        parameters["approvals_needed"] = int(approvals)

    row: dict[str, Any] = {
        "record_uid": record_uid,
        "parameters": parameters,
        "approvers": [{"email": email} for email in sorted(approvers)],
    }
    created_uid = _workflow_result_uid(command_result)
    if not created_uid and isinstance(command_result, Mapping):
        raw_created_uid = command_result.get("created_uid")
        if raw_created_uid not in (None, ""):
            created_uid = str(raw_created_uid)
    if created_uid:
        row["created_uid"] = created_uid
    return row


def _remember_workflow_apply_result(
    get_cache: Callable[[], dict | None],
    set_cache: Callable[[dict], None],
    change: Change,
    source: Any,
    command_result: Any,
) -> None:
    row = _workflow_synthetic_readback(change, source, command_result)
    cache = get_cache()
    if not isinstance(cache, dict):
        cache = {}
        set_cache(cache)
    cache[str(row["record_uid"])] = row


def _workflow_post_pass_uid(change: Change, command_result: Any = None) -> str | None:
    result_uid = _workflow_result_uid(command_result)
    if result_uid:
        return result_uid
    if change.keeper_uid not in (None, ""):
        return _ref_leaf(str(change.keeper_uid), "keeper-vault:records:")
    for payload in (change.after, change.before):
        for key in (
            "record_uid_ref",
            "resource_uid_ref",
            "pam_config_uid_ref",
            "pam_configuration_uid_ref",
            "record_uid",
            "record",
        ):
            value = payload.get(key)
            if value not in (None, ""):
                return _ref_leaf(str(value), "keeper-vault:records:")
    return None


def _workflow_approver_conflict_outcome(change: Change) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=change.keeper_uid or "",
        action="conflict",
        details={
            "reason": "keeper-workflow.v1 approver post-pass requires a resolved workflow UID"
        },
    )


def _workflow_approver_post_pass_outcome(
    change: Change,
    *,
    record_uid: str,
    operation: str,
    kwargs: Mapping[str, Any],
    dry_run: bool,
    result: Any = None,
) -> ApplyOutcome:
    details: dict[str, Any] = {
        "dry_run": dry_run,
        "post_pass": "workflow_approvers",  # nosec B105
        "operation": operation,
        "kwargs": dict(kwargs),
    }
    if isinstance(result, Mapping) and result.get("idempotent") is True:
        details["idempotent"] = True
    if dry_run:
        details["would"] = operation
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=record_uid,
        action="would_apply" if dry_run else "update",
        details=details,
    )


def _workflow_approver_post_pass(
    session_refresh_fn: Any,
    get_params_fn: Any,
    *,
    command_module: str,
    change: Change,
    source: Any,
    command_result: Any,
    dry_run: bool,
    cache: dict[str, Any],
) -> list[ApplyOutcome]:
    to_add, to_remove = _workflow_approver_delta(change, source)
    if not to_add and not to_remove:
        return []

    record_uid = _workflow_post_pass_uid(change, command_result)
    if not record_uid:
        return [_workflow_approver_conflict_outcome(change)]

    outcomes: list[ApplyOutcome] = []
    operations = (
        (
            "add",
            to_add,
            "WorkflowAddApproversCommand",
            "add_approver_post_pass",
            "workflow approver add",
            "upgrade keepercommander to 18.0.0+ with WorkflowAddApproversCommand",
            ("already", "exists", "duplicate"),
        ),
        (
            "delete",
            to_remove,
            "WorkflowDeleteApproversCommand",
            "delete_approver_post_pass",
            "workflow approver delete",
            "upgrade keepercommander to 18.0.0+ with WorkflowDeleteApproversCommand",
            ("missing", "not found", "does not exist", "not configured"),
        ),
    )
    for (
        operation,
        approvers,
        command_name,
        cache_key,
        failure_label,
        next_action,
        hints,
    ) in operations:
        if not approvers:
            continue
        kwargs = {"record": record_uid, "user": approvers}
        result = None
        if not dry_run:
            result = _run_commander_verb(
                session_refresh_fn,
                get_params_fn,
                command_module=command_module,
                command_name=command_name,
                kwargs=kwargs,
                change=change,
                cache=cache,
                cache_key=cache_key,
                failure_label=failure_label,
                next_action=next_action,
                idempotent_error_hints=hints,
            )
        outcomes.append(
            _workflow_approver_post_pass_outcome(
                change,
                record_uid=record_uid,
                operation=operation,
                kwargs=kwargs,
                dry_run=dry_run,
                result=result,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# Type aliases for injected callables
# ---------------------------------------------------------------------------

GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
GetManifestSource = Callable[[], dict[str, Any]]
GetWorkflowApplyResult = Callable[[], "dict | None"]
SetWorkflowApplyResult = Callable[[dict], None]
Discover = Callable[[], list[LiveRecord]]
ApplyRoleEnforcements = Callable[..., Any]
EnsureCommanderVersion = Callable[[], None]


class WorkflowEpmHandler:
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

    def discover(self) -> list[Any]:
        """Satellite compat: provider.discover() → injected discover callable."""
        return self._discover()

    # ------------------------------------------------------------------ #
    # Discover helpers                                                     #
    # ------------------------------------------------------------------ #

    def discover_workflow_gates(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Read live workflow configs for record UIDs declared in ``workflow-gate.v1``."""
        record_uids: list[str] = []
        for row in _workflow_gate_manifest_rows(manifest_source):
            record_uid = _workflow_gate_record_uid(row)
            if record_uid and record_uid not in record_uids:
                record_uids.append(record_uid)
        if not record_uids:
            return {}

        return _read_workflow_records(
            self._with_keeper_session_refresh,
            self._get_keeper_params,
            record_uids=record_uids,
            params_override=params_override,
            resource_type="workflow_gate",
            failure_label="workflow-gate.v1",
            ensure_commander_version=self._ensure_commander_version,
        )

    def discover_workflows(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Read live workflow configs for record UIDs declared in ``keeper-workflow.v1``."""
        record_uids: list[str] = []
        for row in _workflow_manifest_rows(manifest_source):
            record_uid = _workflow_manifest_record_uid(row)
            if record_uid and record_uid not in record_uids:
                record_uids.append(record_uid)
        discovered = _read_workflow_records(
            self._with_keeper_session_refresh,
            self._get_keeper_params,
            record_uids=record_uids,
            params_override=params_override,
            resource_type="workflow_config",
            failure_label="keeper-workflow.v1",
            ensure_commander_version=self._ensure_commander_version,
        )
        cache = self._get_workflow_apply_result()
        if isinstance(cache, dict):
            for record_uid in record_uids:
                if record_uid in cache and record_uid not in discovered:
                    discovered[record_uid] = dict(cache[record_uid])
        return discovered

    def discover_privileged_access(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Read privileged IdP users/groups for declared PAM configurations."""
        return _privileged_discover_access(
            self,
            manifest_source,
            params_override=params_override,
        )

    def discover_epm_policies(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Read EPM policies via Commander PEDM and normalize for plan diffs."""
        return _epm_discover_policies(
            self,
            manifest_source,
            params_override=params_override,
        )

    def discover_epm_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Alias: delegate to discover_epm_policies for epm-policy.v1."""
        return self.discover_epm_policies(manifest_source)

    def discover_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Alias: delegate to discover_policies for keeper-policy.v1."""
        return self.discover_policies(manifest_source)

    def discover_policies(self, manifest_source: Any) -> dict[str, Any]:
        """Return live role enforcement flags keyed by role_id string."""
        _ = manifest_source
        try:
            params = self._get_keeper_params()
            from keeper_manifest.providers._commander_mixins._shared import (
                _hydrate_enterprise_session,
            )

            _hydrate_enterprise_session(params)
            enforcements = (getattr(params, "enterprise", None) or {}).get("role_enforcements", [])
        except Exception as exc:
            raise CapabilityError(
                reason=f"Commander policy discovery failed: {type(exc).__name__}: {exc}",
                next_action="run keeper login or provide a valid Commander/KSM login helper",
            ) from exc
        result: dict[str, Any] = {}
        for row in enforcements or []:
            role_id = row.get("role_id")
            flags = row.get("enforcements") or {}
            if role_id is not None:
                result[str(role_id)] = flags
        return result

    def discover_saas_rotation(self, manifest_source: Any) -> dict[str, Any]:
        """Return live SaaS rotation configs keyed by config_uid."""
        return _saas_discover_rotation(self, manifest_source)

    def discover_secrets_sync(self, manifest_source: Any) -> dict[str, Any]:
        """Return live Universal Secrets Sync configs keyed by network record UID."""
        return _uss_discover_secrets_sync(self, manifest_source)

    def discover_jit(self, manifest_source: Any) -> dict[str, Any]:
        """Discover live PAM JIT settings from PAM DAG when manifest_source has targets."""
        dag_settings = _jit_discover_dag_settings(self, manifest_source)
        if dag_settings is not None:
            return dag_settings
        raise CapabilityError(
            reason=(
                "jit-access discover requires Vendor PAM v0.2.0 JIT session list support "
                "(tracking: upstream-gap/jit-access). Commander currently has no "
                "`pam action jit --list` readback API."
            ),
            resource_type="jit-access.v1",
            next_action=("upgrade Commander/Vendor PAM once `pam action jit --list` is available"),
        )

    def discover_jit_access(self, manifest_source: Any) -> dict[str, Any]:
        """Discover live PAM JIT access policy sets from PAM DAG when manifest_source has targets."""
        dag_settings = _jit_discover_dag_settings(self, manifest_source)
        if dag_settings is not None:
            return dag_settings
        raise CapabilityError(
            reason=(
                "jit-access policy discover requires Vendor PAM v0.2.0 access-policy "
                "readback support (tracking: upstream-gap/jit-access). Commander "
                "currently has no `pam action jit-access` readback API."
            ),
            resource_type="jit-access.v1",
            next_action=("upgrade Commander/Vendor PAM once `pam action jit-access` is available"),
        )

    def discover_ai_agent(self, manifest_source: Any) -> dict[str, Any]:
        """Discover AI agent configurations from KSM/record_cache or raise when None."""
        discovered = _bridge_discover_ai_agent(self, manifest_source)
        if discovered is not None:
            return discovered
        raise CapabilityError(
            reason=(
                "ai-agent discover requires a Keeper AI Agent lifecycle API. "
                "Keeper NHI / AI governance roadmap work covers the target model; "
                "Commander 18.0.3 does not expose the declarative AI Agent readback API yet."
            ),
            resource_type="ai-agent.v1",
            next_action="track Keeper NHI / AI governance roadmap and recheck when the lifecycle writer ships",
        )

    def discover_nhi(self, manifest_source: Any) -> dict[str, Any]:
        """Discover NHI agent configurations from KSM/record_cache or raise when None."""
        discovered = _bridge_discover_nhi(self, manifest_source)
        if discovered is not None:
            return discovered
        raise CapabilityError(
            reason=(
                "nhi-agent discover requires a Keeper NHI PAM identity lifecycle API. "
                "Keeper NHI roadmap work covers inventory/governance, but Commander "
                "18.0.3 does not expose declarative NHI create/update/delete/readback yet."
            ),
            resource_type="nhi-agent.v1",
            next_action="track Keeper NHI roadmap and recheck when lifecycle/readback commands ship",
        )

    def discover_connection_profile_m(self, manifest_source: Any) -> dict[str, Any]:
        """Read manifest-scoped PAM connection settings from target resource records."""
        return _connection_discover_profile(self, manifest_source)

    def discover_ai_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Read PAM DAG ``ai_settings`` for resources declared in ``keeper-ai-policy.v1``."""
        return _bridge_discover_ai_policy(self, manifest_source)

    def discover_ai_policy_configuration(self, manifest_source: Any = None) -> dict[str, Any]:
        """Compatibility alias for ``live_state`` discovery of ``keeper-ai-policy.v1``."""
        source = self._get_manifest_source() if manifest_source is None else manifest_source
        return self.discover_ai_policy(source)

    def discover_cloud_jit(self, manifest_source: Any) -> dict[str, Any]:
        """Read cloud JIT state via Commander privileged access / workflow discovery."""
        return _bridge_discover_cloud_jit(self, manifest_source)

    def discover_itsm_gate(self, manifest_source: Any) -> dict[str, Any]:
        """Read ITSM-gated PAM workflows."""
        return _bridge_discover_itsm_gate(self, manifest_source)

    def discover_slack_gate(self, manifest_source: Any) -> dict[str, Any]:
        """Read Slack-gated PAM workflows."""
        return _bridge_discover_slack_gate(self, manifest_source)

    def discover_db_access(self, manifest_source: Any) -> dict[str, Any]:
        """Read DB access policies from target database records."""
        return _bridge_discover_db_access(self, manifest_source)

    def discover_pipeline_env(self, manifest_source: Any) -> dict[str, Any]:
        """Read pipeline ephemeral environments."""
        return _bridge_discover_pipeline_env(self, manifest_source)

    def discover_mcp_binding(self, manifest_source: Any) -> dict[str, Any]:
        """Read MCP secrets bindings via KSM state."""
        return _bridge_discover_mcp_binding(self, manifest_source)

    def discover_spiffe(self, manifest_source: Any) -> dict[str, Any]:
        """Read SPIFFE workload bindings."""
        return _bridge_discover_spiffe(self, manifest_source)

    def discover_ai_token(self, manifest_source: Any) -> dict[str, Any]:
        """Read AI tokens from KSM/record_cache."""
        return _bridge_discover_ai_token(self, manifest_source)

    def discover_ai_token_configuration(self, manifest_source: Any = None) -> dict[str, Any]:
        """Compatibility alias for ``live_state`` discovery of ``ai-token.v1``."""
        source = self._get_manifest_source() if manifest_source is None else manifest_source
        return self.discover_ai_token(source)

    def discover_pqc(self, manifest_source: Any) -> dict[str, Any]:
        """Read PQC policies from record_cache."""
        return _bridge_discover_pqc(self, manifest_source)

    def discover_trust_chain(self, manifest_source: Any) -> dict[str, Any]:
        """Read AI agent trust chains from record_cache."""
        return _bridge_discover_trust_chain(self, manifest_source)

    def discover_cspm(self, manifest_source: Any) -> dict[str, Any]:
        """Read CSPM remediation policies from record_cache."""
        return _bridge_discover_cspm(self, manifest_source)

    def discover_secret_scanner(self, manifest_source: Any) -> dict[str, Any]:
        """Read secret scanner bridges from record_cache."""
        return _bridge_discover_secret_scanner(self, manifest_source)

    def discover_agent_kit_m(self, manifest_source: Any) -> dict[str, Any]:
        """Read Keeper Agent Kit definitions from record_cache."""
        return _bridge_discover_agent_kit_m(self, manifest_source)

    def discover_agentic_skill_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Read agentic skill policies from record_cache."""
        return _bridge_discover_agentic_skill_policy(self, manifest_source)

    def discover_agent_memory_policy(self, manifest_source: Any) -> dict[str, Any]:
        """Read agent memory policies from record_cache."""
        return _bridge_discover_agent_memory_policy(self, manifest_source)

    def discover_mcp_allowlist(self, manifest_source: Any) -> dict[str, Any]:
        """Read MCP server allowlists from record_cache."""
        return _bridge_discover_mcp_allowlist(self, manifest_source)

    # ------------------------------------------------------------------ #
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
            from keepercommander import api as _km_api  # noqa: PLC0415

            from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                _coalesced_sync_down,
            )

            params = self._get_keeper_params()
            try:
                _coalesced_sync_down(params, api_mod=_km_api)
            except Exception:  # noqa: BLE001 - intentional broad catch: test/mocked Commander warmup fallback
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
            self._apply_role_enforcements(role_identifier, enforcement_flags)
            outcomes.append(
                _outcome(
                    change,
                    change.kind.value,
                    {
                        "dry_run": False,
                        "role": role_identifier,
                        "enforcements": enforcement_flags,
                    },
                    keeper_uid=change.keeper_uid or role_identifier,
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
