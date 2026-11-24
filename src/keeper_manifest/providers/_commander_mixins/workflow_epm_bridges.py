"""Direct Commander SDK bridges for workflow/PAM/KSM/DAG manifest families.

Wires declarative families onto existing ``keepercommander`` internal APIs
(``keeper_ai_settings``, ``workflow.config_commands``, ``pam_privileged_access``,
``tunnel_and_connections``, ``ksm``, ``enterprise_create_user`` / ``AuditAlertAddCommand``,
and ``nested_share_folder``) without requiring modifications to Commander itself.
"""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import outcome as _outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.workflow import _workflow_string_list
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    _CNAPP_MOD as _CNAPP_MOD,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    _apply_agent_identity_plan as _apply_agent_identity_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    _apply_cnapp_queue_item as _apply_cnapp_queue_item,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    _apply_generic_bridge_plan as _apply_generic_bridge_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_agent_kit_m_plan as apply_agent_kit_m_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_agent_memory_policy_plan as apply_agent_memory_policy_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_agentic_skill_policy_plan as apply_agentic_skill_policy_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_ai_agent_plan as apply_ai_agent_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_ai_token_plan as apply_ai_token_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_cspm_plan as apply_cspm_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_mcp_allowlist_plan as apply_mcp_allowlist_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_mcp_binding_plan as apply_mcp_binding_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_nhi_plan as apply_nhi_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_pipeline_env_plan as apply_pipeline_env_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_pqc_plan as apply_pqc_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_secret_scanner_plan as apply_secret_scanner_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_spiffe_plan as apply_spiffe_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_trust_chain_plan as apply_trust_chain_plan,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_agent_kit_m as discover_agent_kit_m,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_agent_memory_policy as discover_agent_memory_policy,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_agentic_skill_policy as discover_agentic_skill_policy,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_ai_agent as discover_ai_agent,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_ai_token as discover_ai_token,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_cspm as discover_cspm,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_mcp_allowlist as discover_mcp_allowlist,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_mcp_binding as discover_mcp_binding,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_nhi as discover_nhi,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_pipeline_env as discover_pipeline_env,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_pqc as discover_pqc,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_secret_scanner as discover_secret_scanner,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_spiffe as discover_spiffe,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    discover_trust_chain as discover_trust_chain,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_common import (
    _clean_ref as _clean_ref,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_common import (
    _config_uid as _config_uid,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_common import (
    _discover_from_record_cache as _discover_from_record_cache,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_common import (
    _hydrate_cold_vault_params as _hydrate_cold_vault_params,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_common import (
    _payload as _payload,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_common import (
    _target_record as _target_record,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers.commander_cli import _plan_changes, _source_dict

_WORKFLOW_MOD = "keepercommander.commands.workflow.config_commands"
_PRIVILEGED_ACCESS_MOD = "keepercommander.commands.pam_cloud.pam_privileged_access"
_CONNECTION_MOD = "keepercommander.commands.tunnel_and_connections"
_AUDIT_ALERT_MOD = "keepercommander.commands.audit_alerts"
_UPGRADE_MSG = "upgrade keepercommander to 18.1.9+ and verify Commander session permissions"


def discover_ai_policy(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read PAM DAG ``ai_settings`` for resources declared in ``keeper-ai-policy.v1``."""
    data = _source_dict(manifest_source)
    policies = data.get("policies") or []
    if not isinstance(policies, list) or not policies:
        return {"policies": []}
    try:
        ai_mod = importlib.import_module("keepercommander.commands.pam_import.keeper_ai_settings")
    except ImportError:
        return {"policies": []}
    params = provider._get_keeper_params()
    _hydrate_cold_vault_params(params)
    out: list[dict[str, Any]] = []
    for pol in policies:
        if not isinstance(pol, Mapping):
            continue
        res_uid = _clean_ref(
            pol.get("resource_uid") or pol.get("resource_uid_ref") or pol.get("record_uid")
        )
        cfg_uid = _config_uid(pol)
        if not (res_uid and cfg_uid):
            continue
        try:
            settings = ai_mod.get_resource_keeper_ai_settings(params, res_uid, cfg_uid)
            if isinstance(settings, Mapping) and settings:
                row = dict(pol)
                row.update(settings)
                out.append(row)
        except Exception:  # noqa: BLE001
            continue
    return {"policies": out}


def apply_ai_policy_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``keeper-ai-policy.v1`` rows to PAM DAG via ``keeper_ai_settings``."""
    outcomes: list[ApplyOutcome] = []
    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
            )
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(
                _outcome(change, "noop", {"dry_run": dry_run, "skipped": change.kind.value})
            )
            continue
        payload = _payload(change)
        res_uid = _target_record(change, payload)
        cfg_uid = _config_uid(payload)
        ai_settings = (
            dict(payload.get("ai_settings") or {})
            if isinstance(payload.get("ai_settings"), Mapping)
            else {
                "enabled": bool(payload.get("enabled", True)),
                "recording_required": bool(payload.get("recording_required", False)),
            }
        )
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "keeper-ai-policy.v1",
                        "would": change.kind.value,
                        "native": "keeper_ai_settings",
                        "resource_uid": res_uid,
                        "config_uid": cfg_uid,
                        "ai_settings": ai_settings,
                    },
                    keeper_uid=res_uid,
                )
            )
            continue
        if not (res_uid and cfg_uid):
            raise CapabilityError(
                reason="keeper-ai-policy.v1 Commander apply requires resource_uid and config_uid",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="set resource_uid (or record_uid) and config_uid on policies[]",
            )
        try:
            ai_mod = importlib.import_module(
                "keepercommander.commands.pam_import.keeper_ai_settings"
            )
        except ImportError as exc:
            raise CapabilityError(
                reason=f"keeper_ai_settings module unavailable: {exc}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            ) from exc

        def _run_ai_policy_op(
            ai_mod: Any = ai_mod,
            change: Change = change,
            res_uid: str = res_uid,
            cfg_uid: str = cfg_uid,
            ai_settings: dict[str, Any] = ai_settings,
        ) -> Any:
            params = provider._get_keeper_params()
            _hydrate_cold_vault_params(params)
            if change.kind is ChangeKind.DELETE:
                return ai_mod.remove_resource_keeper_ai_settings(params, res_uid, cfg_uid)
            return ai_mod.set_resource_keeper_ai_settings(params, res_uid, cfg_uid, ai_settings)

        provider._with_keeper_session_refresh(_run_ai_policy_op)
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": "keeper-ai-policy.v1",
                    "native": "keeper_ai_settings",
                    "resource_uid": res_uid,
                    "config_uid": cfg_uid,
                },
                keeper_uid=res_uid,
            )
        )
    return outcomes


def discover_cloud_jit(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read cloud JIT state via Commander privileged access / workflow discovery."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "policies",
        ("keeper_pam_uid_ref", "record_uid_ref", "resource_uid_ref", "record_uid", "uid_ref"),
    )


def apply_cloud_jit_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``cloud-jit.v1`` policies via PAM privileged access + workflow gates."""
    outcomes: list[ApplyOutcome] = []
    cache: dict[str, Any] = {}
    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        cfg_uid = _config_uid(payload)
        principal = str(
            payload.get("principal")
            or payload.get("username")
            or payload.get("role_arn")
            or payload.get("name")
            or change.title
            or ""
        )
        rec_uid = _target_record(change, payload)
        kwargs: dict[str, Any] = {
            "config_uid": cfg_uid,
            "username": principal,
            "save_record": True,
        }
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "cloud-jit.v1",
                        "would": change.kind.value,
                        "native": "pam access user provision",
                        "kwargs": kwargs,
                    },
                    keeper_uid=rec_uid or principal,
                )
            )
            continue
        if cfg_uid and principal:
            cmd_name = (
                "PAMAccessUserDeprovisionCommand"
                if change.kind is ChangeKind.DELETE
                else "PAMAccessUserProvisionCommand"
            )
            cmd_kwargs = (
                {"config_uid": cfg_uid, "username": principal, "force": True}
                if change.kind is ChangeKind.DELETE
                else kwargs
            )
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_PRIVILEGED_ACCESS_MOD,
                command_name=cmd_name,
                kwargs=cmd_kwargs,
                change=change,
                cache=cache,
                cache_key=cmd_name,
                failure_label=f"cloud-jit.v1 {change.kind.value}",
                next_action=_UPGRADE_MSG,
            )
        if rec_uid and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            max_dur = payload.get("max_duration_minutes") or 60
            wf_kwargs: dict[str, Any] = {
                "record": rec_uid,
                "approvals_needed": 1 if payload.get("approval_required", True) else 0,
                "checkout": True,
                "start_on_approval": True,
                "duration": f"{int(max_dur)}m",
            }
            approvers = _workflow_string_list(payload.get("approvers") or [])
            if approvers:
                wf_kwargs["approver"] = approvers
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_WORKFLOW_MOD,
                command_name="WorkflowCreateCommand"
                if change.kind is ChangeKind.CREATE
                else "WorkflowUpdateCommand",
                kwargs=wf_kwargs,
                change=change,
                cache=cache,
                cache_key=f"wf_{change.kind.value}",
                failure_label="cloud-jit.v1 workflow gate",
                next_action=_UPGRADE_MSG,
            )
            if payload.get("generate_temporary_credentials") or payload.get(
                "grant_temporary_access_token"
            ):
                cred_kwargs: dict[str, Any] = {
                    "record": rec_uid,
                    "duration_seconds": int(max_dur) * 60,
                    "save_record": bool(payload.get("save_record", True)),
                }
                if cfg_uid:
                    cred_kwargs["config"] = cfg_uid
                if payload.get("gateway_uid") or payload.get("gateway"):
                    cred_kwargs["gateway"] = str(
                        payload.get("gateway_uid") or payload.get("gateway")
                    )
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module="keepercommander.commands.pam_cloud.pam_cloud_credentials",
                    command_name="PAMCloudGenerateCredentialsCommand",
                    kwargs=cred_kwargs,
                    change=change,
                    cache=cache,
                    cache_key="PAMCloudGenerateCredentialsCommand",
                    failure_label="cloud-jit.v1 pam cloud generate-credentials",
                    next_action=_UPGRADE_MSG,
                )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {"dry_run": False, "family": "cloud-jit.v1", "kwargs": kwargs},
                keeper_uid=rec_uid or principal,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 3. itsm-approval-gate.v1 -> WorkflowCreateCommand (require_ticket=True)
# ---------------------------------------------------------------------------


def discover_itsm_gate(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read ITSM-gated PAM workflows."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "gates",
        ("record_uid_ref", "resource_uid_ref", "record_uid", "uid_ref"),
    )


def apply_itsm_gate_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``itsm-approval-gate.v1`` via Commander ``pam workflow`` with ``require_ticket=True``."""
    outcomes: list[ApplyOutcome] = []
    cache: dict[str, Any] = {}
    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        rec_uid = _target_record(change, payload)
        approvers = _workflow_string_list(payload.get("approvers") or payload.get("approver") or [])
        wf_kwargs: dict[str, Any] = {
            "record": rec_uid,
            "require_ticket": True,
            "require_reason": bool(payload.get("require_reason", True)),
            "approvals_needed": int(payload.get("approvals_needed") or max(1, len(approvers) or 1)),
            "checkout": True,
            "start_on_approval": True,
        }
        if approvers and change.kind is ChangeKind.CREATE:
            wf_kwargs["approver"] = approvers
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "itsm-approval-gate.v1",
                        "would": change.kind.value,
                        "native": "pam workflow",
                        "kwargs": wf_kwargs,
                    },
                    keeper_uid=rec_uid,
                )
            )
            continue
        if rec_uid:
            cmd_name = (
                "WorkflowDeleteCommand"
                if change.kind is ChangeKind.DELETE
                else (
                    "WorkflowCreateCommand"
                    if change.kind is ChangeKind.CREATE
                    else "WorkflowUpdateCommand"
                )
            )
            call_kwargs = {"record": rec_uid} if change.kind is ChangeKind.DELETE else wf_kwargs
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_WORKFLOW_MOD,
                command_name=cmd_name,
                kwargs=call_kwargs,
                change=change,
                cache=cache,
                cache_key=cmd_name,
                failure_label=f"itsm-approval-gate.v1 {change.kind.value}",
                next_action=_UPGRADE_MSG,
            )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {"dry_run": False, "family": "itsm-approval-gate.v1", "kwargs": wf_kwargs},
                keeper_uid=rec_uid,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 4. slack-approval-gate.v1 -> WorkflowCreateCommand + AuditAlertAddCommand
# ---------------------------------------------------------------------------


def discover_slack_gate(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read Slack-gated PAM workflows."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "gates",
        ("record_uid_ref", "resource_uid_ref", "record_uid", "uid_ref"),
    )


def _reconcile_slack_gate_alert_recipient(
    provider: Any,
    alert_mod: Any,
    *,
    target_alert_name: str,
    desired_alert_name: str,
    old_webhook_url: str,
    change: Change,
) -> tuple[str, str | None]:
    from keeper_manifest.core.redact import redact_command_output  # noqa: PLC0415
    from keeper_manifest.providers._commander_handlers.compliance import (  # noqa: PLC0415
        _reconcile_alert_webhook_recipient_dict,
    )
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _ensure_enterprise_session_queried,
    )

    mixin = getattr(alert_mod, "AuditSettingMixin", None)
    get_cfg = getattr(mixin, "get_alert_configuration", None) if mixin is not None else None
    if not callable(get_cfg):
        raise CapabilityError(
            reason="slack-approval-gate.v1 audit-alert preflight unavailable: AuditSettingMixin.get_alert_configuration missing",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=_UPGRADE_MSG,
        )

    extra_fn = getattr(provider, "_transport_extra_secrets", None)
    extra_secrets: tuple[str, ...] = (
        tuple(s for s in extra_fn() if isinstance(s, str) and s) if callable(extra_fn) else ()
    )

    def _scrub(msg: str) -> str:
        return redact_command_output(None, msg, extra_secrets=extra_secrets)

    get_params_fn = getattr(provider, "_get_keeper_params", None)
    if not callable(get_params_fn):
        raise CapabilityError(
            reason="slack-approval-gate.v1 audit-alert UPDATE requires an authenticated Keeper Commander session",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=_UPGRADE_MSG,
        )

    def _lookup() -> Mapping[str, Any]:
        try:
            params = get_params_fn()
            ensure_ent = getattr(provider, "_ensure_enterprise_queried", None)
            if callable(ensure_ent):
                ensure_ent(params)
            else:
                _ensure_enterprise_session_queried(params)
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(
                reason=f"slack-approval-gate.v1 enterprise session failed before UPDATE: {_scrub(str(exc))}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            ) from exc

        if params is None or getattr(params, "enterprise", None) is None:
            raise CapabilityError(
                reason="slack-approval-gate.v1 audit-alert UPDATE requires hydrated enterprise session",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            )

        invalidate = getattr(mixin, "invalidate_alerts", None)
        if callable(invalidate):
            invalidate()

        try:
            alert_obj = get_cfg(params, target_alert_name)
        except Exception as exc:  # noqa: BLE001
            msg = str(exc).lower()
            if "alerts with name" in msg or "use alert id" in msg or "multiple" in msg:
                raise CapabilityError(
                    reason=(
                        f"ambiguous slack-approval-gate.v1 audit-alert {target_alert_name!r}: "
                        "multiple alerts share the same name"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="deduplicate audit alerts in Keeper Commander before applying",
                ) from exc
            raise CapabilityError(
                reason=(
                    f"slack-approval-gate.v1 audit-alert {target_alert_name!r} "
                    f"lookup failed: {_scrub(str(exc))}"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            ) from exc

        if not isinstance(alert_obj, Mapping):
            raise CapabilityError(
                reason=f"slack-approval-gate.v1 audit-alert {target_alert_name!r} returned invalid state",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            )

        if (
            desired_alert_name
            and desired_alert_name.strip().casefold() != target_alert_name.strip().casefold()
        ):
            try:
                dest_obj = get_cfg(params, desired_alert_name)
            except Exception as exc:  # noqa: BLE001
                msg = str(exc).lower()
                if "not found" in msg:
                    dest_obj = None
                elif "alerts with name" in msg or "use alert id" in msg or "multiple" in msg:
                    raise CapabilityError(
                        reason=(
                            f"slack-approval-gate.v1 audit-alert rename collision for {desired_alert_name!r}: "
                            "multiple alerts already exist"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="deduplicate audit alerts in Keeper Commander before applying",
                    ) from exc
                else:
                    raise CapabilityError(
                        reason=(
                            f"slack-approval-gate.v1 destination audit-alert {desired_alert_name!r} "
                            f"lookup failed: {_scrub(str(exc))}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action=_UPGRADE_MSG,
                    ) from exc
            if isinstance(dest_obj, Mapping):
                src_id = alert_obj.get("id")
                dst_id = dest_obj.get("id")
                if src_id is None or dst_id is None or src_id != dst_id:
                    raise CapabilityError(
                        reason=(
                            f"slack-approval-gate.v1 audit-alert rename collision: "
                            f"alert {desired_alert_name!r} already exists"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="choose a unique gate name or remove the conflicting audit alert",
                    )

        return alert_obj

    refresh_fn = getattr(provider, "_with_keeper_session_refresh", None)
    alert_obj = refresh_fn(_lookup) if callable(refresh_fn) else _lookup()
    return _reconcile_alert_webhook_recipient_dict(
        alert_obj,
        target_alert_name=target_alert_name,
        desired_alert_name=desired_alert_name,
        old_webhook_url=old_webhook_url,
        family="slack-approval-gate.v1",
        change=change,
    )


def apply_slack_gate_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``slack-approval-gate.v1`` via Commander ``pam workflow`` + ``AuditAlertAddCommand``."""
    outcomes: list[ApplyOutcome] = []
    cache: dict[str, Any] = {}
    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        rec_uid = _target_record(change, payload)
        approvers = _workflow_string_list(
            payload.get("allowed_approvers") or payload.get("approvers") or []
        )
        wf_kwargs: dict[str, Any] = {
            "record": rec_uid,
            "approvals_needed": int(payload.get("min_approvals") or max(1, len(approvers) or 1)),
            "checkout": True,
            "start_on_approval": True,
            "require_reason": True,
        }
        if approvers and change.kind is ChangeKind.CREATE:
            wf_kwargs["approver"] = approvers
        webhook_url = str(payload.get("webhook_url") or "")
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "slack-approval-gate.v1",
                        "would": change.kind.value,
                        "native": "pam workflow",
                        "kwargs": wf_kwargs,
                    },
                    keeper_uid=rec_uid,
                )
            )
            continue
        alert_mod: Any = None
        alert_name = ""
        target_alert_name = ""
        recip_action = "add"
        recip_ident: str | None = None
        if webhook_url and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            alert_name = str(payload.get("name") or change.title or "slack-approval-gate")
            before_map = change.before if isinstance(change.before, Mapping) else {}
            target_alert_name = str(before_map.get("name") or alert_name)
            old_webhook_url = str(
                before_map.get("webhook_url") or before_map.get("webhook") or ""
            ).strip()
            alert_mod = importlib.import_module(_AUDIT_ALERT_MOD)
            if change.kind is ChangeKind.UPDATE and hasattr(alert_mod, "AuditAlertEdit"):
                recip_action, recip_ident = _reconcile_slack_gate_alert_recipient(
                    provider,
                    alert_mod,
                    target_alert_name=target_alert_name,
                    desired_alert_name=alert_name,
                    old_webhook_url=old_webhook_url,
                    change=change,
                )
        if rec_uid:
            cmd_name = (
                "WorkflowDeleteCommand"
                if change.kind is ChangeKind.DELETE
                else (
                    "WorkflowCreateCommand"
                    if change.kind is ChangeKind.CREATE
                    else "WorkflowUpdateCommand"
                )
            )
            call_kwargs = {"record": rec_uid} if change.kind is ChangeKind.DELETE else wf_kwargs
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_WORKFLOW_MOD,
                command_name=cmd_name,
                kwargs=call_kwargs,
                change=change,
                cache=cache,
                cache_key=cmd_name,
                failure_label=f"slack-approval-gate.v1 {change.kind.value}",
                next_action=_UPGRADE_MSG,
            )
        if (
            webhook_url
            and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
            and alert_mod is not None
        ):
            if change.kind is ChangeKind.UPDATE and hasattr(alert_mod, "AuditAlertEdit"):
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_AUDIT_ALERT_MOD,
                    command_name="AuditAlertEdit",
                    kwargs={"target": target_alert_name, "name": alert_name},
                    change=change,
                    cache=cache,
                    cache_key="AuditAlertEdit",
                    failure_label="slack-approval-gate.v1 webhook alert",
                    next_action=_UPGRADE_MSG,
                )
            else:
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_AUDIT_ALERT_MOD,
                    command_name="AuditAlertAdd",
                    kwargs={"name": alert_name},
                    change=change,
                    cache=cache,
                    cache_key="AuditAlertAdd",
                    failure_label="slack-approval-gate.v1 webhook alert",
                    next_action=_UPGRADE_MSG,
                )
            if (
                hasattr(alert_mod, "AuditAlertRecipients")
                or getattr(alert_mod, "__file__", None) is not None
            ):
                recip_kwargs: dict[str, Any] = {
                    "target": alert_name,
                    "action": recip_action,
                    "name": f"{alert_name}-webhook",
                    "webhook": webhook_url,
                }
                if recip_action == "edit" and recip_ident is not None:
                    recip_kwargs["recipient"] = recip_ident
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_AUDIT_ALERT_MOD,
                    command_name="AuditAlertRecipients",
                    kwargs=recip_kwargs,
                    change=change,
                    cache=cache,
                    cache_key="AuditAlertRecipients",
                    failure_label="slack-approval-gate.v1 webhook recipient",
                    next_action=_UPGRADE_MSG,
                )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {"dry_run": False, "family": "slack-approval-gate.v1", "kwargs": wf_kwargs},
                keeper_uid=rec_uid,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 5. db-access-policy.v1 -> PAMConnectionEditCommand + WorkflowCreateCommand
# ---------------------------------------------------------------------------


def discover_db_access(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read DB access policies from target database records."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "rules",
        ("database_record_uid_ref", "record_uid_ref", "resource_uid_ref", "record_uid", "uid_ref"),
    )


def apply_db_access_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``db-access-policy.v1`` via ``PAMConnectionEditCommand`` and ``pam workflow``."""
    outcomes: list[ApplyOutcome] = []
    cache: dict[str, Any] = {}
    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        rec_uid = _target_record(change, payload)
        cfg_uid = _config_uid(payload)
        conn_kwargs: dict[str, Any] = {
            "record": rec_uid,
            "connections": "off" if change.kind is ChangeKind.DELETE else "on",
        }
        if cfg_uid:
            conn_kwargs["configuration"] = cfg_uid
        if payload.get("protocol") or payload.get("engine"):
            conn_kwargs["protocol"] = str(payload.get("protocol") or payload.get("engine"))
        if payload.get("port"):
            conn_kwargs["connections_override_port"] = int(payload["port"])
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "db-access-policy.v1",
                        "would": change.kind.value,
                        "native": "pam connection edit",
                        "kwargs": conn_kwargs,
                    },
                    keeper_uid=rec_uid,
                )
            )
            continue
        if rec_uid:
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_CONNECTION_MOD,
                command_name="PAMConnectionEditCommand",
                kwargs=conn_kwargs,
                change=change,
                cache=cache,
                cache_key="PAMConnectionEditCommand",
                failure_label=f"db-access-policy.v1 {change.kind.value}",
                next_action=_UPGRADE_MSG,
            )
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE) and (
                payload.get("approval_required") or payload.get("max_session_minutes")
            ):
                dur = payload.get("max_session_minutes") or 60
                wf_kwargs: dict[str, Any] = {
                    "record": rec_uid,
                    "approvals_needed": 1 if payload.get("approval_required") else 0,
                    "checkout": True,
                    "duration": f"{int(dur)}m",
                }
                if payload.get("require_mfa"):
                    wf_kwargs["require_mfa"] = True
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_WORKFLOW_MOD,
                    command_name="WorkflowCreateCommand"
                    if change.kind is ChangeKind.CREATE
                    else "WorkflowUpdateCommand",
                    kwargs=wf_kwargs,
                    change=change,
                    cache=cache,
                    cache_key="db_wf",
                    failure_label="db-access-policy.v1 workflow",
                    next_action=_UPGRADE_MSG,
                )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {"dry_run": False, "family": "db-access-policy.v1", "kwargs": conn_kwargs},
                keeper_uid=rec_uid,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 6. pipeline-ephemeral-environment.v1 -> KSMCommand + PAM workflow
# ---------------------------------------------------------------------------
