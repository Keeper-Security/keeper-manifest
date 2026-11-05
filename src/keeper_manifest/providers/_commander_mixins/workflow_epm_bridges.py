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
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers.commander_cli import _plan_changes, _ref_leaf, _source_dict

_WORKFLOW_MOD = "keepercommander.commands.workflow.config_commands"
_PRIVILEGED_ACCESS_MOD = "keepercommander.commands.pam_cloud.pam_privileged_access"
_CONNECTION_MOD = "keepercommander.commands.tunnel_and_connections"
_AUDIT_ALERT_MOD = "keepercommander.commands.enterprise_create_user"
_UPGRADE_MSG = "upgrade keepercommander to 18.1.9+ and verify Commander session permissions"


def _payload(change: Change) -> Mapping[str, Any]:
    raw = change.after if change.kind is not ChangeKind.DELETE else change.before
    return raw if isinstance(raw, Mapping) else {}


def _clean_ref(value: Any) -> str:
    text = str(value or "").strip()
    for prefix in (
        "keeper-vault:records:",
        "pam-environment:pam_configurations:",
        "keeper-ksm:apps:",
    ):
        text = _ref_leaf(text, prefix)
    return text


def _target_record(change: Change, payload: Mapping[str, Any]) -> str:
    for key in (
        "record_uid_ref",
        "resource_uid_ref",
        "database_record_uid_ref",
        "record_uid",
        "resource_uid",
        "record",
    ):
        val = payload.get(key)
        if val not in (None, ""):
            return _clean_ref(val)
    if change.keeper_uid:
        return _clean_ref(change.keeper_uid)
    return ""


def _config_uid(payload: Mapping[str, Any]) -> str:
    for key in (
        "pam_config_uid",
        "pam_config_uid_ref",
        "pam_configuration_uid_ref",
        "config_uid",
        "configuration_uid",
    ):
        val = payload.get(key)
        if val not in (None, ""):
            return _clean_ref(val)
    return ""


# ---------------------------------------------------------------------------
# 1. keeper-ai-policy.v1 -> keepercommander.commands.pam_import.keeper_ai_settings
# ---------------------------------------------------------------------------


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


def _discover_from_record_cache(
    provider: Any,
    manifest_source: Any,
    collection_key: str,
    uid_keys: tuple[str, ...],
) -> dict[str, Any]:
    """Match declared manifest items against ``params.record_cache`` when available."""
    data = _source_dict(manifest_source)
    items = data.get(collection_key) or []
    params = provider._get_keeper_params()
    record_cache = getattr(params, "record_cache", None)
    if not isinstance(items, list) or not isinstance(record_cache, Mapping) or not record_cache:
        return {}
    matched: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        for key in uid_keys:
            candidate = _clean_ref(item.get(key))
            if candidate and candidate in record_cache:
                row = dict(item)
                row["record_uid"] = candidate
                matched.append(row)
                break
    return {collection_key: matched} if matched else {}


# ---------------------------------------------------------------------------
# 2. cloud-jit.v1 -> PAMAccessUserProvisionCommand + WorkflowCreateCommand
# ---------------------------------------------------------------------------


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
        if webhook_url and change.kind is ChangeKind.CREATE:
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_AUDIT_ALERT_MOD,
                command_name="AuditAlertAddCommand",
                kwargs={
                    "name": str(payload.get("name") or change.title or "slack-approval-gate"),
                    "webhook": webhook_url,
                },
                change=change,
                cache=cache,
                cache_key="AuditAlertAddCommand",
                failure_label="slack-approval-gate.v1 webhook alert",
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


def discover_pipeline_env(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read pipeline ephemeral environments."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "environments",
        ("ksm_app_uid", "ksm_app_uid_ref", "app_uid", "uid_ref"),
    )


def apply_pipeline_env_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``pipeline-ephemeral-environment.v1`` via KSM client token + PAM workflow."""
    outcomes: list[ApplyOutcome] = []
    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        app_uid = _clean_ref(
            payload.get("ksm_app_uid") or payload.get("ksm_app_uid_ref") or payload.get("app_uid")
        )
        ttl_minutes = int(payload.get("ttl_minutes") or 60)
        client_name = str(payload.get("name") or change.title or change.uid_ref or "pipeline-env")
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "pipeline-ephemeral-environment.v1",
                        "would": change.kind.value,
                        "ksm_app_uid": app_uid,
                        "ttl_minutes": ttl_minutes,
                    },
                    keeper_uid=app_uid,
                )
            )
            continue
        if app_uid and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            ksm_mod: Any = importlib.import_module("keepercommander.commands.ksm")

            params = provider._get_keeper_params()
            provider._with_keeper_session_refresh(
                lambda params=params, app_uid=app_uid, client_name=client_name, ttl_minutes=ttl_minutes: (
                    ksm_mod.KSMCommand.add_client(
                        params,
                        app_name_or_uid=app_uid,
                        client_name=client_name,
                        unlock_ip=True,
                        first_access_expire_on=ttl_minutes,
                        access_expire_in_min=ttl_minutes,
                        count=1,
                    )
                )
            )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": "pipeline-ephemeral-environment.v1",
                    "ksm_app_uid": app_uid,
                    "ttl_minutes": ttl_minutes,
                },
                keeper_uid=app_uid,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 7. mcp-secrets-binding.v1 -> KSMCommand.add_app_share
# ---------------------------------------------------------------------------


def discover_mcp_binding(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read MCP secrets bindings via KSM state."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "servers",
        ("ksm_app_uid", "ksm_app_uid_ref", "app_uid", "uid_ref"),
    )


def apply_mcp_binding_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``mcp-secrets-binding.v1`` via ``KSMCommand.add_app_share`` / ``remove_share``."""
    outcomes: list[ApplyOutcome] = []
    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        app_uid = _clean_ref(
            payload.get("ksm_app_uid") or payload.get("ksm_app_uid_ref") or payload.get("app_uid")
        )
        secret_refs = [
            _clean_ref(r)
            for r in (
                payload.get("secret_uid_refs")
                or payload.get("record_uid_refs")
                or ([payload["record_uid"]] if payload.get("record_uid") else [])
            )
            if _clean_ref(r)
        ]
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "mcp-secrets-binding.v1",
                        "would": change.kind.value,
                        "ksm_app_uid": app_uid,
                        "secret_uids": secret_refs,
                    },
                    keeper_uid=app_uid,
                )
            )
            continue
        if app_uid and secret_refs:
            from keepercommander.commands.ksm import KSMCommand  # noqa: PLC0415

            params = provider._get_keeper_params()
            if change.kind is ChangeKind.DELETE:
                provider._with_keeper_session_refresh(
                    lambda params=params, app_uid=app_uid, secret_refs=secret_refs: (
                        KSMCommand.remove_share(params, app_uid, secret_refs)
                    )
                )
            else:
                is_editable = str(payload.get("access_mode") or "read").lower() in {
                    "write",
                    "read_write",
                    "edit",
                }
                provider._with_keeper_session_refresh(
                    lambda params=params, app_uid=app_uid, secret_refs=secret_refs, is_editable=is_editable: (
                        KSMCommand.add_app_share(
                            params,
                            secret_refs,
                            app_name_or_uid=app_uid,
                            is_editable=is_editable,
                        )
                    )
                )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": "mcp-secrets-binding.v1",
                    "ksm_app_uid": app_uid,
                    "secret_uids": secret_refs,
                },
                keeper_uid=app_uid,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 8. spiffe-binding.v1 -> KSMCommand client binding + SVID metadata
# ---------------------------------------------------------------------------


def discover_spiffe(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read SPIFFE bindings."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "rules",
        ("ksm_app_uid", "ksm_app_uid_ref", "app_uid", "uid_ref"),
    )


def apply_spiffe_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``spiffe-binding.v1`` workload bindings via KSM client registration."""
    outcomes: list[ApplyOutcome] = []
    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        spiffe_id = str(payload.get("spiffe_id") or change.title or change.uid_ref or "")
        app_uid = _clean_ref(
            payload.get("ksm_app_uid") or payload.get("ksm_app_uid_ref") or payload.get("app_uid")
        )
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "spiffe-binding.v1",
                        "would": change.kind.value,
                        "spiffe_id": spiffe_id,
                        "ksm_app_uid": app_uid,
                    },
                    keeper_uid=app_uid or spiffe_id,
                )
            )
            continue
        if app_uid and spiffe_id and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            ksm_mod: Any = importlib.import_module("keepercommander.commands.ksm")

            params = provider._get_keeper_params()
            provider._with_keeper_session_refresh(
                lambda params=params, app_uid=app_uid, spiffe_id=spiffe_id: (
                    ksm_mod.KSMCommand.add_client(
                        params,
                        app_name_or_uid=app_uid,
                        client_name=f"spiffe:{spiffe_id}",
                        unlock_ip=False,
                        first_access_expire_on=60,
                        access_expire_in_min=None,
                        count=1,
                    )
                )
            )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": "spiffe-binding.v1",
                    "spiffe_id": spiffe_id,
                    "ksm_app_uid": app_uid,
                },
                keeper_uid=app_uid or spiffe_id,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 9. nhi-agent.v1 & ai-agent.v1 -> KSMCommand client + share bridge
# ---------------------------------------------------------------------------


def discover_nhi(provider: Any, manifest_source: Any) -> dict[str, Any] | None:
    """Read NHI identity resources from KSM/record_cache when manifest_source is provided."""
    if manifest_source is None:
        return None
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "resources",
        ("credential_ref", "ksm_app_uid", "app_uid", "record_uid", "uid_ref"),
    )


def discover_ai_agent(provider: Any, manifest_source: Any) -> dict[str, Any] | None:
    """Read AI agent identity resources from KSM/record_cache when manifest_source is provided."""
    if manifest_source is None:
        return None
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "resources",
        ("credential_ref", "ksm_app_uid", "app_uid", "record_uid", "uid_ref"),
    )


def _apply_agent_identity_plan(
    provider: Any,
    plan: Plan,
    *,
    family: str,
    prefix: str,
    dry_run: bool = False,
) -> list[ApplyOutcome] | None:
    changes = _plan_changes(plan)
    has_real_target = any(
        any(
            k in _payload(c)
            for k in (
                "name",
                "type",
                "purpose",
                "credential_ref",
                "ksm_app_uid",
                "app_uid",
                "record_uid",
            )
        )
        for c in changes
    )
    if not dry_run and not has_real_target:
        return None
    outcomes: list[ApplyOutcome] = []
    for change in changes:
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        agent_name = str(payload.get("name") or change.title or change.uid_ref or prefix)
        app_uid = _clean_ref(
            payload.get("credential_ref")
            or payload.get("ksm_app_uid")
            or payload.get("app_uid")
            or payload.get("record_uid")
        )
        scope_refs = [_clean_ref(s) for s in (payload.get("scope") or []) if _clean_ref(s)]
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": family,
                        "would": change.kind.value,
                        "agent_name": agent_name,
                        "credential_uid": app_uid,
                        "scope_uids": scope_refs,
                    },
                    keeper_uid=app_uid or agent_name,
                )
            )
            continue
        if app_uid and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            ksm_mod: Any = importlib.import_module("keepercommander.commands.ksm")
            params = provider._get_keeper_params()
            provider._with_keeper_session_refresh(
                lambda params=params, app_uid=app_uid, agent_name=agent_name: (
                    ksm_mod.KSMCommand.add_client(
                        params,
                        app_name_or_uid=app_uid,
                        client_name=f"{prefix}:{agent_name}",
                        unlock_ip=False,
                        first_access_expire_on=60,
                        access_expire_in_min=None,
                        count=1,
                    )
                )
            )
            if scope_refs:
                provider._with_keeper_session_refresh(
                    lambda params=params, app_uid=app_uid, scope_refs=scope_refs: (
                        ksm_mod.KSMCommand.add_app_share(
                            params,
                            scope_refs,
                            app_name_or_uid=app_uid,
                            is_editable=False,
                        )
                    )
                )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": family,
                    "agent_name": agent_name,
                    "credential_uid": app_uid,
                    "scope_uids": scope_refs,
                },
                keeper_uid=app_uid or agent_name,
            )
        )
    return outcomes


def apply_nhi_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome] | None:
    """Apply ``nhi-agent.v1`` via KSM client + scope share bridge when target fields are present."""
    return _apply_agent_identity_plan(
        provider, plan, family="nhi-agent.v1", prefix="nhi", dry_run=dry_run
    )


def apply_ai_agent_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome] | None:
    """Apply ``ai-agent.v1`` via KSM client + scope share bridge when target fields are present."""
    return _apply_agent_identity_plan(
        provider, plan, family="ai-agent.v1", prefix="ai-agent", dry_run=dry_run
    )


# ---------------------------------------------------------------------------
# 10. Remaining governance/remediation bridges for live Commander execution
# ---------------------------------------------------------------------------


def _apply_generic_bridge_plan(
    provider: Any,
    plan: Plan,
    *,
    family: str,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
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
        app_uid = _clean_ref(
            payload.get("ksm_app_uid")
            or payload.get("ksm_app_uid_ref")
            or payload.get("app_uid")
            or payload.get("credential_ref")
        )
        webhook_url = str(payload.get("webhook_url") or payload.get("webhook") or "").strip()
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": family,
                        "would": change.kind.value,
                        "record_uid": rec_uid,
                        "ksm_app_uid": app_uid,
                    },
                    keeper_uid=rec_uid or app_uid or (change.uid_ref or ""),
                )
            )
            continue
        if webhook_url and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_AUDIT_ALERT_MOD,
                command_name="AuditAlertAddCommand",
                kwargs={
                    "name": str(payload.get("name") or change.title or family),
                    "webhook": webhook_url,
                },
                change=change,
                cache=cache,
                cache_key="AuditAlertAddCommand",
                failure_label=f"{family} webhook",
                next_action=_UPGRADE_MSG,
            )
        if app_uid and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            ksm_mod: Any = importlib.import_module("keepercommander.commands.ksm")
            params = provider._get_keeper_params()
            client_name = str(payload.get("name") or change.title or change.uid_ref or family)
            ttl_min = max(1, int(payload.get("ttl_seconds", 3600)) // 60)
            provider._with_keeper_session_refresh(
                lambda params=params, app_uid=app_uid, client_name=client_name, ttl_min=ttl_min: (
                    ksm_mod.KSMCommand.add_client(
                        params,
                        app_name_or_uid=app_uid,
                        client_name=client_name,
                        unlock_ip=False,
                        first_access_expire_on=ttl_min,
                        access_expire_in_min=ttl_min,
                        count=1,
                    )
                )
            )
        if rec_uid and cfg_uid and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            try:
                ai_mod = importlib.import_module(
                    "keepercommander.commands.pam_import.keeper_ai_settings"
                )
                params = provider._get_keeper_params()
                provider._with_keeper_session_refresh(
                    lambda ai_mod=ai_mod, params=params, rec_uid=rec_uid, cfg_uid=cfg_uid, payload=payload: (
                        ai_mod.set_resource_keeper_ai_settings(
                            params, rec_uid, cfg_uid, dict(payload)
                        )
                    )
                )
            except ImportError:
                pass
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": family,
                    "record_uid": rec_uid,
                    "ksm_app_uid": app_uid,
                },
                keeper_uid=rec_uid or app_uid or (change.uid_ref or ""),
            )
        )
    return outcomes


def discover_ai_token(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read AI tokens from KSM/record_cache."""
    return _discover_from_record_cache(
        provider,
        manifest_source,
        "tokens",
        ("ksm_app_uid", "ksm_app_uid_ref", "app_uid", "record_uid", "uid_ref"),
    )


def apply_ai_token_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``ai-token.v1`` via KSM client token registration."""
    return _apply_generic_bridge_plan(provider, plan, family="ai-token.v1", dry_run=dry_run)


def discover_pqc(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read PQC policy state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "policies", ("record_uid", "uid_ref")
    )


def apply_pqc_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``pqc-policy.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(provider, plan, family="pqc-policy.v1", dry_run=dry_run)


def discover_trust_chain(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read AI agent trust chain state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "chains", ("record_uid", "ksm_app_uid", "uid_ref")
    )


def apply_trust_chain_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``ai-agent-trust-chain.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(
        provider, plan, family="ai-agent-trust-chain.v1", dry_run=dry_run
    )


def discover_cspm(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read CSPM remediation state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "policies", ("record_uid", "uid_ref")
    )


def apply_cspm_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``cspm-remediation.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(provider, plan, family="cspm-remediation.v1", dry_run=dry_run)


def discover_secret_scanner(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read secret scanner bridge state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "scanners", ("record_uid", "uid_ref")
    )


def apply_secret_scanner_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``secret-scanner-bridge.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(
        provider, plan, family="secret-scanner-bridge.v1", dry_run=dry_run
    )


def discover_agent_kit_m(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read Keeper Agent Kit state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "agents", ("ksm_app_uid", "record_uid", "uid_ref")
    )


def apply_agent_kit_m_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``keeper-agent-kit.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(provider, plan, family="keeper-agent-kit.v1", dry_run=dry_run)


def discover_agentic_skill_policy(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read agentic skill policy state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "policies", ("record_uid", "uid_ref")
    )


def apply_agentic_skill_policy_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``agentic-skill-policy.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(
        provider, plan, family="agentic-skill-policy.v1", dry_run=dry_run
    )


def discover_agent_memory_policy(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read agent memory policy state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "policies", ("record_uid", "uid_ref")
    )


def apply_agent_memory_policy_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``agent-memory-policy.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(
        provider, plan, family="agent-memory-policy.v1", dry_run=dry_run
    )


def discover_mcp_allowlist(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read MCP server allowlist state from record_cache."""
    return _discover_from_record_cache(
        provider, manifest_source, "servers", ("record_uid", "ksm_app_uid", "uid_ref")
    )


def apply_mcp_allowlist_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``mcp-server-allowlist.v1`` via Commander bridge."""
    return _apply_generic_bridge_plan(
        provider, plan, family="mcp-server-allowlist.v1", dry_run=dry_run
    )
