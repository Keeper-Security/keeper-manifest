"""Direct Commander SDK bridges for workflow/PAM/KSM/DAG manifest families.

Wires declarative families onto existing ``keepercommander`` internal APIs
(``keeper_ai_settings``, ``workflow.config_commands``, ``pam_privileged_access``,
``tunnel_and_connections``, ``ksm``, ``enterprise_create_user`` / ``AuditAlertAddCommand``,
and ``nested_share_folder``) without requiring modifications to Commander itself.
"""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from dataclasses import replace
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
_AUDIT_ALERT_MOD = "keepercommander.commands.audit_alerts"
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


def _hydrate_cold_vault_params(params: Any) -> None:
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _ensure_vault_session_synced,
        _is_live_commander_params,
    )

    if _is_live_commander_params(params) and not bool(getattr(params, "record_cache", None)):
        _ensure_vault_session_synced(params)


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


def _discover_from_record_cache(
    provider: Any,
    manifest_source: Any,
    collection_key: str,
    uid_keys: tuple[str, ...],
) -> dict[str, Any]:
    """Read actual owned stored policy payloads; record existence is insufficient."""
    from keeper_manifest.providers._commander_mixins.policy_artifacts import discover

    return discover(provider, _source_dict(manifest_source), collection_key, uid_keys)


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
    if any(change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE) for change in plan.changes):
        raise CapabilityError(
            reason="bridge UPDATE/DELETE lifecycle has no verified native identity/readback contract",
            next_action="use keeper-ksm.v1 for managed clients and shares; mock mode supports offline rehearsal",
        )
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
    if any(change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE) for change in plan.changes):
        raise CapabilityError(
            reason="bridge UPDATE/DELETE lifecycle has no verified native identity/readback contract",
            next_action="use keeper-ksm.v1 for managed clients and shares; mock mode supports offline rehearsal",
        )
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
    """Read NHI identity resources from KSM/record_cache + Commander 18.1.9 ``NhiReportCommand``."""
    if manifest_source is None:
        return None
    discovered: dict[str, Any] = {}
    verified_report = False
    try:
        nhi_mod: Any = importlib.import_module("keepercommander.commands.nhi_report")
        cmd_cls = getattr(nhi_mod, "NhiReportCommand", None)
        if cmd_cls is not None:

            def _run_nhi() -> Any:
                from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                    _ensure_enterprise_session_queried,
                    _ensure_vault_session_synced,
                )

                params = provider._get_keeper_params()
                ensure_ent = getattr(provider, "_ensure_enterprise_queried", None)
                if callable(ensure_ent):
                    ensure_ent(params)
                else:
                    _ensure_enterprise_session_queried(params)
                ensure_vault = getattr(provider, "_ensure_vault_synced", None)
                if callable(ensure_vault):
                    ensure_vault(params)
                else:
                    _ensure_vault_session_synced(params)
                return cmd_cls().execute(params, created="year_to_date", format="json")

            raw = provider._with_keeper_session_refresh(_run_nhi)
            if isinstance(raw, str) and raw.strip():
                import json as _json  # noqa: PLC0415

                parsed = _json.loads(raw)
            elif isinstance(raw, Mapping):
                parsed = dict(raw)
            else:
                parsed = {}
            if isinstance(parsed, Mapping) and isinstance(parsed.get("all"), list):
                verified_report = True
                discovered["nhi_report"] = dict(parsed)
                discovered.setdefault("resources", [])
                by_id: dict[str, dict[str, Any]] = {}
                for entry in parsed.get("all") or []:
                    if isinstance(entry, Mapping) and entry.get("identifier"):
                        ident = str(entry["identifier"])
                        by_id[ident] = dict(entry)
                if by_id:
                    existing_ids = {
                        str(r.get("record_uid") or r.get("uid_ref") or "")
                        for r in (discovered.get("resources") or [])
                        if isinstance(r, Mapping)
                    }
                    src = _source_dict(manifest_source)
                    for row in src.get("resources") or []:
                        if not isinstance(row, Mapping):
                            continue
                        for key in ("credential_ref", "record_uid", "gateway_uid_ref", "uid_ref"):
                            cand = _clean_ref(row.get(key))
                            if cand and cand in by_id and cand not in existing_ids:
                                item = by_id[cand]
                                discovered.setdefault("resources", []).append(
                                    {
                                        "uid_ref": str(row.get("uid_ref") or cand),
                                        "record_uid": cand,
                                        "nhi_type": str(item.get("type") or "")
                                        .lower()
                                        .replace(" ", "_"),
                                        "inventory_source": "nhi_report",
                                    }
                                )
                                existing_ids.add(cand)
    except Exception as exc:
        raise CapabilityError(
            reason="NHI inventory live readback failed",
            next_action="verify native nhi-report access before planning",
        ) from exc
    if not verified_report:
        raise CapabilityError(
            reason="NHI inventory live readback is unavailable",
            next_action="use native nhi-report or mock mode",
        )
    return discovered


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
    if any(change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE) for change in plan.changes):
        raise CapabilityError(
            reason="bridge UPDATE/DELETE lifecycle has no verified native identity/readback contract",
            next_action="use keeper-ksm.v1 for managed clients and shares; mock mode supports offline rehearsal",
        )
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
    from keeper_manifest.providers._commander_mixins.policy_artifacts import apply

    return apply(provider, plan, family, dry_run)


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


_CNAPP_MOD = "keepercommander.commands.pam.cnapp_commands"


def discover_cspm(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read CSPM/CNAPP configuration and queue state via Commander 18.1.9 ``pam cnapp``."""
    src = _source_dict(manifest_source)
    webhook = src.get("webhook")
    needs_artifact = not src.get("cnapp") or (
        isinstance(webhook, Mapping) and bool(webhook.get("finding_rules"))
    )
    discovered = (
        _discover_from_record_cache(provider, manifest_source, "webhook", ("record_uid", "uid_ref"))
        if needs_artifact
        else {}
    )
    cnapp_block = src.get("cnapp") if isinstance(src, Mapping) else None
    network_uid = ""
    provider_name = "wiz"
    if isinstance(cnapp_block, Mapping):
        network_uid = _clean_ref(
            cnapp_block.get("network_uid") or cnapp_block.get("network_uid_ref")
        )
        provider_name = str(cnapp_block.get("provider") or "wiz").lower()
    if not network_uid:
        return discovered

    try:
        import contextlib as _contextlib  # noqa: PLC0415
        import io as _io  # noqa: PLC0415
        import json as _json  # noqa: PLC0415

        cnapp_cmds: Any = importlib.import_module(_CNAPP_MOD)
        read_cls = getattr(cnapp_cmds, "PAMCnappConfigReadCommand", None)
        queue_list_cls = getattr(cnapp_cmds, "PAMCnappQueueListCommand", None)
        params = provider._get_keeper_params()
        if read_cls is not None:
            buf = _io.StringIO()
            with _contextlib.redirect_stdout(buf):
                provider._with_keeper_session_refresh(
                    lambda read_cls=read_cls, params=params, network_uid=network_uid, provider_name=provider_name: (
                        read_cls().execute(
                            params,
                            network_uid=network_uid,
                            provider=provider_name,
                            format="json",
                        )
                    )
                )
            raw_cfg = buf.getvalue().strip()
            if raw_cfg:
                parsed_cfg = _json.loads(raw_cfg)
                if isinstance(parsed_cfg, Mapping):
                    cfg_entry = dict(parsed_cfg)
                    cfg_entry["network_uid"] = cfg_entry.get("networkUid") or network_uid
                    cfg_entry["provider"] = (
                        str(cfg_entry.get("provider") or provider_name)
                        .lower()
                        .removeprefix("cnapp_provider_")
                    )
                    if cfg_entry.get("clientId") and "client_id" not in cfg_entry:
                        cfg_entry["client_id"] = cfg_entry["clientId"]
                    if cfg_entry.get("apiEndpointUrl") and "api_endpoint_url" not in cfg_entry:
                        cfg_entry["api_endpoint_url"] = cfg_entry["apiEndpointUrl"]
                    if cfg_entry.get("authEndpointUrl") and "auth_endpoint_url" not in cfg_entry:
                        cfg_entry["auth_endpoint_url"] = cfg_entry["authEndpointUrl"]
                    if cfg_entry.get("cnappConfigRecordUid"):
                        cfg_entry["cnapp_config_record_uid"] = cfg_entry["cnappConfigRecordUid"]
                    if isinstance(cnapp_block, Mapping):
                        if "client_secret_env" not in cfg_entry and cnapp_block.get(
                            "client_secret_env"
                        ):
                            cfg_entry["client_secret_env"] = cnapp_block["client_secret_env"]
                        if "queue_items" not in cfg_entry and "queue_items" in cnapp_block:
                            cfg_entry["queue_items"] = cnapp_block["queue_items"]
                    discovered["cnapp"] = [cfg_entry]
        if queue_list_cls is not None:
            buf_q = _io.StringIO()
            with _contextlib.redirect_stdout(buf_q):
                provider._with_keeper_session_refresh(
                    lambda queue_list_cls=queue_list_cls, params=params, network_uid=network_uid, provider_name=provider_name: (
                        queue_list_cls().execute(
                            params,
                            network_uid=network_uid,
                            provider=provider_name,
                            no_decrypt=True,
                            format="json",
                        )
                    )
                )
            raw_q = buf_q.getvalue().strip()
            if raw_q:
                parsed_q = _json.loads(raw_q)
                if isinstance(parsed_q, Mapping):
                    norm_queue: list[dict[str, Any]] = []
                    for raw_item in parsed_q.get("items") or []:
                        if isinstance(raw_item, Mapping):
                            q_row = dict(raw_item)
                            if q_row.get("cnappQueueId") is not None and "queue_id" not in q_row:
                                q_row["queue_id"] = int(str(q_row["cnappQueueId"]))
                            if q_row.get("recordUid") and "record_uid_ref" not in q_row:
                                q_row["record_uid_ref"] = q_row["recordUid"]
                            norm_queue.append(q_row)
                    discovered["cnapp_queue"] = norm_queue
    except Exception:  # noqa: BLE001
        pass
    return discovered


def _apply_cnapp_queue_item(
    provider: Any,
    change: Change,
    item_payload: Mapping[str, Any],
    *,
    default_provider: str,
    default_config_record_uid: str,
    cache: dict[str, Any],
) -> int | None:
    queue_id_raw = item_payload.get("queue_id") or item_payload.get("cnapp_queue_id")
    if queue_id_raw is None or queue_id_raw == "":
        return None
    queue_id = int(str(queue_id_raw))
    assoc_record_uid = _clean_ref(
        item_payload.get("record_uid_ref") or item_payload.get("record_uid")
    )
    if assoc_record_uid:
        _run_commander_verb(
            provider._with_keeper_session_refresh,
            provider._get_keeper_params,
            command_module=_CNAPP_MOD,
            command_name="PAMCnappQueueAssociateCommand",
            kwargs={
                "cnapp_queue_id": queue_id,
                "record_uid": assoc_record_uid,
            },
            change=change,
            cache=cache,
            cache_key="PAMCnappQueueAssociateCommand",
            failure_label="cspm-remediation.v1 pam cnapp queue associate",
            next_action=_UPGRADE_MSG,
        )
    action_type = str(
        item_payload.get("action") or item_payload.get("action_type") or "rotate_credentials"
    )
    rem_kwargs: dict[str, Any] = {
        "cnapp_queue_id": queue_id,
        "action_type": action_type,
    }
    prov_kw = str(item_payload.get("provider") or default_provider or "").strip()
    if prov_kw and prov_kw != "generic":
        rem_kwargs["provider"] = prov_kw
    cfg_rec = _clean_ref(item_payload.get("cnapp_config_record_uid") or default_config_record_uid)
    if cfg_rec:
        rem_kwargs["cnapp_config_record_uid"] = cfg_rec
    for opt_key in ("resource_ref", "pwd_complexity", "controller_uid", "group_name"):
        val = item_payload.get(opt_key)
        if val not in (None, ""):
            rem_kwargs[opt_key] = str(val)
    _run_commander_verb(
        provider._with_keeper_session_refresh,
        provider._get_keeper_params,
        command_module=_CNAPP_MOD,
        command_name="PAMCnappQueueRemediateCommand",
        kwargs=rem_kwargs,
        change=change,
        cache=cache,
        cache_key="PAMCnappQueueRemediateCommand",
        failure_label="cspm-remediation.v1 pam cnapp queue remediate",
        next_action=_UPGRADE_MSG,
    )
    return queue_id


def apply_cspm_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``cspm-remediation.v1`` via Commander 18.1.9 ``pam cnapp`` (KC-1290)."""
    changes = _plan_changes(plan)
    has_cnapp_changes = any(
        c.resource_type in ("cspm_cnapp_config", "cspm_cnapp_queue_item")
        or bool(
            _payload(c).get("network_uid")
            or _payload(c).get("queue_id")
            or _payload(c).get("cnapp_queue_id")
        )
        for c in changes
    )
    if not has_cnapp_changes:
        return _apply_generic_bridge_plan(
            provider, plan, family="cspm-remediation.v1", dry_run=dry_run
        )

    artifact_changes = [
        change
        for change in changes
        if change.resource_type in {"cspm_webhook", "cspm_remediation_policy"}
    ]
    artifact_plan = replace(plan, changes=artifact_changes)
    if artifact_changes and not dry_run:
        from keeper_manifest.providers._commander_mixins.policy_artifacts import (
            apply as apply_artifacts,
        )

        apply_artifacts(provider, artifact_plan, "cspm-remediation.v1", True, validate_only=True)
    changes = [change for change in changes if change not in artifact_changes]

    import os as _os  # noqa: PLC0415

    outcomes: list[ApplyOutcome] = []
    cache: dict[str, Any] = {}
    for change in changes:
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(_outcome(change, "conflict", {"reason": change.reason or "blocked"}))
            continue
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            outcomes.append(_outcome(change, "noop", {"dry_run": dry_run}))
            continue
        payload = _payload(change)
        network_uid = _clean_ref(payload.get("network_uid") or payload.get("network_uid_ref"))
        provider_name = str(payload.get("provider") or "wiz").lower()
        cfg_record_uid = _clean_ref(
            payload.get("cnapp_config_record_uid") or payload.get("encrypter_record_uid_ref")
        )
        queue_id_raw = payload.get("queue_id") or payload.get("cnapp_queue_id")
        if dry_run:
            outcomes.append(
                _outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "family": "cspm-remediation.v1",
                        "would": change.kind.value,
                        "network_uid": network_uid,
                        "provider": provider_name,
                        "cnapp_config_record_uid": cfg_record_uid,
                        "queue_id": int(queue_id_raw) if queue_id_raw is not None else None,
                    },
                    keeper_uid=network_uid or cfg_record_uid or (change.uid_ref or ""),
                )
            )
            continue

        remediated_queue_ids: list[int] = []
        if change.resource_type == "cspm_cnapp_queue_item" or (
            queue_id_raw is not None and change.resource_type != "cspm_cnapp_config"
        ):
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                q_id = _apply_cnapp_queue_item(
                    provider,
                    change,
                    payload,
                    default_provider=provider_name,
                    default_config_record_uid=cfg_record_uid,
                    cache=cache,
                )
                if q_id is not None:
                    remediated_queue_ids.append(q_id)
            elif change.kind is ChangeKind.DELETE and queue_id_raw is not None:
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_CNAPP_MOD,
                    command_name="PAMCnappQueueDeleteCommand",
                    kwargs={"cnapp_queue_id": int(queue_id_raw)},
                    change=change,
                    cache=cache,
                    cache_key="PAMCnappQueueDeleteCommand",
                    failure_label="cspm-remediation.v1 pam cnapp queue delete",
                    next_action=_UPGRADE_MSG,
                )
        elif network_uid:
            if change.kind is ChangeKind.DELETE:
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_CNAPP_MOD,
                    command_name="PAMCnappConfigDeleteCommand",
                    kwargs={"network_uid": network_uid},
                    change=change,
                    cache=cache,
                    cache_key="PAMCnappConfigDeleteCommand",
                    failure_label="cspm-remediation.v1 pam cnapp config delete",
                    next_action=_UPGRADE_MSG,
                )
            else:
                client_secret = str(payload.get("client_secret") or "").strip()
                if not client_secret:
                    env_name = str(payload.get("client_secret_env") or "KEEPER_CNAPP_CLIENT_SECRET")
                    client_secret = _os.environ.get(env_name, "")
                set_kwargs: dict[str, Any] = {
                    "network_uid": network_uid,
                    "provider": provider_name,
                    "client_id": str(payload.get("client_id") or ""),
                    "client_secret": client_secret,
                    "api_endpoint_url": str(payload.get("api_endpoint_url") or ""),
                }
                if payload.get("auth_endpoint_url"):
                    set_kwargs["auth_endpoint_url"] = str(payload["auth_endpoint_url"])
                if cfg_record_uid:
                    set_kwargs["config_record_uid"] = cfg_record_uid
                if payload.get("encrypter_url"):
                    set_kwargs["encrypter_url"] = str(payload["encrypter_url"])
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_CNAPP_MOD,
                    command_name="PAMCnappConfigSetCommand",
                    kwargs=set_kwargs,
                    change=change,
                    cache=cache,
                    cache_key="PAMCnappConfigSetCommand",
                    failure_label="cspm-remediation.v1 pam cnapp config set",
                    next_action=_UPGRADE_MSG,
                )
                for q_item in payload.get("queue_items") or []:
                    if isinstance(q_item, Mapping):
                        q_id = _apply_cnapp_queue_item(
                            provider,
                            change,
                            q_item,
                            default_provider=provider_name,
                            default_config_record_uid=cfg_record_uid,
                            cache=cache,
                        )
                        if q_id is not None:
                            remediated_queue_ids.append(q_id)

        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": "cspm-remediation.v1",
                    "network_uid": network_uid,
                    "provider": provider_name,
                    "cnapp_config_record_uid": cfg_record_uid,
                    "remediated_queue_ids": remediated_queue_ids,
                },
                keeper_uid=network_uid or cfg_record_uid or (change.uid_ref or ""),
            )
        )
    if artifact_changes:
        outcomes.extend(
            _apply_generic_bridge_plan(
                provider, artifact_plan, family="cspm-remediation.v1", dry_run=dry_run
            )
        )
    return outcomes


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
    """Apply ``secret-scanner-bridge.v1`` via Commander bridge (with Keeper ``ss`` SARIF/JSON ingest)."""
    outcomes = _apply_generic_bridge_plan(
        provider, plan, family="secret-scanner-bridge.v1", dry_run=dry_run
    )
    from pathlib import Path as _Path  # noqa: PLC0415

    from keeper_manifest.migrate.from_keeper_ss import load_keeper_ss_findings  # noqa: PLC0415

    changes_by_ref = {c.uid_ref: c for c in _plan_changes(plan)}
    enriched: list[ApplyOutcome] = []
    for outcome in outcomes:
        change = changes_by_ref.get(outcome.uid_ref)
        payload = _payload(change) if change is not None else {}
        findings_file = str(payload.get("findings_file") or "").strip()
        if findings_file and _Path(findings_file).is_file():
            try:
                req_live = bool(payload.get("require_liveness_verified", False))
                candidates, bridge_meta = load_keeper_ss_findings(
                    _Path(findings_file),
                    require_liveness_verified=req_live,
                )
                details = dict(outcome.details or {})
                details["source"] = str(payload.get("source") or "keeper_ss")
                details["findings_file"] = findings_file
                details["ingested_findings"] = len(candidates)
                details["rotation_targets"] = [
                    str(m.get("keeper_uid_ref") or m.get("suggested_uid_ref") or "")
                    for m in bridge_meta
                ]
                outcome = ApplyOutcome(
                    uid_ref=outcome.uid_ref,
                    action=outcome.action,
                    keeper_uid=outcome.keeper_uid,
                    details=details,
                )
            except Exception:  # noqa: BLE001
                pass
        enriched.append(outcome)
    return enriched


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
