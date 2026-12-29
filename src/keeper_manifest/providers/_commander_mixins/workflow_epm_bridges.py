"""Direct Commander SDK bridges for workflow/PAM/KSM/DAG manifest families.

Wires declarative families onto existing ``keepercommander`` internal APIs
(``keeper_ai_settings``, ``workflow.config_commands``, ``pam_privileged_access``,
``tunnel_and_connections``, ``ksm``, ``enterprise_create_user`` / ``AuditAlertAddCommand``,
and ``nested_share_folder``) without requiring modifications to Commander itself.
"""

from __future__ import annotations

import base64
import importlib
import re
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import outcome as _outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.workflow import _workflow_string_list
from keeper_manifest.providers._commander_facade import import_commander_module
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
_CANONICAL_BRIDGE_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _is_canonical_bridge_uid(value: Any) -> bool:
    if not isinstance(value, str) or not _CANONICAL_BRIDGE_UID_RE.fullmatch(value):
        return False
    try:
        raw = base64.urlsafe_b64decode((value + "==").encode("ascii"))
    except (ValueError, TypeError):
        return False
    return len(raw) == 16


def _require_canonical_bridge_uid(
    value: Any,
    *,
    label: str,
    family: str,
    change: Change,
) -> str:
    cleaned = _clean_ref(value)
    if not _is_canonical_bridge_uid(cleaned):
        raise CapabilityError(
            reason=(
                f"{family} requires a non-empty canonical 22-character {label}; "
                "titles, paths, and empty references are refused"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=f"set {label} to an exact 22-character Keeper record UID owned by the signed-in account",
        )
    return cleaned


def _preflight_owned_bridge_uids(
    provider: Any,
    uid_pairs: tuple[tuple[str, str], ...],
    *,
    family: str,
    change: Change,
) -> Any:
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _coalesced_sync_down,
        _is_live_commander_params,
    )

    checked = [
        (
            label,
            _require_canonical_bridge_uid(raw_uid, label=label, family=family, change=change),
        )
        for label, raw_uid in uid_pairs
    ]

    def _check() -> Any:
        params = provider._get_keeper_params()
        if _is_live_commander_params(params):
            _coalesced_sync_down(params, force=True)
        else:
            _hydrate_cold_vault_params(params)
        from keeper_manifest.providers._write_leases import require_verified_owner_flag

        owners = getattr(params, "record_owner_cache", None)
        for label, uid in checked:
            if not require_verified_owner_flag(owners, uid):
                raise CapabilityError(
                    reason=(
                        f"{family} {label} {uid!r} native ownership is unverified "
                        "in record_owner_cache"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=f"use a {label} record owned by the signed-in Keeper account",
                )
        return params

    refresh_fn = getattr(provider, "_with_keeper_session_refresh", None)
    return refresh_fn(_check) if callable(refresh_fn) else _check()


def _reconcile_gate_approvers_on_update(
    *,
    verified_params: Any,
    rec_uid: str,
    change: Change,
    desired_approvers: list[str],
    approver_keys: tuple[str, ...],
    family: str,
    wf_kwargs: dict[str, Any],
    cache: dict[str, Any],
) -> None:
    after_map = change.after if isinstance(change.after, Mapping) else {}
    before_map = change.before if isinstance(change.before, Mapping) else {}
    explicit_after = any(k in after_map for k in approver_keys)
    has_before = any(k in before_map for k in approver_keys)
    before_raw: Any = []
    for k in approver_keys:
        if before_map.get(k) not in (None, ""):
            before_raw = before_map.get(k)
            break
    before_approvers = _workflow_string_list(before_raw)

    if explicit_after and not has_before:
        raise CapabilityError(
            reason=(
                f"{family} UPDATE cannot safely reconcile approvers without verified "
                "prior approver state in plan"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="re-plan against live state before modifying gate approvers",
        )

    prior_by_lower = {a.lower(): a for a in before_approvers}
    desired_by_lower = {a.lower(): a for a in desired_approvers}
    to_add = (
        [a for key, a in desired_by_lower.items() if key not in prior_by_lower]
        if explicit_after
        else []
    )
    to_remove = (
        [a for key, a in prior_by_lower.items() if key not in desired_by_lower]
        if explicit_after
        else []
    )

    if to_add or to_remove:
        try:
            wf_mod = importlib.import_module(_WORKFLOW_MOD)
        except ImportError as exc:
            raise CapabilityError(
                reason=f"{family} workflow module unavailable: {exc}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            ) from exc
        if to_add and not hasattr(wf_mod, "WorkflowAddApproversCommand"):
            raise CapabilityError(
                reason=f"{family} UPDATE cannot add approvers: WorkflowAddApproversCommand unavailable",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            )
        if to_remove and not hasattr(wf_mod, "WorkflowDeleteApproversCommand"):
            raise CapabilityError(
                reason=f"{family} UPDATE cannot remove approvers: WorkflowDeleteApproversCommand unavailable",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            )

    if to_add:
        _run_commander_verb(
            lambda fn: fn(),
            lambda: verified_params,
            command_module=_WORKFLOW_MOD,
            command_name="WorkflowAddApproversCommand",
            kwargs={"record": rec_uid, "user": to_add},
            change=change,
            cache=cache,
            cache_key="WorkflowAddApproversCommand",
            failure_label=f"{family} add-approver",
            next_action=_UPGRADE_MSG,
        )

    _run_commander_verb(
        lambda fn: fn(),
        lambda: verified_params,
        command_module=_WORKFLOW_MOD,
        command_name="WorkflowUpdateCommand",
        kwargs=wf_kwargs,
        change=change,
        cache=cache,
        cache_key="WorkflowUpdateCommand",
        failure_label=f"{family} update",
        next_action=_UPGRADE_MSG,
    )

    if to_remove:
        _run_commander_verb(
            lambda fn: fn(),
            lambda: verified_params,
            command_module=_WORKFLOW_MOD,
            command_name="WorkflowDeleteApproversCommand",
            kwargs={"record": rec_uid, "user": to_remove},
            change=change,
            cache=cache,
            cache_key="WorkflowDeleteApproversCommand",
            failure_label=f"{family} remove-approver",
            next_action=_UPGRADE_MSG,
        )


def discover_ai_policy(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read PAM DAG ``ai_settings`` for resources declared in ``keeper-ai-policy.v1``."""
    data = _source_dict(manifest_source)
    policies = data.get("policies") or []
    if not isinstance(policies, list) or not policies:
        return {"policies": []}
    try:
        ai_mod = import_commander_module("keepercommander.commands.pam_import.keeper_ai_settings")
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
        except (ImportError, AttributeError, TypeError, ValueError):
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
        checked_res_uid = _require_canonical_bridge_uid(
            res_uid, label="resource_uid", family="keeper-ai-policy.v1", change=change
        )
        checked_cfg_uid = _require_canonical_bridge_uid(
            cfg_uid, label="config_uid", family="keeper-ai-policy.v1", change=change
        )
        try:
            ai_mod = import_commander_module(
                "keepercommander.commands.pam_import.keeper_ai_settings"
            )
        except ImportError as exc:
            raise CapabilityError(
                reason=f"keeper_ai_settings module unavailable: {exc}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            ) from exc

        verified_params = _preflight_owned_bridge_uids(
            provider,
            (("resource_uid", checked_res_uid), ("config_uid", checked_cfg_uid)),
            family="keeper-ai-policy.v1",
            change=change,
        )
        if change.kind is ChangeKind.DELETE:
            ai_mod.remove_resource_keeper_ai_settings(
                verified_params, checked_res_uid, checked_cfg_uid
            )
        else:
            ai_mod.set_resource_keeper_ai_settings(
                verified_params, checked_res_uid, checked_cfg_uid, ai_settings
            )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "family": "keeper-ai-policy.v1",
                    "native": "keeper_ai_settings",
                    "resource_uid": checked_res_uid,
                    "config_uid": checked_cfg_uid,
                },
                keeper_uid=checked_res_uid,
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
        checked_rec_uid = _require_canonical_bridge_uid(
            rec_uid, label="record_uid", family="cloud-jit.v1", change=change
        )
        uid_pairs: list[tuple[str, str]] = [("record_uid", checked_rec_uid)]
        if cfg_uid:
            checked_cfg_uid = _require_canonical_bridge_uid(
                cfg_uid, label="config_uid", family="cloud-jit.v1", change=change
            )
            uid_pairs.append(("config_uid", checked_cfg_uid))
        else:
            checked_cfg_uid = ""
        verified_params = _preflight_owned_bridge_uids(
            provider,
            tuple(uid_pairs),
            family="cloud-jit.v1",
            change=change,
        )
        if checked_cfg_uid:
            if not principal.strip():
                raise CapabilityError(
                    reason="cloud-jit.v1 provisioning requires a non-empty principal/username",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="set principal or username on cloud-jit.v1 policies[]",
                )
            kwargs["config_uid"] = checked_cfg_uid
            cmd_name = (
                "PAMAccessUserDeprovisionCommand"
                if change.kind is ChangeKind.DELETE
                else "PAMAccessUserProvisionCommand"
            )
            cmd_kwargs = (
                {"config_uid": checked_cfg_uid, "username": principal, "force": True}
                if change.kind is ChangeKind.DELETE
                else kwargs
            )
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
                command_module=_PRIVILEGED_ACCESS_MOD,
                command_name=cmd_name,
                kwargs=cmd_kwargs,
                change=change,
                cache=cache,
                cache_key=cmd_name,
                failure_label=f"cloud-jit.v1 {change.kind.value}",
                next_action=_UPGRADE_MSG,
            )
        elif change.kind is ChangeKind.DELETE:
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
                command_module=_WORKFLOW_MOD,
                command_name="WorkflowDeleteCommand",
                kwargs={"record": checked_rec_uid},
                change=change,
                cache=cache,
                cache_key="wf_delete",
                failure_label="cloud-jit.v1 workflow delete",
                next_action=_UPGRADE_MSG,
            )
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            max_dur = payload.get("max_duration_minutes") or 60
            wf_kwargs: dict[str, Any] = {
                "record": checked_rec_uid,
                "approvals_needed": 1 if payload.get("approval_required", True) else 0,
                "checkout": True,
                "start_on_approval": True,
                "duration": f"{int(max_dur)}m",
            }
            approvers = _workflow_string_list(payload.get("approvers") or [])
            if change.kind is ChangeKind.CREATE:
                if approvers:
                    wf_kwargs["approver"] = approvers
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda verified_params=verified_params: verified_params,
                    command_module=_WORKFLOW_MOD,
                    command_name="WorkflowCreateCommand",
                    kwargs=wf_kwargs,
                    change=change,
                    cache=cache,
                    cache_key="wf_create",
                    failure_label="cloud-jit.v1 workflow gate",
                    next_action=_UPGRADE_MSG,
                )
            else:
                _reconcile_gate_approvers_on_update(
                    verified_params=verified_params,
                    rec_uid=checked_rec_uid,
                    change=change,
                    desired_approvers=approvers,
                    approver_keys=("approvers", "approver", "allowed_approvers"),
                    family="cloud-jit.v1",
                    wf_kwargs=wf_kwargs,
                    cache=cache,
                )
            if payload.get("generate_temporary_credentials") or payload.get(
                "grant_temporary_access_token"
            ):
                cred_kwargs: dict[str, Any] = {
                    "record": checked_rec_uid,
                    "duration_seconds": int(max_dur) * 60,
                    "save_record": bool(payload.get("save_record", True)),
                }
                if checked_cfg_uid:
                    cred_kwargs["config"] = checked_cfg_uid
                if payload.get("gateway_uid") or payload.get("gateway"):
                    cred_kwargs["gateway"] = str(
                        payload.get("gateway_uid") or payload.get("gateway")
                    )
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda verified_params=verified_params: verified_params,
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
                keeper_uid=checked_rec_uid,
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
        checked_rec_uid = _require_canonical_bridge_uid(
            rec_uid, label="record_uid", family="itsm-approval-gate.v1", change=change
        )
        verified_params = _preflight_owned_bridge_uids(
            provider,
            (("record_uid", checked_rec_uid),),
            family="itsm-approval-gate.v1",
            change=change,
        )
        wf_kwargs["record"] = checked_rec_uid
        if change.kind is ChangeKind.UPDATE:
            _reconcile_gate_approvers_on_update(
                verified_params=verified_params,
                rec_uid=checked_rec_uid,
                change=change,
                desired_approvers=approvers,
                approver_keys=("allowed_approvers", "approvers", "approver"),
                family="itsm-approval-gate.v1",
                wf_kwargs=wf_kwargs,
                cache=cache,
            )
        else:
            cmd_name = (
                "WorkflowDeleteCommand"
                if change.kind is ChangeKind.DELETE
                else "WorkflowCreateCommand"
            )
            call_kwargs = (
                {"record": checked_rec_uid} if change.kind is ChangeKind.DELETE else wf_kwargs
            )
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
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
                keeper_uid=checked_rec_uid,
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


def _slack_gate_native_alert_id(row: Mapping[str, Any], *, change: Change) -> str:
    raw = row.get("id")
    if isinstance(raw, bool) or raw in (None, ""):
        raise CapabilityError(
            reason="slack-approval-gate.v1 audit alert requires a physical positive numeric ID",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="inspect existing audit alerts in Keeper Commander and re-plan",
        )
    target = str(raw).strip()
    if not target.isdecimal() or int(target) <= 0:
        raise CapabilityError(
            reason="slack-approval-gate.v1 audit alert requires a physical positive numeric ID",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="inspect existing audit alerts in Keeper Commander and re-plan",
        )
    return target


def _require_non_numeric_alert_name(name: str, *, label: str, change: Change) -> str:
    cleaned = name.strip()
    if not cleaned or cleaned.isdecimal() or cleaned.isnumeric():
        raise CapabilityError(
            reason=(
                f"slack-approval-gate.v1 {label} {name!r} must be a non-empty, "
                "non-numeric alert name to prevent Commander numeric-ID target confusion"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="choose a non-numeric gate name for slack-approval-gate.v1",
        )
    return cleaned


def _slack_gate_alert_snapshot(
    provider: Any,
    alert_mod: Any,
    change: Change,
) -> list[Mapping[str, Any]]:
    from keeper_manifest.core.redact import redact_command_output  # noqa: PLC0415
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _ensure_enterprise_session_queried,
    )

    mixin = getattr(alert_mod, "AuditSettingMixin", None)
    load_fn = getattr(mixin, "load_settings", None) if mixin is not None else None
    if not callable(load_fn):
        raise CapabilityError(
            reason=(
                "slack-approval-gate.v1 audit-alert preflight unavailable: "
                "AuditSettingMixin.load_settings missing"
            ),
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
            reason="slack-approval-gate.v1 audit-alert preflight requires an authenticated Keeper Commander session",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=_UPGRADE_MSG,
        )

    def _read() -> list[Mapping[str, Any]]:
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
                reason=(
                    "slack-approval-gate.v1 enterprise session failed before alert preflight: "
                    f"{_scrub(str(exc))}"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            ) from exc

        if params is None or getattr(params, "enterprise", None) is None:
            raise CapabilityError(
                reason="slack-approval-gate.v1 audit-alert preflight requires hydrated enterprise session",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            )

        invalidate = getattr(mixin, "invalidate_alerts", None)
        if callable(invalidate):
            invalidate()
        try:
            settings = load_fn(params, reload=True)
        except TypeError:
            settings = load_fn(params)
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(
                reason=f"slack-approval-gate.v1 audit-alert snapshot failed: {_scrub(str(exc))}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            ) from exc
        rows = settings.get("AuditAlertFilter") if isinstance(settings, Mapping) else None
        if not isinstance(rows, list) or any(not isinstance(row, Mapping) for row in rows):
            raise CapabilityError(
                reason="slack-approval-gate.v1 audit-alert snapshot returned invalid AuditAlertFilter",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="inspect existing alerts in Keeper Commander and re-plan",
            )
        ids = [_slack_gate_native_alert_id(row, change=change) for row in rows]
        if len(set(ids)) != len(ids):
            raise CapabilityError(
                reason="slack-approval-gate.v1 audit-alert snapshot contains duplicate native alert IDs",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="deduplicate enterprise audit alerts in Keeper Commander",
            )
        return list(rows)

    refresh_fn = getattr(provider, "_with_keeper_session_refresh", None)
    return refresh_fn(_read) if callable(refresh_fn) else _read()


def _prepare_slack_gate_alert_create(
    provider: Any,
    alert_mod: Any,
    *,
    alert_name: str,
    change: Change,
) -> set[str]:
    checked_name = _require_non_numeric_alert_name(alert_name, label="alert name", change=change)
    rows = _slack_gate_alert_snapshot(provider, alert_mod, change)
    if any(
        str(row.get("name") or "").strip().casefold() == checked_name.casefold() for row in rows
    ):
        raise CapabilityError(
            reason=f"slack-approval-gate.v1 audit alert create name {checked_name!r} already exists",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="choose a unique gate name or remove the conflicting audit alert",
        )
    return {_slack_gate_native_alert_id(row, change=change) for row in rows}


def _created_slack_gate_alert_id(
    provider: Any,
    alert_mod: Any,
    *,
    alert_name: str,
    prior_ids: set[str],
    change: Change,
) -> str:
    rows = _slack_gate_alert_snapshot(provider, alert_mod, change)
    matches = [
        row
        for row in rows
        if str(row.get("name") or "").strip().casefold() == alert_name.strip().casefold()
    ]
    if len(matches) == 1:
        created_id = _slack_gate_native_alert_id(matches[0], change=change)
        if created_id not in prior_ids:
            return created_id
    raise CapabilityError(
        reason=(
            f"created slack-approval-gate.v1 audit alert {alert_name!r} native ID is "
            "missing or ambiguous; webhook recipient not attached"
        ),
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action="inspect the created audit alert in Keeper Commander and re-plan before retrying",
    )


def _resolve_slack_gate_existing_alert(
    provider: Any,
    alert_mod: Any,
    *,
    target_alert_name: str,
    desired_alert_name: str,
    planned_alert_id: str,
    change: Change,
) -> tuple[str, Mapping[str, Any]]:
    rows = _slack_gate_alert_snapshot(provider, alert_mod, change)
    checked_target_name = _require_non_numeric_alert_name(
        target_alert_name, label="target alert name", change=change
    )
    if desired_alert_name:
        _require_non_numeric_alert_name(
            desired_alert_name, label="desired alert name", change=change
        )

    if planned_alert_id:
        if not planned_alert_id.isdecimal() or int(planned_alert_id) <= 0:
            raise CapabilityError(
                reason=f"slack-approval-gate.v1 alert_id {planned_alert_id!r} must be a positive integer",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="pin a valid positive numeric alert_id",
            )
        id_matches = [
            row
            for row in rows
            if _slack_gate_native_alert_id(row, change=change) == planned_alert_id
        ]
        if len(id_matches) != 1:
            raise CapabilityError(
                reason=f"slack-approval-gate.v1 audit-alert ID {planned_alert_id!r} not found in snapshot",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="inspect existing audit alerts in Keeper Commander and re-plan",
            )
        alert_obj = id_matches[0]
        name_collisions = [
            row
            for row in rows
            if str(row.get("name") or "").strip().casefold() == checked_target_name.casefold()
        ]
        if len(name_collisions) > 1:
            raise CapabilityError(
                reason=(
                    f"ambiguous slack-approval-gate.v1 audit-alert {checked_target_name!r}: "
                    "multiple alerts share the same name"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="deduplicate audit alerts in Keeper Commander before applying",
            )
    else:
        matches = [
            row
            for row in rows
            if str(row.get("name") or "").strip().casefold() == checked_target_name.casefold()
        ]
        if len(matches) > 1:
            raise CapabilityError(
                reason=(
                    f"ambiguous slack-approval-gate.v1 audit-alert {checked_target_name!r}: "
                    "multiple alerts share the same name"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="deduplicate audit alerts in Keeper Commander before applying",
            )
        if not matches:
            raise CapabilityError(
                reason=f"slack-approval-gate.v1 audit-alert {checked_target_name!r} lookup failed: not found",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_MSG,
            )
        alert_obj = matches[0]

    resolved_id = _slack_gate_native_alert_id(alert_obj, change=change)
    marker = _extract_live_marker(alert_obj)
    if (
        marker
        and change.manifest_name
        and not _owned_by_current_manifest(
            marker,
            uid_ref=change.uid_ref,
            manifest_name=change.manifest_name,
            resource_type=change.resource_type,
        )
    ):
        raise CapabilityError(
            reason="slack-approval-gate.v1 audit-alert ownership marker belongs to another manifest",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="do not mutate foreign-managed audit alerts",
        )

    if (
        desired_alert_name
        and desired_alert_name.strip().casefold() != checked_target_name.casefold()
    ):
        dest_matches = [
            row
            for row in rows
            if str(row.get("name") or "").strip().casefold()
            == desired_alert_name.strip().casefold()
            and _slack_gate_native_alert_id(row, change=change) != resolved_id
        ]
        if dest_matches:
            raise CapabilityError(
                reason=(
                    f"slack-approval-gate.v1 audit-alert rename collision: "
                    f"alert {desired_alert_name!r} already exists"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="choose a unique gate name or remove the conflicting audit alert",
            )

    return resolved_id, alert_obj


def _reconcile_slack_gate_alert_recipient(
    provider: Any,
    alert_mod: Any,
    *,
    target_alert_name: str,
    desired_alert_name: str,
    planned_alert_id: str,
    old_webhook_url: str,
    change: Change,
) -> tuple[str, str, str | None]:
    from keeper_manifest.providers._commander_handlers.compliance import (  # noqa: PLC0415
        _reconcile_alert_webhook_recipient_dict,
    )

    resolved_id, alert_obj = _resolve_slack_gate_existing_alert(
        provider,
        alert_mod,
        target_alert_name=target_alert_name,
        desired_alert_name=desired_alert_name,
        planned_alert_id=planned_alert_id,
        change=change,
    )
    recip_action, recip_ident = _reconcile_alert_webhook_recipient_dict(
        alert_obj,
        target_alert_name=target_alert_name,
        desired_alert_name=desired_alert_name,
        old_webhook_url=old_webhook_url,
        family="slack-approval-gate.v1",
        change=change,
    )
    return resolved_id, recip_action, recip_ident


def _preflight_slack_gate_alert_delete(
    provider: Any,
    alert_mod: Any,
    *,
    target_alert_name: str,
    planned_alert_id: str,
    old_webhook_url: str,
    change: Change,
) -> str:
    if not hasattr(alert_mod, "AuditAlertDelete"):
        raise CapabilityError(
            reason=(
                "slack-approval-gate.v1 DELETE refused: AuditAlertDelete is unavailable "
                "and would leave an orphaned active webhook audit alert"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=_UPGRADE_MSG,
        )
    resolved_id, alert_obj = _resolve_slack_gate_existing_alert(
        provider,
        alert_mod,
        target_alert_name=target_alert_name,
        desired_alert_name="",
        planned_alert_id=planned_alert_id,
        change=change,
    )
    recipients = alert_obj.get("recipients")
    expected_recip_name = f"{target_alert_name.strip()}-webhook".casefold()
    matched_webhook = False
    if isinstance(recipients, list):
        for r in recipients:
            if not isinstance(r, Mapping):
                continue
            wh = r.get("webhook")
            wh_url = str(wh.get("url") or "").strip() if isinstance(wh, Mapping) else ""
            r_name = str(r.get("name") or "").strip().casefold()
            if (old_webhook_url and wh_url == old_webhook_url) or (
                not old_webhook_url and wh_url and r_name == expected_recip_name
            ):
                matched_webhook = True
                break
    if not matched_webhook:
        raise CapabilityError(
            reason=(
                f"slack-approval-gate.v1 DELETE refused: audit-alert ID {resolved_id} "
                f"({target_alert_name!r}) does not carry the expected Slack gate webhook recipient"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify audit alert ownership in Keeper Commander before deleting",
        )
    return resolved_id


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
        checked_rec_uid = _require_canonical_bridge_uid(
            rec_uid, label="record_uid", family="slack-approval-gate.v1", change=change
        )
        wf_kwargs["record"] = checked_rec_uid

        before_map = change.before if isinstance(change.before, Mapping) else {}
        old_webhook_url = str(
            before_map.get("webhook_url")
            or before_map.get("webhook")
            or (payload.get("webhook") if change.kind is ChangeKind.DELETE else "")
            or (webhook_url if change.kind is ChangeKind.DELETE else "")
        ).strip()
        planned_alert_id = str(before_map.get("alert_id") or payload.get("alert_id") or "").strip()

        alert_mod: Any = None
        alert_name = ""
        target_alert_name = ""
        resolved_alert_id = ""
        prior_alert_ids: set[str] = set()
        recip_action = "add"
        recip_ident: str | None = None
        delete_alert_id = ""

        if change.kind is ChangeKind.DELETE:
            if old_webhook_url or planned_alert_id:
                alert_mod = importlib.import_module(_AUDIT_ALERT_MOD)
                target_alert_name = str(
                    before_map.get("name")
                    or payload.get("name")
                    or change.title
                    or "slack-approval-gate"
                )
                delete_alert_id = _preflight_slack_gate_alert_delete(
                    provider,
                    alert_mod,
                    target_alert_name=target_alert_name,
                    planned_alert_id=planned_alert_id,
                    old_webhook_url=old_webhook_url,
                    change=change,
                )
        elif webhook_url and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            alert_name = _require_non_numeric_alert_name(
                str(payload.get("name") or change.title or "slack-approval-gate"),
                label="alert name",
                change=change,
            )
            target_alert_name = str(before_map.get("name") or alert_name)
            alert_mod = importlib.import_module(_AUDIT_ALERT_MOD)
            if change.kind is ChangeKind.CREATE:
                prior_alert_ids = _prepare_slack_gate_alert_create(
                    provider,
                    alert_mod,
                    alert_name=alert_name,
                    change=change,
                )
            else:
                if not hasattr(alert_mod, "AuditAlertEdit"):
                    raise CapabilityError(
                        reason="slack-approval-gate.v1 UPDATE requires AuditAlertEdit",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action=_UPGRADE_MSG,
                    )
                resolved_alert_id, recip_action, recip_ident = (
                    _reconcile_slack_gate_alert_recipient(
                        provider,
                        alert_mod,
                        target_alert_name=target_alert_name,
                        desired_alert_name=alert_name,
                        planned_alert_id=planned_alert_id,
                        old_webhook_url=old_webhook_url,
                        change=change,
                    )
                )
        elif change.kind is ChangeKind.UPDATE and (old_webhook_url or planned_alert_id):
            alert_mod = importlib.import_module(_AUDIT_ALERT_MOD)
            target_alert_name = str(before_map.get("name") or change.title or "slack-approval-gate")
            delete_alert_id = _preflight_slack_gate_alert_delete(
                provider,
                alert_mod,
                target_alert_name=target_alert_name,
                planned_alert_id=planned_alert_id,
                old_webhook_url=old_webhook_url,
                change=change,
            )

        verified_params = _preflight_owned_bridge_uids(
            provider,
            (("record_uid", checked_rec_uid),),
            family="slack-approval-gate.v1",
            change=change,
        )

        if change.kind is ChangeKind.UPDATE:
            _reconcile_gate_approvers_on_update(
                verified_params=verified_params,
                rec_uid=checked_rec_uid,
                change=change,
                desired_approvers=approvers,
                approver_keys=("allowed_approvers", "approvers", "approver"),
                family="slack-approval-gate.v1",
                wf_kwargs=wf_kwargs,
                cache=cache,
            )
        else:
            cmd_name = (
                "WorkflowDeleteCommand"
                if change.kind is ChangeKind.DELETE
                else "WorkflowCreateCommand"
            )
            call_kwargs = (
                {"record": checked_rec_uid} if change.kind is ChangeKind.DELETE else wf_kwargs
            )
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
                command_module=_WORKFLOW_MOD,
                command_name=cmd_name,
                kwargs=call_kwargs,
                change=change,
                cache=cache,
                cache_key=cmd_name,
                failure_label=f"slack-approval-gate.v1 {change.kind.value}",
                next_action=_UPGRADE_MSG,
            )

        if delete_alert_id and alert_mod is not None:
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_AUDIT_ALERT_MOD,
                command_name="AuditAlertDelete",
                kwargs={"target": delete_alert_id, "force": True},
                change=change,
                cache=cache,
                cache_key="AuditAlertDelete",
                failure_label="slack-approval-gate.v1 webhook alert delete",
                next_action=_UPGRADE_MSG,
            )
        elif (
            webhook_url
            and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
            and alert_mod is not None
        ):
            if change.kind is ChangeKind.UPDATE:
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_AUDIT_ALERT_MOD,
                    command_name="AuditAlertEdit",
                    kwargs={"target": resolved_alert_id, "name": alert_name},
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
                resolved_alert_id = _created_slack_gate_alert_id(
                    provider,
                    alert_mod,
                    alert_name=alert_name,
                    prior_ids=prior_alert_ids,
                    change=change,
                )
            if (
                hasattr(alert_mod, "AuditAlertRecipients")
                or getattr(alert_mod, "__file__", None) is not None
            ):
                recip_kwargs: dict[str, Any] = {
                    "target": resolved_alert_id,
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
        out_details: dict[str, Any] = {
            "dry_run": False,
            "family": "slack-approval-gate.v1",
            "kwargs": wf_kwargs,
        }
        if resolved_alert_id:
            out_details["alert_id"] = resolved_alert_id
        if delete_alert_id:
            out_details["deleted_alert_id"] = delete_alert_id
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                out_details,
                keeper_uid=checked_rec_uid,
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
        checked_rec_uid = _require_canonical_bridge_uid(
            rec_uid, label="record_uid", family="db-access-policy.v1", change=change
        )
        db_uid_pairs: list[tuple[str, str]] = [("record_uid", checked_rec_uid)]
        if cfg_uid:
            checked_cfg_uid = _require_canonical_bridge_uid(
                cfg_uid, label="config_uid", family="db-access-policy.v1", change=change
            )
            db_uid_pairs.append(("config_uid", checked_cfg_uid))
            conn_kwargs["configuration"] = checked_cfg_uid
        conn_kwargs["record"] = checked_rec_uid
        verified_params = _preflight_owned_bridge_uids(
            provider,
            tuple(db_uid_pairs),
            family="db-access-policy.v1",
            change=change,
        )
        _run_commander_verb(
            lambda fn: fn(),
            lambda verified_params=verified_params: verified_params,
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
                "record": checked_rec_uid,
                "approvals_needed": 1 if payload.get("approval_required") else 0,
                "checkout": True,
                "duration": f"{int(dur)}m",
            }
            if payload.get("require_mfa"):
                wf_kwargs["require_mfa"] = True
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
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
                keeper_uid=checked_rec_uid,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 6. pipeline-ephemeral-environment.v1 -> KSMCommand + PAM workflow
# ---------------------------------------------------------------------------
