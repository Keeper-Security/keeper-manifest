"""Workflow-gate and connection-profile helpers for the Commander mixin."""

from __future__ import annotations

import base64
import contextlib
import io
import re
import sys
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.workflow import (
    _workflow_dry_run_outcome,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _ALLOWED_DESIRED_APPROVER_KEYS as _ALLOWED_DESIRED_APPROVER_KEYS,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _EXPLICIT_APPROVER_KEYS as _EXPLICIT_APPROVER_KEYS,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _connection_profile_command_kwargs as _connection_profile_command_kwargs,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _connection_profile_first_mapping as _connection_profile_first_mapping,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _connection_profile_live_row as _connection_profile_live_row,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _connection_profile_pam_settings as _connection_profile_pam_settings,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _connection_profile_port as _connection_profile_port,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _connection_profile_record as _connection_profile_record,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _connection_profile_targets as _connection_profile_targets,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _discover_connection_profile_records_from_cache as _discover_connection_profile_records_from_cache,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _enrich_connection_profile_from_dag as _enrich_connection_profile_from_dag,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _parse_verified_desired_approvers as _parse_verified_desired_approvers,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _preflight_pam_profile_unconfigured as _preflight_pam_profile_unconfigured,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _preflight_workflow_gate_changes as _preflight_workflow_gate_changes,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _read_verified_workflow_gate_state as _read_verified_workflow_gate_state,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _resolve_verified_desired_approver_item as _resolve_verified_desired_approver_item,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _validate_profile_payload as _validate_profile_payload,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _validate_workflow_gate_payload as _validate_workflow_gate_payload,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _workflow_gate_command_change as _workflow_gate_command_change,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _workflow_gate_command_payload as _workflow_gate_command_payload,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _workflow_gate_manifest_rows as _workflow_gate_manifest_rows,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _workflow_gate_record_uid as _workflow_gate_record_uid,
)
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _workflow_manifest_record_uid as _workflow_manifest_record_uid,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers._gateway.executor import (
    PARTIAL_FAILURE_MARKERS,
    GatewayExecutor,
)
from keeper_manifest.providers.commander_cli import _plan_changes, _source_dict

_workflow_manifest_rows = _workflow_gate_manifest_rows


_WORKFLOW_GATE_RESOURCE_TYPES = {
    "workflow_gate",
    "workflow-gate",
    "pam_workflow_gate",
}
_CONNECTION_PROFILE_RESOURCE_TYPES = {
    "pam_connection_profile",
    "pam-connection-profile",
    "connection_profile",
    "connection_profile_m",
}
_CONNECTION_PROFILE_LIVE_RESOURCE_TYPES = {
    "pamMachine",
    "pamDatabase",
    "pamDirectory",
    "pamRemoteBrowser",
    "pamNetworkConfiguration",
    "pamAwsConfiguration",
    "pamAzureConfiguration",
    "pamGitHubConfiguration",
    "pamHashiCorpConfiguration",
}
_WORKFLOW_COMMAND_MODULE = "keepercommander.commands.workflow.config_commands"
_CONNECTION_COMMAND_MODULE = "keepercommander.commands.tunnel_and_connections"
_UPGRADE_KEEPERCOMMANDER = (
    "upgrade keepercommander to 18.0.0+ and verify Commander session permissions"
)
_CANONICAL_WF_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _require_canonical_workflow_uid(
    value: Any,
    *,
    label: str,
    family: str,
    change: Change,
) -> str:
    from keeper_manifest.providers.commander_cli import _ref_leaf  # noqa: PLC0415

    text = str(value or "").strip()
    for prefix in (
        "keeper-vault:records:",
        "pam-environment:pam_configurations:",
        "pam-environment:resources:",
    ):
        text = _ref_leaf(text, prefix)
    if _CANONICAL_WF_UID_RE.fullmatch(text):
        try:
            raw = base64.urlsafe_b64decode((text + "==").encode("ascii"))
            if len(raw) == 16:
                return text
        except (ValueError, TypeError):
            pass
    raise CapabilityError(
        reason=(
            f"{family} requires a non-empty canonical 22-character {label}; "
            "titles, nested-share paths, and non-canonical identifiers are refused"
        ),
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action=f"pin an exact 22-character owned Keeper UID for {label}",
    )


def _preflight_owned_workflow_uids(
    provider: Any,
    uid_pairs: tuple[tuple[str, str], ...],
    *,
    family: str,
    change: Change,
) -> Any:
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _coalesced_sync_down,
        _ensure_vault_session_synced,
        _is_live_commander_params,
    )

    checked = [
        (
            label,
            _require_canonical_workflow_uid(raw_uid, label=label, family=family, change=change),
        )
        for label, raw_uid in uid_pairs
    ]

    def _check() -> Any:
        params = provider._get_keeper_params()
        if _is_live_commander_params(params):
            _coalesced_sync_down(params, force=True)
        elif not bool(getattr(params, "record_cache", None)):
            _ensure_vault_session_synced(params)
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

    return provider._with_keeper_session_refresh(_check)


def apply_workflow_gate_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``workflow-gate.v1`` rows through Commander ``pam workflow`` verbs."""
    outcomes: list[ApplyOutcome] = []
    command_classes: dict[str, Any] = {}
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    changes = ordered + [change for change in plan.changes if id(change) not in seen]

    # Whole-plan preflight before first write (consistent across dry_run and live apply).
    prepared = _preflight_workflow_gate_changes(provider, changes)

    for change, op_kind, spec in prepared:
        if op_kind == "conflict":
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
            )
            continue

        if op_kind == "skip_type":
            details: dict[str, Any] = {"dry_run": dry_run, "skipped": change.resource_type}
            if change.reason is not None:
                details["reason"] = change.reason
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details=details,
                )
            )
            continue

        if op_kind == "notification":
            notif_uid = spec["notif_uid"]
            notif_decision = spec["notif_decision"]
            after_payload = spec["after_payload"]
            if dry_run:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=notif_uid,
                        action=change.kind.value,
                        details={
                            "dry_run": True,
                            "notification_uid": notif_uid,
                            "approval_decision": notif_decision,
                        },
                    )
                )
                continue
            from keeper_manifest.providers._commander_mixins.device_approval import (
                approve_or_deny_notification,
            )

            params = provider._get_keeper_params()
            nc_res = provider._with_keeper_session_refresh(
                lambda params=params, notif_uid=notif_uid, notif_decision=notif_decision, after_payload=after_payload: (
                    approve_or_deny_notification(
                        params,
                        notif_uid,
                        action=notif_decision,
                        reason=str(after_payload.get("approval_reason") or "") or None,
                    )
                )
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=notif_uid,
                    action=change.kind.value,
                    details={"dry_run": False, **nc_res},
                )
            )
            continue

        if op_kind == "create":
            kwargs = spec["kwargs"]
            desired_approvers = spec["desired_approvers"]
            effective_needed = spec["effective_needed"]
            if dry_run:
                outcomes.append(_workflow_dry_run_outcome(change, kwargs, "create"))
                continue
            created_uid = _require_canonical_workflow_uid(
                kwargs.get("record"),
                label="record_uid",
                family="workflow-gate.v1",
                change=change,
            )
            kwargs["record"] = created_uid
            verified_params = _preflight_owned_workflow_uids(
                provider,
                (("record_uid", created_uid),),
                family="workflow-gate.v1",
                change=change,
            )

            def _run_create() -> str:
                buf_out = io.StringIO()
                with contextlib.redirect_stdout(buf_out):
                    _run_commander_verb(
                        lambda fn: fn(),
                        lambda verified_params=verified_params: verified_params,
                        command_module=_WORKFLOW_COMMAND_MODULE,
                        command_name="WorkflowCreateCommand",
                        kwargs=kwargs,
                        change=change,
                        cache=command_classes,
                        cache_key="create",
                        failure_label="workflow-gate.v1 create",
                        next_action=_UPGRADE_KEEPERCOMMANDER,
                    )
                return buf_out.getvalue()

            def _readback_create(_out: Any, *, bypass_cache: bool = True) -> tuple[list[str], int]:
                assert bypass_cache
                return _read_verified_workflow_gate_state(
                    provider,
                    record_uid=created_uid,
                    change=change,
                    command_classes=command_classes,
                    stage_label="create",
                )

            executor = GatewayExecutor(read_cache=getattr(provider, "_read_cache", None))
            create_stdout, (live_approvers, live_needed) = executor.run(
                _run_create,
                partial_failure_markers=PARTIAL_FAILURE_MARKERS if kwargs.get("approver") else (),
                readback=_readback_create,
                invalidate_all=True,
                label="workflow-gate.v1 create failed to configure declared approvers",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="verify user emails exist in the Keeper enterprise and retry",
            )
            desired_create_lower = {email.lower() for email in desired_approvers}
            actual_create_lower = {email.lower() for email in live_approvers}
            if (
                actual_create_lower != desired_create_lower
                or live_needed != effective_needed
                or live_needed > len(live_approvers)
            ):
                raise CapabilityError(
                    reason=(
                        f"workflow-gate.v1 create verification mismatch on {created_uid!r}: "
                        f"expected approvers={sorted(desired_create_lower)} "
                        f"approvals_needed={effective_needed}, "
                        f"observed approvers={sorted(actual_create_lower)} "
                        f"approvals_needed={live_needed}"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="verify user emails exist in the Keeper enterprise and retry",
                )
            if create_stdout:
                sys.stdout.write(create_stdout)
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=created_uid,
                    action="create",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        if op_kind == "update":
            record_uid = spec["record_uid"]
            update_kwargs = spec["update_kwargs"]
            has_param_updates = spec["has_param_updates"]
            to_add = spec["to_add"]
            to_remove = spec["to_remove"]
            desired_approvers = spec["desired_approvers"]
            prior_needed = spec["prior_needed"]
            effective_needed = spec["effective_needed"]

            commands_seq: list[dict[str, Any]] = []
            if to_add:
                commands_seq.append(
                    {
                        "command": "WorkflowAddApproversCommand",
                        "kwargs": {"record": record_uid, "user": list(to_add)},
                    }
                )
            if has_param_updates:
                commands_seq.append(
                    {
                        "command": "WorkflowUpdateCommand",
                        "kwargs": dict(update_kwargs),
                    }
                )
            if to_remove:
                commands_seq.append(
                    {
                        "command": "WorkflowDeleteApproversCommand",
                        "kwargs": {"record": record_uid, "user": list(to_remove)},
                    }
                )

            upd_details: dict[str, Any] = {"dry_run": dry_run}
            if dry_run:
                upd_details["would"] = "update"
            upd_details["kwargs"] = dict(update_kwargs)
            if to_add:
                upd_details["approvers_added"] = list(to_add)
            if to_remove:
                upd_details["approvers_removed"] = list(to_remove)
            if to_add or to_remove:
                upd_details["commands"] = commands_seq

            if dry_run:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=record_uid,
                        action="would_apply",
                        details=upd_details,
                    )
                )
                continue

            record_uid = _require_canonical_workflow_uid(
                record_uid,
                label="record_uid",
                family="workflow-gate.v1",
                change=change,
            )
            update_kwargs["record"] = record_uid
            verified_params = _preflight_owned_workflow_uids(
                provider,
                (("record_uid", record_uid),),
                family="workflow-gate.v1",
                change=change,
            )
            last_verified: tuple[list[str], int] | None = None

            if to_add:
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda verified_params=verified_params: verified_params,
                    command_module=_WORKFLOW_COMMAND_MODULE,
                    command_name="WorkflowAddApproversCommand",
                    kwargs={"record": record_uid, "user": list(to_add)},
                    change=change,
                    cache=command_classes,
                    cache_key="add_approvers",
                    failure_label="workflow-gate.v1 add-approver",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                live_after_add, needed_after_add = _read_verified_workflow_gate_state(
                    provider,
                    record_uid=record_uid,
                    change=change,
                    command_classes=command_classes,
                    stage_label="add-approver",
                )
                last_verified = (live_after_add, needed_after_add)
                live_add_lower = {email.lower() for email in live_after_add}
                missing_added = sorted(
                    email for email in to_add if email.lower() not in live_add_lower
                )
                if missing_added:
                    raise CapabilityError(
                        reason=(
                            f"workflow-gate.v1 add-approver verification failed on {record_uid!r}: "
                            f"missing added approver(s) {missing_added}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action=(
                            "verify added approver emails exist in the Keeper enterprise "
                            "before updating quorum or removing prior approvers"
                        ),
                    )
                if "approvals_needed" in update_kwargs and int(
                    update_kwargs["approvals_needed"]
                ) > len(live_after_add):
                    raise CapabilityError(
                        reason=(
                            f"workflow-gate.v1 add-approver verification failed on {record_uid!r}: "
                            f"cannot raise approvals_needed to {update_kwargs['approvals_needed']} "
                            f"with {len(live_after_add)} live approver(s)"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="verify all required approvers are present before raising approvals_needed",
                    )

            if has_param_updates:
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda verified_params=verified_params: verified_params,
                    command_module=_WORKFLOW_COMMAND_MODULE,
                    command_name="WorkflowUpdateCommand",
                    kwargs=update_kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="update",
                    failure_label="workflow-gate.v1 update",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                last_verified = None
                if to_remove and (prior_needed is None or prior_needed > len(desired_approvers)):
                    live_after_upd, needed_after_upd = _read_verified_workflow_gate_state(
                        provider,
                        record_uid=record_uid,
                        change=change,
                        command_classes=command_classes,
                        stage_label="update-quorum",
                    )
                    last_verified = (live_after_upd, needed_after_upd)
                    if needed_after_upd != effective_needed or needed_after_upd > len(
                        desired_approvers
                    ):
                        raise CapabilityError(
                            reason=(
                                f"workflow-gate.v1 quorum update verification failed on {record_uid!r}: "
                                f"expected approvals_needed={effective_needed} before removing approvers, "
                                f"observed approvals_needed={needed_after_upd}"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="verify quorum was lowered before removing workflow approvers",
                        )

            if to_remove:
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda verified_params=verified_params: verified_params,
                    command_module=_WORKFLOW_COMMAND_MODULE,
                    command_name="WorkflowDeleteApproversCommand",
                    kwargs={"record": record_uid, "user": list(to_remove)},
                    change=change,
                    cache=command_classes,
                    cache_key="delete_approvers",
                    failure_label="workflow-gate.v1 remove-approver",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                last_verified = None

            if last_verified is None:
                final_approvers, final_needed = _read_verified_workflow_gate_state(
                    provider,
                    record_uid=record_uid,
                    change=change,
                    command_classes=command_classes,
                    stage_label="update",
                )
            else:
                final_approvers, final_needed = last_verified
            desired_final_lower = {email.lower() for email in desired_approvers}
            actual_final_lower = {email.lower() for email in final_approvers}
            if (
                actual_final_lower != desired_final_lower
                or final_needed != effective_needed
                or final_needed < 0
                or final_needed > len(final_approvers)
            ):
                raise CapabilityError(
                    reason=(
                        f"workflow-gate.v1 update verification mismatch on {record_uid!r}: "
                        f"expected approvers={sorted(desired_final_lower)} "
                        f"approvals_needed={effective_needed}, "
                        f"observed approvers={sorted(actual_final_lower)} "
                        f"approvals_needed={final_needed}"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="verify workflow approver and quorum changes were accepted by Keeper router",
                )

            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=record_uid,
                    action="update",
                    details=upd_details,
                )
            )
            continue

        if op_kind == "delete":
            kwargs = spec["kwargs"]
            if dry_run:
                outcomes.append(_workflow_dry_run_outcome(change, kwargs, "delete"))
                continue
            del_uid = _require_canonical_workflow_uid(
                kwargs.get("record"),
                label="record_uid",
                family="workflow-gate.v1",
                change=change,
            )
            kwargs["record"] = del_uid
            verified_params = _preflight_owned_workflow_uids(
                provider,
                (("record_uid", del_uid),),
                family="workflow-gate.v1",
                change=change,
            )
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
                command_module=_WORKFLOW_COMMAND_MODULE,
                command_name="WorkflowDeleteCommand",
                kwargs=kwargs,
                change=change,
                cache=command_classes,
                cache_key="delete",
                failure_label="workflow-gate.v1 delete",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=del_uid,
                    action="delete",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details={"dry_run": dry_run, "skipped": change.kind.value},
            )
        )
    return outcomes


def apply_connection_profile_m_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``pam-connection-profile.v1`` rows through Commander connection edit."""
    for planned in plan.changes:
        if planned.kind is ChangeKind.DELETE:
            raise CapabilityError(
                reason="standalone connection profile DELETE is unsupported",
                next_action="edit explicit connection permissions through the supported PAM resource configuration",
            )
        if planned.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            _validate_profile_payload(planned.after or {})
    outcomes: list[ApplyOutcome] = []
    command_classes: dict[str, Any] = {}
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

        if change.resource_type not in _CONNECTION_PROFILE_RESOURCE_TYPES:
            details: dict[str, Any] = {"dry_run": dry_run, "skipped": change.resource_type}
            if change.reason is not None:
                details["reason"] = change.reason
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details=details,
                )
            )
            continue

        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            kwargs = _connection_profile_command_kwargs(change)
            action = change.kind.value
            if dry_run:
                outcomes.append(_workflow_dry_run_outcome(change, kwargs, action))
                continue
            conn_rec_uid = _require_canonical_workflow_uid(
                kwargs.get("record"),
                label="record_uid",
                family="pam-connection-profile.v1",
                change=change,
            )
            kwargs["record"] = conn_rec_uid
            conn_pairs: list[tuple[str, str]] = [("record_uid", conn_rec_uid)]
            for key_name, label_name in (
                ("config", "config_uid"),
                ("admin", "admin_user_uid"),
                ("launch_user", "launch_user_uid"),
            ):
                if kwargs.get(key_name) not in (None, ""):
                    cleaned_val = _require_canonical_workflow_uid(
                        kwargs[key_name],
                        label=label_name,
                        family="pam-connection-profile.v1",
                        change=change,
                    )
                    kwargs[key_name] = cleaned_val
                    conn_pairs.append((label_name, cleaned_val))
            verified_params = _preflight_owned_workflow_uids(
                provider,
                tuple(conn_pairs),
                family="pam-connection-profile.v1",
                change=change,
            )
            if kwargs.get("pam_profile"):
                _preflight_pam_profile_unconfigured(
                    verified_params,
                    record_uid=conn_rec_uid,
                    config_uid=str(kwargs.get("config") or "") or None,
                    change=change,
                )
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
                command_module=_CONNECTION_COMMAND_MODULE,
                command_name="PAMConnectionEditCommand",
                kwargs=kwargs,
                change=change,
                cache=command_classes,
                cache_key="edit",
                failure_label=f"pam-connection-profile.v1 {action}",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=conn_rec_uid,
                    action=action,
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        if change.kind is ChangeKind.DELETE:
            before = change.before if isinstance(change.before, Mapping) else {}
            cfg_uid = (
                before.get("pam_configuration_uid_ref")
                or before.get("pam_config_uid_ref")
                or before.get("configuration_uid")
                or before.get("configuration")
            )
            if cfg_uid not in (None, ""):
                rec_uid = _connection_profile_record(change)
                del_kwargs: dict[str, Any] = {
                    "record": rec_uid,
                    "configuration": str(cfg_uid),
                    "connections": "off",
                    "connections_recording": "off",
                    "typescript_recording": "off",
                }
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, del_kwargs, "delete"))
                    continue
                checked_del_rec = _require_canonical_workflow_uid(
                    rec_uid,
                    label="record_uid",
                    family="pam-connection-profile.v1",
                    change=change,
                )
                checked_del_cfg = _require_canonical_workflow_uid(
                    cfg_uid,
                    label="config_uid",
                    family="pam-connection-profile.v1",
                    change=change,
                )
                del_kwargs["record"] = checked_del_rec
                del_kwargs["configuration"] = checked_del_cfg
                verified_params = _preflight_owned_workflow_uids(
                    provider,
                    (("record_uid", checked_del_rec), ("config_uid", checked_del_cfg)),
                    family="pam-connection-profile.v1",
                    change=change,
                )
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda verified_params=verified_params: verified_params,
                    command_module=_CONNECTION_COMMAND_MODULE,
                    command_name="PAMConnectionEditCommand",
                    kwargs=del_kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="edit",
                    failure_label="pam-connection-profile.v1 delete",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=checked_del_rec,
                        action="delete",
                        details={"dry_run": False, "kwargs": del_kwargs},
                    )
                )
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={
                        "reason": "pam-connection-profile.v1 DELETE not supported via Commander"
                    },
                )
            )
            continue

        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details={"dry_run": dry_run, "skipped": change.kind.value},
            )
        )
    return outcomes


def discover_connection_profile_m(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read manifest-scoped PAM connection settings from target resource records."""
    source = (
        manifest_source.model_dump(by_alias=True, exclude_none=True, exclude_unset=True)
        if hasattr(manifest_source, "model_dump")
        else _source_dict(manifest_source)
    )
    for profile in source.get("profiles") or []:
        if isinstance(profile, Mapping):
            _validate_profile_payload(profile)
    targets = _connection_profile_targets(manifest_source)
    if not targets:
        return {}

    from keeper_manifest.providers._commander_mixins.pam_core import _PamCoreMixin  # noqa: PLC0415

    uses_default_commander_discover = getattr(
        type(provider), "discover", None
    ) is _PamCoreMixin.discover and "discover" not in getattr(provider, "__dict__", {})
    if (
        uses_default_commander_discover
        and not getattr(provider, "_folder_uid", None)
        and hasattr(provider, "_get_keeper_params")
    ):
        records = _discover_connection_profile_records_from_cache(provider, targets)
    else:
        records = provider.discover()

    rows: dict[str, Any] = {}
    for record in records:
        if record.resource_type not in _CONNECTION_PROFILE_LIVE_RESOURCE_TYPES:
            continue
        if record.keeper_uid not in targets:
            continue
        rows[record.keeper_uid] = _connection_profile_live_row(record)
    if rows:
        _enrich_connection_profile_from_dag(provider, manifest_source, rows)
    return rows
