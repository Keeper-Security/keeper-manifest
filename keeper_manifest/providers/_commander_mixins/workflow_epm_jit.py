"""JIT workaround helpers for the workflow/EPM Commander mixin."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import outcome as _outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.workflow import _workflow_string_list
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers.commander_cli import _plan_changes, _ref_leaf

_WORKFLOW_COMMAND_MODULE = "keepercommander.commands.workflow.config_commands"
_PRIVILEGED_ACCESS_COMMAND_MODULE = "keepercommander.commands.pam_cloud.pam_privileged_access"
_ROTATION_ACTION_COMMAND_MODULE = "keepercommander.commands.discoveryrotation"
_JIT_ACCESS_RESOURCE_TYPES = {
    "jit_access",
    "jit_access_request",
    "jit_binding",
}
_JIT_WORKAROUND = "PAM workflow-gated temporary access"
_JIT_COMMANDER_18X_GAP = "full JIT policy lifecycle"
_UPGRADE_KEEPERCOMMANDER = (
    "upgrade keepercommander to 18.0.0+ and verify Commander session permissions"
)


def _nonempty(*values: Any) -> Any:
    for value in values:
        if value not in (None, "", [], {}):
            return value
    return None


def _bool_default(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (Mapping, list)):
        return bool(value)
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _duration_minutes_text(value: Any) -> str | None:
    if value in (None, ""):
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text[-1:].isalpha():
            return text
        try:
            return f"{int(text)}m"
        except ValueError:
            return text
    try:
        minutes = int(value)
    except (TypeError, ValueError):
        return None
    if minutes <= 0:
        return None
    return f"{minutes}m"


def _jit_payload(change: Change) -> Mapping[str, Any]:
    payload = change.after if change.after else change.before
    return payload if isinstance(payload, Mapping) else {}


def _jit_target_record(change: Change) -> str:
    payload = _jit_payload(change)
    for key in (
        "record_uid_ref",
        "resource_uid_ref",
        "record",
        "record_uid",
        "uid_ref",
    ):
        value = payload.get(key)
        if value not in (None, ""):
            return _ref_leaf(str(value), "keeper-vault:records:")
    for value in (change.keeper_uid, change.uid_ref, change.title):
        if value not in (None, ""):
            return _ref_leaf(str(value), "keeper-vault:records:")
    return ""


def _jit_approval(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    approval = payload.get("approval")
    return approval if isinstance(approval, Mapping) else {}


def _jit_approvers(payload: Mapping[str, Any]) -> list[str]:
    approval = _jit_approval(payload)
    raw = _nonempty(
        payload.get("approvers"),
        payload.get("approver"),
        payload.get("approver_emails"),
        approval.get("approvers"),
        [],
    )
    return _workflow_string_list(raw)


def _jit_approval_mode(payload: Mapping[str, Any]) -> str:
    approval = _jit_approval(payload)
    return str(_nonempty(payload.get("approval_mode"), approval.get("mode"), "auto")).lower()


def _jit_approval_required(payload: Mapping[str, Any], approvers: list[str]) -> bool:
    explicit = payload.get("approval_required")
    if explicit is not None:
        return _bool_default(explicit, False)
    mode = _jit_approval_mode(payload)
    if mode in {"", "auto", "none", "false", "0"}:
        return False
    return bool(approvers) or mode in {"single", "dual", "ticket", "quorum"}


def _jit_approvals_needed(payload: Mapping[str, Any], approvers: list[str]) -> int:
    raw = payload.get("approvals_needed")
    if raw not in (None, ""):
        return int(str(raw))
    mode = _jit_approval_mode(payload)
    if mode in {"", "auto", "none", "false", "0"}:
        return 0
    if mode in {"dual", "quorum"}:
        return max(2, len(approvers))
    return max(1, len(approvers) if mode == "all" else 1)


def _jit_access_duration(payload: Mapping[str, Any]) -> str | None:
    window = payload.get("window")
    window_map = window if isinstance(window, Mapping) else {}
    return _duration_minutes_text(
        _nonempty(
            payload.get("duration"),
            payload.get("access_duration"),
            payload.get("access_length"),
            payload.get("duration_minutes"),
            window_map.get("duration_minutes"),
        )
    )


def _jit_workflow_kwargs(change: Change) -> dict[str, Any] | None:
    payload = _jit_payload(change)
    record = _jit_target_record(change)
    duration = _jit_access_duration(payload)
    approvers = _jit_approvers(payload)
    approval_required = _jit_approval_required(payload, approvers)
    if not record or (not approval_required and duration is None):
        return None

    kwargs: dict[str, Any] = {"record": record}
    kwargs["approvals_needed"] = _jit_approvals_needed(payload, approvers)
    if approvers:
        kwargs["approver"] = approvers
    kwargs["checkout"] = _bool_default(payload.get("checkout_needed"), True)
    kwargs["start_on_approval"] = _bool_default(
        _nonempty(payload.get("start_on_approval"), payload.get("start_access_on_approval")),
        True,
    )
    if _bool_default(
        _nonempty(payload.get("justification_required"), payload.get("require_reason")),
        False,
    ):
        kwargs["require_reason"] = True
    if _jit_approval_mode(payload) == "ticket" or _bool_default(
        payload.get("require_ticket"),
        False,
    ):
        kwargs["require_ticket"] = True
    if _bool_default(payload.get("require_mfa"), False):
        kwargs["require_mfa"] = True
    if duration is not None:
        kwargs["duration"] = duration
    return kwargs


def _jit_provision_kwargs(change: Change) -> dict[str, Any] | None:
    payload = _jit_payload(change)
    config_uid = _nonempty(
        payload.get("_pam_config_uid"),
        payload.get("pam_config_uid"),
        payload.get("pam_config_uid_ref"),
        payload.get("pam_configuration_uid_ref"),
        payload.get("pam_config_uid_ref"),
    )
    username = _nonempty(
        payload.get("principal"),
        payload.get("username"),
        payload.get("user"),
        payload.get("requester"),
    )
    if config_uid in (None, "") or username in (None, ""):
        return None

    kwargs: dict[str, Any] = {
        "config_uid": str(config_uid),
        "username": str(username),
        "save_record": _bool_default(payload.get("save_record"), True),
    }
    for source_key, commander_key in (
        ("domain", "domain"),
        ("display_name", "display_name"),
        ("folder_uid", "folder_uid"),
        ("gateway", "gateway"),
    ):
        value = payload.get(source_key)
        if value not in (None, ""):
            kwargs[commander_key] = str(value)
    return kwargs


def _jit_rotation_requested(change: Change) -> bool:
    payload = _jit_payload(change)
    return _bool_default(
        _nonempty(payload.get("rotation_on_revoke"), payload.get("rotation_on_release")),
        False,
    )


def _jit_rotation_kwargs(change: Change) -> dict[str, Any] | None:
    payload = _jit_payload(change)
    record_uid = _nonempty(
        payload.get("rotation_record_uid"),
        payload.get("pam_user_record_uid"),
        payload.get("record_uid"),
        change.keeper_uid,
    )
    if record_uid in (None, ""):
        return None
    return {"record_uid": str(record_uid)}


def apply_jit_access_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``jit-access.v1`` through current PAM workflow/access workarounds."""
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

        if change.resource_type not in _JIT_ACCESS_RESOURCE_TYPES:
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
            apply_jit_workflow_gate(provider, change, dry_run, command_classes, outcomes)
            apply_jit_user_provision(provider, change, dry_run, command_classes, outcomes)
            if _jit_rotation_requested(change):
                outcomes.append(
                    _outcome(
                        change,
                        "noop",
                        {
                            "dry_run": dry_run,
                            "workaround": _JIT_WORKAROUND,
                            "native": "pam action rotate",
                            "reason": (
                                "rotation_on_release is documented for the workaround; "
                                "automatic release-time trigger requires Commander 18.x "
                                "Vendor PAM lifecycle support"
                            ),
                            "commander_18x_gap": _JIT_COMMANDER_18X_GAP,
                        },
                    )
                )
            continue

        if change.kind is ChangeKind.DELETE:
            apply_jit_user_deprovision(provider, change, dry_run, command_classes, outcomes)
            apply_jit_release_rotation(provider, change, dry_run, command_classes, outcomes)
            continue

        outcomes.append(
            _outcome(
                change,
                "noop",
                {"dry_run": dry_run, "skipped": change.kind.value},
            )
        )
    return outcomes


def apply_jit_workflow_gate(
    provider: Any,
    change: Change,
    dry_run: bool,
    command_classes: dict[str, Any],
    outcomes: list[ApplyOutcome],
) -> None:
    kwargs = _jit_workflow_kwargs(change)
    if kwargs is None:
        outcomes.append(
            _outcome(
                change,
                "noop",
                {
                    "dry_run": dry_run,
                    "reason": "no approval_required/access duration for PAM workflow gate",
                    "workaround": _JIT_WORKAROUND,
                },
            )
        )
        return

    action = "workflow_create" if change.kind is ChangeKind.CREATE else "workflow_update"
    native = "pam workflow create" if change.kind is ChangeKind.CREATE else "pam workflow update"
    if dry_run:
        outcomes.append(
            _outcome(
                change,
                "would_apply",
                {
                    "dry_run": True,
                    "would": action,
                    "native": native,
                    "kwargs": kwargs,
                    "workaround": _JIT_WORKAROUND,
                    "commander_18x_gap": _JIT_COMMANDER_18X_GAP,
                },
                keeper_uid=str(kwargs.get("record") or ""),
            )
        )
        return

    _run_commander_verb(
        provider._with_keeper_session_refresh,
        provider._get_keeper_params,
        command_module=_WORKFLOW_COMMAND_MODULE,
        command_name=(
            "WorkflowCreateCommand" if change.kind is ChangeKind.CREATE else "WorkflowUpdateCommand"
        ),
        kwargs=kwargs,
        change=change,
        cache=command_classes,
        cache_key=action,
        failure_label=f"jit-access.v1 {native}",
        next_action=_UPGRADE_KEEPERCOMMANDER,
    )
    outcomes.append(
        _outcome(
            change,
            change.kind.value,
            {
                "dry_run": False,
                "native": native,
                "kwargs": kwargs,
                "workaround": _JIT_WORKAROUND,
            },
            keeper_uid=str(kwargs.get("record") or ""),
        )
    )


def apply_jit_user_provision(
    provider: Any,
    change: Change,
    dry_run: bool,
    command_classes: dict[str, Any],
    outcomes: list[ApplyOutcome],
) -> None:
    kwargs = _jit_provision_kwargs(change)
    if kwargs is None:
        outcomes.append(
            _outcome(
                change,
                "noop",
                {
                    "dry_run": dry_run,
                    "reason": (
                        "PAM access user provision requires principal/username and pam_config_uid"
                    ),
                    "workaround": _JIT_WORKAROUND,
                    "commander_18x_gap": _JIT_COMMANDER_18X_GAP,
                },
            )
        )
        return

    if dry_run:
        outcomes.append(
            _outcome(
                change,
                "would_apply",
                {
                    "dry_run": True,
                    "would": "pam_access_user_provision",
                    "native": "pam access user provision",
                    "kwargs": kwargs,
                    "workaround": _JIT_WORKAROUND,
                    "commander_18x_gap": _JIT_COMMANDER_18X_GAP,
                },
            )
        )
        return

    _run_commander_verb(
        provider._with_keeper_session_refresh,
        provider._get_keeper_params,
        command_module=_PRIVILEGED_ACCESS_COMMAND_MODULE,
        command_name="PAMAccessUserProvisionCommand",
        kwargs=kwargs,
        change=change,
        cache=command_classes,
        cache_key="jit_access_user_provision",
        failure_label="jit-access.v1 PAM access user provision",
        next_action=_UPGRADE_KEEPERCOMMANDER,
    )
    outcomes.append(
        _outcome(
            change,
            "create",
            {
                "dry_run": False,
                "native": "pam access user provision",
                "kwargs": kwargs,
                "workaround": _JIT_WORKAROUND,
            },
            keeper_uid=str(kwargs.get("username") or ""),
        )
    )


def apply_jit_user_deprovision(
    provider: Any,
    change: Change,
    dry_run: bool,
    command_classes: dict[str, Any],
    outcomes: list[ApplyOutcome],
) -> None:
    kwargs = _jit_provision_kwargs(change)
    if kwargs is None:
        outcomes.append(
            _outcome(
                change,
                "noop",
                {
                    "dry_run": dry_run,
                    "reason": (
                        "PAM access user deprovision requires principal/username and pam_config_uid"
                    ),
                    "workaround": _JIT_WORKAROUND,
                },
            )
        )
        return
    kwargs = {
        "config_uid": kwargs["config_uid"],
        "username": kwargs["username"],
        "force": True,
    }
    if dry_run:
        outcomes.append(
            _outcome(
                change,
                "would_apply",
                {
                    "dry_run": True,
                    "would": "pam_access_user_deprovision",
                    "native": "pam access user deprovision",
                    "kwargs": kwargs,
                    "workaround": _JIT_WORKAROUND,
                },
            )
        )
        return
    _run_commander_verb(
        provider._with_keeper_session_refresh,
        provider._get_keeper_params,
        command_module=_PRIVILEGED_ACCESS_COMMAND_MODULE,
        command_name="PAMAccessUserDeprovisionCommand",
        kwargs=kwargs,
        change=change,
        cache=command_classes,
        cache_key="jit_access_user_deprovision",
        failure_label="jit-access.v1 PAM access user deprovision",
        next_action=_UPGRADE_KEEPERCOMMANDER,
    )
    outcomes.append(
        _outcome(
            change,
            "delete",
            {
                "dry_run": False,
                "native": "pam access user deprovision",
                "kwargs": kwargs,
                "workaround": _JIT_WORKAROUND,
            },
        )
    )


def apply_jit_release_rotation(
    provider: Any,
    change: Change,
    dry_run: bool,
    command_classes: dict[str, Any],
    outcomes: list[ApplyOutcome],
) -> None:
    if not _jit_rotation_requested(change):
        return
    kwargs = _jit_rotation_kwargs(change)
    if kwargs is None:
        outcomes.append(
            _outcome(
                change,
                "noop",
                {
                    "dry_run": dry_run,
                    "native": "pam action rotate",
                    "reason": (
                        "rotation_on_release requires rotation_record_uid/"
                        "pam_user_record_uid on revoke rows"
                    ),
                    "workaround": _JIT_WORKAROUND,
                    "commander_18x_gap": _JIT_COMMANDER_18X_GAP,
                },
            )
        )
        return
    if dry_run:
        outcomes.append(
            _outcome(
                change,
                "would_apply",
                {
                    "dry_run": True,
                    "would": "pam_action_rotate",
                    "native": "pam action rotate",
                    "kwargs": kwargs,
                    "workaround": _JIT_WORKAROUND,
                },
            )
        )
        return
    _run_commander_verb(
        provider._with_keeper_session_refresh,
        provider._get_keeper_params,
        command_module=_ROTATION_ACTION_COMMAND_MODULE,
        command_name="PAMGatewayActionRotateCommand",
        kwargs=kwargs,
        change=change,
        cache=command_classes,
        cache_key="jit_access_release_rotate",
        failure_label="jit-access.v1 release rotation",
        next_action=_UPGRADE_KEEPERCOMMANDER,
    )
    outcomes.append(
        _outcome(
            change,
            "update",
            {
                "dry_run": False,
                "native": "pam action rotate",
                "kwargs": kwargs,
                "workaround": _JIT_WORKAROUND,
            },
            keeper_uid=str(kwargs.get("record_uid") or ""),
        )
    )
