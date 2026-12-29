"""JIT workaround helpers for the workflow/EPM Commander mixin."""

from __future__ import annotations

import base64
import logging
import re
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import outcome as _outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import extract_structured_secrets, redact_command_output
from keeper_manifest.providers._commander.workflow import _workflow_string_list
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers.commander_cli import _plan_changes, _ref_leaf

logger = logging.getLogger(__name__)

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
_CANONICAL_JIT_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _require_canonical_jit_uid(
    value: Any,
    *,
    label: str,
    change: Change,
) -> str:
    text = str(value or "").strip()
    for prefix in (
        "keeper-vault:records:",
        "pam-environment:pam_configurations:",
        "pam-environment:resources:",
    ):
        text = _ref_leaf(text, prefix)
    if _CANONICAL_JIT_UID_RE.fullmatch(text):
        try:
            raw = base64.urlsafe_b64decode((text + "==").encode("ascii"))
            if len(raw) == 16:
                return text
        except (ValueError, TypeError):
            pass
    raise CapabilityError(
        reason=(
            f"jit-access.v1 requires a non-empty canonical 22-character {label}; "
            "titles, paths, and non-canonical identifiers are refused"
        ),
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action=f"pin an exact 22-character owned Keeper UID for {label}",
    )


def _preflight_owned_jit_uids(
    provider: Any,
    uid_pairs: tuple[tuple[str, str], ...],
    *,
    change: Change,
) -> Any:
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _coalesced_sync_down,
        _ensure_vault_session_synced,
        _is_live_commander_params,
    )

    checked = [
        (label, _require_canonical_jit_uid(raw_uid, label=label, change=change))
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
                        f"jit-access.v1 {label} {uid!r} native ownership is unverified "
                        "in record_owner_cache"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=f"use a {label} record owned by the signed-in Keeper account",
                )
        return params

    return provider._with_keeper_session_refresh(_check)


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
    for value in (change.keeper_uid, change.uid_ref):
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
    if (kwargs.get("require_reason") or kwargs.get("require_ticket")) and kwargs.get(
        "approvals_needed", 0
    ) <= 0:
        logger.warning(
            "JIT workflow on %s sets require_reason/require_ticket with "
            "approvals_needed=%d; Keeper's backend ignores require_reason/require_ticket "
            "unless approvals_needed > 0 (KC-1596)",
            record,
            kwargs.get("approvals_needed", 0),
        )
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
            apply_jit_dag_settings(provider, change, dry_run, outcomes)
            if _jit_rotation_requested(change):
                payload = _jit_payload(change)
                if payload.get("rotation_record_uid") or payload.get("pam_user_record_uid"):
                    apply_jit_release_rotation(provider, change, dry_run, command_classes, outcomes)
                else:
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
            remove_jit_dag_settings(provider, change, dry_run, outcomes)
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

    checked_record = _require_canonical_jit_uid(
        kwargs.get("record"), label="record_uid", change=change
    )
    kwargs["record"] = checked_record
    verified_params = _preflight_owned_jit_uids(
        provider,
        (("record_uid", checked_record),),
        change=change,
    )
    _run_commander_verb(
        lambda fn: fn(),
        lambda verified_params=verified_params: verified_params,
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
            keeper_uid=checked_record,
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

    checked_cfg_uid = _require_canonical_jit_uid(
        kwargs.get("config_uid"), label="config_uid", change=change
    )
    kwargs["config_uid"] = checked_cfg_uid
    if kwargs.get("folder_uid") not in (None, ""):
        kwargs["folder_uid"] = _require_canonical_jit_uid(
            kwargs["folder_uid"], label="folder_uid", change=change
        )
    verified_params = _preflight_owned_jit_uids(
        provider,
        (("config_uid", checked_cfg_uid),),
        change=change,
    )
    _run_commander_verb(
        lambda fn: fn(),
        lambda verified_params=verified_params: verified_params,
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
    checked_cfg_uid = _require_canonical_jit_uid(
        kwargs.get("config_uid"), label="config_uid", change=change
    )
    kwargs["config_uid"] = checked_cfg_uid
    verified_params = _preflight_owned_jit_uids(
        provider,
        (("config_uid", checked_cfg_uid),),
        change=change,
    )
    _run_commander_verb(
        lambda fn: fn(),
        lambda verified_params=verified_params: verified_params,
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
    checked_rot_uid = _require_canonical_jit_uid(
        kwargs.get("record_uid"), label="record_uid", change=change
    )
    kwargs["record_uid"] = checked_rot_uid
    verified_params = _preflight_owned_jit_uids(
        provider,
        (("record_uid", checked_rot_uid),),
        change=change,
    )
    _run_commander_verb(
        lambda fn: fn(),
        lambda verified_params=verified_params: verified_params,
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
            keeper_uid=checked_rot_uid,
        )
    )


def _jit_config_uid(payload: Mapping[str, Any]) -> str | None:
    raw = _nonempty(
        payload.get("_pam_config_uid"),
        payload.get("pam_config_uid"),
        payload.get("pam_config_uid_ref"),
        payload.get("pam_configuration_uid_ref"),
        payload.get("configuration_uid"),
    )
    if raw in (None, ""):
        return None
    return _ref_leaf(str(raw), "pam-environment:pam_configurations:")


def apply_jit_dag_settings(
    provider: Any,
    change: Change,
    dry_run: bool,
    outcomes: list[ApplyOutcome],
) -> None:
    """Persist ``jit_settings`` onto the PAM DAG DATA edge via ``keeper_ai_settings``."""
    payload = _jit_payload(change)
    jit_settings = payload.get("jit_settings") or payload.get("dag_jit_settings")
    if (
        (not isinstance(jit_settings, Mapping) or not jit_settings)
        and not dry_run
        and isinstance(payload.get("rotation_on_release"), Mapping)
    ):
        jit_settings = {"rotation_on_release": dict(payload["rotation_on_release"])}
    if not isinstance(jit_settings, Mapping) or not jit_settings:
        return
    record = _jit_target_record(change)
    config_uid = _jit_config_uid(payload)
    settings_dict = dict(jit_settings)
    if dry_run:
        if not record or not config_uid:
            return
        outcomes.append(
            _outcome(
                change,
                "would_apply",
                {
                    "dry_run": True,
                    "would": "jit_dag_settings_set",
                    "native": "keeper_ai_settings.set_resource_jit_settings",
                    "kwargs": {
                        "resource_uid": record,
                        "config_uid": config_uid,
                        "jit_settings": settings_dict,
                    },
                },
                keeper_uid=record,
            )
        )
        return
    if not record or not config_uid:
        raise CapabilityError(
            reason="jit-access.v1 DAG settings require non-empty record_uid and pam_config_uid",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set record_uid and pam_config_uid on jit-access.v1 rows with jit_settings",
        )
    checked_record = _require_canonical_jit_uid(record, label="record_uid", change=change)
    checked_config = _require_canonical_jit_uid(config_uid, label="config_uid", change=change)
    verified_params = _preflight_owned_jit_uids(
        provider,
        (("record_uid", checked_record), ("config_uid", checked_config)),
        change=change,
    )
    known_secrets = extract_structured_secrets([payload, settings_dict])
    try:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            import_commander_module,
        )

        keeper_ai_settings = import_commander_module(
            "keepercommander.commands.pam_import.keeper_ai_settings"
        )
        keeper_ai_settings.set_resource_jit_settings(
            verified_params, checked_record, checked_config, settings_dict
        )
        outcomes.append(
            _outcome(
                change,
                change.kind.value,
                {
                    "dry_run": False,
                    "native": "keeper_ai_settings.set_resource_jit_settings",
                    "kwargs": {
                        "resource_uid": checked_record,
                        "config_uid": checked_config,
                        "jit_settings": settings_dict,
                    },
                },
                keeper_uid=checked_record,
            )
        )
    except CapabilityError:
        raise
    except Exception as exc:
        clean_msg = redact_command_output(None, str(exc), extra_secrets=known_secrets)
        raise CapabilityError(
            reason=f"jit-access.v1 DAG settings write failed: {type(exc).__name__}: {clean_msg}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc


def remove_jit_dag_settings(
    provider: Any,
    change: Change,
    dry_run: bool,
    outcomes: list[ApplyOutcome],
) -> None:
    """Remove ``jit_settings`` from the PAM DAG DATA edge via ``keeper_ai_settings``."""
    payload = _jit_payload(change)
    jit_settings = payload.get("jit_settings") or payload.get("dag_jit_settings")
    if not jit_settings and not payload.get("remove_jit_settings"):
        return
    record = _jit_target_record(change)
    config_uid = _jit_config_uid(payload)
    if dry_run:
        if not record or not config_uid:
            return
        outcomes.append(
            _outcome(
                change,
                "would_apply",
                {
                    "dry_run": True,
                    "would": "jit_dag_settings_remove",
                    "native": "keeper_ai_settings.remove_resource_jit_settings",
                    "kwargs": {"resource_uid": record, "config_uid": config_uid},
                },
                keeper_uid=record,
            )
        )
        return
    if not record or not config_uid:
        raise CapabilityError(
            reason="jit-access.v1 DAG settings removal requires non-empty record_uid and pam_config_uid",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set record_uid and pam_config_uid before removing PAM DAG jit_settings",
        )
    checked_record = _require_canonical_jit_uid(record, label="record_uid", change=change)
    checked_config = _require_canonical_jit_uid(config_uid, label="config_uid", change=change)
    verified_params = _preflight_owned_jit_uids(
        provider,
        (("record_uid", checked_record), ("config_uid", checked_config)),
        change=change,
    )
    known_secrets = extract_structured_secrets(payload)
    try:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            import_commander_module,
        )

        keeper_ai_settings = import_commander_module(
            "keepercommander.commands.pam_import.keeper_ai_settings"
        )
        keeper_ai_settings.remove_resource_jit_settings(
            verified_params, checked_record, checked_config
        )
        outcomes.append(
            _outcome(
                change,
                "delete",
                {
                    "dry_run": False,
                    "native": "keeper_ai_settings.remove_resource_jit_settings",
                    "kwargs": {"resource_uid": checked_record, "config_uid": checked_config},
                },
                keeper_uid=checked_record,
            )
        )
    except CapabilityError:
        raise
    except Exception as exc:
        clean_msg = redact_command_output(None, str(exc), extra_secrets=known_secrets)
        raise CapabilityError(
            reason=f"jit-access.v1 DAG settings removal failed: {type(exc).__name__}: {clean_msg}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc


def discover_jit_dag_settings(provider: Any, manifest_source: Any) -> dict[str, Any] | None:
    """Read PAM DAG ``jit_settings`` for resources declared in ``jit-access.v1``."""
    if manifest_source is None:
        return None
    if hasattr(manifest_source, "model_dump"):
        data = manifest_source.model_dump(mode="python", exclude_none=True, by_alias=True)
    elif isinstance(manifest_source, Mapping):
        data = dict(manifest_source)
    else:
        return None

    policies = data.get("policies") or []
    if not isinstance(policies, list) or not policies:
        return None

    targets: list[tuple[str, str]] = []
    for pol in policies:
        if not isinstance(pol, Mapping):
            continue
        cfg = _jit_config_uid(pol)
        if not cfg:
            continue
        for res in pol.get("resources") or []:
            if not isinstance(res, Mapping):
                continue
            uid = res.get("uid_ref") or res.get("record_uid") or res.get("resource_uid")
            if uid not in (None, ""):
                res_uid = _ref_leaf(str(uid), "keeper-vault:records:")
                targets.append((res_uid, cfg))

    if not targets:
        return {}

    try:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            import_commander_module,
        )

        keeper_ai_settings = import_commander_module(
            "keepercommander.commands.pam_import.keeper_ai_settings"
        )
    except ImportError:
        return None

    params = provider._get_keeper_params()
    out: dict[str, Any] = {}
    for res_uid, cfg_uid in targets:
        try:
            settings = keeper_ai_settings.get_resource_jit_settings(params, res_uid, cfg_uid)
            if settings is not None:
                out[res_uid] = dict(settings) if isinstance(settings, Mapping) else settings
        except (ImportError, AttributeError, TypeError, ValueError):
            continue
    return out
