"""Mixin — workflow_epm resource family of CommanderCliProvider.

Private implementation module. Not a public API.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome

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
from keeper_manifest.providers._commander.epm import (
    _epm_dry_run_outcome,
    _epm_policy_kwargs,
    _epm_policy_target,
)
from keeper_manifest.providers._commander.saas import (
    _saas_config_kwargs,
    _saas_dry_run_outcome,
    _saas_remove_kwargs,
    _saas_set_kwargs,
    _saas_update_kwargs,
)
from keeper_manifest.providers._commander.workflow import (
    _workflow_command_kwargs,
    _workflow_dry_run_outcome,
    _workflow_record,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)
from keeper_manifest.providers.commander_cli import (
    _plan_changes,
    _ref_leaf,
)

if TYPE_CHECKING:
    pass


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

_WORKFLOW_COMMAND_MODULE = "keepercommander.commands.workflow.config_commands"
_CONNECTION_COMMAND_MODULE = "keepercommander.commands.tunnel_and_connections"
_SAAS_CONFIG_COMMAND_MODULE = "keepercommander.commands.pam_saas.config"
_SAAS_SET_COMMAND_MODULE = "keepercommander.commands.pam_saas.set"
_SAAS_UPDATE_COMMAND_MODULE = "keepercommander.commands.pam_saas.update"
_SAAS_REMOVE_COMMAND_MODULE = "keepercommander.commands.pam_saas.remove"
_EPM_COMMAND_MODULE = "keepercommander.commands.pedm.pedm_admin"
_PRIVILEGED_ACCESS_COMMAND_MODULE = "keepercommander.commands.pam_cloud.pam_privileged_access"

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


def _workflow_gate_command_change(change: Change) -> Change:
    """Return a Commander ``pam workflow``-shaped view of a workflow-gate row."""
    return replace(
        change,
        before=_workflow_gate_command_payload(change.before),
        after=_workflow_gate_command_payload(change.after),
    )


def _workflow_gate_command_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(payload)
    trigger = payload.get("trigger")
    if isinstance(trigger, Mapping):
        for key in (
            "pam_configuration_uid_ref",
            "pam_config_uid_ref",
            "record_uid_ref",
            "resource_uid_ref",
            "record",
            "record_uid",
        ):
            if out.get(key) in (None, "") and trigger.get(key) not in (None, ""):
                out[key] = trigger[key]
        if out.get("require_reason") is None and trigger.get("require_justification") is not None:
            out["require_reason"] = trigger["require_justification"]
        duration_keys = ("duration", "access_duration", "access_length")
        if all(out.get(key) in (None, "") for key in duration_keys):
            max_session = trigger.get("max_session_minutes")
            if max_session not in (None, ""):
                out["duration"] = max_session

    steps = payload.get("steps")
    if isinstance(steps, list):
        approvers, approvals_needed = _workflow_gate_steps(steps)
        approver_keys = ("approvers", "approver", "approver_emails", "approver_uid_refs")
        if approvers and all(out.get(key) in (None, "", []) for key in approver_keys):
            out["approvers"] = approvers
        if out.get("approvals_needed") is None:
            out["approvals_needed"] = approvals_needed
    return out


def _workflow_gate_steps(steps: list[Any]) -> tuple[list[str], int]:
    approvers: list[str] = []
    approvals_needed = 0
    for step in steps:
        if not isinstance(step, Mapping):
            continue
        step_approvers = _workflow_gate_approver_list(step.get("approvers"))
        for approver in step_approvers:
            if approver not in approvers:
                approvers.append(approver)
        approvals_needed += _workflow_gate_required_approvals(
            str(step.get("approval_type") or "any_approver"),
            len(step_approvers),
        )
    return approvers, approvals_needed


def _workflow_gate_approver_list(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if not isinstance(value, list):
        value = [value]
    out: list[str] = []
    for item in value:
        approver = _workflow_gate_approver_value(item)
        if approver and approver not in out:
            out.append(approver)
    return out


def _workflow_gate_approver_value(item: Any) -> str:
    if isinstance(item, Mapping):
        for key in ("email", "name", "uid_ref"):
            value = item.get(key)
            if value not in (None, ""):
                return str(value)
        return ""
    return "" if item in (None, "") else str(item)


def _workflow_gate_required_approvals(approval_type: str, approver_count: int) -> int:
    if approver_count <= 0 or approval_type == "auto":
        return 0
    if approval_type == "all_approvers":
        return approver_count
    if approval_type == "majority":
        return (approver_count // 2) + 1
    return 1


def _connection_profile_record(change: Change) -> str:
    for value in (
        change.keeper_uid,
        change.after.get("record_uid_ref"),
        change.uid_ref,
    ):
        if value not in (None, ""):
            return _ref_leaf(value, "keeper-vault:records:")
    raise CapabilityError(
        reason="pam-connection-profile.v1 row is missing target record UID",
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action="set keeper_uid or uid_ref to the Keeper record UID for the connection profile",
    )


def _connection_profile_port(payload: Mapping[str, Any]) -> Any:
    for key in ("port", "override_port", "connections_override_port"):
        value = payload.get(key)
        if value not in (None, ""):
            return value
    protocol = payload.get("protocol")
    if protocol in (None, ""):
        return None
    nested = payload.get(str(protocol))
    if isinstance(nested, Mapping):
        value = nested.get("port")
        if value not in (None, ""):
            return value
    return None


def _connection_profile_command_kwargs(change: Change) -> dict[str, Any]:
    payload = change.after
    kwargs: dict[str, Any] = {
        "record": _connection_profile_record(change),
        "connections": "on" if payload.get("connections_enabled", True) else "off",
        "connections_recording": str(payload.get("recording_quality") or "default"),
        "typescript_recording": "on" if payload.get("typescript_recording", True) else "off",
    }
    field_map = (
        (
            "configuration",
            payload.get("pam_configuration_uid_ref")
            or payload.get("pam_config_uid_ref")
            or payload.get("configuration_uid")
            or payload.get("configuration"),
        ),
        ("protocol", payload.get("protocol")),
        ("connections_override_port", _connection_profile_port(payload)),
        ("admin", payload.get("admin_user_uid_ref") or payload.get("admin_user")),
        ("launch_user", payload.get("launch_user_uid_ref") or payload.get("launch_user")),
        ("key_events", payload.get("key_events")),
    )
    for key, value in field_map:
        if value not in (None, ""):
            kwargs[key] = value
    return kwargs


_UPGRADE_KEEPERCOMMANDER = "upgrade keepercommander to 18.0.0+ and verify Commander session permissions"


def _run_commander_verb(
    session_refresh_fn: Any,
    get_params_fn: Any,
    *,
    command_module: str,
    command_name: str,
    kwargs: dict[str, Any],
    change: Change,
    cache: dict[str, Any],
    cache_key: str,
    failure_label: str,
    next_action: str,
) -> None:
    """Lazy-import *command_name* from *command_module*, execute it, and wrap errors as CapabilityError."""
    import importlib  # noqa: PLC0415

    _ensure_keepercommander_version_for_apply()
    if cache_key not in cache:
        try:
            cls = getattr(importlib.import_module(command_module), command_name)
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander {command_name} is unavailable: {exc}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=next_action,
            ) from exc
        cache[cache_key] = cls

    cls = cache[cache_key]

    def _run() -> Any:
        return cls().execute(get_params_fn(), **kwargs)

    try:
        session_refresh_fn(_run)
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError(
            reason=f"{failure_label} failed: {type(exc).__name__}: {exc}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=next_action,
            context={"kwargs": kwargs},
        ) from exc


def _privileged_access_dry_run_outcome(
    change: Change, kwargs: Mapping[str, Any], action: str
) -> ApplyOutcome:
    """Build a dry-run ApplyOutcome for privileged-access verb blocks."""
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=change.keeper_uid or "",
        action="would_apply",
        details={"dry_run": True, "would": action, "kwargs": dict(kwargs)},
    )


def _outcome(
    change: Change,
    action: str,
    details: dict[str, Any],
    *,
    keeper_uid: str | None = None,
) -> ApplyOutcome:
    """Build a generic ApplyOutcome for a change."""
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=keeper_uid or change.keeper_uid or "",
        action=action,
        details=details,
    )


def _noop_outcome(
    change: Change,
    details: dict[str, Any],
    *,
    keeper_uid: str | None = None,
) -> ApplyOutcome:
    """Build a noop ApplyOutcome for a change that requires no Commander call."""
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=keeper_uid or change.keeper_uid or "",
        action="noop",
        details=details,
    )


def _conflict_outcome(change: Change) -> ApplyOutcome:
    """Build a conflict ApplyOutcome for a CONFLICT-kind change."""
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=change.keeper_uid or "",
        action="conflict",
        details={"conflict": True},
    )


def _skipped_kind_outcome(change: Change, dry_run: bool) -> ApplyOutcome:
    """Build a noop ApplyOutcome for an unsupported change kind."""
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=change.keeper_uid or "",
        action="noop",
        details={"dry_run": dry_run, "skipped": change.kind.value},
    )


class _WorkflowEpmMixin:
    """Method carrier — workflow_epm resource family."""

    if TYPE_CHECKING:
        # Instance attrs
        _manifest_source: dict[str, Any]

        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (enterprise)
        def _apply_role_enforcements(self, *a: Any, **kw: Any) -> Any: ...

    def apply_workflow_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-workflow.v1`` rows through Commander ``pam workflow`` verbs."""
        outcomes: list[ApplyOutcome] = []
        command_classes: dict[str, Any] = {}
        _WF_MOD = "keepercommander.commands.workflow.config_commands"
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
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="conflict", details={"reason": change.reason or "blocked"},
                ))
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
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=change.keeper_uid or "",
                            action="noop",
                            details={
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
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=change.keeper_uid or "",
                            action="noop",
                            details={"reason": "workflow_approver: no email on approver"},
                        )
                    )
                    continue

                if change.kind not in (ChangeKind.CREATE, ChangeKind.DELETE):
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=change.keeper_uid or "",
                            action="noop",
                            details={"dry_run": dry_run, "skipped": change.kind.value},
                        )
                    )
                    continue

                kwargs = {"record": record_uid, "user": emails}
                action = "create" if change.kind is ChangeKind.CREATE else "delete"
                if dry_run:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=record_uid,
                            action="would_apply",
                            details={"dry_run": True, "would": action, "kwargs": kwargs},
                        )
                    )
                    continue

                if change.kind is ChangeKind.CREATE:
                    _run_commander_verb(
                        self._with_keeper_session_refresh, self._get_keeper_params,
                        command_module=_WF_MOD, command_name="WorkflowAddApproversCommand",
                        kwargs=kwargs, change=change, cache=command_classes,
                        cache_key="add_approver", failure_label="workflow approver add",
                        next_action=(
                            "upgrade keepercommander to 18.0.0+ with "
                            "WorkflowAddApproversCommand"
                        ),
                    )
                else:
                    _run_commander_verb(
                        self._with_keeper_session_refresh, self._get_keeper_params,
                        command_module=_WF_MOD, command_name="WorkflowDeleteApproversCommand",
                        kwargs=kwargs, change=change, cache=command_classes,
                        cache_key="delete_approver", failure_label="workflow approver delete",
                        next_action=(
                            "upgrade keepercommander to 18.0.0+ with "
                            "WorkflowDeleteApproversCommand"
                        ),
                    )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=email,
                        action=action,
                        details={"dry_run": False, "kwargs": kwargs},
                    )
                )
                continue

            if change.resource_type not in {"workflow", "workflow_config", "keeper_workflow"}:
                details: dict[str, Any] = {"dry_run": dry_run, "skipped": change.resource_type}
                if change.reason is not None:
                    details["reason"] = change.reason
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="noop", details=details,
                ))
                continue

            if change.kind is ChangeKind.CREATE:
                kwargs = _workflow_command_kwargs(change, self._manifest_source, include_defaults=True)
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, kwargs, "create"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module=_WF_MOD, command_name="WorkflowCreateCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="create", failure_label="keeper-workflow.v1 create",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=str(kwargs["record"]),
                    action="create", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            if change.kind is ChangeKind.UPDATE:
                kwargs = _workflow_command_kwargs(change, self._manifest_source, include_defaults=False)
                kwargs.pop("approver", None)
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, kwargs, "update"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module=_WF_MOD, command_name="WorkflowUpdateCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="update", failure_label="keeper-workflow.v1 update",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=str(kwargs["record"]),
                    action="update", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            if change.kind is ChangeKind.DELETE:
                kwargs = {"record": _workflow_record(change)}
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, kwargs, "delete"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module=_WF_MOD, command_name="WorkflowDeleteCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="delete", failure_label="keeper-workflow.v1 delete",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=str(kwargs["record"]),
                    action="delete", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                action="noop", details={"dry_run": dry_run, "skipped": change.kind.value},
            ))
        return outcomes

    def apply_workflow_gate_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``workflow-gate.v1`` rows through Commander ``pam workflow`` verbs."""
        outcomes: list[ApplyOutcome] = []
        command_classes: dict[str, Any] = {}
        _WF_MOD = "keepercommander.commands.workflow.config_commands"
        ordered = plan.ordered()
        seen = {id(change) for change in ordered}
        changes = ordered + [change for change in plan.changes if id(change) not in seen]
        for change in changes:
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="conflict", details={"reason": change.reason or "blocked"},
                ))
                continue

            if change.resource_type not in _WORKFLOW_GATE_RESOURCE_TYPES:
                details: dict[str, Any] = {"dry_run": dry_run, "skipped": change.resource_type}
                if change.reason is not None:
                    details["reason"] = change.reason
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="noop", details=details,
                ))
                continue

            command_change = _workflow_gate_command_change(change)

            if change.kind is ChangeKind.CREATE:
                kwargs = _workflow_command_kwargs(command_change, self._manifest_source, include_defaults=True)
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, kwargs, "create"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module=_WF_MOD, command_name="WorkflowCreateCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="create", failure_label="workflow-gate.v1 create",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=str(kwargs["record"]),
                    action="create", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            if change.kind is ChangeKind.UPDATE:
                kwargs = _workflow_command_kwargs(command_change, self._manifest_source, include_defaults=False)
                kwargs.pop("approver", None)
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, kwargs, "update"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module=_WF_MOD, command_name="WorkflowUpdateCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="update", failure_label="workflow-gate.v1 update",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=str(kwargs["record"]),
                    action="update", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            if change.kind is ChangeKind.DELETE:
                kwargs = {"record": _workflow_record(command_change)}
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, kwargs, "delete"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module=_WF_MOD, command_name="WorkflowDeleteCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="delete", failure_label="workflow-gate.v1 delete",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=str(kwargs["record"]),
                    action="delete", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                action="noop", details={"dry_run": dry_run, "skipped": change.kind.value},
            ))
        return outcomes

    def apply_connection_profile_m_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Apply ``pam-connection-profile.v1`` rows through Commander connection edit."""
        outcomes: list[ApplyOutcome] = []
        command_classes: dict[str, Any] = {}
        for change in _plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="conflict", details={"reason": change.reason or "blocked"},
                ))
                continue

            if change.resource_type not in _CONNECTION_PROFILE_RESOURCE_TYPES:
                details: dict[str, Any] = {"dry_run": dry_run, "skipped": change.resource_type}
                if change.reason is not None:
                    details["reason"] = change.reason
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="noop", details=details,
                ))
                continue

            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                kwargs = _connection_profile_command_kwargs(change)
                action = change.kind.value
                if dry_run:
                    outcomes.append(_workflow_dry_run_outcome(change, kwargs, action))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module="keepercommander.commands.tunnel_and_connections",
                    command_name="PAMConnectionEditCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="edit", failure_label=f"pam-connection-profile.v1 {action}",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=str(kwargs["record"]),
                    action=action, details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            if change.kind is ChangeKind.DELETE:
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={"reason": "pam-connection-profile.v1 DELETE not supported via Commander"},
                ))
                continue

            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                action="noop", details={"dry_run": dry_run, "skipped": change.kind.value},
            ))
        return outcomes

    def apply_saas_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-saas-rotation.v1`` rows through Commander ``pam action saas``."""
        outcomes: list[ApplyOutcome] = []
        command_classes: dict[str, Any] = {}
        for change in _plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="conflict", details={"reason": change.reason or "blocked"},
                ))
                continue

            if change.kind is ChangeKind.CREATE and change.resource_type == "saas_rotation_config":
                kwargs = _saas_config_kwargs(change)
                if dry_run:
                    outcomes.append(_saas_dry_run_outcome(change, kwargs, "create"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module="keepercommander.commands.pam_saas.config",
                    command_name="PAMActionSaasConfigCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="config", failure_label="keeper-saas-rotation.v1 config create",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="create", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            if change.kind is ChangeKind.CREATE and change.resource_type == "saas_rotation_binding":
                kwargs = _saas_set_kwargs(change)
                if dry_run:
                    outcomes.append(_saas_dry_run_outcome(change, kwargs, "set"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module="keepercommander.commands.pam_saas.set",
                    command_name="PAMActionSaasSetCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="set", failure_label="keeper-saas-rotation.v1 binding set",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=str(kwargs["user_uid"]),
                    action="create", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            if change.kind is ChangeKind.UPDATE:
                kwargs = _saas_update_kwargs(change)
                if dry_run:
                    outcomes.append(_saas_dry_run_outcome(change, kwargs, "update"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module="keepercommander.commands.pam_saas.update",
                    command_name="PAMActionSaasUpdateCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="update", failure_label="keeper-saas-rotation.v1 update",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="update", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            if change.kind is ChangeKind.DELETE:
                kwargs = _saas_remove_kwargs(change)
                if dry_run:
                    outcomes.append(_saas_dry_run_outcome(change, kwargs, "delete"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module="keepercommander.commands.pam_saas.remove",
                    command_name="PAMActionSaasRemoveCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="remove", failure_label="keeper-saas-rotation.v1 remove",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=str(kwargs["user_uid"]),
                    action="delete", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                action="noop", details={"dry_run": dry_run, "skipped": change.kind.value},
            ))
        return outcomes

    def apply_epm_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``epm-policy.v1`` / policy rows from ``keeper-epm.v1`` through PEDM."""
        outcomes: list[ApplyOutcome] = []
        command_classes: dict[str, Any] = {}
        _EPM_MOD = "keepercommander.commands.pedm.pedm_admin"
        for change in _plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="conflict", details={"reason": change.reason or "blocked"},
                ))
                continue

            if change.resource_type not in {"epm_policy", "epm_policy_rule"}:
                details: dict[str, Any] = {"dry_run": dry_run, "skipped": change.resource_type}
                if change.reason is not None:
                    details["reason"] = change.reason
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="noop", details=details,
                ))
                continue

            if change.kind is ChangeKind.CREATE:
                kwargs = _epm_policy_kwargs(change, for_update=False)
                if dry_run:
                    outcomes.append(_epm_dry_run_outcome(change, kwargs, "create"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module=_EPM_MOD, command_name="PedmPolicyAddCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="add", failure_label="EPM policy create",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="create", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            if change.kind is ChangeKind.UPDATE:
                kwargs = _epm_policy_kwargs(change, for_update=True)
                if dry_run:
                    outcomes.append(_epm_dry_run_outcome(change, kwargs, "update"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module=_EPM_MOD, command_name="PedmPolicyEditCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="edit", failure_label="EPM policy update",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or _epm_policy_target(change),
                    action="update", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            if change.kind is ChangeKind.DELETE:
                kwargs = {"policy": [_epm_policy_target(change)]}
                if dry_run:
                    outcomes.append(_epm_dry_run_outcome(change, kwargs, "delete"))
                    continue
                _run_commander_verb(
                    self._with_keeper_session_refresh, self._get_keeper_params,
                    command_module=_EPM_MOD, command_name="PedmPolicyDeleteCommand",
                    kwargs=kwargs, change=change, cache=command_classes,
                    cache_key="delete", failure_label="EPM policy delete",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or kwargs["policy"][0],
                    action="delete", details={"dry_run": False, "kwargs": kwargs},
                ))
                continue

            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                action="noop", details={"dry_run": dry_run, "skipped": change.kind.value},
            ))
        return outcomes

    def apply_policy_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-policy.v1`` rows through enterprise role enforcements."""

        outcomes: list[ApplyOutcome] = []
        for change in _plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(_conflict_outcome(change))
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

    # ── PRIVILEGED ACCESS PLAN ───────────────────────────────────────────── #





    def apply_privileged_access_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply keeper-privileged-access.v1 rows via Commander pam access verbs."""
        outcomes: list[ApplyOutcome] = []
        command_classes: dict[str, Any] = {}
        for change in _plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="conflict", details={"reason": change.reason or "blocked"},
                ))
                continue

            # No Commander verb for group creation — users are added via group_memberships.
            if change.resource_type == "privileged_group":
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={"reason": "no Commander verb for privileged_group creation; add users via group_memberships"},
                ))
                continue

            if change.resource_type == "privileged_user":
                self._apply_privileged_user(change, dry_run, command_classes, outcomes)
                continue

            if change.resource_type == "privileged_group_membership":
                self._apply_privileged_group_membership(change, dry_run, command_classes, outcomes)
                continue

            # Unknown resource type — noop.
            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                action="noop", details={"dry_run": dry_run, "skipped": change.resource_type},
            ))
        return outcomes

    def _apply_privileged_user(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        """Handle privileged_user CREATE / DELETE via PAMAccessUser provision verbs."""
        config_uid = change.after.get("_pam_config_uid") or change.after.get("pam_config_uid") or None
        if not config_uid:
            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                action="noop",
                details={"reason": "pam_config_uid not set on PrivilegedUser — set it to enable provisioning"},
            ))
            return

        principal = change.after.get("principal", "")
        _PA_MOD = "keepercommander.commands.pam_cloud.pam_privileged_access"

        if change.kind is ChangeKind.CREATE:
            kwargs: dict[str, Any] = {"config_uid": config_uid, "username": principal, "save_record": True}
            if dry_run:
                outcomes.append(_privileged_access_dry_run_outcome(change, kwargs, "create"))
                return
            _run_commander_verb(
                self._with_keeper_session_refresh, self._get_keeper_params,
                command_module=_PA_MOD, command_name="PAMAccessUserProvisionCommand",
                kwargs=kwargs, change=change, cache=command_classes,
                cache_key="provision", failure_label="privileged_user provision",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or principal,
                action="create", details={"dry_run": False, "kwargs": kwargs},
            ))
            return

        if change.kind is ChangeKind.DELETE:
            kwargs = {"config_uid": config_uid, "username": principal, "force": True}
            if dry_run:
                outcomes.append(_privileged_access_dry_run_outcome(change, kwargs, "delete"))
                return
            _run_commander_verb(
                self._with_keeper_session_refresh, self._get_keeper_params,
                command_module=_PA_MOD, command_name="PAMAccessUserDeprovisionCommand",
                kwargs=kwargs, change=change, cache=command_classes,
                cache_key="deprovision", failure_label="privileged_user deprovision",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or principal,
                action="delete", details={"dry_run": False, "kwargs": kwargs},
            ))
            return

        outcomes.append(ApplyOutcome(
            uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
            action="noop", details={"dry_run": dry_run, "skipped": change.kind.value},
        ))

    def _apply_privileged_group_membership(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        """Handle privileged_group_membership CREATE / DELETE via PAMAccessGroup verbs."""
        config_uid = change.after.get("_pam_config_uid") or change.after.get("pam_config_uid") or None
        username = change.after.get("_resolved_principal", "")
        group_id = change.after.get("_resolved_group_name", "")

        if not config_uid or not username or not group_id:
            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                action="noop",
                details={"reason": "missing pam_config_uid, _resolved_principal, or _resolved_group_name — set pam_config_uid on the PrivilegedUser or manifest to enable group membership apply"},
            ))
            return

        _PA_MOD = "keepercommander.commands.pam_cloud.pam_privileged_access"

        if change.kind is ChangeKind.CREATE:
            kwargs: dict[str, Any] = {"config_uid": config_uid, "username": username, "group_id": group_id}
            if dry_run:
                outcomes.append(_privileged_access_dry_run_outcome(change, kwargs, "create"))
                return
            _run_commander_verb(
                self._with_keeper_session_refresh, self._get_keeper_params,
                command_module=_PA_MOD, command_name="PAMAccessGroupAddUserCommand",
                kwargs=kwargs, change=change, cache=command_classes,
                cache_key="group_add", failure_label="privileged_group_membership add",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                action="create", details={"dry_run": False, "kwargs": kwargs},
            ))
            return

        if change.kind is ChangeKind.DELETE:
            kwargs = {"config_uid": config_uid, "username": username, "group_id": group_id}
            if dry_run:
                outcomes.append(_privileged_access_dry_run_outcome(change, kwargs, "delete"))
                return
            _run_commander_verb(
                self._with_keeper_session_refresh, self._get_keeper_params,
                command_module=_PA_MOD, command_name="PAMAccessGroupRemoveUserCommand",
                kwargs=kwargs, change=change, cache=command_classes,
                cache_key="group_remove", failure_label="privileged_group_membership remove",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(ApplyOutcome(
                uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
                action="delete", details={"dry_run": False, "kwargs": kwargs},
            ))
            return

        outcomes.append(ApplyOutcome(
            uid_ref=change.uid_ref or "", keeper_uid=change.keeper_uid or "",
            action="noop", details={"dry_run": dry_run, "skipped": change.kind.value},
        ))

    def _manifest_source_is_ai_agent(self, plan: object) -> bool:
        """True when ``manifest_source`` declares the AI capability manifest schema."""
        src = self._manifest_source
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
        src = self._manifest_source
        if src is None:
            return False
        if hasattr(src, "model_dump"):
            data = src.model_dump(mode="python", exclude_none=True, by_alias=True)
        elif isinstance(src, dict):
            data = src
        else:
            data = {}
        return data.get("schema") == "nhi-agent.v1"

    def apply_ai_agent_plan(self, _plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Raise until the NHI / AI identity Commander surface GA (no declarative hooks yet)."""
        _ = dry_run
        raise CapabilityError(
            reason=(
                "ai-agent.v1 declarative apply is unavailable: Commander awaits the NHI PAM identity API GA."
            ),
            next_action="pending NHI PAM API GA — monitor Keeper product announcements",
        )

    def apply_nhi_plan(self, _plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Raise until NHI declarative Commander hooks GA (upstream product dependency)."""
        _ = dry_run
        raise CapabilityError(
            reason=(
                "nhi-agent.v1 declarative apply is unavailable: Commander awaits the NHI PAM identity API GA."
            ),
            next_action="pending NHI PAM API GA — monitor Keeper product announcements",
        )
