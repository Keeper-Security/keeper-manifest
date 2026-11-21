"""Workflow-gate and connection-profile helpers for the Commander mixin."""

from __future__ import annotations

import contextlib
import io
import json
import sys
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.workflow.workflow_gate_diff import (
    _is_verified_approver_email,
    _parse_verified_live_approvers,
    _workflow_gate_steps,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.workflow import (
    _workflow_approver_index,
    _workflow_command_kwargs,
    _workflow_dry_run_outcome,
    _workflow_record,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers.commander_cli import _plan_changes, _ref_leaf, _source_dict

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


def _validate_workflow_gate_payload(
    payload: Mapping[str, Any],
    *,
    uid_ref: str | None = None,
    resource_type: str | None = None,
) -> None:
    unsupported: list[str] = [
        key
        for key in ("timeout_minutes", "auto_deny_on_timeout", "notify", "fallback_email")
        if key in payload
    ]
    raw_approvers = payload.get("approvers")
    if isinstance(raw_approvers, list):
        for appr in raw_approvers:
            if isinstance(appr, Mapping):
                unsupported.extend(
                    f"approvers.{key}" for key in ("notify", "fallback_email") if key in appr
                )
    steps = payload.get("steps")
    if isinstance(steps, list):
        if len(steps) > 1:
            unsupported.append("steps(length>1)")
        for idx, step in enumerate(steps):
            if not isinstance(step, Mapping):
                continue
            for key in ("timeout_minutes", "auto_deny_on_timeout"):
                if key in step:
                    unsupported.append(f"steps[{idx}].{key}")
            step_approvers = step.get("approvers")
            if isinstance(step_approvers, list):
                for appr in step_approvers:
                    if isinstance(appr, Mapping):
                        for key in ("notify", "fallback_email"):
                            if key in appr:
                                unsupported.append(f"steps[{idx}].approvers.{key}")
            approval_type = str(step.get("approval_type") or "any_approver").strip().lower()
            approvers_flat, _needed = _workflow_gate_steps([step])
            if approval_type != "auto" and not approvers_flat:
                unsupported.append(f"steps[{idx}].approvers(empty for {approval_type})")
    if unsupported:
        raise CapabilityError(
            reason="unsupported workflow-gate.v1 settings for Keeper Commander: "
            + ", ".join(sorted(set(unsupported))),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=(
                "use at most one approval step without timeout_minutes, auto_deny_on_timeout, "
                "notify, or fallback_email"
            ),
        )


def _workflow_gate_command_change(change: Change) -> Change:
    """Return a Commander ``pam workflow``-shaped view of a workflow-gate row."""
    if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE) and isinstance(change.after, Mapping):
        _validate_workflow_gate_payload(
            change.after,
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
        )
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


def _workflow_gate_manifest_rows(manifest_source: Any) -> list[Mapping[str, Any]]:
    data = _source_dict(manifest_source)
    rows = data.get("workflows") or []
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, Mapping)]


def _workflow_gate_record_uid(payload: Mapping[str, Any]) -> str | None:
    keys = (
        "pam_configuration_uid_ref",
        "pam_config_uid_ref",
        "record_uid_ref",
        "resource_uid_ref",
        "record",
        "record_uid",
    )
    trigger = payload.get("trigger")
    if isinstance(trigger, Mapping):
        for key in keys:
            value = trigger.get(key)
            if value not in (None, ""):
                return _ref_leaf(str(value), "keeper-vault:records:")
    for key in keys:
        value = payload.get(key)
        if value not in (None, ""):
            return _ref_leaf(str(value), "keeper-vault:records:")
    return None


_workflow_manifest_rows = _workflow_gate_manifest_rows


def _workflow_manifest_record_uid(payload: Mapping[str, Any]) -> str | None:
    for key in (
        "pam_configuration_uid_ref",
        "pam_config_uid_ref",
        "record_uid_ref",
        "resource_uid_ref",
        "record",
        "record_uid",
    ):
        value = payload.get(key)
        if value not in (None, ""):
            return _ref_leaf(str(value), "keeper-vault:records:")
    return None


def _connection_profile_record(change: Change) -> str:
    for value in (
        change.keeper_uid,
        change.after.get("record_uid_ref"),
        change.after.get("record_uid"),
        change.before.get("record_uid_ref"),
        change.before.get("record_uid"),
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


def _validate_profile_payload(payload: Mapping[str, Any]) -> None:
    unsupported = [
        key
        for key in (
            "proxy",
            "session_timeout_minutes",
            "idle_timeout_minutes",
            "max_concurrent_sessions",
        )
        if key in payload
    ]
    if payload.get("recording_quality") == "off" and payload.get("recording") is True:
        unsupported.append("recording=True conflicts with recording_quality=off")
    if "recording_quality" in payload and payload["recording_quality"] != "off":
        unsupported.append("recording_quality")
    for nested in ("ssh", "rdp", "database"):
        value = payload.get(nested)
        if isinstance(value, Mapping):
            unsupported.extend(f"{nested}.{key}" for key in value if key != "port")
    if str(payload.get("protocol") or "") == "https":
        unsupported.append("protocol=https")
    if unsupported:
        raise CapabilityError(
            reason="unsupported native connection profile fields: "
            + ", ".join(sorted(unsupported)),
            next_action="remove unsupported settings or use mock mode for offline validation",
        )


def _connection_profile_command_kwargs(change: Change) -> dict[str, Any]:
    payload = change.after
    _validate_profile_payload(payload)
    kwargs: dict[str, Any] = {"record": _connection_profile_record(change)}
    if payload.get("recording_quality") == "off":
        kwargs["recording"] = "off"
    for source, dest in (
        ("connections_enabled", "connections"),
        ("recording", "recording"),
        ("typescript_recording", "typescriptrecording"),
        ("key_events", "key_events"),
    ):
        if source in payload:
            kwargs[dest] = "on" if payload[source] else "off"
    field_map = (
        (
            "config",
            payload.get("pam_configuration_uid_ref")
            or payload.get("pam_config_uid_ref")
            or payload.get("configuration_uid")
            or payload.get("configuration"),
        ),
        (
            "protocol",
            {"postgres": "postgresql", "mssql": "sql-server"}.get(
                str(payload.get("protocol")), payload.get("protocol")
            ),
        ),
        ("connections_override_port", _connection_profile_port(payload)),
        ("admin", payload.get("admin_user_uid_ref") or payload.get("admin_user")),
        (
            "launch_user",
            payload.get("launch_user_uid_ref")
            or payload.get("launch_credentials")
            or payload.get("launch_user"),
        ),
    )
    for key, value in field_map:
        if value not in (None, ""):
            kwargs[key] = value
    return kwargs


def _connection_profile_targets(manifest_source: Any) -> set[str]:
    data = _source_dict(manifest_source)
    rows = data.get("profiles") or []
    if not isinstance(rows, list):
        return set()
    targets: set[str] = set()
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        value = (
            row.get("record_uid_ref")
            or row.get("record_uid")
            or row.get("keeper_uid")
            or row.get("uid_ref")
        )
        if value not in (None, ""):
            targets.add(_ref_leaf(str(value), "keeper-vault:records:"))
    return targets


def _connection_profile_first_mapping(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    if isinstance(value, list) and value and isinstance(value[0], Mapping):
        return value[0]
    return None


def _connection_profile_pam_settings(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    direct = _connection_profile_first_mapping(
        payload.get("pam_settings") or payload.get("pamSettings")
    )
    if direct is not None:
        return direct
    for block_name in ("fields", "custom", "custom_fields"):
        block = payload.get(block_name)
        if not isinstance(block, list):
            continue
        for field in block:
            if not isinstance(field, Mapping):
                continue
            if str(field.get("type") or "") != "pamSettings":
                continue
            value = _connection_profile_first_mapping(field.get("value"))
            if value is not None:
                return value
    return {}


def _connection_profile_live_row(record: LiveRecord) -> dict[str, Any]:
    payload = record.payload if isinstance(record.payload, Mapping) else {}
    row: dict[str, Any] = {
        "keeper_uid": record.keeper_uid,
        "record_uid": record.keeper_uid,
        "title": record.title,
        "resource_type": record.resource_type,
    }
    pam_settings = _connection_profile_pam_settings(payload)
    connection = pam_settings.get("connection") if isinstance(pam_settings, Mapping) else None
    if isinstance(connection, Mapping):
        protocol = connection.get("protocol")
        if protocol not in (None, ""):
            row["protocol"] = str(protocol)
        port = connection.get("port")
        if port not in (None, ""):
            row["port"] = port
        key_events = connection.get("recordingIncludeKeys")
        if key_events not in (None, ""):
            row["key_events"] = bool(key_events)
    for src, dst in (
        ("protocol", "protocol"),
        ("port", "port"),
        ("connections_override_port", "port"),
    ):
        value = payload.get(src)
        if value not in (None, ""):
            row[dst] = value
    return row


_ALLOWED_DESIRED_APPROVER_KEYS = frozenset(
    {"email", "name", "uid_ref", "type", "escalation", "escalation_after"}
)
_EXPLICIT_APPROVER_KEYS = ("approvers", "approver", "approver_emails", "approver_uid_refs")


def _resolve_verified_desired_approver_item(
    item: Any,
    index: Mapping[str, str],
    *,
    uid_ref: str | None,
    resource_type: str | None,
) -> str:
    if isinstance(item, str):
        token = item.strip()
        candidate = index.get(token, token).strip()
        if not _is_verified_approver_email(candidate):
            raise CapabilityError(
                reason=f"workflow-gate.v1 approver {item!r} does not resolve to a verified user email",
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="specify each workflow gate approver by verified user email",
            )
        return candidate
    if isinstance(item, Mapping):
        if any(key not in _ALLOWED_DESIRED_APPROVER_KEYS for key in item):
            raise CapabilityError(
                reason="workflow-gate.v1 approver contains unsupported fields",
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="specify each workflow gate approver using email (and optional name/uid_ref)",
            )
        if item.get("type") not in (None, "", "user"):
            raise CapabilityError(
                reason=f"unsupported workflow-gate.v1 approver type {item.get('type')!r}",
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="use user-email approvers in workflow-gate.v1",
            )
        if bool(item.get("escalation")) or item.get("escalation_after") not in (None, "", 0):
            raise CapabilityError(
                reason="escalation approvers are unsupported in workflow-gate.v1",
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="remove escalation settings from workflow-gate.v1 approvers",
            )
        raw_email = item.get("email")
        if isinstance(raw_email, str) and raw_email.strip():
            candidate = raw_email.strip()
        else:
            raw_ref = item.get("uid_ref")
            if not isinstance(raw_ref, str) or not raw_ref.strip() or raw_ref.strip() not in index:
                raise CapabilityError(
                    reason="workflow-gate.v1 approver is missing a verified user email",
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                    next_action="set approver.email to a valid user email address",
                )
            candidate = index[raw_ref.strip()].strip()
        if not _is_verified_approver_email(candidate):
            raise CapabilityError(
                reason=f"workflow-gate.v1 approver email {candidate!r} is invalid",
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="set approver.email to a valid user email address",
            )
        return candidate
    raise CapabilityError(
        reason="workflow-gate.v1 approver entry must be an email string or mapping",
        uid_ref=uid_ref,
        resource_type=resource_type,
        next_action="set each workflow gate approver to {email: <user@domain>}",
    )


def _parse_verified_desired_approvers(
    change: Change,
    manifest_source: Any,
) -> tuple[bool, list[str]]:
    after = change.after if isinstance(change.after, Mapping) else {}
    index = _workflow_approver_index(manifest_source)
    has_explicit = False
    collected: list[str] = []
    seen_lower: set[str] = set()

    def _collect_seq(raw_seq: Any) -> None:
        if raw_seq is None:
            return
        items = [raw_seq] if isinstance(raw_seq, str) else raw_seq
        if not isinstance(items, list):
            raise CapabilityError(
                reason="workflow-gate.v1 approvers must be a list of user-email entries",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="declare approvers as a list of {email: <user@domain>} objects",
            )
        for elem in items:
            email = _resolve_verified_desired_approver_item(
                elem,
                index,
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
            lowered = email.lower()
            if lowered not in seen_lower:
                seen_lower.add(lowered)
                collected.append(email)

    if "steps" in after:
        has_explicit = True
        steps = after.get("steps")
        if not isinstance(steps, list):
            raise CapabilityError(
                reason="workflow-gate.v1 steps must be a list",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="declare steps as a list containing at most one step",
            )
        for step in steps:
            if not isinstance(step, Mapping):
                raise CapabilityError(
                    reason="workflow-gate.v1 step entry must be a mapping",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="declare each step as an object with name and approvers",
                )
            if "approvers" in step and step.get("approvers") is not None:
                if not isinstance(step.get("approvers"), list):
                    raise CapabilityError(
                        reason="workflow-gate.v1 step.approvers must be a list",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="declare step.approvers as a list of {email: <user@domain>}",
                    )
                _collect_seq(step.get("approvers"))

    for key in _EXPLICIT_APPROVER_KEYS:
        if key in after and after.get(key) is not None:
            has_explicit = True
            if not collected:
                _collect_seq(after.get(key))

    return has_explicit, collected


def _preflight_workflow_gate_changes(
    provider: Any,
    changes: list[Change],
) -> list[tuple[Change, str, dict[str, Any]]]:
    manifest_source = getattr(provider, "_manifest_source", {})
    prepared: list[tuple[Change, str, dict[str, Any]]] = []

    for change in changes:
        if change.kind is ChangeKind.CONFLICT:
            prepared.append((change, "conflict", {}))
            continue
        if change.resource_type not in _WORKFLOW_GATE_RESOURCE_TYPES:
            prepared.append((change, "skip_type", {}))
            continue

        command_change = _workflow_gate_command_change(change)
        after_payload = change.after if isinstance(change.after, Mapping) else {}
        notif_uid = str(after_payload.get("notification_uid") or "").strip()
        notif_decision = str(after_payload.get("approval_decision") or "").strip().lower()
        if notif_uid and notif_decision in ("approve", "approved", "deny", "denied", "reject"):
            prepared.append(
                (
                    change,
                    "notification",
                    {
                        "notif_uid": notif_uid,
                        "notif_decision": notif_decision,
                        "after_payload": after_payload,
                    },
                )
            )
            continue

        if change.kind is ChangeKind.CREATE:
            _has_explicit, desired_approvers = _parse_verified_desired_approvers(
                change, manifest_source
            )
            kwargs = _workflow_command_kwargs(
                command_change, manifest_source, include_defaults=True
            )
            if desired_approvers:
                kwargs["approver"] = list(desired_approvers)
            else:
                kwargs.pop("approver", None)
            raw_needed = kwargs.get("approvals_needed", 0)
            if isinstance(raw_needed, bool) or not isinstance(raw_needed, int) or raw_needed < 0:
                raise CapabilityError(
                    reason=f"workflow-gate.v1 CREATE has invalid approvals_needed {raw_needed!r}",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="set approvals_needed to a non-negative integer",
                )
            needed = raw_needed
            if needed > len(desired_approvers):
                raise CapabilityError(
                    reason=(
                        f"workflow-gate.v1 CREATE requires {needed} approvals "
                        f"but only {len(desired_approvers)} verified approver(s) are declared"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="declare enough verified user-email approvers or use approval_type=auto",
                )
            prepared.append(
                (
                    change,
                    "create",
                    {
                        "kwargs": kwargs,
                        "desired_approvers": list(desired_approvers),
                        "effective_needed": needed,
                    },
                )
            )
            continue

        if change.kind is ChangeKind.UPDATE:
            if not isinstance(change.before, Mapping):
                raise CapabilityError(
                    reason="cannot safely update workflow-gate.v1 without verified prior live state",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="discover live workflow gate state before applying updates",
                )
            verified_prior, prior_approvers = _parse_verified_live_approvers(change.before)
            if not verified_prior:
                raise CapabilityError(
                    reason=(
                        "cannot safely update workflow-gate.v1: prior live approver membership "
                        "is missing, malformed, or contains unsupported team/user_id/escalation entries"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="verify live workflow approvers are standard user emails before updating",
                )
            has_explicit, explicit_desired = _parse_verified_desired_approvers(
                change, manifest_source
            )
            desired_approvers = explicit_desired if has_explicit else list(prior_approvers)
            kwargs = _workflow_command_kwargs(
                command_change, manifest_source, include_defaults=False
            )
            kwargs.pop("approver", None)
            record_uid = str(kwargs["record"])

            prior_by_lower = {email.lower(): email for email in prior_approvers}
            desired_by_lower = {email.lower(): email for email in desired_approvers}
            to_add = [email for key, email in desired_by_lower.items() if key not in prior_by_lower]
            to_remove = [
                email for key, email in prior_by_lower.items() if key not in desired_by_lower
            ]
            has_param_updates = any(key != "record" for key in kwargs)

            prior_needed: int | None = None
            if "parameters" in change.before:
                raw_prior_params = change.before.get("parameters")
                if not isinstance(raw_prior_params, Mapping):
                    raise CapabilityError(
                        reason=(
                            "cannot safely update workflow-gate.v1: prior live parameters "
                            "are missing or malformed"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="discover verified live workflow gate state before updating",
                    )
                if "approvals_needed" in raw_prior_params:
                    raw_pn = raw_prior_params.get("approvals_needed")
                    if isinstance(raw_pn, bool) or not isinstance(raw_pn, int) or raw_pn < 0:
                        raise CapabilityError(
                            reason=(
                                "cannot safely update workflow-gate.v1: prior live "
                                f"approvals_needed is malformed ({raw_pn!r})"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="discover verified live workflow gate state before updating",
                        )
                    prior_needed = raw_pn

            if "approvals_needed" in kwargs:
                raw_en = kwargs["approvals_needed"]
                if isinstance(raw_en, bool) or not isinstance(raw_en, int) or raw_en < 0:
                    raise CapabilityError(
                        reason=f"workflow-gate.v1 UPDATE has invalid approvals_needed {raw_en!r}",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="set approvals_needed to a non-negative integer",
                    )
                effective_needed = raw_en
            else:
                if prior_needed is None:
                    raise CapabilityError(
                        reason=(
                            "cannot safely update workflow-gate.v1 membership without verified "
                            "prior approvals_needed quorum"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action=(
                            "discover live workflow gate parameters or declare explicit "
                            "steps/approvals_needed"
                        ),
                    )
                effective_needed = prior_needed

            if effective_needed > len(desired_approvers):
                raise CapabilityError(
                    reason=(
                        f"workflow-gate.v1 UPDATE requires {effective_needed} approvals "
                        f"but desired membership has {len(desired_approvers)} approver(s)"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="lower approvals_needed / use approval_type=auto or retain enough approvers",
                )

            if not has_param_updates and not to_add and not to_remove:
                raise CapabilityError(
                    reason="workflow-gate.v1 UPDATE has neither parameter updates nor approver changes",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="specify at least one parameter or approver membership update",
                )

            prepared.append(
                (
                    change,
                    "update",
                    {
                        "record_uid": record_uid,
                        "update_kwargs": kwargs,
                        "has_param_updates": has_param_updates,
                        "to_add": to_add,
                        "to_remove": to_remove,
                        "desired_approvers": list(desired_approvers),
                        "prior_needed": prior_needed,
                        "effective_needed": effective_needed,
                    },
                )
            )
            continue

        if change.kind is ChangeKind.DELETE:
            kwargs = {"record": _workflow_record(command_change)}
            prepared.append((change, "delete", {"kwargs": kwargs}))
            continue

        prepared.append((change, "skip_kind", {}))

    return prepared


def _read_verified_workflow_gate_state(
    provider: Any,
    *,
    record_uid: str,
    change: Change,
    command_classes: dict[str, Any],
    stage_label: str,
) -> tuple[list[str], int]:
    """Read back and validate live workflow membership and quorum via ``WorkflowReadCommand``."""
    buf_read = io.StringIO()
    with contextlib.redirect_stdout(buf_read):
        _run_commander_verb(
            provider._with_keeper_session_refresh,
            provider._get_keeper_params,
            command_module=_WORKFLOW_COMMAND_MODULE,
            command_name="WorkflowReadCommand",
            kwargs={"record": record_uid, "format": "json"},
            change=change,
            cache=command_classes,
            cache_key="read",
            failure_label=f"workflow-gate.v1 {stage_label} readback",
            next_action=_UPGRADE_KEEPERCOMMANDER,
        )
    raw_out = buf_read.getvalue().strip()
    if not raw_out:
        raise CapabilityError(
            reason=(
                f"workflow-gate.v1 {stage_label} verification failed: "
                f"WorkflowReadCommand returned empty JSON output for {record_uid!r}"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify Keeper Commander workflow read permissions and retry",
        )
    try:
        parsed = json.loads(raw_out)
    except ValueError as exc:
        raise CapabilityError(
            reason=(
                f"workflow-gate.v1 {stage_label} verification failed: "
                f"unparseable WorkflowReadCommand JSON output for {record_uid!r}"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify Keeper Commander workflow read output format and retry",
        ) from exc
    if not isinstance(parsed, Mapping) or parsed.get("status") == "no_workflow":
        raise CapabilityError(
            reason=(
                f"workflow-gate.v1 {stage_label} verification failed: "
                f"no active workflow configuration found on {record_uid!r}"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify workflow configuration was persisted on the target PAM record",
        )
    verified_live, live_approvers = _parse_verified_live_approvers(parsed)
    if not verified_live:
        raise CapabilityError(
            reason=(
                f"workflow-gate.v1 {stage_label} verification failed: "
                f"live approver membership on {record_uid!r} is missing or unverifiable"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify workflow approvers are standard user emails",
        )
    raw_params = parsed.get("parameters")
    if not isinstance(raw_params, Mapping):
        raise CapabilityError(
            reason=(
                f"workflow-gate.v1 {stage_label} verification failed: "
                f"live workflow parameters missing on {record_uid!r}"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify workflow parameters on the target PAM record",
        )
    live_needed = raw_params.get("approvals_needed")
    if isinstance(live_needed, bool) or not isinstance(live_needed, int) or live_needed < 0:
        raise CapabilityError(
            reason=(
                f"workflow-gate.v1 {stage_label} verification failed: "
                f"live approvals_needed {live_needed!r} is invalid on {record_uid!r}"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify workflow approvals_needed on the target PAM record",
        )
    return live_approvers, live_needed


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
            buf_out = io.StringIO()
            with contextlib.redirect_stdout(buf_out):
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_WORKFLOW_COMMAND_MODULE,
                    command_name="WorkflowCreateCommand",
                    kwargs=kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="create",
                    failure_label="workflow-gate.v1 create",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
            create_stdout = buf_out.getvalue()
            if kwargs.get("approver") and "failed to add approvers" in create_stdout.lower():
                raise CapabilityError(
                    reason="workflow-gate.v1 create failed to configure declared approvers",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="verify user emails exist in the Keeper enterprise and retry",
                )
            created_uid = str(kwargs["record"])
            live_approvers, live_needed = _read_verified_workflow_gate_state(
                provider,
                record_uid=created_uid,
                change=change,
                command_classes=command_classes,
                stage_label="create",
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

            last_verified: tuple[list[str], int] | None = None

            if to_add:
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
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
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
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
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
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
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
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
                    keeper_uid=str(kwargs["record"]),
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
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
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
                    keeper_uid=str(kwargs["record"]),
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
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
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
                        keeper_uid=str(rec_uid),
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


def _enrich_connection_profile_from_dag(
    provider: Any,
    manifest_source: Any,
    rows: dict[str, Any],
) -> None:
    """Enrich discovered connection profile rows from PAM TunnelDAG DATA edges when available."""
    try:
        from keepercommander.commands.pam.pam_dto import GatewayAction  # noqa: PLC0415
        from keepercommander.commands.tunnel.port_forward.tunnel_helpers import (  # noqa: PLC0415
            get_keeper_tokens,
        )
        from keepercommander.commands.tunnel.port_forward.TunnelGraph import (  # noqa: PLC0415
            TunnelDAG,
        )
    except Exception:  # noqa: BLE001
        return
    try:
        params = provider._get_keeper_params()
        if params is None:
            return
        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(
            params
        )
    except Exception:  # noqa: BLE001
        return

    data = _source_dict(manifest_source)
    profiles = data.get("profiles") or []
    cfg_by_record: dict[str, str] = {}
    if isinstance(profiles, list):
        for prof in profiles:
            if not isinstance(prof, Mapping):
                continue
            rec_ref = (
                prof.get("record_uid_ref")
                or prof.get("record_uid")
                or prof.get("keeper_uid")
                or prof.get("uid_ref")
            )
            cfg_ref = (
                prof.get("pam_configuration_uid_ref")
                or prof.get("pam_config_uid_ref")
                or prof.get("configuration_uid")
                or prof.get("configuration")
            )
            if rec_ref and cfg_ref:
                cfg_by_record[_ref_leaf(str(rec_ref), "keeper-vault:records:")] = _ref_leaf(
                    str(cfg_ref), "pam-environment:pam_configurations:"
                )

    _ = GatewayAction
    tdag_cache: dict[str, Any] = {}
    for rec_uid, row in rows.items():
        cfg_uid = cfg_by_record.get(rec_uid)
        if not cfg_uid:
            continue
        try:
            if cfg_uid not in tdag_cache:
                tdag_cache[cfg_uid] = TunnelDAG(
                    params,
                    encrypted_session_token,
                    encrypted_transmission_key,
                    cfg_uid,
                    transmission_key=transmission_key,
                )
            tdag = tdag_cache[cfg_uid]
            v = tdag.linking_dag.get_vertex(rec_uid)
            if v is None:
                continue
            edge = v.get_data()
            content = edge.content_as_dict if edge is not None else None
            if not isinstance(content, Mapping):
                continue
            allowed = content.get("allowedSettings")
            if isinstance(allowed, Mapping):
                conns = allowed.get("connections")
                if isinstance(conns, bool):
                    row["connections_enabled"] = conns
                ts_rec = allowed.get("typescriptRecording")
                if isinstance(ts_rec, bool):
                    row["typescript_recording"] = ts_rec
                sess_rec = allowed.get("sessionRecording")
                if isinstance(sess_rec, bool):
                    row["recording"] = sess_rec
                elif isinstance(sess_rec, str) and sess_rec in {"on", "off"}:
                    row["recording"] = sess_rec == "on"
                row["pam_config_uid_ref"] = cfg_uid
                if hasattr(tdag, "check_if_resource_has_admin"):
                    row["admin_user_uid_ref"] = str(tdag.check_if_resource_has_admin(rec_uid) or "")
                if hasattr(tdag, "get_launch_credentials"):
                    launch = tdag.get_launch_credentials(rec_uid)
                    if len(launch) <= 1:
                        row["launch_user_uid_ref"] = str(launch[0]) if launch else ""
        except Exception:  # noqa: BLE001
            continue


def _discover_connection_profile_records_from_cache(
    provider: Any,
    targets: set[str],
) -> list[LiveRecord]:
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _ensure_vault_session_synced,
        _is_live_commander_params,
    )

    def _load() -> list[LiveRecord]:
        params = provider._get_keeper_params()
        if _is_live_commander_params(params) and not bool(getattr(params, "record_cache", None)):
            _ensure_vault_session_synced(params)
        cache = getattr(params, "record_cache", None)
        if not isinstance(cache, Mapping):
            return []
        records: list[LiveRecord] = []
        for uid in sorted(targets):
            raw_entry = cache.get(uid)
            if not isinstance(raw_entry, Mapping):
                continue
            data_raw = raw_entry.get("data_unencrypted")
            if isinstance(data_raw, bytes):
                data_raw = data_raw.decode("utf-8", errors="replace")
            parsed: dict[str, Any] = {}
            if isinstance(data_raw, str) and data_raw:
                try:
                    loaded = json.loads(data_raw)
                    if isinstance(loaded, dict):
                        parsed = loaded
                except ValueError:
                    parsed = {}
            elif isinstance(raw_entry.get("data"), Mapping):
                parsed = dict(raw_entry["data"])
            rec_type = str(
                parsed.get("type") or raw_entry.get("record_type") or raw_entry.get("type") or ""
            )
            title = str(parsed.get("title") or raw_entry.get("title") or uid)
            records.append(
                LiveRecord(
                    keeper_uid=uid,
                    resource_type=rec_type,
                    title=title,
                    payload=parsed,
                )
            )
        return records

    refresh = getattr(provider, "_with_keeper_session_refresh", None)
    if callable(refresh):
        return refresh(_load)
    return _load()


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
