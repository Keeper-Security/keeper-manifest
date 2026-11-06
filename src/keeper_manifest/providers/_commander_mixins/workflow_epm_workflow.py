"""Workflow-gate and connection-profile helpers for the Commander mixin."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.workflow_gate_diff import _workflow_gate_steps
from keeper_manifest.providers._commander.workflow import (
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
    for change in changes:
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

        if change.resource_type not in _WORKFLOW_GATE_RESOURCE_TYPES:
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

        command_change = _workflow_gate_command_change(change)
        after_payload = change.after if isinstance(change.after, Mapping) else {}
        notif_uid = str(after_payload.get("notification_uid") or "").strip()
        notif_decision = str(after_payload.get("approval_decision") or "").strip().lower()
        if notif_uid and notif_decision in ("approve", "approved", "deny", "denied", "reject"):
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

        if change.kind is ChangeKind.CREATE:
            kwargs = _workflow_command_kwargs(
                command_change, provider._manifest_source, include_defaults=True
            )
            if dry_run:
                outcomes.append(_workflow_dry_run_outcome(change, kwargs, "create"))
                continue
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
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=str(kwargs["record"]),
                    action="create",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        if change.kind is ChangeKind.UPDATE:
            kwargs = _workflow_command_kwargs(
                command_change, provider._manifest_source, include_defaults=False
            )
            kwargs.pop("approver", None)
            if dry_run:
                outcomes.append(_workflow_dry_run_outcome(change, kwargs, "update"))
                continue
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_WORKFLOW_COMMAND_MODULE,
                command_name="WorkflowUpdateCommand",
                kwargs=kwargs,
                change=change,
                cache=command_classes,
                cache_key="update",
                failure_label="workflow-gate.v1 update",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=str(kwargs["record"]),
                    action="update",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        if change.kind is ChangeKind.DELETE:
            kwargs = {"record": _workflow_record(command_change)}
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
                if isinstance(sess_rec, str) and sess_rec:
                    row["recording_quality"] = sess_rec
        except Exception:  # noqa: BLE001
            continue


def discover_connection_profile_m(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Read manifest-scoped PAM connection settings from target resource records."""
    targets = _connection_profile_targets(manifest_source)
    if not targets:
        return {}

    rows: dict[str, Any] = {}
    for record in provider.discover():
        if record.resource_type not in _CONNECTION_PROFILE_LIVE_RESOURCE_TYPES:
            continue
        if record.keeper_uid not in targets:
            continue
        rows[record.keeper_uid] = _connection_profile_live_row(record)
    if rows:
        _enrich_connection_profile_from_dag(provider, manifest_source, rows)
    return rows
