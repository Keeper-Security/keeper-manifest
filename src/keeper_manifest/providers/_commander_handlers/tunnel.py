"""Handler for ``keeper-tunnel.v1`` Commander integration."""

from __future__ import annotations

import importlib
import json as _json
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
    skipped_kind_outcome,
)
from keeper_manifest.core.planner import Plan

_TUNNEL_MODULE = "keepercommander.commands.tunnel_and_connections"
_TUNNEL_RESOURCE_TYPES = {"tunnel_config", "connection_config"}

GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]


class TunnelHandler:
    """Commander discover/apply for ``keeper-tunnel.v1``."""

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh | None = None,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh

    def discover_tunnel_m(self, manifest_source: Any) -> dict[str, Any]:
        """Alias: delegate to discover_tunnel_configs for keeper-tunnel.v1."""
        return self.discover_tunnel_configs(manifest_source)

    def apply_tunnel_m_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-tunnel.v1`` changes via Commander tunnel commands."""
        outcomes: list[ApplyOutcome] = []

        for change in _plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue

            if change.resource_type not in _TUNNEL_RESOURCE_TYPES:
                outcomes.append(
                    noop_outcome(change, {"skipped_resource_type": change.resource_type})
                )
                continue

            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                outcomes.append(skipped_kind_outcome(change, dry_run))
                continue

            payload = _change_payload(change)
            record_uid = _tunnel_record_uid(change, payload)
            action = change.kind.value

            if dry_run:
                outcomes.append(
                    outcome(
                        change,
                        action,
                        {"dry_run": True},
                        uid_ref=change.uid_ref or record_uid,
                        keeper_uid=record_uid,
                    )
                )
                continue

            if change.kind is ChangeKind.DELETE and not getattr(plan, "allow_delete", False):
                raise CapabilityError.from_command(
                    family="keeper-tunnel.v1",
                    command="PAMTunnelEditCommand"
                    if change.resource_type == "tunnel_config"
                    else "PAMConnectionEditCommand",
                    reason="keeper-tunnel.v1 DELETE requires plan.allow_delete=True (--allow-delete)",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="re-run with --allow-delete to disable tunnel/connection settings",
                )

            if change.resource_type == "tunnel_config":
                command_name = "PAMTunnelEditCommand"
                kwargs = _tunnel_command_kwargs(record_uid, payload)
                if change.kind is ChangeKind.DELETE:
                    kwargs.pop("enable_tunneling", None)
                    kwargs["disable_tunneling"] = True
                detail_command = "pam tunnel edit"
            else:
                command_name = "PAMConnectionEditCommand"
                kwargs = _connection_command_kwargs(record_uid, payload)
                if change.kind is ChangeKind.DELETE:
                    kwargs["connections"] = "off"
                detail_command = "pam connection edit"

            cls = _command_class(command_name, change)

            def _run(cls: Any = cls, kwargs: Any = kwargs) -> Any:
                return cls().execute(self._get_keeper_params(), **kwargs)

            try:
                if self._with_keeper_session_refresh is not None:
                    self._with_keeper_session_refresh(_run)
                else:
                    _run()
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family="keeper-tunnel.v1",
                    command=command_name,
                    reason=f"keeper-tunnel.v1 {action} failed: {type(exc).__name__}: {exc}",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="inspect Commander output and retry",
                    context={"kwargs": kwargs},
                    exc=exc,
                ) from exc

            outcomes.append(
                outcome(
                    change,
                    action,
                    {"command": detail_command, "record": record_uid, "kwargs": kwargs},
                    uid_ref=change.uid_ref or record_uid,
                    keeper_uid=record_uid,
                )
            )

        return outcomes

    def discover_tunnel_configs(self, manifest_source: Any) -> dict[str, Any]:
        """Read live tunnel configs via ``PAMTunnelListCommand`` best-effort."""
        _ = manifest_source
        try:
            params = self._get_keeper_params()
            cmd = _command_class(
                "PAMTunnelListCommand",
                Change(
                    kind=ChangeKind.NOOP,
                    uid_ref=None,
                    resource_type="tunnel_config",
                    title="tunnel list",
                ),
            )()
            raw = cmd.execute(params, format="json")
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-tunnel.v1",
                command="PAMTunnelListCommand",
                reason=f"Commander tunnel discovery failed: {type(exc).__name__}: {exc}",
                next_action="verify Commander login and tunnel list command support",
                exc=exc,
            ) from exc
        try:
            if isinstance(raw, str):
                data = _json.loads(raw)
            else:
                data = raw
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-tunnel.v1",
                command="PAMTunnelListCommand",
                reason=f"Commander tunnel discovery returned invalid JSON: {type(exc).__name__}: {exc}",
                next_action="upgrade keepercommander or inspect tunnel list output",
                exc=exc,
            ) from exc
        if isinstance(data, dict):
            rows = data.get("tunnels") or data.get("records") or data.get("configs") or []
        elif isinstance(data, list):
            rows = data
        else:
            return {}

        result: dict[str, Any] = {}
        for idx, row in enumerate(rows):
            if not isinstance(row, dict):
                continue
            uid = (
                row.get("uid_ref")
                or row.get("record_uid")
                or row.get("record_uid_ref")
                or row.get("keeper_uid")
                or row.get("tunnel_uid")
                or row.get("name")
                or row.get("title")
                or f"tunnel.{idx}"
            )
            result[str(uid)] = row
        return result


def _change_payload(change: Change) -> dict[str, Any]:
    return change.before if change.kind is ChangeKind.DELETE else change.after


def _plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _payload_value(payload: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = payload.get(key)
        if value not in (None, ""):
            return value
    return None


def _on_off(value: Any) -> str | None:
    if value is True:
        return "on"
    if value is False:
        return "off"
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"on", "off", "default"}:
            return lowered
    return None


def _tunnel_record_uid(change: Change, payload: Mapping[str, Any]) -> str:
    value = _payload_value(payload, "record_uid", "record")
    if value is None and change.keeper_uid:
        value = change.keeper_uid
    if value is not None:
        return str(value)
    raise CapabilityError.from_command(
        family="keeper-tunnel.v1",
        reason="keeper-tunnel.v1 apply requires record_uid on each tunnel row",
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action="set record_uid to the PAM resource record UID",
    )


def _tunnel_command_kwargs(record_uid: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"record": record_uid, "silent": True}
    enabled = payload.get("enable_tunneling")
    if enabled is None and "enabled" in payload:
        enabled = payload.get("enabled")
    if enabled is True:
        kwargs["enable_tunneling"] = True
    elif enabled is False:
        kwargs["disable_tunneling"] = True

    config = _payload_value(
        payload,
        "configuration",
        "config",
        "configuration_uid",
        "pam_configuration_uid_ref",
        "pam_config_uid_ref",
    )
    if config is not None:
        kwargs["config"] = config

    override_port = _payload_value(payload, "tunneling_override_port", "override_port")
    if override_port is not None:
        kwargs["tunneling_override_port"] = override_port

    if payload.get("remove_tunneling_override_port") is True:
        kwargs["remove_tunneling_override_port"] = True

    from keeper_manifest.providers.commander_version import supports_tunnel_keeper_proxy

    if supports_tunnel_keeper_proxy():
        keeper_proxy = _payload_value(payload, "keeper_proxy")
        if keeper_proxy is not None:
            kwargs["keeper_proxy"] = keeper_proxy

        keeper_db_proxy = _payload_value(payload, "keeper_db_proxy")
        if keeper_db_proxy is not None:
            kwargs["keeper_db_proxy"] = keeper_db_proxy
    return kwargs


def _connection_command_kwargs(record_uid: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"record": record_uid, "silent": True}

    config = _payload_value(
        payload,
        "configuration",
        "config",
        "configuration_uid",
        "pam_configuration_uid_ref",
        "pam_config_uid_ref",
    )
    if config is not None:
        kwargs["config"] = config

    protocol = _payload_value(payload, "protocol")
    if protocol is not None:
        kwargs["protocol"] = protocol

    connections = _payload_value(payload, "connections")
    if connections is None and "connections_enabled" in payload:
        connections = _on_off(payload.get("connections_enabled"))
    if connections is not None:
        kwargs["connections"] = connections

    recording = _payload_value(payload, "recording", "connections_recording", "recording_quality")
    recording_value = _on_off(recording)
    if recording_value is not None:
        kwargs["recording"] = recording_value
    elif recording is not None:
        kwargs["recording"] = recording

    typescript = _payload_value(payload, "typescriptrecording", "typescript_recording")
    typescript_value = _on_off(typescript)
    if typescript_value is not None:
        kwargs["typescriptrecording"] = typescript_value
    elif typescript is not None:
        kwargs["typescriptrecording"] = typescript

    override_port = _payload_value(payload, "connections_override_port", "override_port", "port")
    if override_port is not None:
        kwargs["connections_override_port"] = override_port

    admin = _payload_value(payload, "admin", "admin_user", "admin_user_uid_ref")
    if admin is not None:
        kwargs["admin"] = admin

    launch_user = _payload_value(payload, "launch_user", "launch_user_uid_ref")
    if launch_user is not None:
        kwargs["launch_user"] = launch_user

    key_events = _payload_value(payload, "key_events")
    if key_events is not None:
        kwargs["key_events"] = key_events

    from keeper_manifest.providers.commander_version import supports_tunnel_keeper_proxy

    if supports_tunnel_keeper_proxy():
        keeper_proxy = _payload_value(payload, "keeper_proxy")
        if keeper_proxy is not None:
            kwargs["keeper_proxy"] = keeper_proxy

        keeper_db_proxy = _payload_value(payload, "keeper_db_proxy")
        if keeper_db_proxy is not None:
            kwargs["keeper_db_proxy"] = keeper_db_proxy

    return kwargs


def _command_class(name: str, change: Change) -> type[Any]:
    try:
        return getattr(importlib.import_module(_TUNNEL_MODULE), name)
    except (ImportError, AttributeError) as exc:
        raise CapabilityError.from_command(
            family="keeper-tunnel.v1",
            command=name,
            reason=f"Commander {name} is unavailable: {exc}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="upgrade keepercommander to 18.0.0+ and retry",
            exc=exc,
        ) from exc


__all__ = [
    "_TUNNEL_MODULE",
    "_TUNNEL_RESOURCE_TYPES",
    "TunnelHandler",
    "_change_payload",
    "_command_class",
    "_connection_command_kwargs",
    "_on_off",
    "_payload_value",
    "_plan_changes",
    "_tunnel_command_kwargs",
    "_tunnel_record_uid",
    "importlib",
]
