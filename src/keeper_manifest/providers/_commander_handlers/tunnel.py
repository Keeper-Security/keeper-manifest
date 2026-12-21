"""Handler for ``keeper-tunnel.v1`` Commander integration."""

from __future__ import annotations

import contextlib
import importlib
import io
import json as _json
import logging
import re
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
from keeper_manifest.core.redact import (
    extract_structured_secrets,
    redact_command_output,
    scrub_diagnostic_context,
)

_TUNNEL_MODULE = "keepercommander.commands.tunnel_and_connections"
_TUNNEL_RESOURCE_TYPES = {"tunnel_config", "connection_config"}
_CANONICAL_TUNNEL_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")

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

            if (
                change.kind is ChangeKind.DELETE
                and getattr(plan, "allow_delete", False) is not True
            ):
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
                kwargs = _tunnel_command_kwargs(record_uid, payload, change=change)
                if change.kind is ChangeKind.DELETE:
                    kwargs.pop("enable_tunneling", None)
                    kwargs["disable_tunneling"] = True
                detail_command = "pam tunnel edit"
            else:
                command_name = "PAMConnectionEditCommand"
                kwargs = _connection_command_kwargs(record_uid, payload, change=change)
                if change.kind is ChangeKind.DELETE:
                    kwargs["connections"] = "off"
                detail_command = "pam connection edit"

            cls = _command_class(command_name, change)
            extra_secrets = tuple(extract_structured_secrets([payload, kwargs]))
            safe_kwargs = scrub_diagnostic_context(dict(kwargs), extra_secrets=extra_secrets)
            attempted_write = False

            def _run(
                cls: Any = cls,
                kwargs: Any = kwargs,
                change: Change = change,
                command_name: str = command_name,
                record_uid: str = record_uid,
                action: str = action,
                extra_secrets: tuple[str, ...] = extra_secrets,
            ) -> Any:
                nonlocal attempted_write
                if attempted_write:
                    raise CapabilityError.from_command(
                        family="keeper-tunnel.v1",
                        command=command_name,
                        reason=(
                            f"keeper-tunnel.v1 {action} cannot be replayed after an uncertain "
                            "write attempt"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="inspect live PAM tunnel/connection state and re-plan before retrying",
                    )
                params = self._get_keeper_params()
                _verify_tunnel_owned_uids(
                    params,
                    change=change,
                    command_name=command_name,
                    record_uid=record_uid,
                    kwargs=kwargs,
                )
                attempted_write = True
                out_buf = io.StringIO()
                err_buf = io.StringIO()
                log_buf = io.StringIO()
                log_handler = logging.StreamHandler(log_buf)
                log_handler.setLevel(logging.WARNING)
                root_logger = logging.getLogger()
                root_logger.addHandler(log_handler)
                try:
                    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                        res = cls().execute(params, **kwargs)
                finally:
                    root_logger.removeHandler(log_handler)
                _verify_tunnel_postcondition(
                    params,
                    change=change,
                    command_name=command_name,
                    record_uid=record_uid,
                    stdout=out_buf.getvalue(),
                    stderr=err_buf.getvalue(),
                    log_output=log_buf.getvalue(),
                    extra_secrets=extra_secrets,
                )
                return res

            try:
                if self._with_keeper_session_refresh is not None:
                    self._with_keeper_session_refresh(_run)
                else:
                    _run()
            except CapabilityError:
                raise
            except Exception as exc:
                safe_msg = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
                raise CapabilityError.from_command(
                    family="keeper-tunnel.v1",
                    command=command_name,
                    reason=f"keeper-tunnel.v1 {action} failed: {type(exc).__name__}: {safe_msg}",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="inspect Commander output and retry",
                    context={"kwargs": safe_kwargs},
                ) from None

            outcomes.append(
                outcome(
                    change,
                    action,
                    {"command": detail_command, "record": record_uid, "kwargs": safe_kwargs},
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
            safe_msg = redact_command_output(None, str(exc))
            raise CapabilityError.from_command(
                family="keeper-tunnel.v1",
                command="PAMTunnelListCommand",
                reason=f"Commander tunnel discovery failed: {type(exc).__name__}: {safe_msg}",
                next_action="verify Commander login and tunnel list command support",
            ) from None
        try:
            if isinstance(raw, str):
                data = _json.loads(raw)
            else:
                data = raw
        except Exception as exc:
            safe_msg = redact_command_output(None, str(exc))
            raise CapabilityError.from_command(
                family="keeper-tunnel.v1",
                command="PAMTunnelListCommand",
                reason=f"Commander tunnel discovery returned invalid JSON: {type(exc).__name__}: {safe_msg}",
                next_action="upgrade keepercommander or inspect tunnel list output",
            ) from None
        if isinstance(data, dict):
            rows = data.get("tunnels") or data.get("records") or data.get("configs") or []
        elif isinstance(data, list):
            rows = data
        else:
            return {}

        result: dict[str, Any] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            uid = (
                row.get("record_uid")
                or row.get("keeper_uid")
                or row.get("tunnel_uid")
                or row.get("record")
            )
            if uid in (None, ""):
                continue
            uid_str = str(uid).strip()
            if not _CANONICAL_TUNNEL_UID_RE.fullmatch(uid_str):
                continue
            if uid_str in result:
                raise CapabilityError.from_command(
                    family="keeper-tunnel.v1",
                    command="PAMTunnelListCommand",
                    reason=f"duplicate tunnel configuration key {uid_str!r} in live discovery",
                    next_action="inspect duplicate tunnel entries in Keeper Commander",
                )
            result[uid_str] = row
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


def _require_canonical_tunnel_uid(
    value: Any,
    *,
    field_name: str,
    change: Change,
) -> str:
    text = str(value or "").strip()
    if not _CANONICAL_TUNNEL_UID_RE.fullmatch(text):
        raise CapabilityError.from_command(
            family="keeper-tunnel.v1",
            reason=(
                f"keeper-tunnel.v1 apply requires a canonical 22-character Keeper UID for "
                f"{field_name} (got {value!r}); refusing title/path fallback"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=f"set {field_name} to the 22-character Keeper record UID",
        )
    return text


def _verify_tunnel_owned_uids(
    params: Any,
    *,
    change: Change,
    command_name: str,
    record_uid: str,
    kwargs: Mapping[str, Any],
) -> None:
    if params is None:
        raise CapabilityError.from_command(
            family="keeper-tunnel.v1",
            command=command_name,
            reason="keeper-tunnel.v1 apply requires an authenticated Keeper Commander session",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="authenticate Keeper Commander before running tunnel apply",
        )
    try:
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _ensure_vault_session_synced,
            _is_live_commander_params,
        )

        _ensure_vault_session_synced(params, force=_is_live_commander_params(params))
    except CapabilityError:
        raise
    except Exception as exc:  # noqa: BLE001
        safe_msg = redact_command_output(None, str(exc))
        raise CapabilityError.from_command(
            family="keeper-tunnel.v1",
            command=command_name,
            reason=f"keeper-tunnel.v1 vault sync failed before ownership check: {safe_msg}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify Commander login and vault sync before retrying",
        ) from None

    record_cache = getattr(params, "record_cache", None)
    owner_cache = getattr(params, "record_owner_cache", None)
    uids_to_verify: list[tuple[str, str]] = [("record_uid", record_uid)]
    for key in ("config", "admin", "launch_user"):
        val = kwargs.get(key)
        if val not in (None, ""):
            uids_to_verify.append((key, str(val)))

    for label, uid in uids_to_verify:
        owner_entry = owner_cache.get(uid) if isinstance(owner_cache, Mapping) else None
        if (
            not isinstance(record_cache, Mapping)
            or uid not in record_cache
            or getattr(owner_entry, "owner", None) is not True
        ):
            raise CapabilityError.from_command(
                family="keeper-tunnel.v1",
                command=command_name,
                reason=(
                    f"keeper-tunnel.v1 refused: {label} {uid!r} is missing from record_cache "
                    "or not proven owned by the authenticated account"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=f"verify {label} {uid!r} exists and is owned by the current account",
            )


def _verify_tunnel_postcondition(
    params: Any,
    *,
    change: Change,
    command_name: str,
    record_uid: str,
    stdout: str,
    stderr: str,
    log_output: str,
    extra_secrets: tuple[str, ...],
) -> None:
    combined = "\n".join(part for part in (stdout, stderr, log_output) if part.strip())
    lowered = combined.lower()
    if any(
        marker in lowered
        for marker in (
            "not found",
            "can not be edited",
            "cannot be edited",
            "is not associated with any configuration",
            "error:",
            "failed to",
        )
    ):
        safe_out = redact_command_output(None, combined.strip(), extra_secrets=extra_secrets)
        raise CapabilityError.from_command(
            family="keeper-tunnel.v1",
            command=command_name,
            reason=f"keeper-tunnel.v1 postcondition check detected Commander failure: {safe_out}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="inspect live PAM tunnel/connection settings and re-plan",
        )
    record_cache = getattr(params, "record_cache", None)
    owner_cache = getattr(params, "record_owner_cache", None)
    owner_entry = owner_cache.get(record_uid) if isinstance(owner_cache, Mapping) else None
    if (
        not isinstance(record_cache, Mapping)
        or record_uid not in record_cache
        or getattr(owner_entry, "owner", None) is not True
    ):
        raise CapabilityError.from_command(
            family="keeper-tunnel.v1",
            command=command_name,
            reason=f"keeper-tunnel.v1 postcondition check failed for {record_uid!r}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="re-sync Commander vault and verify the target PAM record state",
        )


def _tunnel_record_uid(change: Change, payload: Mapping[str, Any]) -> str:
    candidates: set[str] = set()
    for key in ("record_uid", "record"):
        raw = payload.get(key)
        if raw not in (None, ""):
            candidates.add(str(raw).strip())
    if change.keeper_uid not in (None, ""):
        candidates.add(str(change.keeper_uid).strip())
    if not candidates:
        raise CapabilityError.from_command(
            family="keeper-tunnel.v1",
            reason="keeper-tunnel.v1 apply requires record_uid on each tunnel row",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set record_uid to the PAM resource record UID",
        )
    if len(candidates) > 1:
        raise CapabilityError.from_command(
            family="keeper-tunnel.v1",
            reason="keeper-tunnel.v1 record_uid mismatch between planned keeper_uid and payload",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="re-plan from live state so keeper_uid matches record_uid",
        )
    return _require_canonical_tunnel_uid(
        next(iter(candidates)),
        field_name="record_uid",
        change=change,
    )


def _tunnel_command_kwargs(
    record_uid: str,
    payload: Mapping[str, Any],
    *,
    change: Change | None = None,
) -> dict[str, Any]:
    effective_change = change or Change(
        kind=ChangeKind.UPDATE,
        uid_ref=None,
        resource_type="tunnel_config",
        title="tunnel",
    )
    _require_canonical_tunnel_uid(record_uid, field_name="record_uid", change=effective_change)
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
        kwargs["config"] = _require_canonical_tunnel_uid(
            config,
            field_name="configuration_uid",
            change=effective_change,
        )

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


def _connection_command_kwargs(
    record_uid: str,
    payload: Mapping[str, Any],
    *,
    change: Change | None = None,
) -> dict[str, Any]:
    effective_change = change or Change(
        kind=ChangeKind.UPDATE,
        uid_ref=None,
        resource_type="connection_config",
        title="connection",
    )
    _require_canonical_tunnel_uid(record_uid, field_name="record_uid", change=effective_change)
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
        kwargs["config"] = _require_canonical_tunnel_uid(
            config,
            field_name="configuration_uid",
            change=effective_change,
        )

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
        kwargs["admin"] = _require_canonical_tunnel_uid(
            admin,
            field_name="admin_user_uid_ref",
            change=effective_change,
        )

    launch_user = _payload_value(payload, "launch_user", "launch_user_uid_ref")
    if launch_user is not None:
        kwargs["launch_user"] = _require_canonical_tunnel_uid(
            launch_user,
            field_name="launch_user_uid_ref",
            change=effective_change,
        )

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
        safe_msg = redact_command_output(None, str(exc))
        raise CapabilityError.from_command(
            family="keeper-tunnel.v1",
            command=name,
            reason=f"Commander {name} is unavailable: {safe_msg}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="upgrade keepercommander to 18.0.0+ and retry",
        ) from None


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
