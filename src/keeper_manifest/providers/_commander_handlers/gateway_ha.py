"""Handler for ``gateway-ha.v1`` Commander integration."""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    outcome,
    reason_conflict_outcome,
    skipped_kind_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

_COMMAND = "pam gateway set-max-instances"
_COMMAND_MODULE = "keepercommander.commands.discoveryrotation"
_COMMAND_NAME = "PAMSetMaxInstancesCommand"
_UPGRADE_NEXT_ACTION = "upgrade keepercommander to a build with gateway HA verbs"
_UNSUPPORTED_NEXT_ACTION = "monitor Keeper Gateway HA API - no release date confirmed"
_ALLOWED_FIELDS = frozenset(
    {
        "gateway",
        "gateway_uid",
        "gateway_uid_ref",
        "max_instances",
        "name",
    }
)
_IGNORED_DEFAULTS: dict[str, Any] = {
    "strategy": "active_passive",
    "members": [],
    "health_check": {
        "interval_seconds": 30,
        "timeout_seconds": 10,
        "failure_threshold": 3,
        "recovery_threshold": 2,
    },
    "failover_delay_seconds": 0,
    "session_persistence": False,
}

GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
EnsureCommanderVersion = Callable[[], None]


class GatewayHaHandler:
    """Commander discover/apply for ``gateway-ha.v1`` max-instance support."""

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh | None = None,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion = (
            _ensure_keepercommander_version_for_apply
        ),
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply

    def discover_gateway_ha(self, manifest_source: Any) -> dict[str, Any]:
        """Return live gateway HA configuration from PAM module."""
        _ = manifest_source
        try:
            params = self._get_keeper_params()
        except Exception:  # noqa: BLE001
            return {}

        # Prefer direct protobuf readback via gateway_helper.get_all_gateways(params)
        # which exposes PAMController.maxInstanceCount (set by PAMSetMaxInstancesCommand).
        try:
            import base64  # noqa: PLC0415

            from keepercommander.commands.pam import gateway_helper  # noqa: PLC0415

            controllers = gateway_helper.get_all_gateways(params) or []
            discovered: dict[str, Any] = {}
            for idx, ctrl in enumerate(controllers):
                raw_uid = getattr(ctrl, "controllerUid", b"")
                if isinstance(raw_uid, (bytes, bytearray)) and raw_uid:
                    uid = base64.urlsafe_b64encode(bytes(raw_uid)).decode("ascii").rstrip("=")
                else:
                    uid = str(raw_uid or "")
                name = str(getattr(ctrl, "controllerName", "") or "")
                max_inst_raw = getattr(ctrl, "maxInstanceCount", None)
                max_inst = (
                    int(max_inst_raw) if max_inst_raw is not None and max_inst_raw != 0 else 1
                )
                key = uid or name or str(idx)
                row: dict[str, Any] = {
                    "uid": uid,
                    "gateway_uid": uid,
                    "name": name,
                    "max_instances": max_inst,
                }
                discovered[key] = row
            if discovered:
                return discovered
        except Exception:  # noqa: BLE001
            pass

        try:
            from keepercommander.commands.pam.pam_cmd import (  # noqa: PLC0415
                PAMGatewayListCommand,
            )

            cmd = PAMGatewayListCommand()
            result = cmd.execute(params, output="json") or {}
            gateways = result.get("gateways", []) if isinstance(result, dict) else []
            return {
                str(gw.get("uid") or gw.get("name") or i): gw
                for i, gw in enumerate(gateways)
                if isinstance(gw, dict)
            }
        except Exception:  # noqa: BLE001
            return {}

    def apply_gateway_ha_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``gateway-ha.v1`` max_instances through Commander."""
        outcomes: list[ApplyOutcome] = []
        for change in _plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue

            if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP):
                outcomes.append(skipped_kind_outcome(change, dry_run))
                continue

            if change.kind is ChangeKind.DELETE:
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command=_COMMAND,
                    reason="gateway-ha.v1 DELETE has no Commander verb",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=_UNSUPPORTED_NEXT_ACTION,
                )

            payload = _change_payload(change)
            unsupported = _unsupported_field(payload)
            if unsupported:
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command=_COMMAND,
                    reason=f"gateway-ha.v1 field '{unsupported}' has no Commander verb",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=_UNSUPPORTED_NEXT_ACTION,
                )

            gateway = _gateway_selector(change, payload)
            max_instances = _max_instances(change, payload)
            commander_argv = _argv(gateway, max_instances)

            if dry_run:
                outcomes.append(
                    outcome(
                        change,
                        change.kind.value,
                        {
                            "dry_run": True,
                            "command": _COMMAND,
                            "commander_argv": commander_argv,
                        },
                        uid_ref=change.uid_ref or gateway,
                    )
                )
                continue

            command_cls = self._command_class(change)
            kwargs = {"gateway": gateway, "max_instances": max_instances}

            def _run(command_cls: Any = command_cls, kwargs: Any = kwargs) -> Any:
                return command_cls().execute(self._get_keeper_params(), **kwargs)

            try:
                if self._with_keeper_session_refresh is not None:
                    self._with_keeper_session_refresh(_run)
                else:
                    _run()
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command=_COMMAND,
                    reason=f"gateway-ha.v1 max_instances apply failed: {type(exc).__name__}: {exc}",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="inspect Commander output and retry",
                    context={"kwargs": kwargs},
                    exc=exc,
                ) from exc

            outcomes.append(
                outcome(
                    change,
                    change.kind.value,
                    {"dry_run": False, "command": _COMMAND, "kwargs": kwargs},
                    uid_ref=change.uid_ref or gateway,
                )
            )

        return outcomes

    def _command_class(self, change: Change) -> type[Any]:
        self._ensure_keepercommander_version_for_apply()
        try:
            module = importlib.import_module(_COMMAND_MODULE)
            command_cls = getattr(module, _COMMAND_NAME)
        except (ImportError, AttributeError) as exc:
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command=_COMMAND,
                reason=f"Commander {_COMMAND_NAME} is unavailable: {exc}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_NEXT_ACTION,
                exc=exc,
            ) from exc
        return command_cls


def _plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _change_payload(change: Change) -> dict[str, Any]:
    return change.before if change.kind is ChangeKind.DELETE else change.after


def _unsupported_field(payload: Mapping[str, Any]) -> str | None:
    for field, value in payload.items():
        if field in _ALLOWED_FIELDS:
            continue
        if field in _IGNORED_DEFAULTS and value == _IGNORED_DEFAULTS[field]:
            continue
        if value in (None, "", [], {}):
            continue
        return field
    return None


def _gateway_selector(change: Change, payload: Mapping[str, Any]) -> str:
    value = (
        payload.get("gateway")
        or payload.get("gateway_uid")
        or payload.get("gateway_uid_ref")
        or change.keeper_uid
        or payload.get("name")
        or change.title
        or change.uid_ref
    )
    if not value:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_COMMAND,
            reason="gateway-ha.v1 max_instances apply requires a gateway name or UID",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set gateway/name on the gateway-ha.v1 row",
        )
    return str(value)


def _max_instances(change: Change, payload: Mapping[str, Any]) -> int:
    raw = payload.get("max_instances")
    if raw is None:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_COMMAND,
            reason="gateway-ha.v1 Commander apply supports only max_instances",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=_UNSUPPORTED_NEXT_ACTION,
        )
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_COMMAND,
            reason="gateway-ha.v1 max_instances must be an integer >= 1",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set max_instances to an integer >= 1",
            exc=exc,
        ) from exc
    if value < 1:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_COMMAND,
            reason="gateway-ha.v1 max_instances must be an integer >= 1",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set max_instances to an integer >= 1",
        )
    return value


def _argv(gateway: str, max_instances: int) -> list[str]:
    return [
        "pam",
        "gateway",
        "set-max-instances",
        "--gateway",
        gateway,
        "--max-instances",
        str(max_instances),
    ]


__all__ = [
    "_COMMAND",
    "_UNSUPPORTED_NEXT_ACTION",
    "_UPGRADE_NEXT_ACTION",
    "GatewayHaHandler",
    "_argv",
    "_change_payload",
    "_gateway_selector",
    "_max_instances",
    "_plan_changes",
    "_unsupported_field",
    "importlib",
]
