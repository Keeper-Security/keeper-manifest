"""Internal helpers for the extended PAM (rotation schedule / discovery rule) family.

Used by :class:`keeper_manifest.providers.commander_cli.CommanderCliProvider`.
Not a public API.

Discovery rules (``pam_extended_discovery_rule``) are wired to
``PAMGatewayActionDiscoverRuleAddCommand`` / ``PAMGatewayActionDiscoverRuleRemoveCommand``
from ``keepercommander.commands.discoveryrotation`` (Commander 18.0.0) and
``PAMGatewayActionDiscoverRuleUpdateCommand`` from
``keepercommander.commands.discover.rule_update``.

Rotation schedules (``pam_extended_rotation_schedule``) remain an upstream gap -
``PAMCreateRecordRotationCommand`` is per-record only; no named-schedule API
exists in Commander 18.0.0.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers.commander_cli import _ref_leaf

_PAM_EXTENDED_ROTATION_SCHEDULE = "pam_extended_rotation_schedule"
_PAM_EXTENDED_DISCOVERY_RULE = "pam_extended_discovery_rule"
_PAM_EXTENDED_SERVICE_MAPPING = "pam_extended_service_mapping"

_PAM_EXTENDED_SUPPORTED_TYPES = {
    _PAM_EXTENDED_ROTATION_SCHEDULE,
    _PAM_EXTENDED_DISCOVERY_RULE,
    _PAM_EXTENDED_SERVICE_MAPPING,
}

_PAM_EXTENDED_CONFIG_KEYS = (
    "config_uid",
    "config_uid_ref",
    "configuration_uid",
    "configuration_uid_ref",
    "pam_configuration_uid",
    "pam_configuration_uid_ref",
)

# Commander 18.0.0 module + class for discovery rule add/remove.
_DR_MODULE = "keepercommander.commands.discoveryrotation"
_DR_ADD_CLASS = "PAMGatewayActionDiscoverRuleAddCommand"
_DR_REMOVE_CLASS = "PAMGatewayActionDiscoverRuleRemoveCommand"
_DR_UPDATE_MODULE = "keepercommander.commands.discover.rule_update"
_DR_UPDATE_CLASS = "PAMGatewayActionDiscoverRuleUpdateCommand"

# protocol → Commander pamRecord record type for statement building
_PROTOCOL_RECORD_TYPE: dict[str, str] = {
    "ssh": "pamMachine",
    "rdp": "pamMachine",
    "database": "pamDatabase",
}


def _pam_extended_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _pam_extended_change_name(change: Change) -> str:
    for payload in (change.after, change.before):
        value = payload.get("name") or payload.get("title")
        if value not in (None, ""):
            return str(value)
    return str(change.uid_ref or change.title)


def _pam_extended_payload_value(change: Change, *keys: str) -> Any:
    for payload in (change.after, change.before):
        for key in keys:
            value = payload.get(key)
            if value not in (None, "", []):
                return value
    return None


def _pam_extended_clean_ref(value: Any) -> str:
    raw = str(value or "")
    for prefix in (
        "keeper-vault:records:",
        "keeper-pam-extended:resources:",
        "keeper-pam-extended:gateway_configs:",
        "keeper-pam-extended:rotation_schedules:",
        "keeper-pam-extended:discovery_rules:",
    ):
        raw = _ref_leaf(raw, prefix)
    return raw


def _pam_extended_first_ref(value: Any) -> str | None:
    values = value if isinstance(value, list | tuple) else [value]
    for item in values:
        if item not in (None, ""):
            return _pam_extended_clean_ref(item)
    return None


def _pam_extended_config_uid(change: Change, *, rule: bool = False) -> str:
    value = _pam_extended_payload_value(change, *_PAM_EXTENDED_CONFIG_KEYS)
    if value not in (None, ""):
        return _pam_extended_clean_ref(value)
    if rule:
        scan_network = _pam_extended_payload_value(change, "scan_network")
        if isinstance(scan_network, str) and scan_network.strip():
            return _pam_extended_clean_ref(scan_network)
        credential_ref = _pam_extended_payload_value(change, "credential_uid_ref")
        if credential_ref not in (None, ""):
            return _pam_extended_clean_ref(credential_ref)
    ref_list = _pam_extended_payload_value(change, "resource_uid_refs", "record_refs")
    first_ref = _pam_extended_first_ref(ref_list)
    if first_ref:
        return first_ref
    raise CapabilityError(
        reason=f"{change.resource_type} requires a PAM configuration UID for Commander apply",
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action=(
            "include config_uid/config_uid_ref in the planned payload, or extend "
            "keeper-pam-extended.v1 with a first-class config UID field"
        ),
    )


def _pam_extended_schedule_cron(change: Change) -> str:
    value = _pam_extended_payload_value(change, "cron_expr", "cron")
    if value not in (None, ""):
        return str(value)
    schedule = _pam_extended_payload_value(change, "schedule")
    if isinstance(schedule, Mapping):
        cron = schedule.get("cron")
        if cron not in (None, ""):
            return str(cron)
    raise CapabilityError(
        reason="Extended PAM rotation schedule requires cron_expr for Commander apply",
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action="set rotation_schedules[].cron_expr before applying with Commander",
    )


def _pam_extended_rule_type(change: Change) -> str:
    value = _pam_extended_payload_value(change, "type", "target_type", "resource_kind")
    if value not in (None, ""):
        text = str(value).strip().lower()
        return {"database": "db"}.get(text, text)
    protocol = _pam_extended_payload_value(change, "protocol")
    if protocol not in (None, ""):
        text = str(protocol).strip().lower()
        if text == "database":
            return "db"
        if text in {"ssh", "rdp"}:
            return "machine"
    return "machine"


def _pam_extended_rule_pattern(change: Change) -> str:
    value = _pam_extended_payload_value(change, "pattern", "match_value", "target_cidr")
    if value not in (None, ""):
        return str(value)
    return "*"


def _pam_extended_discovery_statement(change: Change) -> str:
    """Build the ``--statement`` string for ``PAMGatewayActionDiscoverRuleAddCommand``.

    Format: ``fieldName operator value`` clauses joined by ``and``.
    String values are single-quoted; boolean values are ``true``/``false``.

    Example outputs::

        recordType == 'pamMachine' and ip in ['10.0.0.0/24']
        recordType == 'pamDatabase' and ip in ['192.168.1.0/24']
        ip in ['10.0.0.0/24']
    """
    parts: list[str] = []

    protocol = _pam_extended_payload_value(change, "protocol")
    if protocol not in (None, ""):
        record_type = _PROTOCOL_RECORD_TYPE.get(str(protocol).lower().strip())
        if record_type:
            parts.append(f"recordType == '{record_type}'")

    # Prefer target_cidr for the IP range; fall back to scan_network if it looks
    # like a CIDR/IP expression (not a boolean True/False value).
    cidr = _pam_extended_payload_value(change, "target_cidr")
    if cidr not in (None, ""):
        parts.append(f"ip in ['{cidr}']")
    else:
        scan = _pam_extended_payload_value(change, "scan_network")
        if isinstance(scan, str) and scan.strip():
            parts.append(f"ip in ['{scan.strip()}']")

    if not parts:
        raise CapabilityError(
            reason=(
                "Cannot build discovery rule statement: "
                "target_cidr (or scan_network) is required for Commander apply"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=(
                "set target_cidr: <CIDR> on the discovery_rule (e.g. target_cidr: '10.0.0.0/24')"
            ),
        )

    return " and ".join(parts)


def _pam_extended_discovery_gateway(change: Change) -> str:
    """Return the gateway name/UID for ``PAMGatewayActionDiscoverRuleAddCommand``.

    Looks for ``gateway_uid_ref`` in the payload; raises if absent since the
    Commander command requires it.
    """
    value = _pam_extended_payload_value(
        change, "gateway_uid_ref", "gateway_uid", "gateway_ref", "gateway"
    )
    if value not in (None, ""):
        return _pam_extended_clean_ref(value)
    raise CapabilityError(
        reason=(
            "discovery_rule requires gateway_uid_ref for Commander apply "
            "(PAMGatewayActionDiscoverRuleAddCommand --gateway)"
        ),
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action=(
            "add gateway_uid_ref: <gateway-name-or-uid> to the discovery_rule "
            "in your keeper-pam-extended.v1 manifest"
        ),
    )


def _pam_extended_schedule_record_uid(change: Change) -> str | None:
    value = _pam_extended_payload_value(
        change, "record_uid", "record_uid_ref", "target_record_uid", "target_record_uid_ref"
    )
    if value not in (None, ""):
        return _pam_extended_clean_ref(value)
    return None


def _pam_extended_command_spec(change: Change) -> tuple[str, str, dict[str, Any], list[str]]:
    name = _pam_extended_change_name(change)
    if change.resource_type == _PAM_EXTENDED_ROTATION_SCHEDULE:
        record_uid = _pam_extended_schedule_record_uid(change)
        if record_uid:
            config_uid = _pam_extended_payload_value(change, *_PAM_EXTENDED_CONFIG_KEYS)
            cfg_clean = (
                _pam_extended_clean_ref(config_uid) if config_uid not in (None, "") else None
            )
            if change.kind is ChangeKind.DELETE:
                del_kwargs: dict[str, Any] = {
                    "record_name": record_uid,
                    "disable": True,
                    "force": True,
                }
                if cfg_clean:
                    del_kwargs["config"] = cfg_clean
                del_argv = [
                    "pam",
                    "rotation",
                    "edit",
                    "--record",
                    record_uid,
                    "--disable",
                    "--force",
                ]
                if cfg_clean:
                    del_argv += ["--config", cfg_clean]
                return (_DR_MODULE, "PAMCreateRecordRotationCommand", del_kwargs, del_argv)
            cron_expr = _pam_extended_schedule_cron(change)
            rot_kwargs: dict[str, Any] = {
                "record_name": record_uid,
                "schedule_cron_data": [cron_expr],
                "enable": True,
                "force": True,
            }
            if cfg_clean:
                rot_kwargs["config"] = cfg_clean
            rot_argv = [
                "pam",
                "rotation",
                "edit",
                "--record",
                record_uid,
                "--schedulecron",
                cron_expr,
                "--enable",
                "--force",
            ]
            if cfg_clean:
                rot_argv += ["--config", cfg_clean]
            return (_DR_MODULE, "PAMCreateRecordRotationCommand", rot_kwargs, rot_argv)

        # Named rotation-schedule API without a target record_uid is absent in Commander 18.0.0.
        raise CapabilityError(
            reason=(
                "pam_extended_rotation_schedule apply is upstream-gap: "
                "Commander 18.0.0 PAMCreateRecordRotationCommand is per-record only; "
                "named rotation-schedule API is absent."
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=(
                "Workaround: use 'pam rotation edit <record-uid>' to set per-record "
                "rotation directly. Watch for a future Commander release that exposes "
                "named rotation-schedule management."
            ),
        )

    if change.resource_type == _PAM_EXTENDED_SERVICE_MAPPING:
        machine_raw = _pam_extended_payload_value(
            change, "machine_uid", "machine_uid_ref", "resource_uid", "resource_uid_ref"
        )
        user_raw = _pam_extended_payload_value(
            change, "user_uid", "user_uid_ref", "credential_uid", "credential_uid_ref"
        )
        if machine_raw in (None, "") or user_raw in (None, ""):
            raise CapabilityError(
                reason=(
                    "pam_extended_service_mapping without machine_uid_ref and user_uid_ref "
                    "is not supported for Commander PAMActionServiceAddCommand"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="set machine_uid_ref, user_uid_ref, and gateway_uid_ref on service_mappings[]",
            )
        gateway = _pam_extended_discovery_gateway(change)
        machine_uid = _pam_extended_clean_ref(machine_raw)
        user_uid = _pam_extended_clean_ref(user_raw)
        svc_type = str(
            _pam_extended_payload_value(change, "service_type", "type") or "service"
        ).strip()
        if change.kind is ChangeKind.DELETE:
            rm_kwargs: dict[str, Any] = {
                "gateway": gateway,
                "machine_uid": machine_uid,
                "user_uid": user_uid,
                "type": svc_type,
            }
            rm_argv = [
                "pam",
                "action",
                "service",
                "remove",
                "--gateway",
                gateway,
                "--machine",
                machine_uid,
                "--user",
                user_uid,
                "--type",
                svc_type,
            ]
            return (
                "keepercommander.commands.pam_service.remove",
                "PAMActionServiceRemoveCommand",
                rm_kwargs,
                rm_argv,
            )
        add_kwargs: dict[str, Any] = {
            "gateway": gateway,
            "machine_uid": machine_uid,
            "user_uid": user_uid,
            "type": svc_type,
            "name": name,
        }
        add_argv = [
            "pam",
            "action",
            "service",
            "add",
            "--gateway",
            gateway,
            "--machine",
            machine_uid,
            "--user",
            user_uid,
            "--type",
            svc_type,
            "--name",
            name,
        ]
        return (
            "keepercommander.commands.pam_service.add",
            "PAMActionServiceAddCommand",
            add_kwargs,
            add_argv,
        )

    if change.resource_type == _PAM_EXTENDED_DISCOVERY_RULE:
        gateway = _pam_extended_discovery_gateway(change)
        config_uid = _pam_extended_payload_value(
            change, "config_uid_ref", *_PAM_EXTENDED_CONFIG_KEYS
        )
        config_uid_clean: str | None = (
            _pam_extended_clean_ref(config_uid) if config_uid not in (None, "") else None
        )

        if change.kind is ChangeKind.DELETE:
            # PAMGatewayActionDiscoverRuleRemoveCommand takes --gateway + --name
            kwargs: dict[str, Any] = {"gateway": gateway, "name": name}
            if config_uid_clean:
                kwargs["configuration_uid"] = config_uid_clean
            argv = [
                "pam",
                "action",
                "discover",
                "rule",
                "remove",
                "--gateway",
                gateway,
                "--name",
                name,
            ]
            if config_uid_clean:
                argv += ["--configuration-uid", config_uid_clean]
            return (_DR_MODULE, _DR_REMOVE_CLASS, kwargs, argv)

        if change.kind is ChangeKind.UPDATE:
            rule_id = _pam_extended_payload_value(change, "rule_id") or change.keeper_uid
            if rule_id not in (None, ""):
                statement = _pam_extended_discovery_statement(change)
                rule_action = (
                    str(_pam_extended_payload_value(change, "rule_action") or "add").lower().strip()
                )
                if rule_action not in {"add", "ignore", "prompt"}:
                    rule_action = "add"
                priority_raw = _pam_extended_payload_value(change, "priority")
                priority = int(priority_raw) if priority_raw is not None else None

                kwargs_upd: dict[str, Any] = {
                    "gateway": gateway,
                    "rule_id": str(rule_id),
                    "statement": statement,
                    "rule_action": rule_action,
                }
                if priority is not None:
                    kwargs_upd["priority"] = priority
                if config_uid_clean:
                    kwargs_upd["configuration_uid"] = config_uid_clean

                argv_upd = [
                    "pam",
                    "action",
                    "discover",
                    "rule",
                    "update",
                    "--gateway",
                    gateway,
                    "--rule-id",
                    str(rule_id),
                    "--statement",
                    statement,
                    "--action",
                    rule_action,
                ]
                if priority is not None:
                    argv_upd += ["--priority", str(priority)]
                if config_uid_clean:
                    argv_upd += ["--configuration-uid", config_uid_clean]

                return (_DR_UPDATE_MODULE, _DR_UPDATE_CLASS, kwargs_upd, argv_upd)

            raise CapabilityError(
                reason=(
                    "discovery_rule UPDATE requires rule_id in the manifest. "
                    "Commander PAMGatewayActionDiscoverRuleUpdateCommand needs --rule-id."
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=(
                    "Run 'pam action discover rule list --gateway <gateway>' "
                    "to list existing rule IDs, then add rule_id: <id> "
                    "to the discovery_rule in your manifest."
                ),
            )

        # CREATE - build statement from target_cidr + protocol
        statement = _pam_extended_discovery_statement(change)
        rule_action = (
            str(_pam_extended_payload_value(change, "rule_action") or "add").lower().strip()
        )
        if rule_action not in {"add", "ignore", "prompt"}:
            rule_action = "add"
        priority_raw = _pam_extended_payload_value(change, "priority")
        priority = int(priority_raw) if priority_raw is not None else 1

        kwargs = {
            "gateway": gateway,
            "rule_action": rule_action,
            "priority": priority,
            "statement": statement,
            "name": name,
            "ignore_case": False,
            "shared_folder_uid": None,
            "admin_uid": None,
        }
        if config_uid_clean:
            kwargs["configuration_uid"] = config_uid_clean

        argv = [
            "pam",
            "action",
            "discover",
            "rule",
            "add",
            "--gateway",
            gateway,
            "--action",
            rule_action,
            "--priority",
            str(priority),
            "--statement",
            statement,
            "--name",
            name,
        ]
        if config_uid_clean:
            argv += ["--configuration-uid", config_uid_clean]

        return (_DR_MODULE, _DR_ADD_CLASS, kwargs, argv)

    raise CapabilityError(
        reason=f"{change.resource_type} is not supported by pam extended Commander apply",
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action="apply only discovery_rules through pam extended (rotation_schedules are upstream-gap)",
    )
