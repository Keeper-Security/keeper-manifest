"""Internal helpers for the EPM (Endpoint Privilege Management) policy resource family.

Used by :class:`keeper_manifest.providers.commander_cli.CommanderCliProvider`.
Not a public API.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.providers._commander.enterprise import _enterprise_bool
from keeper_manifest.providers._commander.workflow import _workflow_string_list
from keeper_manifest.providers.commander_cli import _commander_on_off

_EPM_VALID_POLICY_TYPES = {
    "elevation",
    "file_access",
    "command",
    "least_privilege",
    "agentic_privilege_elevation",
    "agentic_ai",
    "agentic_access",
    "keeper_update",
}
_EPM_POLICY_TYPE_ALIASES: dict[str, str] = {
    "elevation": "elevation",
    "privilegeelevation": "elevation",
    "privilege_elevation": "elevation",
    "file_access": "file_access",
    "fileaccess": "file_access",
    "command": "command",
    "commandline": "command",
    "command_line": "command",
    "least_privilege": "least_privilege",
    "leastprivilege": "least_privilege",
    "agentic_privilege_elevation": "agentic_privilege_elevation",
    "agenticprivilegeelevation": "agentic_privilege_elevation",
    "agentic_ai": "agentic_ai",
    "agenticai": "agentic_ai",
    "agentic_access": "agentic_access",
    "agenticaccess": "agentic_access",
    "keeper_update": "keeper_update",
    "keeperupdate": "keeper_update",
}
_EPM_VALID_CONTROLS = {
    "allow",
    "deny",
    "audit",
    "notify",
    "mfa",
    "justify",
    "approval",
    "operator_approval",
    "record",
}
_EPM_CONTROL_ALIASES: dict[str, str] = {
    "justification": "justify",
    "denied": "deny",
    "operatorapproval": "operator_approval",
}
_EPM_VALID_DEFAULT_EFFECTS = {"allow", "deny", "audit"}
_EPM_UNSUPPORTED_POLICY_KEYS = (
    "rules",
    "default_policies",
    "default_policy_category",
    "applies_to_groups",
    "audit_log",
)


def _epm_canonical_policy_type(raw: Any) -> str:
    value = str(raw or "").strip().replace("-", "_").replace(" ", "_").lower()
    return _EPM_POLICY_TYPE_ALIASES.get(value, value)


def _epm_policy_target(change: Change) -> str:
    for value in (
        change.keeper_uid,
        change.before.get("policy"),
        change.before.get("policy_uid"),
        change.before.get("name"),
        change.after.get("policy"),
        change.after.get("policy_uid"),
        change.after.get("name"),
        change.uid_ref,
        change.title,
    ):
        if value not in (None, ""):
            return str(value)
    raise CapabilityError(
        reason="EPM policy row is missing a policy UID or name",
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action="refresh the plan from an epm-policy.v1 or keeper-epm.v1 manifest",
    )


def _epm_policy_type(payload: Mapping[str, Any]) -> str:
    raw = str(payload.get("policy_type") or payload.get("type") or "elevation")
    value = _epm_canonical_policy_type(raw)
    if value not in _EPM_VALID_POLICY_TYPES:
        raise CapabilityError(
            reason=f"unsupported EPM policy_type {raw!r}",
            uid_ref=str(payload.get("uid_ref") or payload.get("name") or ""),
            resource_type="epm_policy_rule",
            next_action=(
                "use supported EPM policy_type: elevation, file_access, command, "
                "least_privilege, agentic_privilege_elevation, agentic_ai, "
                "agentic_access, keeper_update"
            ),
        )
    return value


def _epm_controls(
    payload: Mapping[str, Any],
    *,
    uid_ref: str | None = None,
    resource_type: str | None = None,
    default_control: str = "audit",
) -> list[str]:
    raw_elevation = payload.get("elevation_type")
    if raw_elevation not in (None, ""):
        elevation_type = str(raw_elevation).strip().lower()
        if elevation_type == "auto":
            return ["allow"]
        if elevation_type == "approval":
            return ["approval"]
        if elevation_type == "denied":
            return ["deny"]
        raise CapabilityError(
            reason=f"unsupported EPM elevation_type {raw_elevation!r}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="use auto, approval, or denied in keeper-epm.v1",
        )

    raw = payload.get("control", payload.get("controls"))
    values = _workflow_string_list(raw)
    raw_effect = payload.get("default_effect")
    if values:
        out: list[str] = []
        for value in values:
            control = str(value).strip().replace("-", "_").lower()
            control = _EPM_CONTROL_ALIASES.get(control, control)
            if control not in _EPM_VALID_CONTROLS:
                raise CapabilityError(
                    reason=f"unsupported EPM policy control {value!r}",
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                    next_action="use supported PEDM controls: allow, deny, audit, notify, mfa, justify, approval, operator_approval, record",
                )
            if control not in out:
                out.append(control)
        if raw_effect not in (None, ""):
            effect_norm = str(raw_effect).strip().lower()
            if effect_norm not in _EPM_VALID_DEFAULT_EFFECTS or out != [effect_norm]:
                raise CapabilityError(
                    reason="conflicting control and default_effect on EPM policy row",
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                    next_action="specify either control or a matching default_effect (allow, deny, audit)",
                )
        return out

    if raw_effect in (None, ""):
        return [default_control]
    effect = str(raw_effect).strip().lower()
    if effect in _EPM_VALID_DEFAULT_EFFECTS:
        return [effect]
    raise CapabilityError(
        reason=f"unsupported EPM policy default_effect {raw_effect!r}",
        uid_ref=uid_ref,
        resource_type=resource_type,
        next_action="use allow, deny, or audit for default_effect",
    )


def _epm_policy_name(change: Change) -> str:
    for value in (
        change.after.get("policy_name"),
        change.after.get("name"),
        change.before.get("policy_name"),
        change.before.get("name"),
        change.title,
        change.uid_ref,
    ):
        if value not in (None, ""):
            return str(value)
    return "keeper-manifest-epm-policy"


def _epm_policy_kwargs(change: Change, *, for_update: bool) -> dict[str, Any]:
    payload = change.after or change.before
    unsupported = [key for key in _EPM_UNSUPPORTED_POLICY_KEYS if key in payload]
    if unsupported:
        raise CapabilityError(
            reason="unsupported EPM policy fields for Commander PEDM: "
            + ", ".join(sorted(unsupported)),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="remove unsupported EPM fields (Commander PEDM applies policy-level controls and filters only)",
        )
    default_ctrl = "allow" if change.resource_type == "epm_policy" else "audit"
    kwargs: dict[str, Any] = {}
    if for_update:
        kwargs["policy"] = _epm_policy_target(change)
    kwargs["policy_name"] = _epm_policy_name(change)
    kwargs["policy_type"] = _epm_policy_type(payload)
    kwargs["control"] = _epm_controls(
        payload,
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        default_control=default_ctrl,
    )
    kwargs["status"] = str(payload.get("status") or "enforce")
    if payload.get("enable") not in (None, ""):
        kwargs["enable"] = _commander_on_off(_enterprise_bool(payload["enable"]))
    if payload.get("notification_message") not in (None, ""):
        kwargs["notification_message"] = str(payload["notification_message"])
    if payload.get("require_acknowledgement") not in (None, ""):
        kwargs["require_acknowledgement"] = _commander_on_off(
            _enterprise_bool(payload["require_acknowledgement"])
        )
    for source_key, commander_key in (
        ("user_filter", "user_filter"),
        ("target_users", "user_filter"),
        ("machine_filter", "machine_filter"),
        ("app_filter", "app_filter"),
        ("application_patterns", "app_filter"),
        ("date_filter", "date_filter"),
        ("time_filter", "time_filter"),
        ("day_filter", "day_filter"),
        ("risk_level", "risk_level"),
    ):
        value = payload.get(source_key)
        if value not in (None, ""):
            kwargs[commander_key] = (
                _workflow_string_list(value) if commander_key != "risk_level" else int(value or 0)
            )
    return kwargs


def _epm_dry_run_outcome(change: Change, kwargs: Mapping[str, Any], action: str) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=change.keeper_uid or _epm_policy_target(change),
        action="would_apply",
        details={"dry_run": True, "would": action, "kwargs": dict(kwargs)},
    )
