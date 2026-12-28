"""Internal helpers for the SaaS rotation resource family.

Used by :class:`keeper_manifest.providers.commander_cli.CommanderCliProvider`.
Not a public API.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.providers.commander_cli import _ref_leaf

_CANONICAL_SAAS_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_SAAS_FAILURE_SNIPPETS: tuple[str, ...] = (
    "does not exist",
    "does not exists",
    "is not a pam user",
    "cannot find",
    "could not find",
    "does not have",
    "is not a saas configuration",
    "missing the custom field",
    "missing the following required custom fields",
    "is not supported by the gateway",
    "there is no relationship between",
    "combination is not allowed",
    "requires either the --all or --config-record-uid",
    "multiple shared folders found",
    "folder not found:",
    "not part of the gateway application",
    "could download",
    '"error":',
)


def _is_canonical_saas_uid(value: Any) -> bool:
    if not isinstance(value, str) or not _CANONICAL_SAAS_UID_RE.fullmatch(value):
        return False
    try:
        raw = base64.urlsafe_b64decode((value + "==").encode("ascii"))
    except (ValueError, TypeError):
        return False
    return len(raw) == 16


def _strip_saas_ref(value: Any) -> str:
    text = str(value or "").strip()
    for prefix in (
        "keeper-vault:records:",
        "keeper-saas-rotation:rotations:",
        "pam-environment:pam_configurations:",
    ):
        text = _ref_leaf(text, prefix)
    return text


def _require_canonical_saas_uid(
    value: Any,
    *,
    field_name: str,
    uid_ref: str | None = None,
    resource_type: str | None = None,
) -> str:
    cleaned = _strip_saas_ref(value)
    if not _is_canonical_saas_uid(cleaned):
        raise CapabilityError(
            reason=(
                f"keeper-saas-rotation.v1 {field_name} requires a canonical 22-character Keeper UID"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=f"set {field_name} to an exact 22-character owned Keeper record UID",
        )
    return cleaned


def _saas_value(change: Change, *keys: str) -> Any:
    for payload in (change.after, change.before):
        for key in keys:
            value = payload.get(key)
            if value not in (None, ""):
                return value
    return None


def _saas_gateway(change: Change) -> str:
    value = _saas_value(change, "gateway", "gateway_uid", "gateway_uid_ref")
    if value in (None, ""):
        raise CapabilityError(
            reason="keeper-saas-rotation.v1 command requires a gateway",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="add gateway or gateway_uid_ref to the SaaS rotation plan row",
        )
    return str(value)


def _saas_config_kwargs(change: Change) -> dict[str, Any]:
    after = change.after
    plugin = after.get("plugin") or after.get("plugin_name") or after.get("provider")
    if plugin in (None, ""):
        raise CapabilityError(
            reason="keeper-saas-rotation.v1 config row is missing provider/plugin",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set rotations[].provider to a Commander SaaS plugin name",
        )
    kwargs: dict[str, Any] = {
        "gateway": _saas_gateway(change),
        "plugin": str(plugin),
        "do_create": True,
    }
    configuration_uid = after.get("configuration_uid") or after.get("pam_config_uid_ref")
    if configuration_uid not in (None, ""):
        kwargs["configuration_uid"] = str(configuration_uid)
    shared_folder_uid = after.get("shared_folder_uid")
    if shared_folder_uid not in (None, ""):
        kwargs["shared_folder_uid"] = str(shared_folder_uid)
    fmt = after.get("format")
    if fmt not in (None, ""):
        kwargs["format"] = str(fmt)
    return kwargs


def _saas_list_kwargs(gateway: str, *, format_json: bool | None = None) -> dict[str, Any]:
    from keeper_manifest.providers.commander_version import (  # noqa: PLC0415
        supports_saas_config_format_json,
    )

    kwargs: dict[str, Any] = {"gateway": str(gateway), "do_list": True}
    use_json = supports_saas_config_format_json() if format_json is None else format_json
    if use_json:
        kwargs["format"] = "json"
    return kwargs


def _saas_update_kwargs(change: Change) -> dict[str, Any]:
    config_uid = _saas_value(
        change,
        "config_uid",
        "config_record_uid",
        "saas_config_record_uid",
        "keeper_uid",
    )
    if config_uid in (None, ""):
        config_uid = change.keeper_uid
    checked_config_uid = _require_canonical_saas_uid(
        config_uid,
        field_name="config_uid",
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
    )
    kwargs: dict[str, Any] = {
        "gateway": _saas_gateway(change),
        "config_uid": checked_config_uid,
    }
    configuration_uid = _saas_value(change, "configuration_uid", "pam_config_uid_ref")
    if configuration_uid not in (None, ""):
        kwargs["configuration_uid"] = _require_canonical_saas_uid(
            configuration_uid,
            field_name="configuration_uid",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
        )
    return kwargs


def _saas_set_kwargs(change: Change) -> dict[str, Any]:
    config_uid = _saas_value(change, "config_record_uid", "saas_config_record_uid")
    if config_uid in (None, ""):
        config_uid = change.keeper_uid or _ref_leaf(
            _saas_value(change, "rotation_uid_ref"),
            "keeper-saas-rotation:rotations:",
        )
    user_uid = _saas_value(change, "user_uid", "record_uid_ref", "record_uid")
    if user_uid in (None, ""):
        raise CapabilityError(
            reason="keeper-saas-rotation.v1 binding row is missing user_uid/record_uid_ref",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set bindings[].record_uid_ref to the PAM user record UID",
        )
    if config_uid in (None, ""):
        raise CapabilityError(
            reason="keeper-saas-rotation.v1 binding row is missing config_record_uid",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="include the SaaS configuration record UID on the binding row",
        )
    return {
        "user_uid": _require_canonical_saas_uid(
            user_uid,
            field_name="user_uid",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
        ),
        "config_record_uid": _require_canonical_saas_uid(
            config_uid,
            field_name="config_record_uid",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
        ),
    }


def _saas_remove_kwargs(change: Change) -> dict[str, Any]:
    user_uid = _saas_value(change, "user_uid", "record_uid_ref", "record_uid")
    if user_uid in (None, ""):
        user_uid = change.keeper_uid
    kwargs: dict[str, Any] = {
        "user_uid": _require_canonical_saas_uid(
            user_uid,
            field_name="user_uid",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
        )
    }
    resource_uid = _saas_value(change, "resource_uid", "resource_uid_ref")
    if resource_uid not in (None, ""):
        kwargs["resource_uid"] = _require_canonical_saas_uid(
            resource_uid,
            field_name="resource_uid",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
        )
    return kwargs


def _verify_saas_command_output(
    *,
    action: str,
    stdout: str,
    stderr: str,
    command_cls: Any,
    uid_ref: str | None = None,
    resource_type: str | None = None,
) -> None:
    combined_raw = f"{stdout}\n{stderr}"
    clean = _ANSI_RE.sub("", combined_raw).strip()
    lower = clean.lower()
    has_fail_ansi = "\x1b[91m" in combined_raw
    if has_fail_ansi or any(snippet in lower for snippet in _SAAS_FAILURE_SNIPPETS):
        scrubbed = redact_command_output(None, clean or "SaaS command reported error")
        raise CapabilityError(
            reason=f"Commander pam action saas {action} reported error: {scrubbed}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="verify PAM user, SaaS config record, gateway, and rotation settings",
        )
    cls_mod = str(getattr(command_cls, "__module__", "") or "")
    if cls_mod.startswith("keepercommander.commands.pam_saas."):
        if action == "set" and not (
            "setting " in lower
            and "rotation for the user record" in lower
            or "already being used for this user" in lower
        ):
            scrubbed = redact_command_output(None, clean or "no rotation confirmation printed")
            raise CapabilityError(
                reason=f"Commander pam action saas set did not confirm mutation: {scrubbed}",
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="verify gateway plugin catalog and PAM configuration state",
            )
        if action == "remove" and "removing saas service rotation" not in lower:
            scrubbed = redact_command_output(None, clean or "no removal confirmation printed")
            raise CapabilityError(
                reason=f"Commander pam action saas remove did not confirm mutation: {scrubbed}",
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="verify PAM user rotation settings and parent resource/configuration link",
            )


def _verify_saas_binding_postcondition(
    params: Any,
    *,
    user_uid: str,
    expected_config_uid: str | None,
    resource_uid: str | None = None,
    gateway: str | None = None,
    configuration_uid: str | None = None,
    uid_ref: str | None = None,
    resource_type: str | None = None,
) -> None:
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _is_live_commander_params,
    )

    custom_reader = getattr(params, "_km_saas_acl_reader", None)
    if callable(custom_reader):
        live_uids = list(custom_reader(user_uid, resource_uid) or [])
        if expected_config_uid is not None and expected_config_uid not in live_uids:
            raise CapabilityError(
                reason=(
                    f"SaaS rotation postcondition readback failed for {user_uid!r}: "
                    f"expected {expected_config_uid!r} in active saas_record_uid_list"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="verify PAM DAG ACL link was persisted for the user record",
            )
        if expected_config_uid is None and live_uids:
            raise CapabilityError(
                reason=(
                    f"SaaS rotation remove postcondition readback failed for {user_uid!r}: "
                    "saas_record_uid_list is still non-empty"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="verify PAM DAG ACL link was cleared for the user record",
            )
        return

    rot_cache = getattr(params, "record_rotation_cache", None)
    cfg_uid = configuration_uid
    if not cfg_uid and isinstance(rot_cache, Mapping):
        rot_entry = rot_cache.get(user_uid)
        if isinstance(rot_entry, Mapping):
            cfg_uid = rot_entry.get("configuration_uid")
    is_live = _is_live_commander_params(params)
    if not is_live and not cfg_uid and not gateway:
        return
    try:
        from keeper_manifest.providers._commander_facade import (
            import_commander_attr,  # noqa: PLC0415
        )

        GatewayContext = import_commander_attr(
            "keepercommander.commands.discover", "GatewayContext"
        )
        RecordLink = import_commander_attr(
            "keepercommander.discovery_common.record_link", "RecordLink"
        )
    except ImportError:
        return

    gw_ctx = None
    try:
        if cfg_uid:
            gw_ctx = GatewayContext.from_configuration_uid(params, cfg_uid)
        elif gateway:
            gw_ctx = GatewayContext.from_gateway(params=params, gateway=gateway)
    except Exception:  # noqa: BLE001
        gw_ctx = None
    if gw_ctx is None:
        if is_live and isinstance(rot_cache, Mapping) and user_uid in rot_cache:
            raise CapabilityError(
                reason=f"SaaS rotation postcondition readback could not load GatewayContext for {user_uid!r}",
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="verify PAM configuration and gateway association for the PAM user",
            )
        return

    parent_uid = resource_uid or gw_ctx.configuration_uid
    record_link = RecordLink(record=gw_ctx.configuration, params=params, fail_on_corrupt=False)
    acl = record_link.get_acl(user_uid, parent_uid)
    rot_settings = getattr(acl, "rotation_settings", None) if acl is not None else None
    saas_list = list(getattr(rot_settings, "saas_record_uid_list", None) or [])
    if expected_config_uid is not None and expected_config_uid not in saas_list:
        raise CapabilityError(
            reason=(
                f"SaaS rotation set postcondition readback failed on {user_uid!r}: "
                f"{expected_config_uid!r} not present in saas_record_uid_list"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="inspect PAM user rotation settings in Keeper Commander",
        )
    if expected_config_uid is None and saas_list:
        raise CapabilityError(
            reason=(
                f"SaaS rotation remove postcondition readback failed on {user_uid!r}: "
                "saas_record_uid_list remained non-empty"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="inspect PAM user rotation settings in Keeper Commander",
        )


def _saas_dry_run_outcome(change: Change, kwargs: Mapping[str, Any], action: str) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=str(change.keeper_uid or ""),
        action="would_apply",
        details={"dry_run": True, "would": action, "kwargs": dict(kwargs)},
    )


def _saas_plugin_entry_as_dict(entry: Any) -> dict[str, Any]:
    if isinstance(entry, dict):
        return entry
    if hasattr(entry, "model_dump"):
        return entry.model_dump()
    return {
        "plugin_name": getattr(entry, "plugin_name", None),
        "config": getattr(entry, "config", None) or {},
        "config_record_uid": getattr(entry, "config_record_uid", None),
    }


def _saas_plugin_key(entry: Any) -> tuple[str, str]:
    data = _saas_plugin_entry_as_dict(entry)
    name = str(data.get("plugin_name") or "")
    cfg = str(data.get("config_record_uid") or "")
    return name, cfg


def _plugins_removed(before_list: Any, after_list: Any) -> list[dict[str, Any]]:
    if not isinstance(before_list, list):
        before_list = []
    if not isinstance(after_list, list):
        after_list = []
    after_keys = {_saas_plugin_key(p) for p in after_list}
    removed: list[dict[str, Any]] = []
    for item in before_list:
        if _saas_plugin_key(item) not in after_keys:
            removed.append(_saas_plugin_entry_as_dict(item))
    return removed
