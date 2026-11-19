"""Pure data-shaping and parsing helpers for ``KsmHandler``.

Private implementation module. Re-exported by ``ksm.py`` for backward compatibility.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander.ksm import (
    _ksm_change_bool,
    _ksm_change_name,
)
from keeper_manifest.providers._commander_facade import keeper_utils_module
from keeper_manifest.providers.commander_cli import (
    _KSM_APP_RESOURCE_TYPE,
    _ref_leaf,
)

_OTAT_URL_RE = re.compile(r"https?://\S+")


def _extract_otat_url(output: str) -> str:
    """Return the first https URL found in Commander token-add output.

    L063 redaction note: this function is called ONLY within apply context;
    the returned URL must NOT be logged or stored in plain text. Callers
    should derive a SHA-256 prefix for traceability (``stashed_uid``) and
    instruct the operator to retrieve the full URL from their Commander
    session or vault record.
    """
    if not output:
        return ""
    m = _OTAT_URL_RE.search(output)
    return m.group(0).rstrip(".,;)") if m else ""


_KSM_APP_LIST_AUTH_TOKENS: tuple[str, ...] = (
    "permission",
    "not authorized",
    "unauthorized",
    "authentication failed",
    "session expired",
    "token expired",
    "forbidden",
    "access denied",
    "invalid credentials",
    "login required",
)

_KSM_DISCOVER_BLOCKS: tuple[str, ...] = (
    "apps",
    "tokens",
    "clients",
    "record_shares",
    "config_outputs",
)


def _ksm_app_list_error_is_empty_inventory(exc: CapabilityError) -> bool:
    """True when ``secrets-manager app list`` rc=1 looks like an empty inventory."""
    context = getattr(exc, "context", None) or {}
    stdout = str(context.get("stdout", "") or "").strip()
    stderr = str(context.get("stderr", "") or "")
    if stdout:
        return False
    stderr_lower = stderr.casefold()
    if any(token in stderr_lower for token in _KSM_APP_LIST_AUTH_TOKENS):
        return False
    return any(
        message in stderr_lower
        for message in (
            "no secrets manager applications found in the vault",
            "no applications found",
            "no apps found",
        )
    )


def _ksm_secret_uid_from_share(share: Mapping[str, Any]) -> str:
    for key in (
        "uid",
        "record_uid",
        "recordUid",
        "secret_uid",
        "secretUid",
        "shared_folder_uid",
        "sharedFolderUid",
    ):
        value = share.get(key)
        if value in (None, ""):
            continue
        if isinstance(value, bytes):
            try:
                utils = keeper_utils_module()
                return str(utils.base64_url_encode(value))
            except (CapabilityError, AttributeError):
                return value.decode(errors="ignore").strip()
        return str(value).strip()
    return ""


def _ksm_share_type_from_share(share: Mapping[str, Any]) -> str:
    return str(share.get("share_type") or share.get("shareType") or share.get("type") or "").upper()


def _ksm_merge_client_rows(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for row in rows:
        key = _ksm_client_merge_key(row)
        if not key:
            continue
        if key not in merged:
            order.append(key)
            merged[key] = dict(row)
            continue
        current = merged[key]
        for field, value in row.items():
            if value not in (None, "", []):
                current[field] = value
            elif field not in current:
                current[field] = value
    return [merged[key] for key in order]


def _ksm_client_merge_key(row: Mapping[str, Any]) -> str:
    keeper_uid = str(row.get("keeper_uid") or "").strip()
    if keeper_uid:
        return f"keeper:{keeper_uid}"
    app_uid_ref = str(row.get("app_uid_ref") or "").strip()
    client_ref = str(
        row.get("client_id") or row.get("short_id") or row.get("name") or row.get("uid_ref") or ""
    ).strip()
    return f"{app_uid_ref}|{client_ref}" if app_uid_ref and client_ref else ""


def _ksm_unlock_ip_for_client(client: Mapping[str, Any]) -> bool | None:
    for key in ("unlock_ip", "unlockIp"):
        if key in client:
            return bool(client.get(key))
    for key in ("ip_lock_enabled", "lockIp", "lock_ip"):
        if key in client:
            return not bool(client.get(key))
    return None


def _ksm_allowed_ips_for_client(client: Mapping[str, Any]) -> list[str] | None:
    for key in (
        "allowed_ips",
        "allowedIps",
        "allowed_ip_addresses",
        "allowedIpAddresses",
        "ip_addresses",
        "ipAddresses",
    ):
        if key in client:
            return _ksm_string_list(client.get(key))
    for key in ("ip_address", "ipAddress"):
        if key in client:
            if _ksm_unlock_ip_for_client(client) is True:
                return []
            return _ksm_string_list(client.get(key))
    return None


def _ksm_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, Sequence):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value).strip()] if str(value).strip() else []


def _ksm_seed_app_uid_map_from_plan(changes: Sequence[Change]) -> dict[str, str]:
    """Pre-seed in-plan app uid_ref → keeper_uid map from NOOP ksm_app rows."""
    app_uid_by_uid_ref: dict[str, str] = {}
    for pre in changes:
        if (
            pre.kind is ChangeKind.NOOP
            and pre.resource_type == _KSM_APP_RESOURCE_TYPE
            and pre.keeper_uid
            and pre.uid_ref
        ):
            app_uid_by_uid_ref[_ref_leaf(pre.uid_ref, "keeper-ksm:apps:")] = pre.keeper_uid
    return app_uid_by_uid_ref


def _ksm_detail_rows(detail: Mapping[str, Any], *keys: str) -> list[dict[str, Any]]:
    for key in keys:
        raw = detail.get(key)
        if isinstance(raw, list):
            return [dict(item) for item in raw if isinstance(item, Mapping)]
    return []


def _ksm_client_list_items(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [dict(item) for item in data if isinstance(item, Mapping)]
    if not isinstance(data, Mapping):
        return []
    for key in ("clients", "client_devices", "devices"):
        raw = data.get(key)
        if isinstance(raw, list):
            app_uid = str(
                data.get("app_uid")
                or data.get("appUid")
                or data.get("application_uid")
                or data.get("applicationUid")
                or ""
            ).strip()
            app_name = str(data.get("app_name") or data.get("name") or "").strip()
            rows: list[dict[str, Any]] = []
            for item in raw:
                if not isinstance(item, Mapping):
                    continue
                row = dict(item)
                if app_uid:
                    row.setdefault("app_uid", app_uid)
                if app_name:
                    row.setdefault("app_name", app_name)
                rows.append(row)
            return rows

    result_rows: list[dict[str, Any]] = []
    for app in _ksm_detail_rows(data, "applications", "apps"):
        app_uid = str(
            app.get("app_uid")
            or app.get("appUid")
            or app.get("application_uid")
            or app.get("applicationUid")
            or ""
        ).strip()
        app_name = str(app.get("app_name") or app.get("name") or "").strip()
        for client in _ksm_detail_rows(app, "clients", "client_devices", "devices"):
            row = dict(client)
            if app_uid:
                row.setdefault("app_uid", app_uid)
            if app_name:
                row.setdefault("app_name", app_name)
            result_rows.append(row)
    return result_rows


def _ksm_build_client_rows_from_app_detail(
    detail: Mapping[str, Any],
    *,
    app_uid: str,
    app_uid_ref: str,
    desired: Mapping[str, Any],
) -> list[dict[str, Any]]:
    desired_clients = desired.get("clients")
    if not isinstance(desired_clients, Mapping):
        desired_clients = {}
    rows: list[dict[str, Any]] = []
    for client in _ksm_detail_rows(
        detail,
        "client_devices",
        "clients",
        "devices",
    ):
        name = str(
            client.get("device_name") or client.get("name") or client.get("id") or ""
        ).strip()
        client_id = str(client.get("client_id") or client.get("clientId") or "").strip()
        short_id = str(client.get("short_id") or client.get("shortId") or "").strip()
        if not (name or client_id or short_id):
            continue
        desired_client = desired_clients.get((app_uid_ref, name.casefold()))
        uid_ref = ""
        if isinstance(desired_client, Mapping):
            uid_ref = str(desired_client.get("uid_ref") or "").strip()
        if not uid_ref:
            uid_ref = name or short_id or client_id
        row: dict[str, Any] = {
            "uid_ref": uid_ref,
            "app_uid_ref": app_uid_ref,
            "keeper_uid": f"{app_uid}|{client_id or short_id or name}",
        }
        if name:
            row["name"] = name
        if client_id:
            row["client_id"] = client_id
        if short_id:
            row["short_id"] = short_id
        if "ip_lock_enabled" in client or "lockIp" in client or "lock_ip" in client:
            row["unlock_ip"] = _ksm_unlock_ip_for_client(client)
        allowed_ips = _ksm_allowed_ips_for_client(client)
        if allowed_ips is not None:
            row["allowed_ips"] = allowed_ips
        elif isinstance(desired_client, Mapping) and "allowed_ips" in desired_client:
            row["allowed_ips"] = []
        if isinstance(desired_client, Mapping):
            for key in (
                "count",
                "first_access_expires_in_min",
                "access_expires_in_min",
                "config_init",
                "client_type",
            ):
                if key in desired_client and desired_client[key] is not None:
                    row[key] = desired_client[key]
        rows.append(row)
    return rows


def _ksm_build_client_row_from_live_client(
    client: Mapping[str, Any],
    *,
    app_refs_by_uid: Mapping[str, str],
    app_refs_by_name: Mapping[str, str],
    desired: Mapping[str, Any],
) -> dict[str, Any] | None:
    app_uid = str(
        client.get("app_uid")
        or client.get("appUid")
        or client.get("application_uid")
        or client.get("applicationUid")
        or client.get("app_record_uid")
        or client.get("appRecordUid")
        or ""
    ).strip()
    app_name = str(client.get("app_name") or client.get("application_name") or "").strip()
    app_uid_ref = ""
    if app_uid:
        app_uid_ref = app_refs_by_uid.get(app_uid, "")
    if not app_uid_ref and app_name:
        app_uid_ref = app_refs_by_name.get(app_name.casefold(), "")
    if not app_uid_ref and app_uid:
        app_uid_ref = f"keeper-ksm:apps:{app_uid}"
    if not app_uid_ref:
        return None

    name = str(client.get("device_name") or client.get("name") or client.get("id") or "").strip()
    client_id = str(client.get("client_id") or client.get("clientId") or "").strip()
    short_id = str(client.get("short_id") or client.get("shortId") or "").strip()
    if not (name or client_id or short_id):
        return None

    desired_clients = desired.get("clients")
    if not isinstance(desired_clients, Mapping):
        desired_clients = {}
    desired_client = desired_clients.get((app_uid_ref, name.casefold()))
    uid_ref = ""
    if isinstance(desired_client, Mapping):
        uid_ref = str(desired_client.get("uid_ref") or "").strip()
    if not uid_ref:
        uid_ref = str(client.get("uid_ref") or name or short_id or client_id).strip()

    row: dict[str, Any] = {
        "uid_ref": uid_ref,
        "app_uid_ref": app_uid_ref,
        "keeper_uid": f"{app_uid}|{client_id or short_id or name}" if app_uid else "",
    }
    if name:
        row["name"] = name
    if client_id:
        row["client_id"] = client_id
    if short_id:
        row["short_id"] = short_id
    unlock_ip = _ksm_unlock_ip_for_client(client)
    if unlock_ip is not None:
        row["unlock_ip"] = unlock_ip
    allowed_ips = _ksm_allowed_ips_for_client(client)
    if allowed_ips is not None:
        row["allowed_ips"] = allowed_ips
    elif isinstance(desired_client, Mapping) and "allowed_ips" in desired_client:
        row["allowed_ips"] = []
    if isinstance(desired_client, Mapping):
        for key in (
            "count",
            "first_access_expires_in_min",
            "access_expires_in_min",
            "config_init",
            "client_type",
        ):
            if key in desired_client and desired_client[key] is not None:
                row[key] = desired_client[key]
    return row


def _ksm_build_client_edit_argv(
    change: Change,
    app_uid: str,
    client_identifier: str,
) -> list[str]:
    if not app_uid or not client_identifier:
        raise CapabilityError.from_command(
            family="keeper-ksm.v1",
            command="secrets-manager client edit",
            reason="KSM client update requires app_uid_ref and client identifier",
            uid_ref=change.uid_ref or _ksm_change_name(change),
            resource_type=change.resource_type,
            next_action=(
                "refresh live KSM state so change.keeper_uid is `<app_uid>|<client_id>` "
                "or set app_uid_ref plus client_id/client_name"
            ),
        )
    argv = [
        "secrets-manager",
        "client",
        "edit",
        "--app",
        app_uid,
        "--client",
        client_identifier,
    ]
    before = change.before or {}
    after = change.after or {}
    name = str(after.get("name") or after.get("client_name") or "").strip()
    before_name = str(before.get("name") or before.get("client_name") or "").strip()
    if name and name != before_name:
        argv.extend(["--name", name])
    if "unlock_ip" in after or "unlockIp" in after:
        unlock_ip = _ksm_change_bool(
            change,
            "unlockIp" if "unlockIp" in after and "unlock_ip" not in after else "unlock_ip",
        )
        before_unlock = _ksm_change_bool(
            Change(
                kind=change.kind,
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                title=change.title,
                before=before,
                after=before,
            ),
            "unlockIp" if "unlockIp" in before and "unlock_ip" not in before else "unlock_ip",
        )
        if unlock_ip != before_unlock:
            argv.append("--unlock-ip" if unlock_ip else "--lock-ip")
    if after.get("allowed_ips") != before.get("allowed_ips"):
        for ip in after.get("allowed_ips") or []:
            argv.extend(["--allowed-ip", str(ip)])
    if len(argv) == 7:
        raise CapabilityError.from_command(
            family="keeper-ksm.v1",
            command="secrets-manager client edit",
            reason="KSM client update has no editable fields",
            uid_ref=change.uid_ref or _ksm_change_name(change),
            resource_type=change.resource_type,
            next_action="set name, unlock_ip, or allowed_ips on the client change",
        )
    return argv
