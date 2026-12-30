"""Pure data-shaping and parsing helpers for ``KsmHandler``.

Private implementation module. Re-exported by ``ksm.py`` for backward compatibility.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, ManifestError
from keeper_manifest.core.indexing import insert_unique
from keeper_manifest.core.metadata import MARKER_VERSION, is_accepted_manager
from keeper_manifest.providers._commander.ksm import (
    _ksm_change_bool,
    _ksm_change_name,
)
from keeper_manifest.providers._commander_facade import keeper_utils_module
from keeper_manifest.providers._gateway import (
    IntentAuthorityIssuer,
    KsmClientMutateIntent,
    KsmClientReadbackSnapshot,
    execute_sealed_operation,
    startup_scope_from_params,
)
from keeper_manifest.providers._gateway._contracts_ksm import (
    _extract_ksm_clients_strict,
    _verify_ksm_app_owned,
)
from keeper_manifest.providers._write_leases import acquire_write_lease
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


def _ksm_sidecar_title(manifest_name: str | None) -> str:
    name = str(manifest_name or "keeper-ksm").strip() or "keeper-ksm"
    return f"km_sidecar_index::ksm::{name}"


def _ksm_sidecar_is_shared(params: Any, uid: str, rec: Mapping[str, Any]) -> bool:
    if rec.get("shared") is True:
        return True
    shared_folders = getattr(params, "shared_folder_cache", None)
    if isinstance(shared_folders, Mapping):
        for sf in shared_folders.values():
            if not isinstance(sf, Mapping):
                continue
            for entry in sf.get("records") or ():
                r_uid = (
                    entry.get("record_uid") or entry.get("uid")
                    if isinstance(entry, Mapping)
                    else entry
                )
                if str(r_uid or "") == uid:
                    return True
    return False


def _ksm_select_owned_sidecar(
    params: Any, manifest_name: str | None
) -> tuple[str, Mapping[str, Any]] | None:
    """Select the single owned, unshared KSM sidecar matching ``manifest_name``."""
    import json

    from keeper_manifest.core.errors import CapabilityError

    record_cache = getattr(params, "record_cache", None)
    if not isinstance(record_cache, Mapping):
        return None
    title = _ksm_sidecar_title(manifest_name)
    matches: list[tuple[str, Mapping[str, Any], Mapping[str, Any]]] = []
    for uid, rec in record_cache.items():
        if not isinstance(rec, Mapping):
            continue
        raw = rec.get("data_unencrypted")
        if not raw:
            continue
        try:
            data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        except (ValueError, TypeError):
            continue
        if isinstance(data, Mapping) and data.get("title") == title:
            matches.append((str(uid), rec, data))
    if not matches:
        return None
    if len(matches) != 1:
        raise CapabilityError(reason="KSM sidecar title is ambiguous; inspect vault and re-plan")
    uid, rec, data = matches[0]
    if _ksm_sidecar_is_shared(params, uid, rec):
        raise CapabilityError(
            reason="KSM sidecar record is shared; refusing to trust or overwrite it"
        )
    owners = getattr(params, "record_owner_cache", None)
    if not isinstance(owners, Mapping) or getattr(owners.get(uid), "owner", None) is not True:
        raise CapabilityError(reason="KSM sidecar native record ownership is unproven")
    return uid, data


def _ksm_load_sidecar_markers(params: Any, manifest_name: str | None) -> dict[str, dict[str, Any]]:
    import json

    selected = _ksm_select_owned_sidecar(params, manifest_name)
    if selected is None:
        return {}
    notes = selected[1].get("notes")
    if isinstance(notes, str) and notes.strip():
        try:
            parsed = json.loads(notes)
        except (ValueError, TypeError):
            return {}
        if isinstance(parsed, Mapping) and isinstance(parsed.get("apps"), Mapping):
            return {str(k): dict(v) for k, v in parsed["apps"].items() if isinstance(v, Mapping)}
    return {}


def _ksm_sidecar_notes_match(data: Mapping[str, Any], expected_doc: Mapping[str, Any]) -> bool:
    import json

    notes = data.get("notes")
    if not isinstance(notes, str) or not notes.strip():
        return False
    try:
        parsed = json.loads(notes)
    except (ValueError, TypeError):
        return False
    return isinstance(parsed, Mapping) and parsed == expected_doc


def _ksm_save_sidecar_markers(
    params: Any,
    manifest_name: str | None,
    markers: Mapping[str, Mapping[str, Any]],
    *,
    commander_api: Any = None,
) -> bool:
    import json

    title = _ksm_sidecar_title(manifest_name)
    expected_doc: dict[str, Any] = {
        "kind": "km_sidecar_index",
        "family": "keeper-ksm.v1",
        "manifest": str(manifest_name or "keeper-ksm"),
        "apps": {str(k): dict(v) for k, v in markers.items()},
    }
    payload = json.dumps(expected_doc, sort_keys=True)
    try:
        from keeper_manifest.providers._commander_facade import (
            keeper_api_module,
            keeper_record_management_module,
            keeper_vault_module,
        )

        record_management = keeper_record_management_module()
        vault = keeper_vault_module()
    except (ImportError, AttributeError, CapabilityError):
        return False

    api = commander_api
    if api is None or not hasattr(api, "sync_down"):
        try:
            api = keeper_api_module()
        except Exception:  # noqa: BLE001
            api = None
    sync_down = getattr(api, "sync_down", None) if api is not None else None
    if not callable(sync_down):
        return False

    try:
        sync_down(params)
    except PermissionError:
        raise
    except (CapabilityError, AttributeError, TypeError, OSError):
        return False

    selected = _ksm_select_owned_sidecar(params, manifest_name)
    existing_uid: str | None = selected[0] if selected is not None else None

    try:
        from keeper_manifest.providers._gateway.authority import IntentAuthorityIssuer
        from keeper_manifest.providers._gateway.executor import execute_sealed_operation
        from keeper_manifest.providers._gateway.operations import (
            VaultRecordCreateIntent,
            VaultRecordUpdateIntent,
        )
        from keeper_manifest.providers._gateway.scope import startup_scope_from_params
        from keeper_manifest.providers._write_leases import (
            acquire_create_lease,
            acquire_write_lease,
        )

        scope = startup_scope_from_params(params)
        if existing_uid is not None:
            if not (hasattr(vault, "KeeperRecord") and hasattr(record_management, "update_record")):
                return False
            rec_cache = getattr(params, "record_cache", None)
            cached_entry = rec_cache.get(existing_uid) if isinstance(rec_cache, Mapping) else None
            raw_rev = cached_entry.get("revision") if isinstance(cached_entry, Mapping) else None
            observed_rev = (
                str(raw_rev).strip()
                if raw_rev is not None and not isinstance(raw_rev, bool) and str(raw_rev).strip()
                else "verified-owner-preflight"
            )
            _verified, write_lease = acquire_write_lease(
                [{"uid": existing_uid, "title": title}],
                id_key=lambda item: str(item["uid"]),
                name_key=lambda item: str(item["title"]),
                action="update",
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                resource_type="general",
                observed_revision=observed_rev,
                owner_proof=True,
                target_id=existing_uid,
                entity_label="KSM ownership sidecar",
            )
            update_intent = VaultRecordUpdateIntent(
                target_uid=existing_uid,
                update_mode="record_object",
                expected_record_type="general",
                expected_title=title,
                expected_notes=payload,
                notes_compare_json=True,
                require_unshared=True,
            )
            update_authority = IntentAuthorityIssuer.issue_direct_cli(
                update_intent,
                canonical_bytes=json.dumps(
                    {
                        "action": "ksm-sidecar-update",
                        "target_uid": existing_uid,
                        "title": title,
                        "notes": payload,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
                params=params,
                scope=scope,
                lease=write_lease,
                observed_revision=observed_rev,
            )

            def _readback_ksm_sidecar_update(
                target_uid: str,
                _out: Any,
                *,
                bypass_cache: bool = True,  # noqa: ARG001
            ) -> Any:
                sync_down(params)
                rb = _ksm_select_owned_sidecar(params, manifest_name)
                if rb is None or rb[0] != target_uid:
                    raise CapabilityError(
                        reason="KSM ownership sidecar update readback verification failed"
                    )
                return params

            execute_sealed_operation(
                update_authority,
                scope=scope,
                params=params,
                lease=write_lease,
                readback=_readback_ksm_sidecar_update,
                observed_revision=observed_rev,
                uid_ref=title,
                resource_type="general",
            )
            return True

        if not (
            hasattr(vault, "TypedRecord") and hasattr(record_management, "add_record_to_folder")
        ):
            return False

        before_cache = getattr(params, "record_cache", None)
        before_uids = (
            frozenset(str(k) for k in before_cache)
            if isinstance(before_cache, Mapping)
            else frozenset()
        )
        create_lease = acquire_create_lease(
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            resource_type="general",
            uid_ref=title,
            owner_proof=True,
        )
        create_intent = VaultRecordCreateIntent(
            folder_uid="",
            allow_root=True,
            record_type="general",
            title=title,
            notes=payload,
            use_add_record_to_folder=True,
            preexisting_uids=before_uids,
            uid_ref=title,
        )
        create_authority = IntentAuthorityIssuer.issue_direct_cli(
            create_intent,
            canonical_bytes=json.dumps(
                {"action": "ksm-sidecar-create", "title": title, "notes": payload},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8"),
            params=params,
            scope=scope,
            lease=create_lease,
            observed_revision="create",
        )

        def _readback_ksm_sidecar(
            target_uid: str,
            _out: Any,
            *,
            bypass_cache: bool = True,  # noqa: ARG001
        ) -> Any:
            sync_down(params)
            rb = _ksm_select_owned_sidecar(params, manifest_name)
            if (
                rb is None
                or rb[0] != target_uid
                or rb[1].get("title") != title
                or not _ksm_sidecar_notes_match(rb[1], expected_doc)
            ):
                raise CapabilityError(
                    reason="KSM ownership sidecar create readback verification failed"
                )
            return params

        execute_sealed_operation(
            create_authority,
            scope=scope,
            params=params,
            lease=create_lease,
            readback=_readback_ksm_sidecar,
            observed_revision="create",
            uid_ref=title,
            resource_type="general",
        )
        return True
    except ManifestError:
        return False


def _ksm_app_create_details(
    after: Any, *, marker_written: bool, marker_storage: str
) -> dict[str, Any]:
    details: dict[str, Any] = {
        "dry_run": False,
        "marker_written": bool(marker_written),
        "marker_storage": marker_storage,
    }
    if not isinstance(after, Mapping):
        return details
    unapplied: list[str] = []
    warnings: list[str] = []
    if after.get("scopes"):
        unapplied.append("scopes")
        warnings.append(
            "Commander KSM app API does not persist app-level 'scopes'; "
            "declared scopes were recorded as declarative-only metadata"
        )
    if after.get("allowed_ips"):
        unapplied.append("allowed_ips")
        warnings.append(
            "Commander KSM app API does not persist app-level 'allowed_ips'; "
            "configure IP locking at the client level instead"
        )
    if unapplied:
        details["unapplied_fields"] = unapplied
        details["warnings"] = warnings
    return details


def _ksm_extract_share_rows_from_app_infos(
    app_infos: Any,
    *,
    app_uid: str,
    app_uid_ref: str,
    utils: Any,
    vault_record_ref_for_uid: Any,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for app_info in app_infos or []:
        for share in getattr(app_info, "shares", None) or []:
            share_type = str(getattr(share, "shareType", None))
            is_folder = share_type in {"1", "SHARE_TYPE_FOLDER"}
            if not is_folder and share_type not in {"0", "SHARE_TYPE_RECORD"}:
                continue
            secret_uid_raw = getattr(share, "secretUid", None)
            if isinstance(secret_uid_raw, bytes):
                secret_uid = str(utils.base64_url_encode(secret_uid_raw))
            else:
                secret_uid = str(secret_uid_raw or "")
            if not secret_uid:
                continue
            secret_ref = (
                {"shared_folder_uid_ref": f"keeper-vault:shared_folders:{secret_uid}"}
                if is_folder
                else {"record_uid_ref": vault_record_ref_for_uid(secret_uid)}
            )
            rows.append(
                {
                    **secret_ref,
                    "app_uid_ref": f"keeper-ksm:apps:{app_uid_ref}",
                    "editable": bool(getattr(share, "editable", False)),
                    "keeper_uid": f"{app_uid}|{secret_uid}",
                }
            )
    return rows


def _ksm_resolve_gateway_bound_app_name(
    row: dict[str, str],
    *,
    app_rows_fn: Any,
) -> tuple[str | None, str | None]:
    app_title = row.get("app_title") or ""
    if app_title:
        return app_title, None
    app_uid = row.get("app_uid") or ""
    next_action = (
        "next_action=confirm the gateway's bound KSM application in the Keeper UI "
        "(PAM Gateway details / Secrets Manager Applications) and update the manifest "
        "or tenant to match"
    )
    if not app_uid:
        return (
            None,
            "CLI output exposed neither a KSM app name nor a KSM app UID for this gateway; "
            f"`secrets-manager app list --format json` is application-only and cannot link "
            f"an unlabelled gateway to an app. {next_action}",
        )
    try:
        app_rows = app_rows_fn()
    except (CapabilityError, OSError) as exc:
        return (
            None,
            "CLI output exposed only KSM app UID "
            f"'{app_uid}', and `secrets-manager app list --format json` could not be read: "
            f"{exc}. {next_action}",
        )
    app_by_uid = {item["app_uid"]: item for item in app_rows if item.get("app_uid")}
    resolved = app_by_uid.get(app_uid)
    if resolved and resolved.get("app_title"):
        return resolved["app_title"], None
    return (
        None,
        "CLI output exposed only KSM app UID "
        f"'{app_uid}', and `secrets-manager app list --format json` did not resolve it "
        f"to a visible application name. {next_action}",
    )


def _ksm_parse_app_rows(data: Any) -> list[dict[str, str]]:
    if isinstance(data, dict):
        items = data.get("applications") or []
    elif isinstance(data, list):
        items = data
    else:
        items = []
    rows: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rows.append(
            {
                "app_title": str(
                    item.get("app_name")
                    or item.get("title")
                    or item.get("name")
                    or item.get("application_name")
                    or ""
                ),
                "app_uid": str(
                    item.get("app_uid") or item.get("uid") or item.get("application_uid") or ""
                ),
            }
        )
    return rows


def _ksm_run_remove_clients(
    params: Any,
    ksm_command: Any,
    commander_api: Any,
    app_uid: str,
    client_identifiers: list[str],
    *,
    force: bool,
) -> None:
    from keeper_manifest.providers._commander.ksm import _require_ksm_client_delete_id

    if len(client_identifiers) != 1:
        raise CapabilityError.from_command(
            family="keeper-ksm.v1",
            command="KSMCommand.remove_client",
            reason="KSM client deletion requires exactly one validated full client_id",
            next_action="specify a single full client_id; bulk or wildcard deletion is refused",
        )
    validated_id = _require_ksm_client_delete_id(client_identifiers[0])
    if not hasattr(ksm_command, "remove_client"):
        raise CapabilityError.from_command(
            family="keeper-ksm.v1",
            command="KSMCommand.remove_client",
            reason="Commander KSMCommand has no remove_client API",
            next_action=(
                "need KSMCommand.remove_client(params, app_name_or_uid, "
                "client_names_and_hashes, force); manual fallback: keeper "
                "secrets-manager client remove --app <app_uid> --client "
                "<client_id> --force"
            ),
        )
    if hasattr(commander_api, "sync_down"):
        commander_api.sync_down(params)
    _verify_ksm_app_owned(
        params,
        ksm_command,
        app_uid,
        label="keeper-ksm.v1",
        require_command_identity=True,
    )
    get_info = getattr(ksm_command, "get_app_info", None)
    before_ids: tuple[str, ...] = ()
    if callable(get_info):
        before_raw = get_info(params, app_uid)
        before_map = _extract_ksm_clients_strict(before_raw, app_uid, label="keeper-ksm.v1")
        if isinstance(before_map, Mapping):
            before_ids = tuple(before_map.keys())
    scope = startup_scope_from_params(params)
    records = getattr(params, "record_cache", None)
    record = records.get(app_uid) if isinstance(records, Mapping) else None
    rev = record.get("revision") if isinstance(record, Mapping) else None
    observed_rev = (
        str(rev).strip()
        if rev is not None and not isinstance(rev, bool) and str(rev).strip()
        else "verified-native-ksm-app-owner"
    )
    intent = KsmClientMutateIntent(
        action="remove",
        target_uid=app_uid,
        client_ids=(validated_id,),
        before_client_ids=before_ids,
        force=bool(force),
    )
    _verified, write_lease = acquire_write_lease(
        [{"uid": app_uid, "title": app_uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action="delete",
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        resource_type="ksm_client",
        observed_revision=observed_rev,
        owner_proof=True,
        target_id=app_uid,
        entity_label="KSM application client",
    )
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=(
            '{"action":"remove","target_uid":"'
            + intent.target_uid
            + '","client_count":'
            + str(len(intent.client_ids))
            + "}"
        ).encode("utf-8"),
        params=params,
        scope=scope,
        lease=write_lease,
        observed_revision=observed_rev,
    )

    def _readback_ksm_clients(
        target_uid: str,
        _write_out: Any,
        *,
        bypass_cache: bool = True,  # noqa: ARG001
    ) -> KsmClientReadbackSnapshot:
        if hasattr(commander_api, "sync_down"):
            commander_api.sync_down(params)
        info_fn = getattr(ksm_command, "get_app_info", None)
        app_info = info_fn(params, target_uid) if callable(info_fn) else None
        return KsmClientReadbackSnapshot(params=params, ksm_command=ksm_command, app_info=app_info)

    execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=write_lease,
        command_cls=ksm_command,
        observed_revision=observed_rev,
        readback=_readback_ksm_clients,
        resource_type="ksm_client",
    )


def _build_ksm_desired_indexes(source: Any) -> dict[str, Any]:
    """Index desired KSM rows so live readback can match by app/client name."""
    raw = source or {}
    if hasattr(raw, "model_dump"):
        raw = raw.model_dump(mode="python", exclude_none=True, by_alias=True)
    if not isinstance(raw, Mapping):
        raw = {}

    apps_by_name: dict[str, str] = {}
    desired_clients: dict[tuple[str, str], dict[str, Any]] = {}
    for item in raw.get("apps") or []:
        if not isinstance(item, Mapping):
            continue
        uid_ref = str(item.get("uid_ref") or "").strip()
        name = str(item.get("name") or "").strip()
        if uid_ref and name:
            norm_name = name.casefold()
            insert_unique(
                apps_by_name,
                norm_name,
                uid_ref,
                error_factory=lambda key, first, second: CapabilityError(
                    reason=(
                        f"duplicate KSM application name {key!r} maps to multiple uid_refs: "
                        f"{first!r} and {second!r}"
                    ),
                    next_action="rename or deduplicate KSM applications before planning",
                ),
            )
    for item in raw.get("clients") or []:
        if not isinstance(item, Mapping):
            continue
        uid_ref = str(item.get("uid_ref") or "").strip()
        app_uid_ref = str(item.get("app_uid_ref") or "").strip()
        name = str(item.get("name") or item.get("client_name") or "").strip()
        if uid_ref and app_uid_ref and name:
            insert_unique(
                desired_clients,
                (app_uid_ref, name.casefold()),
                dict(item),
                error_factory=lambda key, first, second: CapabilityError(
                    reason=(
                        f"duplicate KSM client key (app_uid_ref={key[0]!r}, name={key[1]!r}) "
                        f"maps to multiple uid_refs: {first.get('uid_ref')!r} and "
                        f"{second.get('uid_ref')!r}"
                    ),
                    next_action="rename or deduplicate KSM clients within the app",
                ),
            )
    return {"apps_by_name": apps_by_name, "clients": desired_clients}


def _resolve_ksm_uid_ref_for_live_app(
    *,
    app_uid: str,
    app_name: str,
    marker: Mapping[str, Any],
    desired: Mapping[str, Any],
    manifest_name: str | None,
    app_resource_type: str,
) -> str:
    marker_uid_ref = str(marker.get("uid_ref") or "").strip()
    marker_manifest = marker.get("manifest")
    marker_type = marker.get("resource_type")
    if (
        marker_uid_ref
        and marker_type == app_resource_type
        and (not manifest_name or marker_manifest in (None, manifest_name))
    ):
        return marker_uid_ref
    apps_by_name = desired.get("apps_by_name")
    if isinstance(apps_by_name, Mapping) and app_name:
        desired_uid_ref = apps_by_name.get(app_name.casefold())
        if desired_uid_ref:
            return str(desired_uid_ref)
    return app_uid


def assert_isolated_mc_ksm_session(
    target_mc: str | int,
    parent_params: Any,
    mc_params: Any,
) -> None:
    """Fail closed when ``target_mc`` still points at the MSP parent vault.

    Commander's ``SwitchToMcCommand`` switches ``params.enterprise`` only and
    leaves the MSP admin's personal vault active - either mutating the same
    ``KeeperParams`` object in-place OR returning a distinct ``KeeperParams``
    with a freshly minted ``session_token`` for the SAME MSP admin ``user``.
    Running vault-scoped ``keeper-ksm.v1`` calls in that state leaks KSM apps
    into the MSP parent vault.
    """
    if parent_params is None or mc_params is None:
        return
    same_obj = mc_params is parent_params
    parent_tok = getattr(parent_params, "session_token", None)
    mc_tok = getattr(mc_params, "session_token", None)
    parent_user = str(getattr(parent_params, "user", "") or "").strip().casefold()
    mc_user = str(getattr(mc_params, "user", "") or "").strip().casefold()
    same_user = bool(parent_user) and bool(mc_user) and mc_user == parent_user
    same_tok = bool(parent_tok) and bool(mc_tok) and mc_tok == parent_tok
    if same_obj or same_user or same_tok:
        raise CapabilityError(
            reason=(
                f"keeper-ksm.v1 with target_mc={target_mc!r} refused under an "
                "MSP-parent Commander session: Commander switch-to-mc only switches "
                "enterprise scope and leaves the MSP parent personal vault active "
                "(even when a fresh session_token is issued for the same MSP user), "
                "which would leak KSM apps into the MSP parent vault"
            ),
            resource_type="ksm_app",
            next_action=(
                "bootstrap an isolated MC-local admin with msp-target-admin-bootstrap.v1, "
                "authenticate directly with that target-MC admin config "
                "(e.g. KEEPER_CONFIG=/path/to/mc-admin-config.json), and omit target_mc"
            ),
        )


def _ksm_read_app_marker(
    app_uid: str,
    *,
    run_cmd: Any,
    load_json: Any,
    extract_marker_field: Any,
    decode_marker_fn: Any,
    load_sidecar_markers: Any,
    get_keeper_params: Any = None,
    manifest_name: str | None = None,
) -> dict[str, Any] | None:
    """Read the verified SDK ownership marker from an owned KSM app record or sidecar."""
    if not callable(get_keeper_params):
        return None
    try:
        params = get_keeper_params()
    except (CapabilityError, AttributeError, RuntimeError):
        return None
    if params is None:
        return None

    owners = getattr(params, "record_owner_cache", None)
    if not isinstance(owners, Mapping) or getattr(owners.get(app_uid), "owner", None) is not True:
        return None
    record_cache = getattr(params, "record_cache", None)
    rec = record_cache.get(app_uid) if isinstance(record_cache, Mapping) else None
    if isinstance(rec, Mapping) and _ksm_sidecar_is_shared(params, app_uid, rec):
        return None

    try:
        raw = run_cmd(["get", app_uid, "--format", "json"])
        item = load_json(raw, command="get <ksm_app_uid> --format json")
    except CapabilityError:
        item = None
    if isinstance(item, dict) and item.get("shared") is not True:
        marker = decode_marker_fn(extract_marker_field(item))
        if (
            isinstance(marker, dict)
            and is_accepted_manager(marker.get("manager"))
            and marker.get("version") == MARKER_VERSION
            and marker.get("resource_type") == _KSM_APP_RESOURCE_TYPE
            and (
                marker.get("manifest") == manifest_name
                if manifest_name
                else isinstance(marker.get("manifest"), str) and bool(marker.get("manifest"))
            )
        ):
            return marker

    sidecar_markers = load_sidecar_markers()
    sidecar_marker = sidecar_markers.get(app_uid)
    if not isinstance(sidecar_marker, dict):
        return None
    if not is_accepted_manager(sidecar_marker.get("manager")):
        return None
    sidecar_manifest = sidecar_marker.get("manifest")
    if not isinstance(sidecar_manifest, str) or not sidecar_manifest:
        return None
    if manifest_name and sidecar_manifest != manifest_name:
        return None
    return dict(sidecar_marker)
