"""Optional high-throughput native PAM batch creation engine.

Enabled via ``KEEPER_MANIFEST_PAM_FAST_BATCH=1`` for bulk pure-CREATE PAM
imports. Uses Commander's native protobuf ``vault/records_add`` (up to 100
records per request, embedding ``keeper_declarative_manager`` ownership markers
and ``pamSettings`` / ``pamRemoteBrowserSettings`` directly at creation time),
creates nested ``shared_folder_folder`` paths for ``subfolder_path`` entries,
and commits a single ``TunnelDAG`` save per PAM configuration instead of O(N)
serial ``pam project extend`` + per-record ``sync_down`` + ``update_record``
calls.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker
from keeper_manifest.core.normalize import normalize_rbi_repeatable_connection_list
from keeper_manifest.providers._commander_cli_helpers import _normalize_subfolder_path
from keeper_manifest.providers._commander_facade import (
    commander_attr,
    commander_module,
    keeper_api_module,
    keeper_record_management_module,
    keeper_vault_module,
    tunnel_dag_class,
    tunnel_get_keeper_tokens,
)
from keeper_manifest.providers._gateway.executor import (
    assert_exact_batch_rs_success,
    execute_verified_write,
)

LOGGER = logging.getLogger(__name__)
_FAST_BATCH_ENV = "KEEPER_MANIFEST_PAM_FAST_BATCH"
_DEFAULT_ADD_CHUNK_SIZE = 100
_THROTTLE_MARKERS = ("403", "429", "too many requests", "rate limit", "throttl")


def is_pam_fast_batch_enabled() -> bool:
    """Return True when ``KEEPER_MANIFEST_PAM_FAST_BATCH`` is explicitly enabled."""
    raw = (os.environ.get(_FAST_BATCH_ENV) or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _is_throttle_exc(exc: Exception) -> bool:
    text = f"{type(exc).__name__}: {exc}".lower()
    return any(marker in text for marker in _THROTTLE_MARKERS)


def _unmask(value: Any) -> str:
    if value is None:
        return ""
    getter = getattr(value, "get_secret_value", None)
    if callable(getter):
        return str(getter())
    return str(value)


def _typed_field(vault_mod: Any, field_type: str, value: Any, label: str = "") -> Any:
    return vault_mod.TypedField.new_field(field_type, value, label or None)


def _folder_node_name(node: Any) -> str:
    if isinstance(node, Mapping):
        name = node.get("name")
        if name:
            return str(name)
        raw_data = node.get("data_unencrypted")
        if raw_data:
            try:
                decoded = (
                    raw_data.decode("utf-8")
                    if isinstance(raw_data, (bytes, bytearray))
                    else str(raw_data)
                )
                parsed = json.loads(decoded)
                if isinstance(parsed, Mapping) and parsed.get("name"):
                    return str(parsed["name"])
            except Exception:
                return ""
        return ""
    return str(getattr(node, "name", "") or "")


def _folder_node_parent(node: Any) -> str:
    if isinstance(node, Mapping):
        return str(node.get("parent_uid") or node.get("shared_folder_uid") or "")
    parent = getattr(node, "parent_uid", None)
    if parent:
        return str(parent)
    sf_uid = getattr(node, "shared_folder_uid", None)
    uid = getattr(node, "uid", None)
    if sf_uid and sf_uid != uid:
        return str(sf_uid)
    return ""


def _build_subfolder_index(params: Any) -> dict[tuple[str, str], str]:
    """Map ``(parent_uid, folder_name) -> folder_uid`` from Commander caches."""
    index: dict[tuple[str, str], str] = {}
    for cache_attr in ("folder_cache", "subfolder_cache"):
        cache = getattr(params, cache_attr, None)
        if not isinstance(cache, Mapping):
            continue
        for uid, node in cache.items():
            uid_s = str(uid or "")
            if not uid_s:
                continue
            name = _folder_node_name(node)
            parent = _folder_node_parent(node)
            if name and parent:
                index[(parent, name)] = uid_s
            subfolders = getattr(node, "subfolders", None)
            if isinstance(subfolders, (list, set, tuple)):
                for child_uid in subfolders:
                    child_s = str(child_uid or "")
                    child_node = cache.get(child_s)
                    child_name = _folder_node_name(child_node) if child_node is not None else ""
                    if child_s and child_name:
                        index[(uid_s, child_name)] = child_s
    return index


def _ensure_subfolder_path(
    params: Any,
    root_sf_uid: str,
    subfolder_path: str,
    *,
    subfolder_index: dict[tuple[str, str], str],
    api: Any,
    crypto: Any,
    utils: Any,
) -> tuple[str, bool]:
    """Ensure every segment in ``subfolder_path`` exists under ``root_sf_uid``.

    Returns ``(leaf_folder_uid, created_any)``.
    """
    norm = _normalize_subfolder_path(subfolder_path)
    if not norm:
        return root_sf_uid, False

    segments = norm.split("/")
    current_uid = root_sf_uid
    created_any = False

    sf_cache = getattr(params, "shared_folder_cache", None)
    sf_entry = sf_cache.get(root_sf_uid) if isinstance(sf_cache, Mapping) else None
    sf_key = (
        sf_entry.get("shared_folder_key_unencrypted") if isinstance(sf_entry, Mapping) else None
    )

    for seg in segments:
        existing_uid = subfolder_index.get((current_uid, seg))
        if existing_uid:
            current_uid = existing_uid
            continue

        if not sf_key:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                reason=(
                    f"fast-batch cannot create subfolder '{norm}' under shared folder "
                    f"{root_sf_uid}: shared_folder_key_unencrypted unavailable"
                ),
                next_action="sync Commander session or retry without KEEPER_MANIFEST_PAM_FAST_BATCH",
            )

        new_uid = str(api.generate_record_uid())
        folder_key = os.urandom(32)
        request: dict[str, Any] = {
            "command": "folder_add",
            "folder_type": "shared_folder_folder",
            "folder_uid": new_uid,
            "shared_folder_uid": root_sf_uid,
            "key": utils.base64_url_encode(crypto.encrypt_aes_v1(folder_key, sf_key)),
            "data": utils.base64_url_encode(
                crypto.encrypt_aes_v1(
                    json.dumps({"name": seg}).encode("utf-8"),
                    folder_key,
                )
            ),
        }
        if current_uid != root_sf_uid:
            request["parent_uid"] = current_uid

        api.communicate(params, request)
        subfolder_index[(current_uid, seg)] = new_uid
        current_uid = new_uid
        created_any = True

    return current_uid, created_any


def _build_user_typed_record(
    vault_mod: Any,
    user: Mapping[str, Any],
    *,
    manifest_name: str,
    timestamp: str,
) -> Any:
    rec_type = str(user.get("type") or "pamUser")
    title = str(user.get("title") or user.get("uid_ref") or "pamUser")
    uid_ref = str(user.get("uid_ref") or title)

    record = vault_mod.TypedRecord()
    record.type_name = rec_type
    record.title = title
    if user.get("notes"):
        record.notes = str(user["notes"])

    fields: list[Any] = []
    if user.get("login") is not None:
        fields.append(_typed_field(vault_mod, "login", str(user["login"])))
    if user.get("password") is not None:
        fields.append(_typed_field(vault_mod, "password", _unmask(user["password"])))
    if user.get("private_pem_key") is not None:
        fields.append(
            _typed_field(vault_mod, "secret", _unmask(user["private_pem_key"]), "privatePEMKey")
        )
    if user.get("otp") is not None:
        fields.append(_typed_field(vault_mod, "oneTimeCode", _unmask(user["otp"])))
    if user.get("distinguished_name") is not None:
        fields.append(
            _typed_field(vault_mod, "text", str(user["distinguished_name"]), "distinguishedName")
        )
    if user.get("connect_database") is not None:
        fields.append(
            _typed_field(vault_mod, "text", str(user["connect_database"]), "connectDatabase")
        )
    if user.get("managed") is not None:
        fields.append(_typed_field(vault_mod, "checkbox", bool(user["managed"]), "managed"))
    record.fields = fields

    marker = encode_marker(
        uid_ref=uid_ref,
        manifest=manifest_name,
        resource_type=rec_type,
        last_applied_at=timestamp,
    )
    record.custom = [_typed_field(vault_mod, "text", serialize_marker(marker), MARKER_FIELD_LABEL)]
    return record


def _build_rbi_connection_payload(
    conn_raw: Mapping[str, Any],
    user_uids_by_ref: Mapping[str, str],
) -> dict[str, Any]:
    """Build Commander-compatible ``pamRemoteBrowserSettings.connection`` dict."""
    out: dict[str, Any] = {"protocol": str(conn_raw.get("protocol") or "http")}
    autofill_ref = conn_raw.get("autofill_credentials_uid_ref")
    if isinstance(autofill_ref, str) and autofill_ref in user_uids_by_ref:
        out["httpCredentialsUid"] = user_uids_by_ref[autofill_ref]

    bool_map = (
        ("allow_supply_user", "allowSupplyUser"),
        ("recording_include_keys", "recordingIncludeKeys"),
        ("disable_copy", "disableCopy"),
        ("disable_paste", "disablePaste"),
        ("allow_url_manipulation", "allowUrlManipulation"),
        ("ignore_server_cert", "ignoreInitialSslCert"),
        ("allow_file_uploads", "allowFileUploads"),
        ("allow_file_downloads", "allowFileDownloads"),
        ("disable_audio", "disableAudio"),
    )
    for src, dst in bool_map:
        val = conn_raw.get(src)
        if isinstance(val, bool):
            out[dst] = val
        elif isinstance(val, str) and val.strip().lower() in {"on", "off"}:
            out[dst] = val.strip().lower() == "on"

    if conn_raw.get("session_persistence") is not None:
        out["sessionPersistence"] = str(conn_raw["session_persistence"])

    list_map = (
        ("autofill_targets", "autofillConfiguration"),
        ("allowed_url_patterns", "allowedUrlPatterns"),
        ("allowed_resource_url_patterns", "allowedResourceUrlPatterns"),
    )
    for src, dst in list_map:
        raw_list = conn_raw.get(src)
        if raw_list is None:
            continue
        norm = normalize_rbi_repeatable_connection_list(raw_list)
        if norm:
            out[dst] = "\n".join(norm)

    for src, dst in (
        ("audio_channels", "audioChannels"),
        ("audio_bit_depth", "audioBps"),
        ("audio_sample_rate", "audioSampleRate"),
    ):
        val = conn_raw.get(src)
        if isinstance(val, int) and not isinstance(val, bool):
            out[dst] = val

    return out


def _build_standard_connection_payload(
    conn_raw: Mapping[str, Any],
    user_uids_by_ref: Mapping[str, str],
) -> dict[str, Any]:
    """Build Commander-compatible ``pamSettings.connection`` dict for machine/db/dir."""
    conn_payload: dict[str, Any] = {}
    camel_map = {
        "allow_supply_user": "allowSupplyUser",
        "recording_include_keys": "recordingIncludeKeys",
        "disable_copy": "disableCopy",
        "disable_paste": "disablePaste",
        "ignore_server_cert": "ignoreCert",
        "scrollback": "scrollback",
        "drive_redirection_path": "driveRedirectionPath",
    }
    for key, val in conn_raw.items():
        if val is None or key == "ai":
            continue
        if key == "protocol" and isinstance(val, str):
            conn_payload["protocol"] = (
                "sql-server" if val.strip().lower() == "mssql" else val.strip().lower()
            )
        elif key == "port":
            conn_payload["port"] = str(val)
        elif key == "launch_credentials_uid_ref" and isinstance(val, str):
            resolved_uid = user_uids_by_ref.get(val)
            if resolved_uid:
                conn_payload["launchRecordUid"] = resolved_uid
        elif key == "administrative_credentials_uid_ref" and isinstance(val, str):
            resolved_uid = user_uids_by_ref.get(val)
            if resolved_uid:
                conn_payload["userRecords"] = [resolved_uid]
        elif key.endswith("_uid_ref") and isinstance(val, str):
            resolved_uid = user_uids_by_ref.get(val)
            if resolved_uid:
                conn_payload[key[: -len("_uid_ref")]] = resolved_uid
        elif key in camel_map:
            conn_payload[camel_map[key]] = val
        else:
            conn_payload[key] = val
    return conn_payload


def _build_resource_typed_record(
    vault_mod: Any,
    resource: Mapping[str, Any],
    *,
    manifest_name: str,
    timestamp: str,
    user_uids_by_ref: Mapping[str, str],
) -> Any:
    rec_type = str(resource.get("type") or "pamMachine")
    title = str(resource.get("title") or resource.get("uid_ref") or rec_type)
    uid_ref = str(resource.get("uid_ref") or title)

    record = vault_mod.TypedRecord()
    record.type_name = rec_type
    record.title = title
    if resource.get("notes"):
        record.notes = str(resource["notes"])

    fields: list[Any] = []
    host = resource.get("host") or resource.get("hostname")
    port = resource.get("port")
    if host is not None or port is not None:
        host_val: dict[str, str] = {}
        if host is not None:
            host_val["hostName"] = str(host)
        if port is not None:
            host_val["port"] = str(port)
        fields.append(_typed_field(vault_mod, "pamHostname", host_val))
    if resource.get("url") is not None:
        field_name = "rbiUrl" if rec_type == "pamRemoteBrowser" else "url"
        fields.append(_typed_field(vault_mod, "url", str(resource["url"]), field_name))
    if resource.get("database_type") is not None:
        fields.append(_typed_field(vault_mod, "databaseType", str(resource["database_type"])))
    if resource.get("database_id") is not None:
        fields.append(_typed_field(vault_mod, "text", str(resource["database_id"]), "databaseId"))
    if resource.get("directory_type") is not None:
        fields.append(_typed_field(vault_mod, "directoryType", str(resource["directory_type"])))
    if resource.get("domain_name") is not None:
        fields.append(_typed_field(vault_mod, "text", str(resource["domain_name"]), "domainName"))
    if resource.get("operating_system") is not None:
        fields.append(
            _typed_field(vault_mod, "text", str(resource["operating_system"]), "operatingSystem")
        )

    pam_settings = resource.get("pam_settings")
    if isinstance(pam_settings, Mapping):
        conn_raw = pam_settings.get("connection")
        if rec_type == "pamRemoteBrowser":
            if isinstance(conn_raw, Mapping):
                rbi_conn = _build_rbi_connection_payload(conn_raw, user_uids_by_ref)
                if rbi_conn:
                    fields.append(
                        _typed_field(
                            vault_mod, "pamRemoteBrowserSettings", {"connection": rbi_conn}
                        )
                    )
        else:
            ps_payload: dict[str, Any] = {}
            if pam_settings.get("allow_supply_host") is not None:
                ps_payload["allowSupplyHost"] = bool(pam_settings["allow_supply_host"])
            if isinstance(pam_settings.get("port_forward"), Mapping):
                ps_payload["portForward"] = dict(pam_settings["port_forward"])
            if isinstance(conn_raw, Mapping):
                conn_payload = _build_standard_connection_payload(conn_raw, user_uids_by_ref)
                if conn_payload:
                    ps_payload["connection"] = conn_payload
            if ps_payload:
                fields.append(_typed_field(vault_mod, "pamSettings", ps_payload))
    record.fields = fields

    marker = encode_marker(
        uid_ref=uid_ref,
        manifest=manifest_name,
        resource_type=rec_type,
        last_applied_at=timestamp,
    )
    record.custom = [_typed_field(vault_mod, "text", serialize_marker(marker), MARKER_FIELD_LABEL)]
    return record


def _flush_records_add(
    params: Any,
    records: list[tuple[str, Any, str]],
    *,
    chunk_size: int,
    api: Any,
    record_management: Any,
    record_pb2: Any,
    utils: Any,
    max_retries: int = 4,
) -> tuple[dict[str, str], int]:
    """Send TypedRecords via chunked ``vault/records_add`` and return ``(uid_by_ref, rpc_count)``.

    Each element of ``records`` is ``(uid_ref, typed_record, target_folder_uid)``,
    so records targeting different subfolders still pack into the same 100-record
    protobuf batch.
    """
    created: dict[str, str] = {}
    rpc_count = 0
    effective_chunk = max(1, int(chunk_size))

    for offset in range(0, len(records), effective_chunk):
        chunk = records[offset : offset + effective_chunk]
        rq = record_management.get_records_add_request(params)
        chunk_meta: list[tuple[str, str]] = []
        for uid_ref, rec, target_folder_uid in chunk:
            pb_rec = record_management.add_record_to_folder(
                params, rec, folder_uid=target_folder_uid, pb_only=True
            )
            rq.records.append(pb_rec)
            chunk_meta.append((uid_ref, str(rec.record_uid)))

        attempt = 0
        while True:
            try:
                rs = api.communicate_rest(
                    params, rq, "vault/records_add", rs_type=record_pb2.RecordsModifyResponse
                )
                break
            except Exception as exc:
                if attempt >= max_retries or not _is_throttle_exc(exc):
                    raise
                delay = float(2 ** (attempt + 1))
                LOGGER.warning(
                    "fast-batch vault/records_add chunk at offset %d throttled (%s); retrying in %.1fs",
                    offset,
                    type(exc).__name__,
                    delay,
                )
                time.sleep(delay)
                attempt += 1

        rpc_count += 1
        expected_uids = tuple(rec_uid for _uid_ref, rec_uid in chunk_meta)
        uid_ref_by_uid = {rec_uid: uid_ref for uid_ref, rec_uid in chunk_meta}

        def _validate_add_status(resp: Any) -> bool:
            assert_exact_batch_rs_success(
                resp,
                expected_uids,
                encode_uid=utils.base64_url_encode,
                rs_success_value=record_pb2.RS_SUCCESS,
                label="fast-batch records_add",
                family="pam-environment.v1",
                uid_ref_by_uid=uid_ref_by_uid,
                next_action="inspect Keeper API response or retry without KEEPER_MANIFEST_PAM_FAST_BATCH",
            )
            return True

        def _readback_added(
            target_uids: tuple[str, ...],
            _out: Any,
            *,
            bypass_cache: bool = True,  # noqa: ARG001
        ) -> set[str]:
            sync_down = getattr(api, "sync_down", None)
            if callable(sync_down):
                sync_down(params)
            record_cache = getattr(params, "record_cache", None)
            if not isinstance(record_cache, Mapping):
                return set()
            return {uid for uid in target_uids if uid in record_cache}

        def _return_rs() -> Any:
            return rs

        execute_verified_write(
            _return_rs,
            readback=_readback_added,
            verify_state=lambda present, target_uids: (
                tuple(uid for uid in target_uids if uid in present)
                if set(target_uids).issubset(present)
                else False
            ),
            expected_id=expected_uids,
            require_native_id=True,
            status_validator=_validate_add_status,
            require_non_empty_status=True,
            label="fast-batch records_add",
            family="pam-environment.v1",
            next_action=(
                "inspect live vault records by exact UID before retrying; "
                "do not blindly replay fast-batch records_add"
            ),
        )
        for uid_ref, rec_uid in chunk_meta:
            created[uid_ref] = rec_uid
    return created, rpc_count


def apply_pam_fast_batch(
    params: Any,
    manifest: Mapping[str, Any],
    *,
    manifest_name: str,
    config_uid: str,
    resources_folder_uid: str,
    users_folder_uid: str,
    timestamp: str,
    chunk_size: int = _DEFAULT_ADD_CHUNK_SIZE,
    create_uid_refs: set[str] | frozenset[str] | None = None,
    existing_user_uids_by_ref: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Create PAM users & resources in bulk via ``vault/records_add`` and link in one TunnelDAG save.

    Returns a summary dict containing ``created_uids_by_ref``, ``users_created``,
    ``resources_created``, ``rpc_batches``, ``dag_linked``, ``subfolders_created``,
    and ``markers_embedded``.
    """
    api = keeper_api_module()
    record_management = keeper_record_management_module()
    vault_mod = keeper_vault_module()
    record_pb2 = commander_module("keepercommander.proto.record_pb2")
    utils = commander_module("keepercommander.utils")

    shared_folders = manifest.get("shared_folders")
    default_res_sub = ""
    default_usr_sub = ""
    if isinstance(shared_folders, Mapping):
        res_sf_block = shared_folders.get("resources")
        usr_sf_block = shared_folders.get("users")
        if isinstance(res_sf_block, Mapping):
            default_res_sub = _normalize_subfolder_path(res_sf_block.get("subfolder_path"))
        if isinstance(usr_sf_block, Mapping):
            default_usr_sub = _normalize_subfolder_path(usr_sf_block.get("subfolder_path"))

    # 1. Collect all top-level and nested users (preserving declaration order).
    user_entries: list[tuple[str, Mapping[str, Any]]] = []
    seen_user_refs: set[str] = set()
    for user in manifest.get("users") or []:
        if not isinstance(user, Mapping):
            continue
        uid_ref = str(user.get("uid_ref") or user.get("title") or "")
        if not uid_ref or uid_ref in seen_user_refs:
            continue
        if create_uid_refs is not None and uid_ref not in create_uid_refs:
            continue
        seen_user_refs.add(uid_ref)
        user_entries.append((uid_ref, user))
    for res in manifest.get("resources") or []:
        if not isinstance(res, Mapping):
            continue
        for user in res.get("users") or []:
            if not isinstance(user, Mapping):
                continue
            uid_ref = str(user.get("uid_ref") or user.get("title") or "")
            if not uid_ref or uid_ref in seen_user_refs:
                continue
            if create_uid_refs is not None and uid_ref not in create_uid_refs:
                continue
            seen_user_refs.add(uid_ref)
            user_entries.append((uid_ref, user))

    resource_entries: list[tuple[str, Mapping[str, Any]]] = []
    for res in manifest.get("resources") or []:
        if not isinstance(res, Mapping):
            continue
        uid_ref = str(res.get("uid_ref") or res.get("title") or "")
        if not uid_ref:
            continue
        if create_uid_refs is not None and uid_ref not in create_uid_refs:
            continue
        resource_entries.append((uid_ref, res))

    # 2. Ensure any declared nested subfolder_paths exist before batch record adds.
    def _effective_sub(item: Mapping[str, Any], default_sub: str) -> str:
        item_sub = _normalize_subfolder_path(item.get("subfolder_path"))
        return item_sub or default_sub

    needed_user_subs = {sub for _, u in user_entries if (sub := _effective_sub(u, default_usr_sub))}
    needed_res_subs = {
        sub for _, r in resource_entries if (sub := _effective_sub(r, default_res_sub))
    }

    user_folder_by_sub: dict[str, str] = {"": users_folder_uid}
    res_folder_by_sub: dict[str, str] = {"": resources_folder_uid}
    subfolders_created = 0

    if needed_user_subs or needed_res_subs:
        crypto = commander_module("keepercommander.crypto")
        subfolder_index = _build_subfolder_index(params)
        any_new_sf = False
        for sub in sorted(needed_user_subs):
            leaf_uid, created = _ensure_subfolder_path(
                params,
                users_folder_uid,
                sub,
                subfolder_index=subfolder_index,
                api=api,
                crypto=crypto,
                utils=utils,
            )
            user_folder_by_sub[sub] = leaf_uid
            if created:
                any_new_sf = True
                subfolders_created += 1
        for sub in sorted(needed_res_subs):
            leaf_uid, created = _ensure_subfolder_path(
                params,
                resources_folder_uid,
                sub,
                subfolder_index=subfolder_index,
                api=api,
                crypto=crypto,
                utils=utils,
            )
            res_folder_by_sub[sub] = leaf_uid
            if created:
                any_new_sf = True
                subfolders_created += 1
        if any_new_sf:
            api.sync_down(params)

    # 3. Batch-create users with embedded ownership markers.
    user_records = [
        (
            uid_ref,
            _build_user_typed_record(
                vault_mod, user, manifest_name=manifest_name, timestamp=timestamp
            ),
            user_folder_by_sub[_effective_sub(user, default_usr_sub)],
        )
        for uid_ref, user in user_entries
    ]
    created_user_uids, user_rpcs = _flush_records_add(
        params,
        user_records,
        chunk_size=chunk_size,
        api=api,
        record_management=record_management,
        record_pb2=record_pb2,
        utils=utils,
    )
    user_uids_by_ref: dict[str, str] = {
        **(existing_user_uids_by_ref or {}),
        **created_user_uids,
    }

    # 4. Batch-create resources with embedded ownership markers and pamSettings.
    resource_records = [
        (
            uid_ref,
            _build_resource_typed_record(
                vault_mod,
                res,
                manifest_name=manifest_name,
                timestamp=timestamp,
                user_uids_by_ref=user_uids_by_ref,
            ),
            res_folder_by_sub[_effective_sub(res, default_res_sub)],
        )
        for uid_ref, res in resource_entries
    ]
    resource_uids_by_ref, res_rpcs = _flush_records_add(
        params,
        resource_records,
        chunk_size=chunk_size,
        api=api,
        record_management=record_management,
        record_pb2=record_pb2,
        utils=utils,
    )

    # 5. Single sync_down + single TunnelDAG.linking_dag.save() commit for all resource/user links.
    api.sync_down(params)
    dag_linked = 0
    if config_uid and resource_uids_by_ref:
        tdag_cls = tunnel_dag_class()
        get_tokens = tunnel_get_keeper_tokens()
        enc_session_token, enc_transmission_key, transmission_key = get_tokens(params)
        tdag = tdag_cls(
            params,
            enc_session_token,
            enc_transmission_key,
            config_uid,
            is_config=True,
            transmission_key=transmission_key,
        )
        linking_dag = getattr(tdag, "linking_dag", None)
        if linking_dag is not None:
            EdgeType = commander_attr("keepercommander.keeper_dag.types", "EdgeType")

            cfg_vertex = linking_dag.get_vertex(config_uid)
            if cfg_vertex is None:
                cfg_vertex = linking_dag.add_vertex(uid=config_uid)

            dirty = False
            for res_ref, res in resource_entries:
                res_uid = resource_uids_by_ref.get(res_ref)
                if not res_uid:
                    continue
                res_vertex = linking_dag.get_vertex(res_uid)
                if res_vertex is None:
                    res_vertex = linking_dag.add_vertex(uid=res_uid)
                if not cfg_vertex.has(res_vertex, EdgeType.LINK):
                    res_vertex.belongs_to(cfg_vertex, EdgeType.LINK)
                    dirty = True
                dag_linked += 1

                # Link nested users & launch/admin/autofill credentials on the same graph.
                pam_settings = res.get("pam_settings")
                conn = pam_settings.get("connection") if isinstance(pam_settings, Mapping) else None
                linked_user_uids: set[str] = set()
                for nested_user in res.get("users") or []:
                    if isinstance(nested_user, Mapping):
                        u_ref = str(nested_user.get("uid_ref") or nested_user.get("title") or "")
                        if u_ref in user_uids_by_ref:
                            linked_user_uids.add(user_uids_by_ref[u_ref])
                if isinstance(conn, Mapping):
                    for key in (
                        "launch_credentials_uid_ref",
                        "administrative_credentials_uid_ref",
                        "autofill_credentials_uid_ref",
                    ):
                        ref_val = conn.get(key)
                        if isinstance(ref_val, str) and ref_val in user_uids_by_ref:
                            linked_user_uids.add(user_uids_by_ref[ref_val])
                for u_uid in linked_user_uids:
                    u_vertex = linking_dag.get_vertex(u_uid)
                    if u_vertex is None:
                        u_vertex = linking_dag.add_vertex(uid=u_uid)
                    if not res_vertex.has(u_vertex, EdgeType.LINK):
                        u_vertex.belongs_to(res_vertex, EdgeType.LINK)
                        dirty = True

            if dirty:
                linking_dag.save()
                LOGGER.info(
                    "Fast-batch committed TunnelDAG for config %s (%d resources)",
                    config_uid,
                    dag_linked,
                )

    created_uids_by_ref = {**created_user_uids, **resource_uids_by_ref}
    return {
        "created_uids_by_ref": created_uids_by_ref,
        "users_created": len(created_user_uids),
        "resources_created": len(resource_uids_by_ref),
        "rpc_batches": user_rpcs + res_rpcs,
        "dag_linked": dag_linked,
        "subfolders_created": subfolders_created,
        "markers_embedded": True,
    }


__all__ = ["apply_pam_fast_batch", "is_pam_fast_batch_enabled"]
