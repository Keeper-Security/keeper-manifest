"""Discovery and sidecar management mixin for SharingHandler."""

from __future__ import annotations

import json
import os
import re
from base64 import urlsafe_b64encode
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import (
    MARKER_VERSION,
    encode_marker,
    is_accepted_manager,
)
from keeper_manifest.providers import _commander_facade
from keeper_manifest.providers._commander.provider_helpers import (
    _pilot_session,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _load_json,
    _pam_shared_folder_owner_uids,
)
from keeper_manifest.providers._commander_handlers._sharing_helpers import (
    _DUAL_KEY_DEFAULTS_CONFLICT_REASON,
    _SHARED_FOLDER_DEFAULT_SPECS,
    _sharing_sidecar_title,
    _sharing_uid_ref_from_ref,
)
from keeper_manifest.providers._commander_pace import (
    commander_pace_scope,
    sharing_discover_acl_enabled,
    sharing_pace_sec,
)
from keeper_manifest.providers._gateway.authority import IntentAuthorityIssuer
from keeper_manifest.providers._gateway.executor import execute_sealed_operation
from keeper_manifest.providers._gateway.operations import SharingSidecarDeleteIntent
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    startup_scope_from_params,
)
from keeper_manifest.providers._gateway.sharing_effects import (
    read_sharing_object_json as _gw_read_sharing_object_json,
)
from keeper_manifest.providers._gateway.sharing_effects import (
    read_sharing_tree_json as _gw_read_sharing_tree_json,
)
from keeper_manifest.providers._write_leases import acquire_write_lease
from keeper_manifest.providers.commander_cli import (
    _SHARING_PAYLOAD_FIELD_LABEL,
    _SHARING_RESOURCE_TYPES,
    LOGGER,
    _dict_items,
)
from keeper_manifest.providers.commander_version import supports_tree_format_json_shares
from keeper_manifest.providers.tree_share_discovery import build_acl_index_from_tree_json

_SIDECAR_UID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def _sharing_sidecar_folder_is_shared(params: Any, folder_uid: str | None) -> bool:
    if not folder_uid:
        return False
    shared_folders = getattr(params, "shared_folder_cache", None)
    folder_cache = getattr(params, "folder_cache", None)
    seen: set[str] = set()
    cur: str | None = str(folder_uid)
    while cur and cur not in seen:
        seen.add(cur)
        if isinstance(shared_folders, Mapping) and cur in shared_folders:
            return True
        if not isinstance(folder_cache, Mapping):
            break
        node = folder_cache.get(cur)
        if node is None:
            break
        if getattr(node, "type", None) in {"shared_folder", "shared_folder_folder"}:
            return True
        parent = getattr(node, "parent_uid", None)
        cur = str(parent) if isinstance(parent, str) and parent else None
    return False


def _sharing_sidecar_is_shared(
    params: Any,
    uid: str,
    rec: Mapping[str, Any],
    *,
    folder_uid: str | None = None,
) -> bool:
    if rec.get("shared") is True:
        return True
    if _sharing_sidecar_folder_is_shared(params, folder_uid):
        return True
    shared_folders = getattr(params, "shared_folder_cache", None)
    sub_cache = getattr(params, "subfolder_record_cache", None)
    if isinstance(shared_folders, Mapping):
        for sf_uid, sf in shared_folders.items():
            if isinstance(sf, Mapping):
                for entry in sf.get("records") or ():
                    r_uid = (
                        entry.get("record_uid") or entry.get("uid")
                        if isinstance(entry, Mapping)
                        else entry
                    )
                    if str(r_uid or "") == uid:
                        return True
            if isinstance(sub_cache, Mapping):
                sub_records = sub_cache.get(sf_uid)
                if isinstance(sub_records, (set, frozenset, list, tuple, Mapping)) and (
                    uid in sub_records
                ):
                    return True
    sfr_cache = getattr(params, "shared_folder_record_cache", None)
    if isinstance(sfr_cache, Mapping):
        if uid in sfr_cache:
            return True
        for val in sfr_cache.values():
            if isinstance(val, (set, frozenset, list, tuple, Mapping)) and uid in val:
                return True
    if isinstance(sub_cache, Mapping):
        for f_uid, rec_uids in sub_cache.items():
            if (
                f_uid
                and isinstance(rec_uids, (set, frozenset, list, tuple, Mapping))
                and uid in rec_uids
                and _sharing_sidecar_folder_is_shared(params, str(f_uid))
            ):
                return True
    return False


class _SharingDiscoverMixin:
    """Discovery and sidecar management methods for SharingHandler."""

    __dict__: Any
    _discover_acl_cache: Any
    _discover_marker_records: Any
    _expected_sharing_manifest: Any
    _get_folder_uid: Any
    _journal_manifest_name: Any
    _journal_prior: Any
    _resolve_folder_uid_by_path: Any
    _route_discover_share_folder_acl_rows: Any
    _route_discover_shared_folder_acl: Any
    _route_discover_sharing_sidecars: Any
    _route_discover_sharing_sidecars_cached: Any
    _route_sharing_delete_sidecar: Any
    _route_sharing_sidecar_for: Any
    _run_cmd: Any
    _set_folder_uid: Any
    _sharing_sidecars_cache: Any
    _sidecar_matches_scope: Any
    _state_owner: Any
    _tree_acl_index: Any
    _tree_acl_index_attempted: Any
    _unscoped_cli_manifest_stem: Any
    _vault_add_login_record: Any
    _write_marker: Any

    def _sharing_native_snapshot(self, *, include_shared: bool) -> tuple[Any, Mapping[str, str]]:
        owner = getattr(self, "_state_owner", None) or self
        get_params = getattr(owner, "_get_keeper_params", None)
        if not callable(get_params):
            return None, {}

        def read() -> tuple[Any, Mapping[str, str]]:
            params = get_params()
            api = _commander_facade.keeper_api_module()
            api.sync_down(params)
            owners: Mapping[str, str] = {}
            if include_shared:
                try:
                    owners = _pam_shared_folder_owner_uids(params, api)
                except CapabilityError:
                    # Missing raw ownerAccountUid is unknown, never cache proof.
                    pass
            return params, owners

        refresh = getattr(owner, "_with_keeper_session_refresh", None)
        try:
            return refresh(read) if callable(refresh) else read()
        except (PermissionError, OwnershipError):
            raise
        except Exception:
            return None, {}

    @staticmethod
    def _sharing_native_folder_owned(
        params: Any, uid: str, resource_type: str, owner_uids: Mapping[str, str]
    ) -> bool:
        folders = getattr(params, "folder_cache", None)
        root = getattr(params, "root_folder", None)
        if (
            not uid
            or not isinstance(folders, Mapping)
            or getattr(root, "type", None) != "/"
            or getattr(root, "uid", None) not in (None, "")
        ):
            return False
        node = folders.get(uid)
        expected_type = (
            "shared_folder" if resource_type == "sharing_shared_folder" else "user_folder"
        )
        if getattr(node, "uid", None) != uid or getattr(node, "type", None) != expected_type:
            return False
        shared_cache = getattr(params, "shared_folder_cache", None)
        if resource_type == "sharing_shared_folder":
            account = getattr(params, "account_uid_bytes", None)
            account_uid = (
                urlsafe_b64encode(account).rstrip(b"=").decode()
                if isinstance(account, bytes) and account
                else ""
            )
            if not account_uid or owner_uids.get(uid) != account_uid:
                return False
            cached = shared_cache.get(uid) if isinstance(shared_cache, Mapping) else None
            if not isinstance(cached, Mapping) or cached.get("shared_folder_uid") != uid:
                return False
        elif isinstance(shared_cache, Mapping) and uid in shared_cache:
            return False
        seen = {uid}
        while True:
            parent_uid = getattr(node, "parent_uid", None)
            if parent_uid not in (None, "") and not isinstance(parent_uid, str):
                return False
            parent = folders.get(parent_uid) if parent_uid else root
            children = getattr(parent, "subfolders", None)
            if not isinstance(children, list) or uid not in children:
                return False
            if not parent_uid:
                return True
            if (
                parent_uid in seen
                or getattr(parent, "uid", None) != parent_uid
                or getattr(parent, "type", None) != "user_folder"
                or isinstance(shared_cache, Mapping)
                and parent_uid in shared_cache
            ):
                return False
            seen.add(parent_uid)
            uid, node = parent_uid, parent

    def _require_native_sharing_owner(self, uid: str, resource_type: str) -> Any:
        params, owners = self._sharing_native_snapshot(
            include_shared=resource_type == "sharing_shared_folder"
        )
        if not self._sharing_native_folder_owned(params, uid, resource_type, owners):
            raise CapabilityError(
                reason="sharing folder native ownership is unverified; marker is not proof",
                resource_type=resource_type,
            )
        LOGGER.info(
            "sharing target verified folder_uid=%r type=%s owner_verified=true",
            uid,
            resource_type,
        )
        return params

    def _normalize_sharing_native_proof(
        self,
        rows: list[LiveRecord],
        *,
        _snapshot: tuple[Any, Mapping[str, str]] | None = None,
    ) -> list[LiveRecord]:
        if _snapshot is not None:
            params, owners = _snapshot
        else:
            params, owners = (
                self._sharing_native_snapshot(
                    include_shared=any(row.resource_type == "sharing_shared_folder" for row in rows)
                )
                if any(
                    row.resource_type in {"sharing_folder", "sharing_shared_folder"} for row in rows
                )
                else (None, {})
            )
        normalized = []
        for row in rows:
            payload = {k: v for k, v in row.payload.items() if k != "_native_owner_verified"}
            if row.resource_type in {"sharing_folder", "sharing_shared_folder"}:
                payload["_native_owner_verified"] = self._sharing_native_folder_owned(
                    params, row.keeper_uid, row.resource_type, owners
                )
            normalized.append(replace(row, payload=payload))
        return normalized

    def discover_sharing_rows(self) -> list[LiveRecord]:
        with commander_pace_scope(pace_sec=sharing_pace_sec()):
            scoped_folder = False
            if not self._get_folder_uid():
                owner_dict = getattr(self._state_owner, "__dict__", {}) or {}
                if (
                    callable(self._resolve_folder_uid_by_path)
                    and callable(self._set_folder_uid)
                    and "_discover_sharing_sidecars" not in owner_dict
                    and "_discover_marker_records" not in owner_dict
                ):
                    try:
                        resolved_uid = self._resolve_folder_uid_by_path(
                            os.environ.get("KEEPER_MANIFEST_PROJECT_FOLDER_NAME", "keeper-manifest")
                        )
                    except Exception:
                        resolved_uid = ""
                    if resolved_uid:
                        self._set_folder_uid(resolved_uid)
                        scoped_folder = True
            acl_cache: dict[str, dict[str, Any]] = {}
            self._discover_acl_cache = acl_cache
            try:
                expected_manifest = self._expected_sharing_manifest()
                cli_stem = self._unscoped_cli_manifest_stem()
                retained_manifests = ({expected_manifest} if expected_manifest else set()) | (
                    {cli_stem} if cli_stem else set()
                )
                rows = [
                    row
                    for row in self._route_discover_sharing_sidecars()
                    if not (
                        retained_manifests
                        and isinstance(row.marker, Mapping)
                        and is_accepted_manager(row.marker.get("manager"))
                        and row.marker.get("version") == MARKER_VERSION
                        and isinstance(row.marker.get("manifest"), str)
                        and bool(row.marker["manifest"].strip())
                        and row.marker["manifest"].strip() not in retained_manifests
                    )
                ]
                overlaid_rows: list[LiveRecord] = []
                for row in rows:
                    if row.resource_type == "sharing_shared_folder" and row.keeper_uid:
                        sf_uid = str(row.keeper_uid)
                        if sf_uid in acl_cache:
                            acl: dict[str, Any] | None = acl_cache[sf_uid]
                        else:
                            try:
                                acl = self._route_discover_shared_folder_acl(
                                    shared_folder_uid=sf_uid
                                )
                                acl_cache[sf_uid] = acl
                            except CapabilityError as exc:
                                if exc.reason == _DUAL_KEY_DEFAULTS_CONFLICT_REASON:
                                    raise
                                acl = None
                        defaults = acl.get("default") if isinstance(acl, Mapping) else None
                        if isinstance(defaults, Mapping):
                            updated_payload = dict(row.payload)
                            for default_key, native_key, _ in _SHARED_FOLDER_DEFAULT_SPECS:
                                val = defaults.get(native_key)
                                if type(val) is bool:
                                    updated_payload[default_key] = val
                            row = replace(row, payload=updated_payload)
                    overlaid_rows.append(row)
                rows = overlaid_rows
                if expected_manifest:
                    rows.sort(
                        key=lambda r: (
                            0
                            if is_accepted_manager((r.marker or {}).get("manager"))
                            and (r.marker or {}).get("manifest") == expected_manifest
                            else 1
                        )
                    )
                if sharing_discover_acl_enabled():
                    rows.extend(self._route_discover_share_folder_acl_rows(rows))
                    if expected_manifest:
                        rows.sort(
                            key=lambda r: (
                                0
                                if is_accepted_manager((r.marker or {}).get("manager"))
                                and (r.marker or {}).get("manifest") == expected_manifest
                                else 1
                            )
                        )
                return self._normalize_sharing_native_proof(rows)
            finally:
                self._discover_acl_cache = None
                if scoped_folder and callable(self._set_folder_uid):
                    self._set_folder_uid(None)

    def _discover_share_folder_acl_rows(self, sidecars: list[LiveRecord]) -> list[LiveRecord]:
        """Synthesize ``sharing_share_folder`` rows from live shared-folder ACLs."""
        from keeper_manifest.core.domains.vault.sharing_diff import (  # noqa: PLC0415
            _normalize_expires_at,
            _share_folder_key,
        )

        session_bound = _pilot_session(self) is not None
        expected_manifest = self._expected_sharing_manifest()
        folder_getter = getattr(self, "_get_folder_uid", None)
        expected_folder = folder_getter() if callable(folder_getter) else None

        existing_keys: set[tuple[str, str, str]] = set()
        for row in sidecars:
            if row.resource_type != "sharing_share_folder":
                continue
            row_marker = row.marker or {}
            if session_bound:
                if (
                    not is_accepted_manager(row_marker.get("manager"))
                    or row_marker.get("version") != MARKER_VERSION
                    or row_marker.get("resource_type") != "sharing_share_folder"
                    or row_marker.get("manifest") != expected_manifest
                    or (expected_folder and row.folder_uid != expected_folder)
                ):
                    continue
            else:
                if "manager" in row_marker and not is_accepted_manager(row_marker.get("manager")):
                    continue
                if "version" in row_marker and row_marker.get("version") != MARKER_VERSION:
                    continue
                if (
                    "resource_type" in row_marker
                    and row_marker.get("resource_type") != "sharing_share_folder"
                ):
                    continue
                if (
                    expected_manifest
                    and ("manifest" in row_marker or "manager" in row_marker)
                    and row_marker.get("manifest") != expected_manifest
                ):
                    continue
                if (
                    expected_folder
                    and row.folder_uid is not None
                    and row.folder_uid != expected_folder
                ):
                    continue
            payload = dict(row.payload)
            try:
                existing_keys.add(_share_folder_key(payload))
            except ValueError:
                continue

        owned_parents: list[tuple[LiveRecord, dict[str, Any], str]] = []
        owned_parent_counts: dict[str, int] = {}
        for row in sidecars:
            if row.resource_type != "sharing_shared_folder":
                continue
            marker = row.marker or {}
            manager_ok = (
                is_accepted_manager(marker.get("manager"))
                if (session_bound or "manager" in marker)
                else True
            )
            version_ok = (
                marker.get("version") == MARKER_VERSION
                if (session_bound or "version" in marker)
                else True
            )
            if session_bound and expected_folder:
                folder_ok = row.folder_uid == expected_folder
            elif expected_folder and row.folder_uid is not None:
                folder_ok = row.folder_uid == expected_folder
            else:
                folder_ok = True
            if (
                not manager_ok
                or not version_ok
                or not folder_ok
                or marker.get("resource_type") != "sharing_shared_folder"
                or not isinstance(marker.get("manifest"), str)
                or not marker["manifest"]
                or (expected_manifest and marker.get("manifest") != expected_manifest)
            ):
                continue
            sf_uid_ref = str(marker.get("uid_ref") or "")
            if not sf_uid_ref:
                continue
            owned_parents.append((row, marker, sf_uid_ref))
            owned_parent_counts[sf_uid_ref] = owned_parent_counts.get(sf_uid_ref, 0) + 1

        acl_cache = getattr(self, "_discover_acl_cache", None)
        acl_rows: list[LiveRecord] = []
        for row, marker, sf_uid_ref in owned_parents:
            if owned_parent_counts.get(sf_uid_ref, 0) != 1:
                continue
            shared_folder_uid_ref = f"keeper-vault-sharing:shared_folders:{sf_uid_ref}"
            sf_key = str(row.keeper_uid)
            if isinstance(acl_cache, Mapping) and sf_key in acl_cache:
                acl = acl_cache[sf_key]
            else:
                try:
                    acl = self._route_discover_shared_folder_acl(shared_folder_uid=sf_key)
                except CapabilityError:
                    continue
            for user in acl.get("users") or []:
                if not isinstance(user, dict):
                    continue
                email = str(user.get("username") or user.get("user_email") or "").strip()
                if not email:
                    continue
                payload = {
                    "kind": "grantee",
                    "uid_ref": f"{sf_uid_ref}:{email}",
                    "shared_folder_uid_ref": shared_folder_uid_ref,
                    "shared_folder_uid": row.keeper_uid,
                    "grantee": {"kind": "user", "user_email": email},
                    "manage_records": bool(user.get("manage_records", False)),
                    "manage_users": bool(user.get("manage_users", False)),
                }
                expires_at = _normalize_expires_at(user.get("expiration"))
                if expires_at is not None:
                    payload["expires_at"] = expires_at
                try:
                    key = _share_folder_key(payload)
                except ValueError:
                    continue
                if key in existing_keys:
                    continue
                existing_keys.add(key)
                acl_rows.append(
                    LiveRecord(
                        keeper_uid=f"{row.keeper_uid}:{email}",
                        title=f"{shared_folder_uid_ref}:grantee:{email}",
                        resource_type="sharing_share_folder",
                        folder_uid=row.folder_uid,
                        payload=payload,
                        marker=encode_marker(
                            uid_ref=payload["uid_ref"],
                            manifest=str(marker["manifest"]),
                            resource_type="sharing_share_folder",
                            parent_uid_ref=shared_folder_uid_ref,
                        ),
                    )
                )
        return acl_rows

    def _discover_sharing_sidecars(self) -> list[LiveRecord]:
        sharing_records = [
            record
            for record in self._discover_marker_records()
            if (record.marker or {}).get("resource_type") in _SHARING_RESOURCE_TYPES
        ]
        snapshot: tuple[Any, Mapping[str, str]] | None = None
        params: Any = None
        if sharing_records:
            snapshot = self._sharing_native_snapshot(
                include_shared=any(
                    (record.marker or {}).get("resource_type") == "sharing_shared_folder"
                    for record in sharing_records
                )
            )
            params = snapshot[0]
        rows: list[LiveRecord] = []
        for record in sharing_records:
            marker = record.marker or {}
            resource_type = marker.get("resource_type")
            if params is not None:
                record_cache = getattr(params, "record_cache", None)
                rec = (
                    record_cache.get(record.keeper_uid)
                    if isinstance(record_cache, Mapping)
                    else None
                )
                if _sharing_sidecar_is_shared(
                    params,
                    record.keeper_uid,
                    rec if isinstance(rec, Mapping) else {},
                    folder_uid=record.folder_uid,
                ):
                    raise CapabilityError(
                        reason="sharing sidecar record is shared; refusing to trust it",
                        uid_ref=marker.get("uid_ref"),
                        resource_type=str(resource_type),
                    )
            raw_payload = record.payload.get(_SHARING_PAYLOAD_FIELD_LABEL)
            if isinstance(raw_payload, list):
                raw_payload = raw_payload[0] if raw_payload else None
            payload: dict[str, Any]
            if isinstance(raw_payload, str) and raw_payload.strip():
                try:
                    loaded = json.loads(raw_payload)
                    payload = loaded if isinstance(loaded, dict) else {}
                except ValueError:
                    payload = {}
            else:
                payload = {}
            payload.pop("_native_owner_verified", None)
            payload.setdefault("uid_ref", marker.get("uid_ref"))
            payload.setdefault("resource_type", resource_type)
            payload["_sidecar_uid"] = record.keeper_uid
            keeper_uid = str(payload.get("keeper_uid") or record.keeper_uid)
            rows.append(
                LiveRecord(
                    keeper_uid=keeper_uid,
                    title=str(payload.get("path") or payload.get("name") or record.title),
                    resource_type=str(resource_type),
                    folder_uid=record.folder_uid,
                    payload=payload,
                    marker=marker,
                    owned=record.owned,
                )
            )
        return self._normalize_sharing_native_proof(rows, _snapshot=snapshot)

    def _has_active_apply_session(self) -> bool:
        if _pilot_session(self) is not None:
            return True
        try:
            import click  # noqa: PLC0415
        except ImportError:
            return False
        ctx = click.get_current_context(silent=True)
        obj = getattr(ctx, "obj", None) if ctx is not None else None
        return isinstance(obj, Mapping) and obj.get("_apply_run_session") is not None

    def _discover_shared_folder_acl(self, *, shared_folder_uid: str) -> dict[str, Any]:
        if not self._has_active_apply_session():
            tree_acl = self._acl_from_tree_index(shared_folder_uid)
            if tree_acl is not None:
                return tree_acl
        payload = _gw_read_sharing_object_json(self._run_cmd, shared_folder_uid)
        item = _load_json(payload, command="get --format json")
        if not isinstance(item, dict):
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                command="get",
                reason="Commander returned non-object JSON from `get --format json`",
                next_action=(
                    "upgrade Commander to >= 18.0 or check that the shared-folder UID is correct"
                ),
            )
        for key in ("manage_records", "manage_users", "can_edit", "can_share"):
            prefixed = "default_" + key
            if key in item and prefixed in item:
                native_val = item[key]
                prefixed_val = item[prefixed]
                if (
                    type(native_val) is not bool
                    or type(prefixed_val) is not bool
                    or native_val is not prefixed_val
                ):
                    raise CapabilityError(
                        reason=_DUAL_KEY_DEFAULTS_CONFLICT_REASON,
                        live_identifier=shared_folder_uid,
                    )
        if _pilot_session(self) is not None and (
            str(item.get("folder_uid") or item.get("shared_folder_uid") or "") != shared_folder_uid
            or any(
                type(item.get(key, item.get("default_" + key))) is not bool
                for key in ("manage_records", "manage_users", "can_edit", "can_share")
            )
        ):
            raise CapabilityError(
                reason="authoritative exact shared-folder UID/defaults unavailable; refusing ACL normalization"
            )
        return {
            "users": _dict_items(item.get("users")),
            "teams": _dict_items(item.get("teams")),
            "records": _dict_items(item.get("records")),
            "default": {
                "manage_records": item.get("manage_records", item.get("default_manage_records")),
                "manage_users": item.get("manage_users", item.get("default_manage_users")),
                "can_edit": item.get("can_edit", item.get("default_can_edit")),
                "can_share": item.get("can_share", item.get("default_can_share")),
            },
        }

    def _acl_from_tree_index(self, shared_folder_uid: str) -> dict[str, Any] | None:
        """Return ACL from ``tree -v -s -ns --format json`` when the probe is true."""
        index = self._ensure_tree_acl_index()
        if not index:
            return None
        return index.get(shared_folder_uid)

    def _ensure_tree_acl_index(self) -> dict[str, dict[str, Any]]:
        if self._tree_acl_index is not None:
            return self._tree_acl_index
        if self._tree_acl_index_attempted:
            return {}
        self._tree_acl_index_attempted = True
        from keeper_manifest.providers._commander_handlers import sharing as _sh_mod

        if not getattr(
            _sh_mod, "supports_tree_format_json_shares", supports_tree_format_json_shares
        )():
            self._tree_acl_index = {}
            return self._tree_acl_index
        try:
            raw = _gw_read_sharing_tree_json(self._run_cmd)
            self._tree_acl_index = build_acl_index_from_tree_json(raw)
            LOGGER.debug(
                "tree JSON share ACL index loaded (%s folders)",
                len(self._tree_acl_index),
            )
        except (CapabilityError, ValueError, json.JSONDecodeError, TypeError, OSError) as exc:
            LOGGER.debug("tree JSON share ACL fast-path unavailable: %s", exc)
            self._tree_acl_index = {}
        return self._tree_acl_index

    # ------------------------------------------------------------------
    # Sidecar cache helpers
    # ------------------------------------------------------------------

    def _discover_sharing_sidecars_cached(self) -> list[LiveRecord]:
        cache = self._sharing_sidecars_cache
        if cache is None:
            cache = list(self._route_discover_sharing_sidecars())
            self._sharing_sidecars_cache = cache
        return cache

    def _sharing_upsert_sidecar(
        self,
        *,
        payload: dict[str, Any],
        marker: dict[str, Any],
        title: str,
    ) -> str:
        marker_manifest = marker.get("manifest")
        had_local = "_local_journal_manifest_name" in self.__dict__
        prev_local = self.__dict__.get("_local_journal_manifest_name")
        owner = getattr(self, "_state_owner", None)
        had_owner = owner is not None and hasattr(owner, "_sharing_journal_manifest_name")
        prev_owner = getattr(owner, "_sharing_journal_manifest_name", None) if had_owner else None
        try:
            if isinstance(marker_manifest, str) and marker_manifest.strip():
                self._journal_manifest_name = marker_manifest.strip()
            self._route_sharing_delete_sidecar(
                str(marker.get("uid_ref") or ""),
                str(marker.get("resource_type") or ""),
            )
        finally:
            if had_local:
                self.__dict__["_local_journal_manifest_name"] = prev_local
            else:
                self.__dict__.pop("_local_journal_manifest_name", None)
            if owner is not None:
                if had_owner:
                    setattr(owner, "_sharing_journal_manifest_name", prev_owner)
                elif hasattr(owner, "_sharing_journal_manifest_name"):
                    delattr(owner, "_sharing_journal_manifest_name")
        payload_for_record = dict(payload)
        payload_for_record.pop("marker", None)
        payload_for_record.pop("_sidecar_uid", None)
        payload_for_record.pop("_native_owner_verified", None)
        sidecar_title = _sharing_sidecar_title(marker, title)
        payload_json = json.dumps(payload_for_record, separators=(",", ":"), sort_keys=True)
        folder_uid = self._get_folder_uid()
        sidecar_uid = self._vault_add_login_record(
            {
                "type": "login",
                "title": sidecar_title,
                "fields": [
                    {
                        "type": "login",
                        "label": "Login",
                        "value": ["keeper-manifest-sharing-marker"],
                    }
                ],
                "custom": [
                    {
                        "type": "text",
                        "label": _SHARING_PAYLOAD_FIELD_LABEL,
                        "value": [payload_json],
                    }
                ],
            }
        )
        self._write_marker(sidecar_uid, marker)
        cache = getattr(self, "_sharing_sidecars_cache", None)
        if cache is not None:
            new_sidecar = LiveRecord(
                keeper_uid=str(payload_for_record.get("keeper_uid") or sidecar_uid),
                title=sidecar_title,
                resource_type=str(marker.get("resource_type")),
                folder_uid=folder_uid,
                payload={**payload_for_record, "_sidecar_uid": sidecar_uid},
                marker=marker,
            )
            cache.append(new_sidecar)
        return sidecar_uid

    def _verify_sidecar_record_owned(
        self,
        sidecar_uid: str,
        *,
        uid_ref: str | None,
        resource_type: str | None,
    ) -> None:
        if not _SIDECAR_UID_RE.fullmatch(sidecar_uid):
            raise CapabilityError(
                reason="sharing sidecar UID is invalid; refusing rm --force",
                uid_ref=uid_ref,
                resource_type=resource_type,
            )
        params, _ = self._sharing_native_snapshot(include_shared=False)
        record_cache = getattr(params, "record_cache", None)
        owner_cache = getattr(params, "record_owner_cache", None)
        owner_entry = owner_cache.get(sidecar_uid) if isinstance(owner_cache, Mapping) else None
        if not isinstance(record_cache, Mapping) or sidecar_uid not in record_cache:
            raise CapabilityError(
                reason="sharing sidecar native ownership is unverified; refusing rm --force",
                uid_ref=uid_ref,
                resource_type=resource_type,
            )
        rec = record_cache[sidecar_uid]
        if isinstance(rec, Mapping) and _sharing_sidecar_is_shared(params, sidecar_uid, rec):
            raise CapabilityError(
                reason="sharing sidecar record is shared; refusing rm --force",
                uid_ref=uid_ref,
                resource_type=resource_type,
            )
        if getattr(owner_entry, "owner", None) is not True:
            raise CapabilityError(
                reason="sharing sidecar native ownership is unverified; refusing rm --force",
                uid_ref=uid_ref,
                resource_type=resource_type,
            )

    @staticmethod
    def _rm_force_sidecar_argv(sidecar_uid: str) -> list[str]:
        if sidecar_uid.startswith("-"):
            return ["rm", "--force", "--", sidecar_uid]
        return ["rm", "--force", sidecar_uid]

    def _delete_sidecar_via_gateway(self, sidecar_uid: str) -> None:
        owner = getattr(self, "_state_owner", None) or self
        get_params = getattr(owner, "_get_keeper_params", None)
        folder_uid = self._get_folder_uid() if callable(self._get_folder_uid) else None
        norm_folder = (
            folder_uid.strip() if isinstance(folder_uid, str) and folder_uid.strip() else None
        )
        scope: ImmutableStartupScope
        active_params: Any = None
        if callable(get_params):
            try:
                active_params = get_params()
            except CapabilityError:
                active_params = None
        if active_params is None:
            raise OwnershipError(
                reason=(
                    f"sharing delete sidecar: live authenticated params unavailable for "
                    f"{sidecar_uid!r}; refusing rm --force without fresh ownership evidence"
                ),
                resource_type="sharing_sidecar",
            )
        scope = startup_scope_from_params(active_params, startup_folder_uid=norm_folder)
        observed_rev = "verified-sidecar-owner"
        _verified, write_lease = acquire_write_lease(
            [{"uid": sidecar_uid, "title": sidecar_uid}],
            id_key=lambda item: str(item["uid"]),
            name_key=lambda item: str(item["title"]),
            action="delete",
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            resource_type="sharing_sidecar",
            observed_revision=observed_rev,
            owner_proof=True,
            target_id=sidecar_uid,
            entity_label="sharing sidecar",
        )

        delete_intent = SharingSidecarDeleteIntent(target_uid=sidecar_uid)
        delete_canonical = json.dumps(
            {"action": "rm-sidecar", "target_uid": sidecar_uid},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        delete_authority = IntentAuthorityIssuer.issue_direct_cli(
            delete_intent,
            canonical_bytes=delete_canonical,
            params=active_params,
            scope=scope,
            lease=write_lease,
            observed_revision=observed_rev,
        )

        def _readback_sidecar_deleted(
            _target_id: Any, _write_out: Any, *, bypass_cache: bool = True
        ) -> Any:
            _ = bypass_cache
            if active_params is not None:
                api = _commander_facade.keeper_api_module()
                if hasattr(api, "sync_down"):
                    api.sync_down(active_params)
            return active_params

        execute_sealed_operation(
            delete_authority,
            scope=scope,
            params=active_params,
            lease=write_lease,
            readback=_readback_sidecar_deleted,
            run_cmd=self._run_cmd,
            observed_revision=observed_rev,
            resource_type="sharing_sidecar",
        )

    def _sharing_delete_sidecar(self, uid_ref: str | None, resource_type: str | None) -> None:
        if not uid_ref or not resource_type:
            return
        sidecars = self._route_discover_sharing_sidecars_cached()
        prior = self._journal_prior
        if isinstance(prior, LiveRecord) and self._sidecar_matches_scope(
            prior, uid_ref, resource_type
        ):
            prior_sidecar_uid = str((prior.payload or {}).get("_sidecar_uid") or "")
            if prior_sidecar_uid:
                self._verify_sidecar_record_owned(
                    prior_sidecar_uid,
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                )
                self._delete_sidecar_via_gateway(prior_sidecar_uid)
                for cached_row in list(sidecars):
                    if (
                        str((cached_row.payload or {}).get("_sidecar_uid") or "")
                        == prior_sidecar_uid
                    ):
                        sidecars.remove(cached_row)
                return
        matches = [
            sidecar
            for sidecar in list(sidecars)
            if self._sidecar_matches_scope(sidecar, uid_ref, resource_type)
        ]
        if not matches:
            return
        if len(matches) > 1:
            raise CapabilityError(reason="ambiguous sharing folder reference", uid_ref=uid_ref)
        target_sidecar = matches[0]
        sidecar_uid = str(target_sidecar.payload.get("_sidecar_uid") or "")
        if sidecar_uid:
            self._verify_sidecar_record_owned(
                sidecar_uid,
                uid_ref=uid_ref,
                resource_type=resource_type,
            )
            self._delete_sidecar_via_gateway(sidecar_uid)
            if target_sidecar in sidecars:
                sidecars.remove(target_sidecar)

    def _sharing_sidecar_for(
        self,
        uid_ref: str | None,
        resource_type: str | None,
    ) -> LiveRecord | None:
        if not uid_ref or not resource_type:
            return None
        matches = [
            sidecar
            for sidecar in self._route_discover_sharing_sidecars_cached()
            if self._sidecar_matches_scope(sidecar, uid_ref, resource_type)
        ]
        if len(matches) > 1:
            raise CapabilityError(reason="ambiguous sharing folder reference", uid_ref=uid_ref)
        return matches[0] if matches else None

    # ------------------------------------------------------------------
    # Ref resolution
    # ------------------------------------------------------------------

    def _sharing_resolve_ref(self, ref: str, *, expected_resource_type: str) -> str:
        expected_prefix = {
            "sharing_folder": "keeper-vault-sharing:folders:",
            "sharing_shared_folder": "keeper-vault-sharing:shared_folders:",
        }.get(expected_resource_type)
        if ref.startswith("keeper-") and (
            expected_prefix is None or not ref.startswith(expected_prefix)
        ):
            raise CapabilityError(
                reason="sharing reference namespace does not match expected resource type",
                resource_type=expected_resource_type,
            )
        uid_ref = _sharing_uid_ref_from_ref(ref)
        sidecar = self._route_sharing_sidecar_for(uid_ref, expected_resource_type)
        if sidecar is None:
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                reason=f"could not resolve {ref} from sharing marker sidecars",
                uid_ref=uid_ref,
                resource_type=expected_resource_type,
                next_action="apply the referenced sharing folder first, then retry",
            )
        return sidecar.keeper_uid

    def _sharing_resolve_record_ref(self, ref: str) -> str:
        if ref.startswith("keeper-") and not ref.startswith("keeper-vault:records:"):
            raise CapabilityError(reason="record reference requires keeper-vault:records namespace")
        uid_ref = _sharing_uid_ref_from_ref(ref)
        matches = [
            record
            for record in self._discover_marker_records()
            if (record.marker or {}).get("uid_ref") == uid_ref
            and (record.marker or {}).get("resource_type") == record.resource_type
            and not record.resource_type.startswith("sharing_")
            and (record.owned is True or record.payload.get("_vault_owner_verified") is True)
        ]
        if len(matches) != 1:
            raise CapabilityError(
                reason="ambiguous or unresolved record reference in scoped marker records",
                uid_ref=uid_ref,
            )
        marker = matches[0].marker or {}
        if not is_accepted_manager(marker.get("manager")) or marker.get("version") not in (
            None,
            "1",
        ):
            raise CapabilityError(
                reason="record reference ownership/version cannot be verified", uid_ref=uid_ref
            )
        return matches[0].keeper_uid


# ---------------------------------------------------------------------------
# Module-level pure helpers (no handler state; moved from the mixin module)
# ---------------------------------------------------------------------------
