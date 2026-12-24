"""Handler for the ``keeper-drive.v1`` Commander resource family.

Holds the Commander-touching keeper-drive logic previously carried by
``keeper_manifest.providers._commander_mixins.keeper_drive._KeeperDriveMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import re
from base64 import urlsafe_b64encode
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import conflict_outcome, noop_outcome, outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.core.safe_text import safe_text

# ---------------------------------------------------------------------------
# Module-level constants
# ---------------------------------------------------------------------------

_KEEPER_DRIVE_FAMILY = "keeper-drive.v1"
_FOLDER_TYPE = "keeper_drive_folder"
_FILE_TYPE = "keeper_drive_file"
_SHARE_TYPE = "keeper_drive_share"
_KEEPER_DRIVE_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _is_canonical_drive_uid(value: str | None) -> bool:
    return bool(value and _KEEPER_DRIVE_UID_RE.fullmatch(value.strip()))


_PERMISSION_ROLE_NAMES = {
    "read": "viewer",
    "write": "content_manager",
    "owner": "full_manager",
}
_PERMISSION_ROLE_TYPES = {
    "read": 2,
    "write": 4,
    "owner": 6,
}
_ROLE_TYPE_TO_PERMISSION = {
    1: "read",
    2: "read",
    3: "read",
    4: "write",
    5: "write",
    6: "owner",
}

# ---------------------------------------------------------------------------
# Module-level pure helpers (moved from the mixin module)
# ---------------------------------------------------------------------------


def _permission_to_commander_role(kd_module: Any, permission: str) -> tuple[str, int]:
    key = (permission or "read").strip().lower()
    role_name = _PERMISSION_ROLE_NAMES.get(key)
    if role_name is None:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="resolve_role_name",
            reason=f"keeper-drive.v1 unsupported share permission: {permission}",
            next_action="use one of: read, write, owner",
        )
    resolve = getattr(kd_module, "resolve_role_name", None)
    if callable(resolve):
        return role_name, int(resolve(role_name))
    return role_name, _PERMISSION_ROLE_TYPES[key]


def _permission_from_access_role(role_type: Any) -> str:
    try:
        value = int(role_type or 0)
    except (TypeError, ValueError):
        value = 0
    return _ROLE_TYPE_TO_PERMISSION.get(value, "read")


def _resolve_uid_from_run_cache(uid_to_keeper_uid: Mapping[str, str], uid_ref: str) -> str | None:
    if not uid_ref:
        return None
    candidates = [uid_ref, uid_ref.rsplit(":", 1)[-1]]
    for candidate in candidates:
        uid = uid_to_keeper_uid.get(candidate)
        if uid:
            return uid
    return None


def _remember_created_uid(
    uid_to_keeper_uid: dict[str, str],
    resource_type: str,
    uid_ref: str | None,
    keeper_uid: str,
) -> None:
    if not uid_ref or not keeper_uid:
        return
    uid_to_keeper_uid[uid_ref] = keeper_uid
    leaf = uid_ref.rsplit(":", 1)[-1]
    uid_to_keeper_uid[leaf] = keeper_uid
    if resource_type == _FOLDER_TYPE:
        uid_to_keeper_uid[_namespaced_ref("folders", uid_ref)] = keeper_uid
    elif resource_type == _FILE_TYPE:
        uid_to_keeper_uid[_namespaced_ref("files", uid_ref)] = keeper_uid


def _namespaced_ref(kind: str, uid_ref: str) -> str:
    prefix = f"keeper-drive:{kind}:"
    return uid_ref if uid_ref.startswith(prefix) else f"{prefix}{uid_ref.rsplit(':', 1)[-1]}"


def _resolve_keeper_drive_record_uid(kd_module: Any, params: Any, *identifiers: str) -> str | None:
    candidates = [c for c in _identifier_candidates(*identifiers) if _is_canonical_drive_uid(c)]
    if not candidates:
        return None
    resolver = getattr(kd_module, "resolve_nested_share_record_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_kd_record_uid", None)
    if callable(resolver):
        for identifier in candidates:
            uid = resolver(params, identifier)
            if uid and _is_canonical_drive_uid(str(uid)) and str(uid) == identifier:
                return str(uid)
    for cache_attr in ("nested_share_record_data", "nested_share_records"):
        cache = getattr(params, cache_attr, None)
        if not isinstance(cache, Mapping):
            continue
        for identifier in candidates:
            if identifier in cache:
                return str(identifier)
    return None


def _resolve_keeper_drive_folder_uid(kd_module: Any, params: Any, *identifiers: str) -> str | None:
    candidates = [c for c in _identifier_candidates(*identifiers) if _is_canonical_drive_uid(c)]
    if not candidates:
        return None
    resolver = getattr(kd_module, "resolve_nested_share_folder_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_kd_folder_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_folder_identifier", None)
    if callable(resolver):
        for identifier in candidates:
            uid = resolver(params, identifier)
            if uid and _is_canonical_drive_uid(str(uid)) and str(uid) == identifier:
                return str(uid)
    folders_cache = getattr(params, "nested_share_folders", None)
    if isinstance(folders_cache, Mapping):
        for identifier in candidates:
            if identifier in folders_cache:
                return str(identifier)
    return None


def _discover_resolve_drive_folder_uid(
    kd_module: Any,
    params: Any,
    *identifiers: str,
) -> str | None:
    """Read-only manifest-scoped folder lookup for ``discover_keeper_drive``."""
    candidates = _identifier_candidates(*identifiers)
    if not candidates:
        return None
    resolver = getattr(kd_module, "resolve_nested_share_folder_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_kd_folder_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_folder_identifier", None)
    if callable(resolver):
        for identifier in candidates:
            uid = resolver(params, identifier)
            if uid:
                return str(uid)
    folders_cache = getattr(params, "nested_share_folders", None)
    if isinstance(folders_cache, Mapping):
        for identifier in candidates:
            if identifier in folders_cache:
                return str(identifier)
    return None


def _discover_resolve_drive_record_uid(
    kd_module: Any,
    params: Any,
    *identifiers: str,
) -> str | None:
    """Read-only manifest-scoped record lookup for ``discover_keeper_drive``."""
    candidates = _identifier_candidates(*identifiers)
    if not candidates:
        return None
    resolver = getattr(kd_module, "resolve_nested_share_record_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_kd_record_uid", None)
    if callable(resolver):
        for identifier in candidates:
            uid = resolver(params, identifier)
            if uid:
                return str(uid)
    for cache_attr in ("nested_share_record_data", "nested_share_records"):
        cache = getattr(params, cache_attr, None)
        if isinstance(cache, Mapping):
            for identifier in candidates:
                if identifier in cache:
                    return str(identifier)
    return None


def _verify_drive_record_owned(
    params: Any,
    record_uid: str,
    *,
    command: str,
    uid_ref: str,
    resource_type: str,
) -> None:
    if not _is_canonical_drive_uid(record_uid):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 {command} requires a canonical 22-character Keeper record UID",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live state so keeper_uid holds a canonical 22-character UID",
        )
    owner_cache = getattr(params, "record_owner_cache", None)
    owner_entry = owner_cache.get(record_uid) if isinstance(owner_cache, Mapping) else None
    if getattr(owner_entry, "owner", None) is True:
        return
    nsf_records = getattr(params, "nested_share_records", None)
    account = getattr(params, "account_uid_bytes", None)
    account_uid = (
        urlsafe_b64encode(account).rstrip(b"=").decode()
        if isinstance(account, bytes) and account
        else ""
    )
    if isinstance(nsf_records, Mapping) and account_uid:
        rec_meta = nsf_records.get(record_uid)
        if isinstance(rec_meta, Mapping) and rec_meta.get("user_account_uid") == account_uid:
            return
    raise CapabilityError.from_command(
        family=_KEEPER_DRIVE_FAMILY,
        command=command,
        reason=f"keeper-drive.v1 {command} refused: native record ownership is unverified for {record_uid!r}",
        uid_ref=uid_ref,
        resource_type=resource_type,
        next_action="mutate only Keeper Drive records owned by the authenticated account",
    )


def _verify_drive_folder_owned(
    params: Any,
    folder_uid: str,
    *,
    command: str,
    uid_ref: str,
    resource_type: str,
) -> None:
    if not _is_canonical_drive_uid(folder_uid):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 {command} requires a canonical 22-character Keeper folder UID",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live state so keeper_uid holds a canonical 22-character UID",
        )
    nsf_folders = getattr(params, "nested_share_folders", None)
    account = getattr(params, "account_uid_bytes", None)
    account_uid = (
        urlsafe_b64encode(account).rstrip(b"=").decode()
        if isinstance(account, bytes) and account
        else ""
    )
    current_user = str(getattr(params, "user", None) or "").strip().casefold()
    if isinstance(nsf_folders, Mapping):
        folder_meta = nsf_folders.get(folder_uid)
        if isinstance(folder_meta, Mapping):
            if folder_meta.get("is_owner") is True:
                return
            if account_uid and folder_meta.get("owner_account_uid") == account_uid:
                return
            owner_user = str(folder_meta.get("owner_username") or "").strip().casefold()
            if current_user and owner_user and owner_user == current_user:
                return
    raise CapabilityError.from_command(
        family=_KEEPER_DRIVE_FAMILY,
        command=command,
        reason=f"keeper-drive.v1 {command} refused: native folder ownership is unverified for {folder_uid!r}",
        uid_ref=uid_ref,
        resource_type=resource_type,
        next_action="delete only Keeper Drive folders owned by the authenticated account",
    )


def _identifier_candidates(*identifiers: str) -> list[str]:
    out: list[str] = []
    for raw in identifiers:
        if not raw:
            continue
        for candidate in (str(raw), str(raw).rsplit(":", 1)[-1]):
            if candidate and candidate not in out:
                out.append(candidate)
    return out


def _share_result_success(result: Any) -> bool:
    if isinstance(result, Mapping) and "success" in result:
        return result.get("success") is True
    return False


def _assert_remove_confirmed(
    result: Any,
    *,
    command: str,
    target_uid: str,
    uid_ref: str,
    resource_type: str,
    label: str,
) -> None:
    if not isinstance(result, Mapping) or result.get("confirmed") is not True:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 {label} delete for {target_uid!r} was not confirmed by Commander",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=f"inspect Keeper Drive {label} removal preview status before retrying",
        )
    if "preview_results" in result:
        previews = result["preview_results"]
        if not isinstance(previews, list) or not previews:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command=command,
                reason=(
                    f"keeper-drive.v1 {label} delete for {target_uid!r} returned empty "
                    "or invalid preview_results"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action=f"inspect Keeper Drive {label} removal preview status before retrying",
            )
        for entry in previews:
            status = entry.get("status") if isinstance(entry, Mapping) else None
            if status != "REMOVE_STATUS_SUCCESS":
                safe_status = safe_text(
                    redact_command_output(None, str(status or "unknown")),
                    mode="plain",
                )
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command=command,
                    reason=(
                        f"keeper-drive.v1 {label} delete for {target_uid!r} failed "
                        f"with status {safe_status!r}"
                    ),
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                    next_action=(
                        f"verify ownership and Keeper Drive permissions before retrying {label} delete"
                    ),
                )


def _share_result_message(result: Any) -> str:
    if isinstance(result, Mapping):
        if result.get("message"):
            return str(result["message"])
        statuses = result.get("results")
        if isinstance(statuses, list) and statuses:
            messages = [
                str(item.get("message"))
                for item in statuses
                if isinstance(item, Mapping) and item.get("message")
            ]
            if messages:
                return "; ".join(messages)
    return "Commander returned unsuccessful share status"


def _share_result_summary(result: Any) -> dict[str, Any]:
    if not isinstance(result, Mapping):
        return {"success": True}
    summary: dict[str, Any] = {"success": bool(result.get("success", True))}
    statuses = result.get("results")
    if isinstance(statuses, list):
        summary["statuses"] = [
            {
                "status": item.get("status"),
                "pending": item.get("pending", False),
            }
            for item in statuses
            if isinstance(item, Mapping)
        ]
    return summary


def _manifest_items(source: Any, attr: str) -> list[Any]:
    if source is None:
        return []
    if isinstance(source, Mapping):
        value = source.get(attr)
    else:
        value = getattr(source, attr, None)
    if value is None:
        return []
    return list(value)


def _item_value(item: Any, key: str) -> str:
    if isinstance(item, Mapping):
        value = item.get(key)
    else:
        value = getattr(item, key, None)
    return "" if value is None else str(value)


def _record_accesses_by_uid(
    kd_module: Any,
    params: Any,
    record_uids: list[str],
) -> dict[str, list[dict[str, Any]]]:
    if not record_uids:
        return {}
    getter = getattr(kd_module, "get_record_accesses_v3", None)
    if not callable(getter):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="get_record_accesses_v3",
            reason="keeper-drive.v1 share readback requires get_record_accesses_v3",
            next_action="upgrade keepercommander to a version with Keeper Drive access helpers",
        )
    result = getter(params, sorted(set(record_uids)))
    rows = result.get("record_accesses") if isinstance(result, Mapping) else None
    if not isinstance(rows, list):
        return {}
    access_by_record: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        record_uid = str(row.get("record_uid") or "")
        if not record_uid:
            continue
        access_by_record.setdefault(record_uid, []).append(dict(row))
    return access_by_record


def _matching_record_access(rows: list[dict[str, Any]], grantee: str) -> dict[str, Any] | None:
    target = grantee.casefold()
    for row in rows:
        accessor = str(row.get("accessor_name") or row.get("grantee") or "").casefold()
        if accessor == target:
            return row
    return None


def _sync_after_folder_create(
    commander_api: Any,
    params: Any,
    *,
    uid_ref: str,
    resource_type: str,
) -> None:
    try:
        commander_api.sync_down(params)
    except Exception as exc:
        safe_exc = safe_text(redact_command_output(None, str(exc)), mode="plain")
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="sync_down",
            reason=(
                f"keeper-drive.v1 sync after folder create failed: {type(exc).__name__}: {safe_exc}"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="run Commander sync-down before creating Keeper Drive file records",
        ) from None


def _is_folder_key_missing_error(exc: Exception) -> bool:
    text = str(exc)
    return "Folder key not found" in text and "sync-down" in text


# ---------------------------------------------------------------------------
# Type aliases for injected callables
# ---------------------------------------------------------------------------

GetKeeperParams = Callable[[], Any]


class KeeperDriveHandler:
    """Commander plan/apply + discover helpers for ``keeper-drive.v1``.

    Cross-method dispatch routes through injected provider-bound callables so
    monkeypatched provider methods stay effective, mirroring the historical
    mixin's dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        run_cmd: Callable[[list[str]], str] | None = None,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._run_cmd = run_cmd

    def convert_records_to_v3(
        self,
        record_uids: list[str],
        *,
        folder_uid: str | None = None,
    ) -> Any:
        """Convert Classic records to Nested Share Records via ``nsf-convert`` (18.1.7+)."""
        from keeper_manifest.providers.commander_version import (  # noqa: PLC0415
            supports_nsf_convert,
        )

        if not supports_nsf_convert():
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert",
                reason="nsf-convert requires keepercommander 18.1.7+ with NestedShareConvertCommand",
                next_action="upgrade keepercommander to 18.1.9+ before running nsf-convert",
            )
        uids = [str(uid) for uid in record_uids if uid]
        if not uids:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert",
                reason="nsf-convert requires at least one record UID",
                next_action="supply one or more Classic record UIDs to convert",
            )
        for uid in uids:
            if not _is_canonical_drive_uid(uid):
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="nsf-convert",
                    reason="nsf-convert requires canonical 22-character Keeper record UIDs",
                    next_action="supply canonical 22-character Classic record UIDs",
                )
        if folder_uid is not None and not _is_canonical_drive_uid(str(folder_uid)):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert",
                reason="nsf-convert --folder destination must be a canonical 22-character Keeper UID",
                next_action="supply a canonical 22-character destination NSF folder UID",
            )
        params = self._get_keeper_params() if callable(self._get_keeper_params) else None
        if params is None:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert",
                reason="nsf-convert requires an authenticated session to verify record ownership",
                next_action="authenticate with Keeper before converting records",
            )
        for uid in uids:
            _verify_drive_record_owned(
                params,
                uid,
                command="nsf-convert",
                uid_ref=uid,
                resource_type=_FILE_TYPE,
            )
        if self._run_cmd is not None:
            cmd = ["nsf-convert", "--force"]
            if folder_uid:
                cmd += ["--folder", str(folder_uid)]
            cmd += ["--", *uids]
            return self._run_cmd(cmd)
        try:
            from keepercommander.commands.nested_share_folder import (  # noqa: PLC0415
                NestedShareConvertCommand,
            )
        except ImportError:
            try:
                from keepercommander.commands.nested_share_folder.conversion.conversion_commands import (  # noqa: PLC0415
                    NestedShareConvertCommand,
                )
            except ImportError:
                from keepercommander.commands.nested_share_folder.conversion_commands import (  # noqa: PLC0415
                    NestedShareConvertCommand,
                )

        kwargs: dict[str, Any] = {"records": uids, "force": True}
        if folder_uid:
            kwargs["folder_uid"] = str(folder_uid)
        return NestedShareConvertCommand().execute(params, **kwargs)

    def nsf_convert(
        self,
        record_uids: list[str],
        *,
        folder_uid: str | None = None,
    ) -> Any:
        return self.convert_records_to_v3(record_uids, folder_uid=folder_uid)

    def convert_folder_to_nsf(
        self,
        source: str,
        *,
        folder_uid: str | None = None,
        dry_run: bool = False,
        force: bool | None = None,
        retry: bool = False,
    ) -> Any:
        """Convert a Classic folder subtree to Nested Share Folders via ``nsf-convert-folder`` (18.1.11+)."""
        from keeper_manifest.providers.commander_version import (  # noqa: PLC0415
            supports_nsf_convert_folder,
        )

        if not supports_nsf_convert_folder():
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert-folder",
                reason=(
                    "nsf-convert-folder requires keepercommander 18.1.11+ with "
                    "NestedShareFolderConvertCommand"
                ),
                next_action="upgrade keepercommander to 18.1.11+ before running nsf-convert-folder",
            )
        source_val = str(source or "").strip()
        if not source_val:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert-folder",
                reason="nsf-convert-folder requires a canonical Classic folder UID",
                next_action="supply a canonical 22-character Classic folder UID to convert",
            )
        if not _is_canonical_drive_uid(source_val):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert-folder",
                reason=(
                    "nsf-convert-folder requires a canonical 22-character Classic folder UID; "
                    "titles, paths, and option-like values are refused"
                ),
                next_action="supply a canonical 22-character Classic folder UID owned by this account",
            )
        dest_uid = (
            str(folder_uid).strip() if folder_uid is not None and str(folder_uid).strip() else None
        )
        if dest_uid is not None and not _is_canonical_drive_uid(dest_uid):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert-folder",
                reason="nsf-convert-folder --folder destination must be a canonical 22-character Keeper UID",
                next_action="supply a canonical 22-character destination NSF folder UID",
            )
        effective_force = (not dry_run and not retry) if force is None else bool(force)
        if retry and effective_force:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert-folder",
                reason="--retry cannot be combined with --force in nsf-convert-folder",
                next_action="run nsf-convert-folder with either --retry or --force, not both",
            )
        if effective_force:
            params_check = self._get_keeper_params()
            from keeper_manifest.providers._commander_cli_helpers import (  # noqa: PLC0415
                _pam_shared_folder_owner_uids,
            )
            from keeper_manifest.providers._commander_handlers._sharing_discover import (  # noqa: PLC0415
                _SharingDiscoverMixin,
            )
            from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                _ensure_vault_session_synced,
                _is_live_commander_params,
            )

            _ensure_vault_session_synced(
                params_check, force=_is_live_commander_params(params_check)
            )
            f_cache = getattr(params_check, "folder_cache", None)
            sf_cache = getattr(params_check, "shared_folder_cache", None)
            if not isinstance(f_cache, Mapping) or source_val not in f_cache:
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="nsf-convert-folder",
                    reason=f"refusing nsf-convert-folder --force: folder {source_val!r} not found in synced folder_cache",
                    next_action="sync the Commander vault session and confirm the Classic folder UID exists",
                )
            f_node = f_cache.get(source_val)
            is_sf = str(getattr(f_node, "type", "") or "") == "shared_folder" or (
                isinstance(sf_cache, Mapping) and source_val in sf_cache
            )
            if is_sf:
                try:
                    owner_map = _pam_shared_folder_owner_uids(params_check)
                except Exception:  # noqa: BLE001
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="nsf-convert-folder",
                        reason=f"refusing nsf-convert-folder --force: shared-folder ownership cannot be verified for {source_val!r}",
                        next_action="convert only folders proven owned by the logged-in account",
                    ) from None
                owned_ok = _SharingDiscoverMixin._sharing_native_folder_owned(
                    params_check, source_val, "sharing_shared_folder", owner_map
                )
            else:
                owned_ok = _SharingDiscoverMixin._sharing_native_folder_owned(
                    params_check, source_val, "sharing_folder", {}
                )
            if not owned_ok:
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="nsf-convert-folder",
                    reason=f"refusing nsf-convert-folder --force for {source_val!r}: folder native ownership is unverified",
                    next_action="convert only Classic folders owned by the logged-in account",
                )
        if self._run_cmd is not None:
            cmd = ["nsf-convert-folder"]
            if effective_force:
                cmd.append("--force")
            if dry_run:
                cmd.append("--dry-run")
            if retry:
                cmd.append("--retry")
            if dest_uid:
                cmd.append(f"--folder={dest_uid}")
            cmd.extend(["--", source_val] if source_val.startswith("-") else [source_val])
            return self._run_cmd(cmd)
        try:
            from keepercommander.commands.nested_share_folder import (  # noqa: PLC0415
                NestedShareFolderConvertCommand,
            )
        except ImportError:
            try:
                from keepercommander.commands.nested_share_folder.conversion.conversion_commands import (  # noqa: PLC0415
                    NestedShareFolderConvertCommand,
                )
            except ImportError:
                from keepercommander.commands.nested_share_folder.conversion.folder_conversion import (  # noqa: PLC0415
                    NestedShareFolderConvertCommand,
                )

        params = self._get_keeper_params()
        kwargs: dict[str, Any] = {
            "source": source_val,
            "force": effective_force,
            "dry_run": bool(dry_run),
            "retry": bool(retry),
        }
        if dest_uid:
            kwargs["folder_uid"] = dest_uid
        return NestedShareFolderConvertCommand().execute(params, **kwargs)

    def nsf_convert_folder(
        self,
        source: str,
        *,
        folder_uid: str | None = None,
        dry_run: bool = False,
        force: bool | None = None,
        retry: bool = False,
    ) -> Any:
        return self.convert_folder_to_nsf(
            source,
            folder_uid=folder_uid,
            dry_run=dry_run,
            force=force,
            retry=retry,
        )

    def apply_keeper_drive_m_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply a keeper-drive.v1 plan using Commander nested share folder helpers.

        Creates folders in topological order (parents before children) using
        ``create_folder_v3``, creates file records using ``create_record_v3``,
        then grants or updates record shares using ``share_record_v3`` /
        ``update_record_share_v3``.

        Returns one :class:`ApplyOutcome` per change row.
        """
        try:
            import keepercommander.nested_share_folder as _kd  # noqa: PLC0415
            from keepercommander import api as _commander_api  # noqa: PLC0415
        except ImportError as exc:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nested_share_folder",
                reason="keeper-drive.v1 apply requires keepercommander.nested_share_folder",
                next_action="upgrade keepercommander to a version that provides nested_share_folder helpers",
            ) from exc

        params = self._get_keeper_params()

        # uid_ref → actual Keeper UID for folders created in this plan run.
        # Used to resolve parent_folder_uid_ref before creating child folders.
        uid_to_keeper_uid: dict[str, str] = {}

        outcomes: list[ApplyOutcome] = []

        for change in plan.ordered():
            rt = change.resource_type
            payload = change.after or {}

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    conflict_outcome(
                        change,
                        details={"reason": change.reason or "conflict"},
                        keeper_uid="",
                    )
                )
                continue

            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                outcomes.append(
                    noop_outcome(
                        change,
                        {"skipped": change.kind.value},
                    )
                )
                continue

            if change.kind is ChangeKind.DELETE:
                if getattr(plan, "allow_delete", False) is not True:
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="keeper_drive_delete",
                        reason="keeper-drive.v1 DELETE requires plan.allow_delete=True (--allow-delete)",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="re-run plan/apply with --allow-delete before deleting Keeper Drive resources",
                    )
                del_payload = change.before or payload
                if rt == _SHARE_TYPE:
                    file_ref = str(del_payload.get("file_uid_ref") or "")
                    grantee = str(del_payload.get("grantee") or "")
                    file_uid = change.keeper_uid or _resolve_uid_from_run_cache(
                        uid_to_keeper_uid, file_ref
                    )
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {
                                    "family": _KEEPER_DRIVE_FAMILY,
                                    "file_uid": file_uid,
                                    "grantee": grantee,
                                    "dry_run": True,
                                },
                                keeper_uid=file_uid or "",
                            )
                        )
                        continue
                    unshare_fn = getattr(_kd, "unshare_record_v3", None)
                    if not callable(unshare_fn):
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="unshare_record_v3",
                            reason=(
                                "keeper-drive.v1 share delete requires "
                                "keepercommander.nested_share_folder.unshare_record_v3"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="upgrade keepercommander to a version with Keeper Drive unshare helpers",
                        )
                    if not file_uid or not _is_canonical_drive_uid(file_uid) or not grantee:
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="unshare_record_v3",
                            reason="keeper-drive.v1 share delete requires canonical 22-character keeper_uid and grantee",
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="re-plan from live state so keeper_uid is populated",
                        )
                    _verify_drive_record_owned(
                        params,
                        file_uid,
                        command="unshare_record_v3",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )
                    try:
                        result = unshare_fn(
                            params,
                            record_uid=file_uid,
                            recipient_email=grantee,
                        )
                    except Exception as exc:
                        safe_exc = redact_command_output(None, str(exc))
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="unshare_record_v3",
                            reason=f"keeper-drive.v1 share delete failed: {type(exc).__name__}: {safe_exc}",
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="verify the share exists in Keeper Drive",
                        ) from None
                    if not _share_result_success(result):
                        safe_msg = safe_text(
                            redact_command_output(None, _share_result_message(result)),
                            mode="plain",
                        )
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="unshare_record_v3",
                            reason=f"keeper-drive.v1 share delete failed: {safe_msg}",
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="inspect Commander Keeper Drive share status for the grantee",
                        )
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "file_uid": file_uid,
                                "grantee": grantee,
                                "result": _share_result_summary(result),
                            },
                            keeper_uid=file_uid,
                        )
                    )
                    continue

                if rt == _FILE_TYPE:
                    file_name = str(del_payload.get("name") or change.uid_ref or "")
                    file_uid = str(change.keeper_uid or "").strip() or (
                        _resolve_uid_from_run_cache(uid_to_keeper_uid, change.uid_ref or "") or ""
                    )
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {
                                    "family": _KEEPER_DRIVE_FAMILY,
                                    "file_name": file_name,
                                    "file_uid": file_uid,
                                    "dry_run": True,
                                },
                                keeper_uid=file_uid,
                            )
                        )
                        continue
                    remove_rec_fn = getattr(_kd, "remove_record_v3", None)
                    if not callable(remove_rec_fn):
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="remove_record_v3",
                            reason=(
                                "keeper-drive.v1 file delete requires "
                                "keepercommander.nested_share_folder.remove_record_v3"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="upgrade keepercommander to a version with Keeper Drive remove helpers",
                        )
                    _verify_drive_record_owned(
                        params,
                        file_uid,
                        command="remove_record_v3",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )
                    try:
                        del_rec_res = remove_rec_fn(
                            params,
                            [{"record_uid": file_uid, "operation_type": "owner-trash"}],
                        )
                    except Exception as exc:
                        safe_exc = redact_command_output(None, str(exc))
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="remove_record_v3",
                            reason=f"keeper-drive.v1 file delete failed: {type(exc).__name__}: {safe_exc}",
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="verify Commander session has KeeperDrive delete access",
                        ) from None
                    _assert_remove_confirmed(
                        del_rec_res,
                        command="remove_record_v3",
                        target_uid=file_uid,
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        label="file",
                    )
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "file_name": file_name,
                                "file_uid": file_uid,
                            },
                            keeper_uid=file_uid,
                        )
                    )
                    continue

                if rt == _FOLDER_TYPE:
                    folder_name = str(del_payload.get("name") or change.uid_ref or "")
                    del_folder_uid = str(change.keeper_uid or "").strip() or (
                        _resolve_uid_from_run_cache(uid_to_keeper_uid, change.uid_ref or "") or ""
                    )
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {
                                    "family": _KEEPER_DRIVE_FAMILY,
                                    "folder_name": folder_name,
                                    "folder_uid": del_folder_uid,
                                    "dry_run": True,
                                },
                                keeper_uid=del_folder_uid,
                            )
                        )
                        continue
                    remove_fld_fn = getattr(_kd, "remove_folder_v3", None)
                    if not callable(remove_fld_fn):
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="remove_folder_v3",
                            reason=(
                                "keeper-drive.v1 folder delete requires "
                                "keepercommander.nested_share_folder.remove_folder_v3"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="upgrade keepercommander to a version with Keeper Drive remove helpers",
                        )
                    _verify_drive_folder_owned(
                        params,
                        del_folder_uid,
                        command="remove_folder_v3",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )
                    try:
                        del_fld_res = remove_fld_fn(
                            params,
                            [{"folder_uid": del_folder_uid, "operation_type": "folder-trash"}],
                        )
                    except Exception as exc:
                        safe_exc = redact_command_output(None, str(exc))
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="remove_folder_v3",
                            reason=f"keeper-drive.v1 folder delete failed: {type(exc).__name__}: {safe_exc}",
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="verify Commander session has KeeperDrive delete access",
                        ) from None
                    _assert_remove_confirmed(
                        del_fld_res,
                        command="remove_folder_v3",
                        target_uid=del_folder_uid,
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        label="folder",
                    )
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "folder_name": folder_name,
                                "folder_uid": del_folder_uid,
                            },
                            keeper_uid=del_folder_uid,
                        )
                    )
                    continue

                outcomes.append(
                    noop_outcome(
                        change,
                        {"skipped_resource_type": rt},
                        keeper_uid="",
                    )
                )
                continue

            if rt == _SHARE_TYPE:
                file_ref = str(payload.get("file_uid_ref") or "")
                grantee = str(payload.get("grantee") or "")
                permission = str(payload.get("permission") or "read")
                role_name, role_type = _permission_to_commander_role(_kd, permission)
                file_uid = _resolve_uid_from_run_cache(uid_to_keeper_uid, file_ref)

                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "create" if change.kind is ChangeKind.CREATE else "update",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "file_uid": file_uid,
                                "grantee": grantee,
                                "permission": permission,
                                "role": role_name,
                                "dry_run": True,
                            },
                            keeper_uid=file_uid or "",
                        )
                    )
                    continue

                command_name = (
                    "share_record_v3"
                    if change.kind is ChangeKind.CREATE
                    else "update_record_share_v3"
                )
                command = getattr(_kd, command_name, None)
                if not callable(command):
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command=command_name,
                        reason=(
                            f"keeper-drive.v1 share apply requires "
                            f"keepercommander.nested_share_folder.{command_name}"
                        ),
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="upgrade keepercommander to a version with Keeper Drive share helpers",
                    )
                created_in_run = file_uid is not None
                if file_uid is None:
                    if change.keeper_uid and _is_canonical_drive_uid(change.keeper_uid):
                        file_uid = change.keeper_uid
                    else:
                        file_uid = _resolve_keeper_drive_record_uid(_kd, params, file_ref)
                if not file_uid or (not created_in_run and not _is_canonical_drive_uid(file_uid)):
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="resolve_nested_share_record_uid",
                        reason=f"keeper-drive.v1 share target could not be resolved to a canonical UID: {file_ref}",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="create the file record first or reference a canonical 22-character Keeper UID",
                    )
                if not created_in_run:
                    _verify_drive_record_owned(
                        params,
                        file_uid,
                        command=command_name,
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )
                if not grantee:
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="share_record_v3",
                        reason="keeper-drive.v1 share row missing grantee",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="set shares[].grantee to a Keeper user email",
                    )

                try:
                    result = command(
                        params,
                        record_uid=file_uid,
                        recipient_email=grantee,
                        access_role_type=role_type,
                    )
                except Exception as exc:
                    safe_exc = safe_text(redact_command_output(None, str(exc)), mode="plain")
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command=command_name,
                        reason=f"keeper-drive.v1 share apply failed: {type(exc).__name__}: {safe_exc}",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="verify the grantee exists and Keeper Drive sharing is enabled",
                    ) from None

                if not _share_result_success(result):
                    safe_msg = safe_text(
                        redact_command_output(None, _share_result_message(result)),
                        mode="plain",
                    )
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command=command_name,
                        reason=f"keeper-drive.v1 share apply failed: {safe_msg}",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="inspect Commander Keeper Drive share status for the grantee",
                    )

                outcomes.append(
                    outcome(
                        change,
                        "create" if change.kind is ChangeKind.CREATE else "update",
                        {
                            "family": _KEEPER_DRIVE_FAMILY,
                            "file_uid": file_uid,
                            "grantee": grantee,
                            "permission": permission,
                            "role": role_name,
                            "result": _share_result_summary(result),
                        },
                        keeper_uid=file_uid,
                    )
                )
                continue

            if rt == _FOLDER_TYPE:
                folder_name = str(payload.get("name") or change.uid_ref or "")
                parent_ref = payload.get("parent_folder_uid_ref")
                parent_uid: str | None = None
                if parent_ref:
                    # Resolve using both the full ref and the leaf uid
                    # (manifests may use either "keeper-drive:folders:X" or "X").
                    parent_uid = uid_to_keeper_uid.get(str(parent_ref))
                    if parent_uid is None:
                        leaf = str(parent_ref).rsplit(":", 1)[-1]
                        parent_uid = uid_to_keeper_uid.get(leaf)
                    if parent_uid is None and _is_canonical_drive_uid(str(parent_ref)):
                        parent_uid = str(parent_ref)
                    if parent_uid is None:
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="create_folder_v3",
                            reason=(
                                f"keeper-drive.v1 parent_folder_uid_ref {parent_ref!r} could not be "
                                "resolved; refusing to fall back to vault root"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="ensure the parent folder is created or resolved before this folder",
                        )

                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "create",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "folder_name": folder_name,
                                "parent_uid": parent_uid,
                                "dry_run": True,
                            },
                            keeper_uid="",
                        )
                    )
                    continue

                try:
                    result = _kd.create_folder_v3(
                        params,
                        folder_name=folder_name,
                        parent_uid=parent_uid,
                    )
                except Exception as exc:
                    safe_exc = safe_text(redact_command_output(None, str(exc)), mode="plain")
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="create_folder_v3",
                        reason=f"keeper-drive.v1 folder create failed: {type(exc).__name__}: {safe_exc}",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="verify Commander session has KeeperDrive write access",
                    ) from None

                # The result object carries the new folder UID.
                new_uid: str = ""
                if result is not None:
                    if isinstance(result, str):
                        new_uid = result
                    elif hasattr(result, "folder_uid"):
                        new_uid = str(result.folder_uid)
                    elif hasattr(result, "uid"):
                        new_uid = str(result.uid)
                    elif isinstance(result, dict):
                        new_uid = str(result.get("folder_uid") or result.get("uid") or "")

                _remember_created_uid(uid_to_keeper_uid, _FOLDER_TYPE, change.uid_ref, new_uid)
                _sync_after_folder_create(
                    _commander_api,
                    params,
                    uid_ref=change.uid_ref or "",
                    resource_type=rt,
                )

                outcomes.append(
                    outcome(
                        change,
                        "create",
                        {
                            "family": _KEEPER_DRIVE_FAMILY,
                            "folder_name": folder_name,
                            "parent_uid": parent_uid or "",
                        },
                        keeper_uid=new_uid,
                    )
                )
                continue

            if rt == _FILE_TYPE:
                file_name = str(payload.get("name") or change.uid_ref or "")
                folder_ref = payload.get("folder_uid_ref")
                folder_uid: str | None = None
                if folder_ref:
                    folder_uid = uid_to_keeper_uid.get(str(folder_ref))
                    if folder_uid is None:
                        leaf = str(folder_ref).rsplit(":", 1)[-1]
                        folder_uid = uid_to_keeper_uid.get(leaf)
                    if folder_uid is None and _is_canonical_drive_uid(str(folder_ref)):
                        folder_uid = str(folder_ref)
                    if folder_uid is None:
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="create_record_v3",
                            reason=(
                                f"keeper-drive.v1 folder_uid_ref {folder_ref!r} could not be "
                                "resolved; refusing to fall back to vault root"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="ensure the destination folder is created or resolved before this file",
                        )

                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "create",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "file_name": file_name,
                                "folder_uid": folder_uid,
                                "dry_run": True,
                            },
                            keeper_uid="",
                        )
                    )
                    continue

                try:
                    result = _kd.create_record_v3(
                        params,
                        title=file_name,
                        record_type="file",
                        folder_uid=folder_uid,
                    )
                except Exception as exc:
                    safe_exc = redact_command_output(None, str(exc))
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="create_record_v3",
                        reason=(
                            f"keeper-drive.v1 file record create failed: "
                            f"{type(exc).__name__}: {safe_exc}"
                        ),
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action=(
                            "run Commander sync-down so the destination Keeper Drive folder key "
                            "is available; refusing to fall back to vault root"
                        ),
                    ) from None

                new_uid = ""
                if result is not None:
                    if isinstance(result, str):
                        new_uid = result
                    elif hasattr(result, "record_uid"):
                        new_uid = str(result.record_uid)
                    elif hasattr(result, "uid"):
                        new_uid = str(result.uid)
                    elif isinstance(result, dict):
                        new_uid = str(result.get("record_uid") or result.get("uid") or "")

                _remember_created_uid(uid_to_keeper_uid, _FILE_TYPE, change.uid_ref, new_uid)

                outcomes.append(
                    outcome(
                        change,
                        "create",
                        {
                            "family": _KEEPER_DRIVE_FAMILY,
                            "file_name": file_name,
                            "folder_uid": folder_uid or "",
                            "note": "file content (source_path) not uploaded; record created as placeholder",
                        },
                        keeper_uid=new_uid,
                    )
                )
                continue

            outcomes.append(
                noop_outcome(
                    change,
                    {"skipped_resource_type": rt},
                    keeper_uid="",
                )
            )

        return outcomes

    def discover_keeper_drive(self, manifest_source: Any) -> dict[str, Any]:
        """Return manifest-scoped Keeper Drive readback for plan/re-plan.

        Commander exposes resolver/detail helpers but not a tenant-wide Drive
        inventory. This method therefore only reads rows named by the manifest.
        Missing rows are omitted, causing the diff to keep CREATE rows.
        """
        try:
            import keepercommander.nested_share_folder as _kd  # noqa: PLC0415
            from keepercommander import api as _api  # noqa: PLC0415
        except ImportError as exc:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nested_share_folder",
                reason="keeper-drive.v1 discover requires keepercommander nested share folder helpers",
                next_action="upgrade keepercommander to a version that provides nested_share_folder helpers",
            ) from exc

        params = self._get_keeper_params()
        try:
            _api.sync_down(params)
        except Exception as exc:
            safe_exc = safe_text(redact_command_output(None, str(exc)), mode="plain")
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="sync_down",
                reason=f"keeper-drive.v1 discover sync failed: {type(exc).__name__}: {safe_exc}",
                next_action="verify Commander session before keeper-drive.v1 plan",
            ) from None

        live_folders: list[dict[str, Any]] = []
        live_files: list[dict[str, Any]] = []
        live_shares: list[dict[str, Any]] = []
        uid_to_keeper_uid: dict[str, str] = {}

        for folder in _manifest_items(manifest_source, "folders"):
            uid_ref = _item_value(folder, "uid_ref")
            explicit_uid = _item_value(folder, "keeper_uid")
            keeper_uid = _discover_resolve_drive_folder_uid(_kd, params, explicit_uid, uid_ref)
            if not keeper_uid:
                continue
            _remember_created_uid(uid_to_keeper_uid, _FOLDER_TYPE, uid_ref, keeper_uid)
            actual = getattr(params, "nested_share_folders", {}).get(keeper_uid)
            if not isinstance(actual, Mapping) or not actual.get("name"):
                raise CapabilityError(
                    reason="Keeper Drive folder detail readback is unavailable", uid_ref=uid_ref
                )
            live_folders.append(
                {
                    "uid_ref": uid_ref,
                    "keeper_uid": keeper_uid,
                    "name": actual["name"],
                    "parent_folder_uid_ref": str(actual.get("parent_uid") or ""),
                }
            )

        folder_refs = {
            row["keeper_uid"]: _namespaced_ref("folders", row["uid_ref"]) for row in live_folders
        }
        for row in live_folders:
            parent = row["parent_folder_uid_ref"]
            row["parent_folder_uid_ref"] = folder_refs.get(
                parent, _namespaced_ref("folders", parent) if parent else ""
            )

        record_uids: list[str] = []
        for file in _manifest_items(manifest_source, "files"):
            uid_ref = _item_value(file, "uid_ref")
            explicit_uid = _item_value(file, "keeper_uid")
            keeper_uid = _discover_resolve_drive_record_uid(_kd, params, explicit_uid, uid_ref)
            if not keeper_uid:
                continue
            _remember_created_uid(uid_to_keeper_uid, _FILE_TYPE, uid_ref, keeper_uid)
            record_uids.append(keeper_uid)
            actual = (
                getattr(params, "nested_share_record_data", {}).get(keeper_uid, {}).get("data_json")
            )
            memberships = getattr(params, "nested_share_folder_records", None)
            if (
                not isinstance(actual, Mapping)
                or not actual.get("title")
                or not isinstance(memberships, Mapping)
            ):
                raise CapabilityError(
                    reason="Keeper Drive file detail or location readback is unavailable",
                    uid_ref=uid_ref,
                )
            locations = [
                str(folder_uid)
                for folder_uid, record_uids_in_folder in memberships.items()
                if keeper_uid in record_uids_in_folder
            ]
            if len(locations) > 1:
                raise CapabilityError(
                    reason="Keeper Drive file has multiple folder locations; manifest supports one",
                    uid_ref=uid_ref,
                )
            location = locations[0] if locations else ""
            live_files.append(
                {
                    "uid_ref": uid_ref,
                    "keeper_uid": keeper_uid,
                    "name": actual["title"],
                    "folder_uid_ref": folder_refs.get(
                        location, _namespaced_ref("folders", location) if location else ""
                    ),
                }
            )

        shares = _manifest_items(manifest_source, "shares")
        if shares:
            access_by_record = _record_accesses_by_uid(_kd, params, record_uids)
            for share in shares:
                uid_ref = _item_value(share, "uid_ref")
                file_ref = _item_value(share, "file_uid_ref")
                grantee = _item_value(share, "grantee")
                record_uid = _resolve_uid_from_run_cache(uid_to_keeper_uid, file_ref)
                if not record_uid:
                    continue
                access_row = _matching_record_access(access_by_record.get(record_uid, []), grantee)
                if access_row is None:
                    continue
                live_shares.append(
                    {
                        "uid_ref": uid_ref,
                        "keeper_uid": record_uid,
                        "file_uid_ref": file_ref,
                        "grantee": grantee,
                        "permission": _permission_from_access_role(
                            access_row.get("access_role_type")
                        ),
                    }
                )

        return {"folders": live_folders, "files": live_files, "shares": live_shares}


__all__ = [
    "_FILE_TYPE",
    "_FOLDER_TYPE",
    "_KEEPER_DRIVE_FAMILY",
    "_PERMISSION_ROLE_NAMES",
    "_PERMISSION_ROLE_TYPES",
    "_ROLE_TYPE_TO_PERMISSION",
    "_SHARE_TYPE",
    "KeeperDriveHandler",
    "_identifier_candidates",
    "_is_folder_key_missing_error",
    "_item_value",
    "_manifest_items",
    "_matching_record_access",
    "_namespaced_ref",
    "_permission_from_access_role",
    "_permission_to_commander_role",
    "_record_accesses_by_uid",
    "_remember_created_uid",
    "_resolve_keeper_drive_folder_uid",
    "_resolve_keeper_drive_record_uid",
    "_resolve_uid_from_run_cache",
    "_share_result_message",
    "_share_result_success",
    "_share_result_summary",
    "_sync_after_folder_create",
]
