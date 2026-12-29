"""Stateless helper functions for :mod:`keeper_manifest.providers.commander_cli`.

These helpers keep ``commander_cli.py`` focused on provider orchestration.
They are intentionally all module-level functions with no dependency on the
``CommanderCliProvider`` class state - moving them out of the main module
shrinks it from 1082 LOC to the provider class itself (~770 LOC) and lets
reviewers navigate the class without scrolling past ~300 LOC of parsers.

Anything stateful (subprocess plumbing, KeeperParams bootstrap, marker
writes, scaffold) stays inside ``commander_cli.py`` for now. A full
per-concern split (subprocess.py, pam_project_in_process.py, scaffold.py,
discover.py, apply.py) remains deferred.
"""

from __future__ import annotations

import json
import shlex
from base64 import urlsafe_b64encode
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from keeper_manifest.core.diff import _DIFF_IGNORED_FIELDS, ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.field_names import field_name_matches, norm_field_name
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import decode_marker, is_primary_marker_label
from keeper_manifest.core.normalize import (
    PAM_MULTICONFIG_NEXT_ACTION,
    normalize_rbi_connection_dict_inplace,
    pam_multiconfiguration_gap_reason,
)
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    positive_int_env,
    read_json_file_limited,
)

_DEFAULT_SERVICE_MODE_FILEDATA_BYTES = 5 * 1024 * 1024
_DEFAULT_SERVICE_MODE_FILEDATA_DEPTH = 64


def _service_mode_filedata_max_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_SERVICE_MODE_FILEDATA_MAX_BYTES", _DEFAULT_SERVICE_MODE_FILEDATA_BYTES
    )


def _service_mode_filedata_max_depth() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_SERVICE_MODE_FILEDATA_MAX_DEPTH", _DEFAULT_SERVICE_MODE_FILEDATA_DEPTH
    )


def _parse_pam_project_args(tail: list[str]) -> dict[str, Any]:
    """Lightweight parser for the argv tail after 'pam project <import|extend>'.

    Recognises: --name/-n, --file/--filename/-f, --config/-c, --dry-run/-d,
    --resources-folder, --users-folder.
    Long forms accept both `--flag value` and `--flag=value`.
    """
    parsed: dict[str, Any] = {"dry_run": False}
    i = 0
    while i < len(tail):
        token = tail[i]
        if token in ("--dry-run", "-d"):
            parsed["dry_run"] = True
            i += 1
            continue
        if "=" in token:
            key, _, value = token.partition("=")
        else:
            key = token
            value = tail[i + 1] if i + 1 < len(tail) else ""
            i += 1
        i += 1
        if key in ("--name", "-n"):
            parsed["name"] = value
        elif key in ("--file", "--filename", "-f"):
            parsed["file"] = value
        elif key in ("--config", "-c"):
            parsed["config"] = value
        elif key == "--resources-folder":
            parsed["resources_folder"] = value
        elif key == "--users-folder":
            parsed["users_folder"] = value
    return parsed


_SERVICE_MODE_BLOCKED_NSF_CONVERTS = frozenset(
    {
        "nsf-convert",
        "nsf-convert-record",
        "nsf-convert-folder",
    }
)


def _contains_pam_filedata_host_paths(data: Any) -> bool:
    """Return True if *data* carries host attachment/script paths blocked by Commander 18.1.11+.

    Mirrors ``keepercommander.service.util.request_validation.RequestValidator``
    ``validate_pam_filedata_paths`` (KC-1532): Service Mode PAM ``FILEDATA``
    imports reject any non-empty ``attachments`` or ``scripts`` string entries
    or dict entries carrying a non-empty ``file`` path.
    """
    if isinstance(data, dict):
        for key, value in data.items():
            if str(key).lower() in ("attachments", "scripts"):
                entries = value if isinstance(value, list) else [value]
                for entry in entries:
                    if isinstance(entry, str) and entry.strip():
                        return True
                    if isinstance(entry, dict):
                        file_path = entry.get("file")
                        if isinstance(file_path, str) and file_path.strip():
                            return True
                        if _contains_pam_filedata_host_paths(entry):
                            return True
            elif _contains_pam_filedata_host_paths(value):
                return True
    elif isinstance(data, list):
        return any(_contains_pam_filedata_host_paths(item) for item in data)
    return False


def _service_mode_command_payload(args: list[str]) -> tuple[str, dict[str, Any] | None]:
    """Render Commander argv for Service Mode, using FILEDATA for PAM import files."""
    service_args = [str(arg) for arg in args]
    if service_args and service_args[0].lower() in _SERVICE_MODE_BLOCKED_NSF_CONVERTS:
        cmd_name = service_args[0].lower()
        raise CapabilityError(
            reason=(
                f"Commander Service Mode (18.1.11+) does not permit permanent NSF conversion "
                f"command {cmd_name!r}"
            ),
            next_action=(
                f"unset KEEPER_SERVICE_MODE and run with local --provider commander for {cmd_name}"
            ),
        )
    filedata: dict[str, Any] | None = None
    if service_args[:3] in (
        ["pam", "project", "import"],
        ["pam", "project", "extend"],
    ):
        service_args, filedata = _replace_pam_project_file_arg(service_args)
        if filedata is not None and _contains_pam_filedata_host_paths(filedata):
            raise CapabilityError(
                reason=(
                    "Local attachment and script paths are not permitted in Commander "
                    "Service Mode PAM FILEDATA imports (18.1.11+ KC-1532)"
                ),
                next_action=(
                    "remove local attachment/script paths from the PAM payload or unset "
                    "KEEPER_SERVICE_MODE to apply with local --provider commander"
                ),
            )
    return " ".join(shlex.quote(arg) for arg in service_args), filedata


def _replace_pam_project_file_arg(args: list[str]) -> tuple[list[str], dict[str, Any] | None]:
    out: list[str] = []
    filedata: dict[str, Any] | None = None
    i = 0
    while i < len(args):
        token = args[i]
        if token in {"--file", "--filename", "-f"}:
            if i + 1 >= len(args):
                raise CapabilityError(
                    reason=f"Commander Service Mode needs a file path after {token}",
                    next_action="re-run with a valid pam project import/extend --file path",
                )
            filedata = _load_service_mode_filedata(args[i + 1])
            out.append("--filename=FILEDATA")
            i += 2
            continue
        if token.startswith("--file=") or token.startswith("--filename="):
            _, _, path = token.partition("=")
            if not path:
                raise CapabilityError(
                    reason=f"Commander Service Mode needs a file path in {token}",
                    next_action="re-run with a valid pam project import/extend --file path",
                )
            filedata = _load_service_mode_filedata(path)
            out.append("--filename=FILEDATA")
            i += 1
            continue
        out.append(token)
        i += 1
    return out, filedata


def _load_service_mode_filedata(path: str) -> dict[str, Any]:
    payload_path = Path(path)
    try:
        payload = read_json_file_limited(
            payload_path,
            max_bytes=_service_mode_filedata_max_bytes(),
            max_depth=_service_mode_filedata_max_depth(),
            label="Commander Service Mode FILEDATA payload",
            byte_limit_name="KEEPER_MANIFEST_SERVICE_MODE_FILEDATA_MAX_BYTES",
            depth_limit_name="KEEPER_MANIFEST_SERVICE_MODE_FILEDATA_MAX_DEPTH",
        )
    except OSError as exc:
        raise CapabilityError(
            reason=f"Commander Service Mode could not read FILEDATA payload {path!r}: {exc}",
            next_action="verify the pam project import/extend payload file still exists",
        ) from exc
    except ResourceLimitError as exc:
        raise CapabilityError(
            reason=f"Commander Service Mode FILEDATA payload {path!r} exceeds resource limits: {exc}",
            next_action="regenerate a smaller pam project import/extend payload",
        ) from exc
    except ValueError as exc:
        raise CapabilityError(
            reason=f"Commander Service Mode FILEDATA payload {path!r} is not valid JSON",
            next_action="regenerate the pam project import/extend payload and retry",
        ) from exc
    if not isinstance(payload, dict):
        raise CapabilityError(
            reason=f"Commander Service Mode FILEDATA payload {path!r} must be a JSON object",
            next_action="regenerate the pam project import/extend payload and retry",
        )
    return payload


def _has_existing(changes: list[Any]) -> bool:
    return any(c.kind is ChangeKind.UPDATE for c in changes)


def _uses_reference_existing(manifest: dict[str, Any]) -> bool:
    gateways = manifest.get("gateways")
    if not isinstance(gateways, list):
        return False
    return any(
        isinstance(gateway, dict) and gateway.get("mode") == "reference_existing"
        for gateway in gateways
    )


def _reference_existing_pam_configs(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Return all pam_configuration entries with mode='reference_existing' + keeper_uid set."""
    configs = manifest.get("pam_configurations")
    if not isinstance(configs, list):
        return []
    return [
        c
        for c in configs
        if isinstance(c, dict) and c.get("mode") == "reference_existing" and c.get("keeper_uid")
    ]


def _pam_configuration_uid_ref(manifest: dict[str, Any]) -> str | None:
    configs = manifest.get("pam_configurations")
    if not isinstance(configs, list) or not configs:
        return None
    if (multi_cfg_gap := pam_multiconfiguration_gap_reason(manifest)) is not None:
        raise CapabilityError(
            reason=multi_cfg_gap,
            resource_type="pam_configuration",
            next_action=PAM_MULTICONFIG_NEXT_ACTION,
        )
    first = configs[0]
    if not isinstance(first, dict):
        return None
    uid_ref = first.get("uid_ref")
    return str(uid_ref) if isinstance(uid_ref, str) and uid_ref.strip() else None


def _secret_str_unmask_default(obj: Any) -> Any:
    """JSON serializer ``default`` that unmasks Pydantic SecretStr for transient 0600 import payloads."""
    getter = getattr(obj, "get_secret_value", None)
    if callable(getter):
        return getter()
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _secret_str_redacted_default(obj: Any) -> Any:
    """JSON serializer ``default`` that redacts Pydantic SecretStr for logs, journals, and digests."""
    if callable(getattr(obj, "get_secret_value", None)):
        return "[REDACTED]"
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _normalize_subfolder_path(raw: Any) -> str:
    """Normalize a relative subfolder path (e.g. '/Prod/Linux/' -> 'Prod/Linux')."""
    if not isinstance(raw, str):
        return ""
    segments = [seg.strip() for seg in raw.strip().strip("/").split("/") if seg.strip()]
    return "/".join(segments)


def _compose_extend_folder_path(root_folder_name: str, subfolder_path: Any) -> str:
    """Build Commander ``folder_path`` for ``pam project extend`` honoring ``subfolder_path``.

    Commander's ``split_folder_path()`` splits on ``/`` and uses ``//`` to escape
    a literal ``/`` inside a folder name. When no ``subfolder_path`` is set and
    the root shared folder name itself contains ``/``, we still suppress
    ``folder_path`` so Commander's step-3 autodetect matches the root folder
    cleanly. When a ``subfolder_path`` IS declared, we escape any literal ``/``
    in the root shared folder name and append ``/<subfolder_path>``.
    """
    sub = _normalize_subfolder_path(subfolder_path)
    if not sub:
        return "" if "/" in root_folder_name else root_folder_name
    if not root_folder_name:
        return sub
    escaped_root = root_folder_name.replace("/", "//")
    return f"{escaped_root}/{sub}"


def _payload_for_extend(
    payload: dict[str, Any],
    *,
    resources_folder_name: str,
    users_folder_name: str,
) -> dict[str, Any]:
    extend_payload = {
        "pam_data": json.loads(
            json.dumps(payload.get("pam_data") or {}, default=_secret_str_unmask_default)
        )
    }
    pam_data = extend_payload["pam_data"]

    sf_res_block = payload.get("shared_folder_resources")
    sf_usr_block = payload.get("shared_folder_users")
    default_res_sub = sf_res_block.get("subfolder_path") if isinstance(sf_res_block, dict) else None
    default_usr_sub = sf_usr_block.get("subfolder_path") if isinstance(sf_usr_block, dict) else None

    def _apply_folder_path(item: dict[str, Any], root_name: str, default_sub: Any) -> None:
        item_sub = item.pop("subfolder_path", None)
        effective_sub = item_sub if _normalize_subfolder_path(item_sub) else default_sub
        folder_path = _compose_extend_folder_path(root_name, effective_sub)
        if folder_path:
            item["folder_path"] = folder_path
        elif "folder_path" in item:
            del item["folder_path"]

    for resource in pam_data.get("resources") or []:
        if not isinstance(resource, dict):
            continue
        _apply_folder_path(resource, resources_folder_name, default_res_sub)
        pam_settings = resource.get("pam_settings")
        if isinstance(pam_settings, dict):
            conn = pam_settings.get("connection")
            if isinstance(conn, dict):
                proto = conn.get("protocol")
                if isinstance(proto, str) and proto.strip().lower() == "mssql":
                    conn["protocol"] = "sql-server"
        for user in resource.get("users") or []:
            if isinstance(user, dict):
                _apply_folder_path(user, users_folder_name, default_usr_sub)

    for user in pam_data.get("users") or []:
        if isinstance(user, dict):
            _apply_folder_path(user, users_folder_name, default_usr_sub)
    return extend_payload


_SECRET_DRIFT_KEYS = frozenset({"password", "private_pem_key", "otp"})


def _is_secret_str(value: Any) -> bool:
    return callable(getattr(value, "get_secret_value", None))


def _unwrap_for_compare(value: Any) -> Any:
    getter = getattr(value, "get_secret_value", None)
    return getter() if callable(getter) else value


def _field_drift(expected: dict[str, Any], observed: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return only fields whose expected/observed values differ (SecretStr-safe & redacted)."""
    ignored = _DIFF_IGNORED_FIELDS | {
        "keeper_uid",
        "record_uid",
        "record_title",
        "custom_fields",
        "custom",
        "type",
        "title",
        "_legacy_type_fallback",
        "_note",
        "pam_configuration",
        "pam_configuration_uid_ref",
        "shared_folder",
        "subfolder_path",
        "users",
        "gateway",
        "gateway_uid_ref",
        "rotation_scripts",
        "password_ksm_ref",
        "password_env_ref",
        "otp_ksm_ref",
        "otp_env_ref",
        "private_key_ksm_ref",
        "private_key_env_ref",
        "private_pem_key_ksm_ref",
        "private_pem_key_env_ref",
    }
    drift: dict[str, dict[str, Any]] = {}
    for key, expected_value in expected.items():
        if key in ignored or expected_value is None:
            continue
        observed_value = observed.get(key)
        if key == "private_pem_key" and observed_value is None:
            observed_value = observed.get("privatePEMKey")
        if key == "port" and _port_value(expected_value) == _port_value(observed_value):
            continue
        if (
            key in {"pam_settings", "rotation_settings", "ssl_verification", "workflow_settings"}
            and observed_value is None
        ):
            continue
        if key == "saas_plugins" and (expected_value or []) == (observed_value or []):
            continue
        if (
            key == "pam_settings"
            and isinstance(expected_value, dict)
            and isinstance(observed_value, dict)
        ):
            # pam_settings overlay comparison (e.g., pamRemoteBrowserSettings where
            # autofill_credentials_uid_ref resolves to a live Keeper UID).
            continue
        exp_cmp = _unwrap_for_compare(expected_value)
        obs_cmp = _unwrap_for_compare(observed_value)
        if exp_cmp != obs_cmp:
            is_secret = (
                key in _SECRET_DRIFT_KEYS
                or _is_secret_str(expected_value)
                or _is_secret_str(observed_value)
            )
            drift[key] = {
                "expected": "[REDACTED]" if is_secret else expected_value,
                "observed": "[REDACTED]" if is_secret else observed_value,
            }
    return drift


def _port_value(value: Any) -> Any:
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            return int(stripped)
    return value


def _load_json(payload: str, *, command: str) -> Any:
    if not payload or not payload.strip():
        return []
    try:
        return json.loads(payload)
    except ValueError as exc:
        raise CapabilityError(
            reason=f"Commander returned non-JSON from `{command}`",
            next_action="upgrade Commander to a version that supports --format json",
        ) from exc


def _entry_uid_by_name(entries: Any, name: str) -> str | None:
    if not isinstance(entries, list):
        raise CapabilityError(
            reason="Commander returned non-array JSON while resolving folder entries",
            next_action="upgrade Commander to a version that supports --format json",
        )
    matches = [
        entry
        for entry in entries
        if isinstance(entry, dict)
        and entry.get("type") not in {"record", "app"}
        and any(
            isinstance(entry.get(key), str) and entry[key].casefold() == name.casefold()
            for key in ("name", "title")
        )
    ]
    if len(matches) > 1:
        raise OwnershipError(reason=f"ambiguous folder name '{name}'")
    if not matches:
        return None
    entry = matches[0]
    uid = entry.get("uid") or entry.get("folder_uid") or entry.get("shared_folder_uid")
    if not isinstance(uid, str) or not uid:
        raise OwnershipError(reason=f"folder '{name}' is missing a stable UID")
    return uid


def _pam_shared_folder_owner_uids(params: Any, api: Any = None) -> dict[str, str]:
    """Read explicit server owner UIDs, without Commander's cache fallbacks.

    The pinned sync_down synthesizes BOTH owner_account_uid and owner_username.
    A separate full, paginated read is necessary: an incremental response may
    omit an unchanged folder. Never mutate the session's continuation token or
    accept a missing ownerAccountUid as the current account.
    """
    from keeper_manifest.providers._commander_facade import (
        commander_module,
        keeper_api_module,
    )

    try:
        proto = commander_module("keepercommander.proto.SyncDown_pb2")
        api = api if api is not None else keeper_api_module()
        request = proto.SyncDownRequest()
        owners: dict[str, str] = {}
        tokens: set[bytes] = set()
        first = True
        while True:
            response = api.communicate_rest(
                params, request, "vault/sync_down", rs_type=proto.SyncDownResponse
            )
            if first and response.cacheStatus != proto.CLEAR:
                raise ValueError("ownership requires a full server snapshot")
            if not first and response.cacheStatus == proto.CLEAR:
                raise ValueError("shared-folder ownership snapshot reset during pagination")
            first = False
            for folder in response.sharedFolders:
                uid = urlsafe_b64encode(folder.sharedFolderUid).rstrip(b"=").decode()
                if not uid or uid in owners:
                    raise ValueError("duplicate or missing shared-folder identity")
                owners[uid] = (
                    urlsafe_b64encode(folder.ownerAccountUid).rstrip(b"=").decode()
                    if folder.ownerAccountUid
                    else ""
                )
            for removed_uid in response.removedSharedFolders:
                owners.pop(urlsafe_b64encode(removed_uid).rstrip(b"=").decode(), None)
            if not response.hasMore:
                return owners
            token = response.continuationToken
            if not token or token in tokens:
                raise ValueError("incomplete shared-folder ownership snapshot")
            tokens.add(token)
            request.continuationToken = token
    except Exception as exc:
        raise CapabilityError(
            reason="PAM scaffold authoritative server ownership is unavailable",
            next_action="require a complete server snapshot with explicit ownerAccountUid",
        ) from exc


def _assert_pam_scaffold_shared_folder(
    params: Any,
    uid: str,
    *,
    owner_uids: Mapping[str, str] | None = None,
    allow_shared_members: bool = False,
) -> None:
    """Require an owned classic shared folder (optionally permitting shared members).

    Manage permission is not ownership. Listing flags do not carry owner or
    membership authority. Cached owner UID AND username may be synthesized;
    ownership requires the independent raw server ownerAccountUid.
    """
    folders = getattr(params, "folder_cache", None)
    shared = getattr(params, "shared_folder_cache", None)
    if not isinstance(folders, Mapping) or not isinstance(shared, Mapping):
        raise CapabilityError(reason="PAM scaffold shared-folder authority is unavailable")
    node = folders.get(uid)
    cached = shared.get(uid)
    account = getattr(params, "account_uid_bytes", None)
    account_uid = (
        urlsafe_b64encode(account).rstrip(b"=").decode()
        if isinstance(account, bytes) and account
        else ""
    )
    username = str(getattr(params, "user", "") or "").casefold()
    if (
        getattr(node, "uid", None) != uid
        or getattr(node, "type", None) != "shared_folder"
        or not isinstance(cached, Mapping)
        or cached.get("shared_folder_uid") != uid
    ):
        raise CapabilityError(reason="PAM scaffold shared-folder identity is unavailable")
    if owner_uids is None:
        owner_uids = _pam_shared_folder_owner_uids(params)
    owned = bool(account_uid and owner_uids.get(uid) == account_uid)
    # Cache contradictions are grounds to refuse, never positive authority.
    owner_uid = cached.get("owner_account_uid")
    owner_name = str(cached.get("owner_username") or "").casefold()
    # sync_down omits these keys for zero grants (and removes them on CLEAR).
    users, teams = cached.get("users", []), cached.get("teams", [])
    has_disallowed_sharing = not allow_shared_members and (
        bool(teams)
        or any(
            not isinstance(user, Mapping)
            or not username
            or str(user.get("username") or "").casefold() != username
            or (user.get("account_uid") and user["account_uid"] != account_uid)
            for user in users
        )
    )
    if (
        not owned
        or (owner_uid and owner_uid != account_uid)
        or (owner_name and owner_name != username)
        or not isinstance(users, list)
        or not isinstance(teams, list)
        or has_disallowed_sharing
    ):
        raise OwnershipError(
            reason="PAM scaffold folder is foreign, shared, or ownership is unproven"
        )
    # A locally owned folder placed inside somebody else's shared tree is not
    # a private scaffold either. Detect missing ancestors and cycles as well.
    seen = {uid}
    unknown_parent = object()
    parent = getattr(node, "parent_uid", unknown_parent)
    while parent is not None and parent != "":
        if not isinstance(parent, str):
            raise OwnershipError(reason="PAM scaffold folder ancestry is unproven")
        ancestor = folders.get(parent)
        if (
            parent in seen
            or getattr(ancestor, "uid", None) != parent
            or getattr(ancestor, "type", None) != "user_folder"
        ):
            raise OwnershipError(reason="PAM scaffold folder has a shared or unproven ancestor")
        seen.add(parent)
        parent = getattr(ancestor, "parent_uid", unknown_parent)


def _assert_pam_discovery_folder(
    params: Any,
    uid: str,
    *,
    owner_uids: Mapping[str, str] | None = None,
    allow_shared_members: bool = False,
) -> None:
    """Prove a read scope and its ancestry, including cached path ambiguity."""
    folders = getattr(params, "folder_cache", None)
    if not isinstance(folders, Mapping):
        raise CapabilityError(reason="PAM discovery native folder authority unavailable")
    seen: set[str] = set()
    unknown_parent = object()
    while uid:
        node = folders.get(uid)
        name = getattr(node, "name", None)
        kind = getattr(node, "type", None)
        if (
            uid in seen
            or getattr(node, "uid", None) != uid
            or not isinstance(name, str)
            or not name
            or kind not in {"user_folder", "shared_folder", "shared_folder_folder"}
        ):
            raise CapabilityError(reason="PAM discovery folder identity or ancestry unavailable")
        seen.add(uid)
        if kind == "shared_folder":
            _assert_pam_scaffold_shared_folder(
                params,
                uid,
                owner_uids=owner_uids,
                allow_shared_members=allow_shared_members,
            )
        shared_uid = getattr(node, "shared_folder_uid", None)
        if kind == "shared_folder_folder":
            if not isinstance(shared_uid, str) or not shared_uid:
                raise CapabilityError(reason="PAM discovery shared-folder root unavailable")
            _assert_pam_scaffold_shared_folder(
                params,
                shared_uid,
                owner_uids=owner_uids,
                allow_shared_members=allow_shared_members,
            )
        raw_parent = getattr(node, "parent_uid", unknown_parent)
        if raw_parent is not None and not isinstance(raw_parent, str):
            raise CapabilityError(reason="PAM discovery parent identity unavailable")
        parent = raw_parent or (shared_uid if kind == "shared_folder_folder" else "")
        if not isinstance(parent, str):
            raise CapabilityError(reason="PAM discovery parent identity unavailable")
        siblings = [
            candidate
            for candidate in folders.values()
            if (
                getattr(candidate, "parent_uid", None)
                or (
                    getattr(candidate, "shared_folder_uid", None)
                    if getattr(candidate, "type", None) == "shared_folder_folder"
                    else ""
                )
            )
            == parent
            and str(getattr(candidate, "name", "")).casefold() == name.casefold()
        ]
        if len(siblings) != 1:
            raise OwnershipError(reason=f"ambiguous PAM discovery folder '{name}'")
        uid = parent


_TYPED_FIELD_SINGLE_OBJECT = frozenset({"pamRemoteBrowserSettings"})


def _coalesce_pam_remote_browser_url(payload: dict[str, Any]) -> None:
    """Map Commander's ``rbiUrl`` field onto manifest ``url``.

    `keeper get` exposes the RBI target as field type ``rbiUrl``; the
    declarative schema uses top-level ``url``. Without this, post-apply
    discover/plan reports ``url: null`` vs the manifest and live smoke
    never reaches a clean re-plan.
    """
    current = payload.get("url")
    if isinstance(current, str) and current.strip():
        return
    alt = payload.get("rbiUrl")
    if isinstance(alt, str) and alt.strip():
        payload["url"] = alt.strip()
    elif isinstance(alt, list) and alt and isinstance(alt[0], str) and alt[0].strip():
        payload["url"] = alt[0].strip()


_RBI_CLIPBOARD_BUFFER_BYTES_TO_LABEL: dict[int, str] = {
    262144: "256kb",
    1048576: "1mb",
    10485760: "10mb",
    52428800: "50mb",
}


def _merge_pam_remote_browser_from_get_payload(payload: dict[str, Any]) -> None:
    """Lift Commander typed ``pamRemoteBrowserSettings`` into manifest ``pam_settings`` shape."""
    rbs = payload.pop("pamRemoteBrowserSettings", None)
    if not isinstance(rbs, dict):
        return
    conn = rbs.get("connection")
    if not isinstance(conn, dict) or not conn:
        return
    out: dict[str, Any] = {}
    mapping = (
        ("httpCredentialsUid", "autofill_credentials_uid_ref"),
        ("autofillTargets", "autofill_targets"),
        ("protocol", "protocol"),
        ("allowUrlManipulation", "allow_url_manipulation"),
        ("allowSupplyUser", "allow_supply_user"),
        ("ignoreInitialSslCert", "ignore_server_cert"),
        ("allowedUrlPatterns", "allowed_url_patterns"),
        ("allowedResourceUrlPatterns", "allowed_resource_url_patterns"),
        ("recordingIncludeKeys", "recording_include_keys"),
        ("disableCopy", "disable_copy"),
        ("disablePaste", "disable_paste"),
    )
    for src, dst in mapping:
        if src not in conn:
            continue
        val = conn[src]
        if val is None or val == "":
            continue
        out[dst] = val
    if "clipboardBufferSize" in conn:
        cbs_raw = conn["clipboardBufferSize"]
        if isinstance(cbs_raw, int) and not isinstance(cbs_raw, bool):
            mapped_cbs = _RBI_CLIPBOARD_BUFFER_BYTES_TO_LABEL.get(cbs_raw)
            if mapped_cbs is not None:
                out["clipboard_buffer_size"] = mapped_cbs
        elif isinstance(cbs_raw, str) and cbs_raw.strip():
            s = cbs_raw.strip().lower()
            if s.isdigit() and int(s) in _RBI_CLIPBOARD_BUFFER_BYTES_TO_LABEL:
                out["clipboard_buffer_size"] = _RBI_CLIPBOARD_BUFFER_BYTES_TO_LABEL[int(s)]
            elif s in ("256kb", "1mb", "10mb", "50mb", "default"):
                out["clipboard_buffer_size"] = s
    if out:
        normalize_rbi_connection_dict_inplace(out)
        pam = payload.setdefault("pam_settings", {})
        pam["connection"] = out


def _merge_rbi_dag_options_into_pam_settings(
    pam_settings: dict[str, Any],
    *,
    connections: str | None,
    session_recording: str | None,
) -> None:
    """Map TunnelDAG ``allowedSettings`` tri-states onto manifest ``pam_settings.options``.

    Commander persists RBI toggles on the DAG vertex; ``discover`` merges them
    here so diff/plan see the same shape as the manifest after post-import tuning.
    """
    opts = pam_settings.setdefault("options", {})
    if connections and connections != "default":
        opts["remote_browser_isolation"] = connections
    if session_recording and session_recording != "default":
        opts["graphical_session_recording"] = session_recording


def _valid_record_revision(value: Any) -> int | None:
    """Return a positive integer record revision, or None when absent or invalid."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _cached_record_revision(params: Any, keeper_uid: str) -> int | None:
    """Read a record's revision from Commander's synced ``record_cache``."""
    cache = getattr(params, "record_cache", None)
    if not isinstance(cache, Mapping):
        return None
    entry = cache.get(keeper_uid)
    if not isinstance(entry, Mapping):
        return None
    return _valid_record_revision(entry.get("revision"))


def _record_from_get(item: dict[str, Any], *, listing_entry: dict[str, Any]) -> LiveRecord | None:
    keeper_uid = (
        item.get("record_uid")
        or item.get("uid")
        or item.get("keeper_uid")
        or listing_entry.get("uid")
    )
    if not keeper_uid:
        return None

    title = _title_from_item(item)
    payload = _payload_from_get(item)
    if title == "":
        payload["_note"] = "empty title"

    resource_type, legacy_type_fallback = _resource_type_from_get(item, listing_entry=listing_entry)
    if not resource_type:
        return None
    if legacy_type_fallback:
        payload["_legacy_type_fallback"] = True

    if resource_type == "pamRemoteBrowser":
        _merge_pam_remote_browser_from_get_payload(payload)
        _coalesce_pam_remote_browser_url(payload)

    marker_raw = _extract_marker_field(item)
    marker = decode_marker(marker_raw)
    return LiveRecord(
        keeper_uid=keeper_uid,
        title=title,
        resource_type=resource_type,
        folder_uid=listing_entry.get("folder_uid"),
        payload=payload,
        marker=marker,
    )


def _payload_from_get(item: dict[str, Any]) -> dict[str, Any]:
    payload = {k: v for k, v in item.items() if k not in {"record_uid"}}
    for field in item.get("fields") or []:
        if not isinstance(field, dict):
            continue
        payload.update(_canonical_payload_from_field(field))
    for field in item.get("custom") or []:
        if not isinstance(field, dict):
            continue
        payload.update(_canonical_payload_from_field(field))
    return payload


_FIELD_LABEL_ALIASES = {
    "operatingSystem": "operating_system",
    "sslVerification": "ssl_verification",
    "instanceId": "instance_id",
    "instanceName": "instance_name",
    "providerGroup": "provider_group",
    "providerRegion": "provider_region",
    # pamDatabase fields returned as camelCase labels by Commander
    "databaseType": "database_type",
    "databaseId": "database_id",
    # pamDirectory fields returned as camelCase labels by Commander
    "directoryType": "directory_type",
    "directoryId": "directory_id",
    "domainName": "domain_name",
    "alternativeIPs": "alternative_ips",
    "userMatch": "user_match",
    "useSSL": "use_ssl",
    # pamUser fields
    "distinguishedName": "distinguished_name",
    "connectDatabase": "connect_database",
}
_FIELD_LABEL_ALIASES_BY_NORM = {
    norm_field_name(key): value for key, value in _FIELD_LABEL_ALIASES.items()
}


def _canonical_payload_from_field(field: dict[str, Any]) -> dict[str, Any]:
    field_type = field.get("type")
    values = field.get("value")
    if not field_type or not isinstance(values, list):
        return {}
    if field_name_matches(field_type, "host") or field_name_matches(field_type, "pamHostname"):
        return _host_payload(values)
    label = field.get("label") or ""
    if not values:
        return {}
    value = values[0] if len(values) == 1 else values
    raw_key = label or field_type
    key = (
        _FIELD_LABEL_ALIASES.get(raw_key)
        or _FIELD_LABEL_ALIASES_BY_NORM.get(norm_field_name(raw_key))
        or raw_key
    )
    if field_type in _TYPED_FIELD_SINGLE_OBJECT:
        if isinstance(value, dict):
            return {str(field_type): value}
        return {}
    if key == "alternative_ips" and isinstance(value, str):
        return {key: [line.strip() for line in value.splitlines() if line.strip()]}
    if isinstance(value, (str, int, float, bool)):
        return {key: value}
    return {}


def _host_payload(values: list[Any]) -> dict[str, Any]:
    if len(values) != 1 or not isinstance(values[0], dict):
        return {}
    value = values[0]
    payload: dict[str, Any] = {}
    for key, item in value.items():
        if field_name_matches(key, "hostName") and item is not None:
            payload["host"] = item
        if field_name_matches(key, "port") and item is not None:
            payload["port"] = item
    return payload


def _resource_type_from_get(
    item: dict[str, Any], *, listing_entry: dict[str, Any]
) -> tuple[str | None, bool]:
    resource_type = item.get("type")
    if resource_type:
        return resource_type, False
    resource_type = _type_from_listing_details(listing_entry.get("details"))
    if resource_type:
        return resource_type, False
    resource_type = _kind_from_collection(item.get("collection", ""))
    if resource_type:
        item.setdefault("type", resource_type)
        return resource_type, True
    return None, False


def _type_from_listing_details(details: Any) -> str | None:
    if not isinstance(details, str):
        return None
    prefix = "Type:"
    if not details.startswith(prefix):
        return None
    tail = details[len(prefix) :].strip()
    if not tail:
        return None
    return tail.split(",", 1)[0].strip() or None


def _title_from_item(item: dict[str, Any]) -> str:
    for key in ("title", "record_title", "name"):
        value = item.get(key)
        if value is not None:
            return value
    return ""


def _kind_from_collection(collection: str) -> str | None:
    return {
        "users": "pamUser",
        "pam_configurations": "pam_configuration",
        "gateways": "gateway",
    }.get(collection)


def _extract_marker_field(item: dict[str, Any]) -> str | dict[str, Any] | None:
    for key in ("custom_fields", "custom", "fields"):
        block = item.get(key)
        if isinstance(block, dict):
            for field_key, value in block.items():
                if is_primary_marker_label(field_key):
                    if isinstance(value, list):
                        return value[0] if value else None
                    return value
        if isinstance(block, list):
            for entry in block:
                if not isinstance(entry, dict):
                    continue
                if is_primary_marker_label(entry.get("label")) or is_primary_marker_label(
                    entry.get("name")
                ):
                    value = entry.get("value")
                    if isinstance(value, list):
                        return value[0] if value else None
                    return value
    return None


__all__ = [
    "_FIELD_LABEL_ALIASES",
    "_canonical_payload_from_field",
    "_entry_uid_by_name",
    "_extract_marker_field",
    "_field_drift",
    "_has_existing",
    "_host_payload",
    "_kind_from_collection",
    "_load_json",
    "_pam_configuration_uid_ref",
    "_parse_pam_project_args",
    "_payload_for_extend",
    "_payload_from_get",
    "_port_value",
    "_record_from_get",
    "_reference_existing_pam_configs",
    "_resource_type_from_get",
    "_secret_str_redacted_default",
    "_secret_str_unmask_default",
    "_title_from_item",
    "_type_from_listing_details",
    "_uses_reference_existing",
]
