"""Commander-driven provisioning for the SDK's first KSM application.

The bootstrap flow creates or reuses a Keeper Secrets Manager application,
shares the Commander admin record into it, generates a one-time client token,
redeems that token into a local ``ksm-config.json``, and verifies that the
resulting KSM client can see the admin record shape required by
``KsmLoginHelper``.
"""

from __future__ import annotations

import contextlib
import io
import json
import logging
import os
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import redact
from keeper_manifest.secrets.ksm import KsmSecretStore

# Placeholders to support unit test monkeypatching without circular imports at load-time
KSMCommand = None
RecordAddCommand = None
commander_api = None
LOGGER = logging.getLogger(__name__)


def _ksm_command_cls() -> Any:
    patched = globals().get("KSMCommand")
    if patched is not None:
        return patched
    from keepercommander.commands.ksm import KSMCommand as ImportedKSMCommand

    return ImportedKSMCommand


def _record_add_command_cls() -> Any:
    patched = globals().get("RecordAddCommand")
    if patched is not None:
        return patched
    from keepercommander.commands.recordv3 import RecordAddCommand as ImportedRecordAddCommand

    return ImportedRecordAddCommand


def _commander_api_module() -> Any:
    patched = globals().get("commander_api")
    if patched is not None:
        return patched
    from keepercommander import api as imported_commander_api

    return imported_commander_api


@dataclass(frozen=True)
class BootstrapResult:
    """Shape returned after a successful KSM bootstrap run.

    The result intentionally contains identifiers and paths only. It never
    contains the one-time token, KSM config JSON, or Keeper record field values.
    """

    app_uid: str
    app_name: str
    admin_record_uid: str
    config_path: str
    bus_directory_uid: str | None
    client_token_redeemed: bool
    expires_at_iso: str | None
    created_admin_record: bool
    created_bus_directory: bool


def bootstrap_ksm_application(
    *,
    params: Any,
    app_name: str,
    admin_record_uid: str | None = None,
    create_admin_record: bool = False,
    config_out: Path,
    first_access_minutes: int = 10,
    unlock_ip: bool = False,
    create_bus_directory: bool = False,
    bus_directory_title: str = "keeper-manifest-agent-bus-directory",
    overwrite: bool = False,
) -> BootstrapResult:
    """Provision a KSM application and redeemed client config for SDK login.

    ``params`` must already be an authenticated ``KeeperParams`` instance. This
    function never performs Commander login and never shells out to ``keeper``.
    Commander output is captured so one-time tokens and record values cannot
    escape through stdout or stderr.
    """

    config_path = _validate_inputs(
        app_name=app_name,
        admin_record_uid=admin_record_uid,
        create_admin_record=create_admin_record,
        config_out=config_out,
        first_access_minutes=first_access_minutes,
        overwrite=overwrite,
    )

    partial: dict[str, Any] = {
        "app_uid": None,
        "record_uid": admin_record_uid,
        "config_path": str(config_path),
    }

    admin_uid, created_admin = _resolve_admin_record(
        params=params,
        app_name=app_name,
        admin_record_uid=admin_record_uid,
        create_admin_record=create_admin_record,
        partial=partial,
    )
    partial["record_uid"] = admin_uid

    app_uid = _create_or_reuse_app(params=params, app_name=app_name, partial=partial)
    partial["app_uid"] = app_uid

    _share_record_with_app(
        params=params,
        app_uid=app_uid,
        record_uid=admin_uid,
        editable=False,
        partial=partial,
    )

    bus_uid: str | None = None
    created_bus = False
    if create_bus_directory:
        bus_uid, created_bus = _create_or_reuse_bus_directory(
            params=params,
            title=bus_directory_title,
            partial=partial,
        )
        _share_record_with_app(
            params=params,
            app_uid=app_uid,
            record_uid=bus_uid,
            editable=True,
            partial=partial,
        )

    _sync_down(params=params, partial=partial)

    token = _generate_one_time_token(
        params=params,
        app_uid=app_uid,
        first_access_minutes=first_access_minutes,
        unlock_ip=unlock_ip,
        partial=partial,
    )

    _redeem_one_time_token(
        token=token, config_path=config_path, overwrite=overwrite, partial=partial
    )
    _verify_redeemed_config(config_path=config_path, admin_record_uid=admin_uid, partial=partial)

    expires_at = None
    if first_access_minutes > 0:
        expires_at = (datetime.now(UTC) + timedelta(minutes=first_access_minutes)).isoformat(
            timespec="seconds"
        )

    return BootstrapResult(
        app_uid=app_uid,
        app_name=app_name,
        admin_record_uid=admin_uid,
        config_path=str(config_path),
        bus_directory_uid=bus_uid,
        client_token_redeemed=True,
        expires_at_iso=expires_at,
        created_admin_record=created_admin,
        created_bus_directory=created_bus,
    )


def _validate_inputs(
    *,
    app_name: str,
    admin_record_uid: str | None,
    create_admin_record: bool,
    config_out: Path,
    first_access_minutes: int,
    overwrite: bool,
) -> Path:
    if not app_name or not app_name.strip():
        raise CapabilityError(
            reason="KSM bootstrap app_name must be non-empty",
            next_action="pass --app-name with a non-empty application name",
        )
    if "/" in app_name or "\\" in app_name:
        raise CapabilityError(
            reason="KSM bootstrap app_name must not contain path separators",
            next_action="choose an application name, not a filesystem path",
        )
    if len(app_name) > 64:
        raise CapabilityError(
            reason="KSM bootstrap app_name must be 64 characters or fewer",
            next_action="choose a shorter --app-name",
        )
    if bool(admin_record_uid) == create_admin_record:
        raise CapabilityError(
            reason="KSM bootstrap requires exactly one of admin_record_uid or create_admin_record",
            next_action="pass --admin-record-uid UID or --create-admin-record, but not both",
        )
    if first_access_minutes < 0:
        raise CapabilityError(
            reason="KSM bootstrap first_access_minutes must be non-negative",
            next_action="pass --first-access-minutes between 0 and 1440",
        )

    config_path = Path(config_out).expanduser()
    if not config_path.parent.is_dir():
        raise CapabilityError(
            reason=f"KSM bootstrap config parent does not exist: {config_path.parent}",
            next_action="create the parent directory or choose a different --config-out path",
        )
    if config_path.exists() and not overwrite:
        raise CapabilityError(
            reason=f"KSM bootstrap config already exists at {config_path}",
            next_action="pass --overwrite or choose a different --config-out path",
        )
    return config_path


def _resolve_admin_record(
    *,
    params: Any,
    app_name: str,
    admin_record_uid: str | None,
    create_admin_record: bool,
    partial: dict[str, Any],
) -> tuple[str, bool]:
    if admin_record_uid:
        _sync_down(params=params, partial=partial)
        if not _record_cache_entry(params, admin_record_uid):
            raise CapabilityError(
                reason=f"admin record {admin_record_uid[:6]}... not found in the logged-in vault",
                next_action="verify --admin-record-uid belongs to the authenticated Keeper account",
                context=dict(partial),
            )
        if not _record_is_owned(params, admin_record_uid):
            raise CapabilityError(
                reason=f"admin record {admin_record_uid[:6]}... is not proven owned by this account",
                next_action="use an admin record owned by the logged-in account",
                context=dict(partial),
            )
        return admin_record_uid, False

    if not create_admin_record:
        raise CapabilityError(
            reason="KSM bootstrap cannot resolve an admin record",
            next_action="pass --admin-record-uid UID or --create-admin-record",
            context=dict(partial),
        )

    record_data = {
        "type": "login",
        "title": f"{app_name} admin login",
        "fields": [
            {"type": "login", "value": [""]},
            {"type": "password", "value": [""]},
            {"type": "oneTimeCode", "value": [""]},
        ],
        "custom": [],
    }
    return _create_record(params=params, record_data=record_data, partial=partial), True


def _create_or_reuse_app(*, params: Any, app_name: str, partial: dict[str, Any]) -> str:
    ksm_command = _ksm_command_cls()

    _sync_down(params=params, partial=partial)
    app_candidates = getattr(ksm_command, "_app_record_candidates", None)
    if callable(app_candidates):
        matching_uids = {str(uid) for uid, *_ in app_candidates(params, app_name) if uid}
    else:
        matching_uids = {
            str(entry.get("record_uid") or uid)
            for uid, entry in (getattr(params, "record_cache", {}) or {}).items()
            if isinstance(entry, dict)
            and entry.get("version") == 5
            and _record_data(entry).get("title", "").casefold() == app_name.casefold()
        }
    if len(matching_uids) > 1:
        raise CapabilityError(
            reason=f"multiple KSM applications match {app_name!r}",
            next_action="choose a unique application name and retry bootstrap",
            context=dict(partial),
        )
    if matching_uids:
        uid = next(iter(matching_uids))
        if not _record_is_owned(params, uid):
            raise CapabilityError(
                reason=f"KSM application {app_name!r} is not proven owned by this account",
                next_action="use an application owned by the logged-in account",
                context=dict(partial),
            )
        LOGGER.info("KSM bootstrap selected uid=%s type=app owner=current-account", uid)
        return uid
    # Commander may resolve an app from an inventory this cache cannot inspect.
    # Never treat that as proof the name is available or belongs to this account.
    if ksm_command.get_app_record(params, app_name):
        raise CapabilityError(
            reason=f"KSM application {app_name!r} cannot be ownership-verified",
            next_action="inspect application ownership in Keeper and use a unique name",
            context=dict(partial),
        )

    try:
        result = _quiet_call(
            ksm_command.add_new_v5_app,
            params,
            app_name,
            False,
            "json",
        )
    except Exception as exc:
        raise _bootstrap_error(
            "creating KSM application failed",
            "verify the authenticated Keeper account can create KSM applications",
            partial,
            exc,
        ) from exc

    app_uid = _app_uid_from_create_result(result)
    if not app_uid:
        raise CapabilityError(
            reason=f"KSM application {app_name!r} create did not return an application UID",
            next_action="inspect the new application in Keeper; never resolve a created app by name",
            context=dict(partial),
        )

    _sync_down(params=params, partial={**partial, "app_uid": app_uid})
    LOGGER.info("KSM bootstrap created uid=%s type=app owner=current-account", app_uid)
    return app_uid


def _share_record_with_app(
    *,
    params: Any,
    app_uid: str,
    record_uid: str,
    editable: bool,
    partial: dict[str, Any],
) -> None:
    ksm_command = _ksm_command_cls()

    try:
        _quiet_call(ksm_command.add_app_share, params, [record_uid], app_uid, editable)
    except Exception as exc:
        raise _bootstrap_error(
            "sharing record into KSM application failed",
            "verify the record is accessible to the authenticated account and retry once after cleanup",
            partial,
            exc,
        ) from exc


def _create_or_reuse_bus_directory(
    *,
    params: Any,
    title: str,
    partial: dict[str, Any],
) -> tuple[str, bool]:
    _sync_down(params=params, partial=partial)
    existing_uid = _find_record_uid_by_title(params, title)
    if existing_uid:
        return existing_uid, False

    record_data = {
        "type": "encryptedNotes",
        "title": title,
        "fields": [],
        "custom": [{"type": "json", "label": "topics", "value": ["{}"]}],
    }
    return _create_record(params=params, record_data=record_data, partial=partial), True


def _generate_one_time_token(
    *,
    params: Any,
    app_uid: str,
    first_access_minutes: int,
    unlock_ip: bool,
    partial: dict[str, Any],
) -> str:
    ksm_command = _ksm_command_cls()

    try:
        tokens = _quiet_call(
            ksm_command.add_client,
            params,
            app_uid,
            1,
            unlock_ip,
            first_access_minutes,
            None,
            silent=True,
        )
    except Exception as exc:
        raise _bootstrap_error(
            "creating KSM client token failed",
            "remove the partial KSM app if needed, then rerun bootstrap once",
            partial,
            exc,
        ) from exc

    if not tokens or not isinstance(tokens, list):
        raise CapabilityError(
            reason="Commander did not return a KSM client token",
            next_action="verify keepercommander KSM client creation support for this tenant",
            context=dict(partial),
        )
    token = tokens[0].get("oneTimeToken") if isinstance(tokens[0], dict) else None
    if not token:
        raise CapabilityError(
            reason="Commander returned a KSM client response without a one-time token",
            next_action="verify keepercommander KSM client creation support for this tenant",
            context=dict(partial),
        )
    return str(token)


def _redeem_one_time_token(
    *,
    token: str,
    config_path: Path,
    overwrite: bool,
    partial: dict[str, Any],
) -> None:
    try:
        from keeper_secrets_manager_core import (
            SecretsManager,
        )
        from keeper_secrets_manager_core.storage import (
            FileKeyValueStorage,
        )
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keeper_secrets_manager_core is required to redeem the KSM client token: {exc}",
            next_action="pip install 'keeper-manifest[ksm]'",
            context=dict(partial),
        ) from exc

    if config_path.exists() and overwrite:
        config_path.unlink()

    # `FileKeyValueStorage` creates the config with the ambient umask (commonly
    # 0o022 -> 0o644) and writes the redeemed clientKey/appKey/privateKey into it.
    # Tightening the umask for the duration closes the window in which the file is
    # world-readable while `get_secrets()` completes its network round-trip.
    previous_umask = os.umask(0o077)
    try:
        client = _quiet_call(
            SecretsManager, token=token, config=FileKeyValueStorage(str(config_path))
        )
        _quiet_call(client.get_secrets)
    except Exception as exc:
        raise _bootstrap_error(
            "redeeming KSM client token failed",
            "discard the partial config, then rerun bootstrap with --overwrite after cleanup",
            partial,
            exc,
        ) from exc
    finally:
        os.umask(previous_umask)
        # Restrict to owner-read/write; umask cannot be relied upon across all host
        # environments. This runs in `finally` because a *failed* redemption still
        # leaves a partial config containing redeemed key material on disk -- the
        # previous success-only chmod left that file permanently at 0o644.
        if config_path.exists():
            with contextlib.suppress(OSError):
                os.chmod(config_path, 0o600)


VERIFY_RETRY_SECONDS_ENV = "KEEPER_MANIFEST_KSM_BOOTSTRAP_VERIFY_TIMEOUT"
"""Total budget (seconds) for the post-redeem verification retry loop.

The vault-side ``add_app_share`` write and the KSM-side client fetch hit
two different services with independent caches; in practice the new KSM
client's first ``get_secrets`` call can race the share propagation. We
poll with exponential-ish backoff until the admin record's typed fields
become visible or this budget elapses. Default 20s suits typical
Commander tenants; override ``KEEPER_MANIFEST_KSM_BOOTSTRAP_VERIFY_TIMEOUT``
for slower deployments.
"""


def _verify_redeemed_config(
    *,
    config_path: Path,
    admin_record_uid: str,
    partial: dict[str, Any],
) -> None:
    """Verify the redeemed KSM client can read the admin record's fields.

    The ``add_app_share`` (vault) → ``add_client`` (KSM) → ``SecretsManager
    (token=...)`` (KSM client) chain crosses a service boundary. The new
    client's first fetch can race the share propagation; we poll with
    bounded backoff so transient invisibility becomes a delay, not a
    bootstrap failure.
    """
    budget_s = _verify_budget_seconds()
    deadline = time.monotonic() + budget_s
    delay = 0.5
    last_error: Exception | None = None
    last_field_count = 0
    while True:
        try:
            store = KsmSecretStore(config_path=config_path)
            described = store.describe(admin_record_uid)
            fields = described.get("fields") or []
            last_field_count = len(fields)
            if last_field_count >= 3:
                return
            last_error = CapabilityError(
                reason="redeemed KSM config cannot see the expected admin record fields",
                next_action="verify the admin record has login/password/oneTimeCode and app sharing succeeded",
            )
        except CapabilityError as exc:
            last_error = exc
        except Exception as exc:  # noqa: BLE001 - intentional broad catch: retry loop captures transient provider errors
            last_error = exc
        if time.monotonic() + delay > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2.0, 4.0)

    if isinstance(last_error, CapabilityError):
        raise CapabilityError(
            reason=(
                f"KSM config verification failed after {budget_s:.0f}s "
                f"(observed {last_field_count} fields): {last_error.reason}"
            ),
            next_action=(
                "remove any partial KSM app if desired, then rerun bootstrap with --overwrite; "
                f"raise {VERIFY_RETRY_SECONDS_ENV} if your tenant needs longer share-propagation"
            ),
            context=dict(partial),
        ) from last_error
    raise _bootstrap_error(
        f"KSM config verification failed after {budget_s:.0f}s",
        (
            "remove any partial KSM app if desired, then rerun bootstrap with --overwrite; "
            f"raise {VERIFY_RETRY_SECONDS_ENV} if your tenant needs longer share-propagation"
        ),
        partial,
        last_error
        if last_error is not None
        else RuntimeError("verification loop exited without an error"),
    )


def _verify_budget_seconds() -> float:
    """Read the verification timeout budget; clamp to a safe range."""
    raw = os.environ.get(VERIFY_RETRY_SECONDS_ENV, "")
    if not raw:
        return 20.0
    try:
        value = float(raw)
    except ValueError:
        return 20.0
    if value < 0.0:
        return 0.0
    if value > 300.0:
        return 300.0
    return value


_BOOTSTRAP_FOLDER_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _validate_owned_user_folder(
    params: Any,
    folder_uid: str,
    *,
    partial: dict[str, Any],
) -> str:
    candidate = folder_uid.strip()
    if not _BOOTSTRAP_FOLDER_UID_RE.fullmatch(candidate):
        raise CapabilityError(
            reason="KSM bootstrap folder_uid must be a canonical 22-character Keeper UID",
            next_action="pass an owned user folder UID or omit folder_uid to create at vault root",
            context=dict(partial),
        )
    shared_cache = getattr(params, "shared_folder_cache", None) or {}
    folder_cache = getattr(params, "folder_cache", None)
    if (
        not isinstance(folder_cache, Mapping)
        or candidate not in folder_cache
        or (isinstance(shared_cache, Mapping) and candidate in shared_cache)
    ):
        raise CapabilityError(
            reason=f"KSM bootstrap folder {candidate[:6]}... is not an owned user folder",
            next_action="use an owned user folder UID or omit folder_uid to create at vault root",
            context=dict(partial),
        )
    seen: set[str] = set()
    cur: str | None = candidate
    while cur:
        if cur in seen:
            raise CapabilityError(
                reason="KSM bootstrap folder hierarchy contains a cycle",
                next_action="inspect the vault folder hierarchy before retrying bootstrap",
                context=dict(partial),
            )
        seen.add(cur)
        node = folder_cache.get(cur)
        node_type = getattr(node, "type", None)
        if node is None or node_type != "user_folder":
            raise CapabilityError(
                reason=f"KSM bootstrap folder {candidate[:6]}... is inside a shared or non-user folder",
                next_action="use an owned user folder at vault root or omit folder_uid",
                context=dict(partial),
            )
        if isinstance(shared_cache, Mapping) and cur in shared_cache:
            raise CapabilityError(
                reason=f"KSM bootstrap folder {candidate[:6]}... resolves inside a shared folder",
                next_action="use an owned user folder at vault root or omit folder_uid",
                context=dict(partial),
            )
        parent = getattr(node, "parent_uid", None)
        cur = str(parent) if parent not in (None, "") else None
    return candidate


def _record_is_in_shared_folder(params: Any, record_uid: str) -> bool:
    shared_cache = getattr(params, "shared_folder_cache", None)
    if isinstance(shared_cache, Mapping):
        for sf_uid, sf_entry in shared_cache.items():
            if isinstance(sf_entry, Mapping):
                for rec in sf_entry.get("records") or ():
                    r_uid = rec.get("record_uid") if isinstance(rec, Mapping) else rec
                    if r_uid == record_uid:
                        return True
            sub_records = (getattr(params, "subfolder_record_cache", None) or {}).get(sf_uid)
            if sub_records and record_uid in sub_records:
                return True
    folder_cache = getattr(params, "folder_cache", None)
    sub_cache = getattr(params, "subfolder_record_cache", None)
    if isinstance(folder_cache, Mapping) and isinstance(sub_cache, Mapping):
        for f_uid, rec_uids in sub_cache.items():
            if not f_uid or not rec_uids or record_uid not in rec_uids:
                continue
            node = folder_cache.get(f_uid)
            if getattr(node, "type", None) in {"shared_folder", "shared_folder_folder"}:
                return True
    return False


def _create_record(
    *,
    params: Any,
    record_data: dict[str, Any],
    partial: dict[str, Any],
    folder_uid: str | None = None,
) -> str:
    record_add_command = _record_add_command_cls()
    target_folder = (
        _validate_owned_user_folder(params, folder_uid, partial=partial)
        if folder_uid is not None
        else None
    )

    had_current_folder = hasattr(params, "current_folder")
    prev_current_folder = getattr(params, "current_folder", None)
    try:
        # Never inherit an ambient `params.current_folder` (which may point at a
        # shared folder and encrypt bootstrap records under the shared folder key).
        if had_current_folder or prev_current_folder is not None:
            params.current_folder = None
        uid = _quiet_call(
            record_add_command().execute,
            params,
            data=json.dumps(record_data),
            force=False,
            folder=target_folder,
            attach=[],
        )
    except CapabilityError:
        raise
    except Exception as exc:
        raise _bootstrap_error(
            "creating Keeper vault record failed",
            "verify the authenticated account can create vault records",
            partial,
            exc,
        ) from exc
    finally:
        if had_current_folder:
            params.current_folder = prev_current_folder
        elif hasattr(params, "current_folder"):
            with contextlib.suppress(AttributeError):
                delattr(params, "current_folder")
    if not uid:
        raise CapabilityError(
            reason=f"Commander did not return a UID for record {record_data.get('title')!r}",
            next_action="verify keepercommander record-add support for this tenant",
            context=dict(partial),
        )
    uid_str = str(uid)
    _sync_down(params=params, partial={**partial, "record_uid": uid_str})
    if _record_is_in_shared_folder(params, uid_str):
        raise CapabilityError(
            reason=f"bootstrap record {uid_str[:6]}... was placed inside a shared folder",
            next_action="remove the shared bootstrap record and rerun with a clean root session",
            context={**partial, "record_uid": uid_str},
        )
    return uid_str


def _sync_down(*, params: Any, partial: dict[str, Any]) -> None:
    commander_api_mod = _commander_api_module()

    try:
        _quiet_call(commander_api_mod.sync_down, params)
    except Exception as exc:
        raise _bootstrap_error(
            "Commander sync_down failed",
            "refresh the source Commander session, then rerun bootstrap once",
            partial,
            exc,
        ) from exc


def _record_cache_entry(params: Any, uid: str) -> Any | None:
    cache = getattr(params, "record_cache", {}) or {}
    if uid in cache:
        return cache[uid]
    for value in cache.values():
        if isinstance(value, dict) and value.get("record_uid") == uid:
            return value
    return None


def _find_record_uid_by_title(params: Any, title: str) -> str | None:
    matches: set[str] = set()
    for entry in (getattr(params, "record_cache", {}) or {}).values():
        if not isinstance(entry, dict) or entry.get("version") == 5:
            continue
        data = _record_data(entry)
        if data.get("title") == title:
            uid = str(entry.get("record_uid") or "")
            if uid:
                matches.add(uid)
    if len(matches) > 1:
        raise CapabilityError(
            reason=f"multiple records match bootstrap title {title!r}",
            next_action="use a unique bus directory title before sharing records",
        )
    match_uid = next(iter(matches), None)
    if match_uid and not _record_is_owned(params, match_uid):
        raise CapabilityError(
            reason=f"bootstrap record {title!r} is not proven owned by this account",
            next_action="use a record owned by the logged-in account",
        )
    if match_uid:
        LOGGER.info(
            "KSM bootstrap selected uid=%s type=encryptedNotes owner=current-account", match_uid
        )
    return match_uid


def _record_is_owned(params: Any, uid: str) -> bool:
    """An app/record title is not ownership proof; require server cache evidence."""
    owner_cache = getattr(params, "record_owner_cache", {}) or {}
    owner_info = owner_cache.get(uid) if isinstance(owner_cache, dict) else None
    return getattr(owner_info, "owner", None) is True


def _record_data(entry: dict[str, Any]) -> dict[str, Any]:
    raw = entry.get("data_unencrypted") or "{}"
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    try:
        data = json.loads(raw)
    except Exception:  # noqa: BLE001 - intentional broad catch: corrupt metadata fallback
        return {}
    return data if isinstance(data, dict) else {}


def _app_uid_from_create_result(result: Any) -> str:
    if not result:
        return ""
    if isinstance(result, bytes):
        result = result.decode("utf-8")
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except json.JSONDecodeError:
            return ""
    if isinstance(result, dict):
        return str(result.get("app_uid") or "")
    return ""


def _quiet_call(func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        return func(*args, **kwargs)


def _bootstrap_error(
    reason: str,
    next_action: str,
    partial: dict[str, Any],
    exc: Exception,
) -> CapabilityError:
    detail = str(redact(f"{reason}: {type(exc).__name__}: {exc}"))
    return CapabilityError(reason=detail, next_action=next_action, context=dict(partial))
