"""Handler for the ``keeper-privileged-access.v1`` Commander resource family.

Holds the Commander-touching privileged-access discovery and apply logic
previously carried by
:mod:`keeper_manifest.providers._commander_mixins.workflow_epm_privileged`.
All provider state and cross-method dispatch can be constructor-injected as
callables on :class:`PrivilegedAccessHandler` or invoked via the module-level
compatibility entrypoints.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from keeper_manifest.core.canonical_ref import canonical_ref_key
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)
from keeper_manifest.providers.commander_cli import _plan_changes, _source_dict

_DEFAULT_ENSURE_COMMANDER_VERSION = _ensure_keepercommander_version_for_apply

_PRIVILEGED_ACCESS_COMMAND_MODULE = "keepercommander.commands.pam_cloud.pam_privileged_access"
_UPGRADE_KEEPERCOMMANDER = (
    "upgrade keepercommander to 18.0.0+ and verify Commander session permissions"
)


def _privileged_access_dry_run_outcome(
    change: Change, kwargs: Mapping[str, Any], action: str
) -> ApplyOutcome:
    """Build a dry-run ApplyOutcome for privileged-access verb blocks."""
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=change.keeper_uid or "",
        action="would_apply",
        details={"dry_run": True, "would": action, "kwargs": dict(kwargs)},
    )


def _privileged_access_norm(value: Any) -> str:
    return str(value or "").strip().casefold()


def _privileged_access_config_uid(value: Any) -> str:
    return str(value or "").removeprefix("keeper-vault:records:").strip()


def _privileged_access_first(row: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return value
    return None


def _privileged_access_user_name(row: Mapping[str, Any] | Any) -> str:
    if isinstance(row, Mapping):
        value = _privileged_access_first(
            row,
            "principal",
            "username",
            "user",
            "login",
            "email",
            "name",
            "idp_user_id",
            "id",
        )
        return "" if value in (None, "") else str(value)
    return "" if row in (None, "") else str(row)


def _privileged_access_group_name(row: Mapping[str, Any]) -> str:
    value = _privileged_access_first(row, "name", "group", "group_name", "group_id", "id")
    return "" if value in (None, "") else str(value)


def _privileged_access_keeper_uid(row: Mapping[str, Any]) -> str | None:
    value = _privileged_access_first(
        row,
        "keeper_uid",
        "record_uid",
        "user_record_uid",
        "group_uid",
        "group_id",
        "id",
    )
    return None if value in (None, "") else str(value)


def _privileged_access_idp_user_id(row: Mapping[str, Any]) -> str | None:
    value = _privileged_access_first(row, "idp_user_id", "user_id", "id")
    return _native_id(value)


def _privileged_str_list(val: Any) -> list[str]:
    """Normalize string or sequence of strings into a stripped, deduplicated list."""
    if val is None:
        return []
    if isinstance(val, str):
        items = val.split(",") if "," in val else [val]
    elif isinstance(val, (list, tuple, set)):
        items = [str(item) for item in val if item is not None]
    else:
        return []
    out: list[str] = []
    for item in items:
        cleaned = str(item).strip()
        if cleaned and cleaned not in out:
            out.append(cleaned)
    return out


def _privileged_bool(val: Any, default: bool = False) -> bool:
    """Coerce boolean or common boolean strings into a bool."""
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        norm = val.strip().casefold()
        if norm in {"true", "1", "yes", "on", "y"}:
            return True
        if norm in {"false", "0", "no", "off", "n"}:
            return False
    return default


def _privileged_int(val: Any, default: int | None = None) -> int | None:
    """Coerce int or numeric string to int, returning default on bool or invalid input."""
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        stripped = val.strip()
        if not stripped:
            return default
        try:
            return int(stripped)
        except ValueError:
            return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _privileged_dict(val: Any) -> dict[str, Any]:
    """Return a shallow dict copy for Mapping inputs or {} otherwise."""
    if isinstance(val, Mapping):
        return dict(val)
    return {}


_PRIVILEGED_RESOURCE_TYPE_MAP: dict[str, str] = {
    "pam_directory": "directory",
    "pamdirectory": "directory",
    "directory": "directory",
    "dir": "directory",
    "pam_machine": "machine",
    "pammachine": "machine",
    "machine": "machine",
    "pam_database": "database",
    "pamdatabase": "database",
    "database": "database",
    "db": "database",
    "pam_user": "user",
    "pamuser": "user",
    "user": "user",
    "privileged_user": "privileged_user",
    "privileged_group": "privileged_group",
    "privileged_group_membership": "privileged_group_membership",
}


def _normalize_privileged_resource_type(val: Any) -> str:
    """Normalize privileged-access resource type aliases or raise ValueError."""
    norm = str(val or "").strip().casefold()
    if norm in _PRIVILEGED_RESOURCE_TYPE_MAP:
        return _PRIVILEGED_RESOURCE_TYPE_MAP[norm]
    raise ValueError(f"Unsupported privileged resource type: {val!r}")


def _privileged_access_rows_from_value(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, Mapping):
        for key in ("users", "groups", "rows", "result", "data"):
            if key in value:
                value = value[key]
                break
        if isinstance(value, Mapping):
            value = list(value.values())
    if not isinstance(value, Sequence) or isinstance(value, str | bytes | bytearray):
        raise _identity_error("unreadable native privileged-access inventory")
    if any(not isinstance(row, Mapping) for row in value):
        raise _identity_error("unreadable native privileged-access inventory row")
    return [dict(row) for row in value]


_collect_privileged_rows = _privileged_access_rows_from_value


def _privileged_access_rows_from_command_output(
    result: Any,
    stdout: str,
    *,
    command_label: str,
) -> list[dict[str, Any]]:
    if isinstance(result, str):
        raw = result.strip()
    elif result is not None:
        return _privileged_access_rows_from_value(result)
    else:
        raw = stdout.strip()
    if not raw or raw.lower() == "no groups found.":
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CapabilityError(
            reason=f"Commander {command_label} returned non-JSON output: {exc.msg}",
            resource_type="privileged_access",
            next_action="run the pam access list command with JSON output and verify Commander",
            context={"stdout": raw[:500]},
        ) from exc
    return _privileged_access_rows_from_value(parsed)


def _privileged_access_command_rows(
    command_cls: Any,
    params: Any,
    *,
    command_label: str,
    kwargs: dict[str, Any],
) -> list[dict[str, Any]]:
    buf_out = io.StringIO()
    with contextlib.redirect_stdout(buf_out):
        result = command_cls().execute(params, **kwargs)
    return _privileged_access_rows_from_command_output(
        result,
        buf_out.getvalue(),
        command_label=command_label,
    )


def _privileged_access_config_uids(manifest_source: Any) -> list[str]:
    data = _source_dict(manifest_source)
    default = _privileged_access_config_uid(
        data.get("pam_configuration_uid_ref") or data.get("pam_config_uid")
    )
    config_uids: list[str] = []
    if default:
        config_uids.append(default)
    for row in data.get("users") or []:
        if not isinstance(row, Mapping):
            continue
        config_uid = _privileged_access_config_uid(
            row.get("pam_configuration_uid_ref") or row.get("pam_config_uid") or default
        )
        if config_uid and config_uid not in config_uids:
            config_uids.append(config_uid)
    return config_uids


def _privileged_access_desired_refs(
    manifest_source: Any,
) -> tuple[
    dict[tuple[str, str], str],
    dict[str, str],
    dict[tuple[str, str, str], str],
]:
    data = _source_dict(manifest_source)
    default = _privileged_access_config_uid(
        data.get("pam_configuration_uid_ref") or data.get("pam_config_uid")
    )
    user_refs: dict[tuple[str, str], str] = {}
    user_principal_by_ref: dict[str, str] = {}
    user_config_by_ref: dict[str, str] = {}
    for user in data.get("users") or []:
        if not isinstance(user, Mapping):
            continue
        uid_ref = str(user.get("uid_ref") or "")
        principal = str(user.get("principal") or "")
        config_uid = _privileged_access_config_uid(
            user.get("pam_configuration_uid_ref") or user.get("pam_config_uid") or default
        )
        if uid_ref:
            user_principal_by_ref[uid_ref] = principal
            user_config_by_ref[uid_ref] = config_uid
        if principal and config_uid:
            key = (config_uid, _privileged_access_norm(principal))
            if key in user_refs:
                raise _identity_error("ambiguous desired privileged-access principal")
            user_refs[key] = uid_ref

    group_refs: dict[str, str] = {}
    group_name_by_ref: dict[str, str] = {}
    for group in data.get("groups") or []:
        if not isinstance(group, Mapping):
            continue
        uid_ref = str(group.get("uid_ref") or "")
        name = str(group.get("name") or "")
        if uid_ref:
            group_name_by_ref[uid_ref] = name
        if name:
            key_name = _privileged_access_norm(name)
            if key_name in group_refs:
                raise _identity_error("ambiguous desired privileged-access group name")
            group_refs[key_name] = uid_ref

    membership_refs: dict[tuple[str, str, str], str] = {}
    for membership in data.get("group_memberships") or []:
        if not isinstance(membership, Mapping):
            continue
        user_raw = str(membership.get("user_uid_ref") or "")
        group_raw = str(membership.get("group_uid_ref") or "")
        user_ref = canonical_ref_key(user_raw) if user_raw else ""
        group_ref = canonical_ref_key(group_raw) if group_raw else ""
        principal = user_principal_by_ref.get(user_ref, user_ref)
        group_name = group_name_by_ref.get(group_ref, group_ref)
        config_uid = user_config_by_ref.get(user_ref, default)
        if config_uid and principal and group_name:
            membership_key = (
                config_uid,
                _privileged_access_norm(principal),
                _privileged_access_norm(group_name),
            )
            if membership_key in membership_refs:
                raise _identity_error("ambiguous desired privileged-access membership")
            membership_refs[membership_key] = str(membership.get("uid_ref") or "")
    return user_refs, group_refs, membership_refs


def _privileged_access_user_ref(
    desired_user_refs: Mapping[tuple[str, str], str],
    *,
    config_uid: str,
    username: str,
) -> str:
    uid_ref = desired_user_refs.get((config_uid, _privileged_access_norm(username)))
    return uid_ref or username


def _privileged_access_group_ref(
    desired_group_refs: Mapping[str, str],
    *,
    name: str,
    group_id: str,
) -> str:
    uid_ref = desired_group_refs.get(_privileged_access_norm(name))
    return uid_ref or name or group_id


def _privileged_access_full_user_ref(uid_ref: str) -> str:
    if uid_ref.startswith("keeper-privileged-access:users:"):
        return uid_ref
    return f"keeper-privileged-access:users:{uid_ref}"


def _privileged_access_full_group_ref(uid_ref: str) -> str:
    if uid_ref.startswith("keeper-privileged-access:groups:"):
        return uid_ref
    return f"keeper-privileged-access:groups:{uid_ref}"


def _identity_error(reason: str) -> CapabilityError:
    return CapabilityError(
        reason=reason,
        resource_type="privileged_access",
        next_action="resolve native identities in the exact PAM configuration and re-plan",
    )


def _native_id(value: Any) -> str | None:
    # IdP IDs are opaque (not Keeper record UIDs); preserve exact server spelling.
    return value if isinstance(value, str) and value and value == value.strip() else None


def _unique_native_rows(rows: list[dict[str, Any]], *, groups: bool) -> None:
    names: set[str] = set()
    ids: set[str] = set()
    for row in rows:
        name = _privileged_access_group_name(row) if groups else _privileged_access_user_name(row)
        identity = (
            _privileged_access_first(row, "group_id", "id")
            if groups
            else _privileged_access_idp_user_id(row)
        )
        norm = _privileged_access_norm(name)
        native_id = _native_id(identity)
        if not norm or (groups and native_id is None):
            raise _identity_error("unresolved native privileged-access identity")
        if norm in names or (native_id is not None and native_id in ids):
            raise _identity_error("ambiguous native privileged-access identity")
        names.add(norm)
        if native_id is not None:
            ids.add(native_id)


def _privileged_access_merge_user(
    users: dict[tuple[str, str], dict[str, Any]],
    *,
    config_uid: str,
    source: Mapping[str, Any] | Any,
    desired_user_refs: Mapping[tuple[str, str], str],
) -> None:
    username = _privileged_access_user_name(source)
    if not username:
        return
    key = (config_uid, _privileged_access_norm(username))
    row = source if isinstance(source, Mapping) else {}
    native_user_id = _privileged_access_idp_user_id(row)
    if native_user_id and any(
        other_key != key
        and other_key[0] == config_uid
        and other.get("idp_user_id") == native_user_id
        for other_key, other in users.items()
    ):
        raise _identity_error("ambiguous native privileged-access user ID")
    if key in users:
        existing = users[key]
        for field, value in (
            ("idp_user_id", _privileged_access_idp_user_id(row)),
            ("keeper_uid", _privileged_access_keeper_uid(row)),
        ):
            if value and existing.get(field) and value != existing[field]:
                raise _identity_error("ambiguous native privileged-access principal")
            if value:
                existing[field] = value
        return
    uid_ref = _privileged_access_user_ref(
        desired_user_refs,
        config_uid=config_uid,
        username=username,
    )
    out: dict[str, Any] = {
        "uid_ref": uid_ref,
        "principal": username,
        "pam_configuration_uid_ref": config_uid,
    }
    keeper_uid = _privileged_access_keeper_uid(row)
    if keeper_uid:
        out["keeper_uid"] = keeper_uid
    idp_user_id = _privileged_access_idp_user_id(row)
    if idp_user_id:
        out["idp_user_id"] = idp_user_id
    users[key] = out


_merge_privileged_row = _privileged_access_merge_user


def _privileged_access_user_list_unimplemented(exc: CapabilityError) -> bool:
    text = str(exc).casefold()
    return "user listing is not yet implemented" in text


def _privileged_access_empty_state() -> dict[str, list[dict[str, Any]]]:
    return {"users": [], "groups": [], "group_memberships": []}


def _run_ensure_commander_version(provider: Any) -> None:
    """Invoke Commander version check while respecting test monkeypatches."""
    if _ensure_keepercommander_version_for_apply is not _DEFAULT_ENSURE_COMMANDER_VERSION:
        _ensure_keepercommander_version_for_apply()
        return
    shim_mod = sys.modules.get(
        "keeper_manifest.providers._commander_mixins.workflow_epm_privileged"
    )
    if shim_mod is not None:
        shim_fn = getattr(shim_mod, "_ensure_keepercommander_version_for_apply", None)
        if callable(shim_fn) and shim_fn is not _DEFAULT_ENSURE_COMMANDER_VERSION:
            shim_fn()
            return
    wf_mixin_mod = sys.modules.get("keeper_manifest.providers._commander_mixins.workflow_epm")
    if wf_mixin_mod is not None:
        wf_fn = getattr(wf_mixin_mod, "_ensure_keepercommander_version_for_apply", None)
        if callable(wf_fn) and wf_fn is not _DEFAULT_ENSURE_COMMANDER_VERSION:
            wf_fn()
            return
    ensure_fn = getattr(provider, "_ensure_commander_version", None)
    if callable(ensure_fn):
        ensure_fn()
        return
    _ensure_keepercommander_version_for_apply()


def discover_privileged_access(
    provider: Any,
    manifest_source: Any,
    params_override: Any | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Read privileged IdP users/groups for declared PAM configurations."""
    import importlib

    config_uids = _privileged_access_config_uids(manifest_source)
    if not config_uids:
        return _privileged_access_empty_state()
    desired_user_refs, desired_group_refs, desired_membership_refs = (
        _privileged_access_desired_refs(manifest_source)
    )

    _run_ensure_commander_version(provider)
    try:
        mod = importlib.import_module(_PRIVILEGED_ACCESS_COMMAND_MODULE)
        group_list_cls = getattr(mod, "PAMAccessGroupListCommand")
        user_list_cls = getattr(mod, "PAMAccessUserListCommand", None)
    except (ImportError, AttributeError) as exc:
        raise CapabilityError(
            reason=f"Commander privileged-access discovery is unavailable: {exc}",
            resource_type="privileged_access",
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc

    def _run() -> dict[str, list[dict[str, Any]]]:
        params = params_override if params_override is not None else provider._get_keeper_params()
        users_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        groups_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        memberships_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}

        for config_uid in config_uids:
            if user_list_cls is not None:
                try:
                    user_rows = _privileged_access_command_rows(
                        user_list_cls,
                        params,
                        command_label="PAMAccessUserListCommand",
                        kwargs={"config_uid": config_uid, "output_format": "json"},
                    )
                except CapabilityError as exc:
                    if _privileged_access_user_list_unimplemented(exc):
                        user_rows = []
                    else:
                        raise
                _unique_native_rows(user_rows, groups=False)
                for row in user_rows:
                    _privileged_access_merge_user(
                        users_by_key,
                        config_uid=config_uid,
                        source=row,
                        desired_user_refs=desired_user_refs,
                    )

            group_rows = _privileged_access_command_rows(
                group_list_cls,
                params,
                command_label="PAMAccessGroupListCommand",
                kwargs={"config_uid": config_uid, "output_format": "json"},
            )
            _unique_native_rows(group_rows, groups=True)
            for row in group_rows:
                group_name = _privileged_access_group_name(row)
                group_id = str(_privileged_access_first(row, "group_id", "id", "keeper_uid") or "")
                if not group_name and not group_id:
                    continue
                group_ref = _privileged_access_group_ref(
                    desired_group_refs,
                    name=group_name,
                    group_id=group_id,
                )
                group_key = (config_uid, _privileged_access_norm(group_name or group_id))
                if group_key not in groups_by_key:
                    group_out: dict[str, Any] = {
                        "uid_ref": group_ref,
                        "name": group_name or group_id,
                        "pam_configuration_uid_ref": config_uid,
                    }
                    keeper_uid = _privileged_access_keeper_uid(row)
                    if keeper_uid:
                        group_out["keeper_uid"] = keeper_uid
                    if group_id:
                        group_out["group_id"] = group_id
                    groups_by_key[group_key] = group_out

                members = row.get("users") or row.get("members") or row.get("usernames") or []
                if not isinstance(members, list):
                    raise _identity_error(
                        "unreadable native privileged-access membership inventory"
                    )
                member_rows = [
                    dict(member) if isinstance(member, Mapping) else {"username": member}
                    for member in members
                ]
                _unique_native_rows(member_rows, groups=False)
                for member in members:
                    username = _privileged_access_user_name(member)
                    if not username:
                        continue
                    _privileged_access_merge_user(
                        users_by_key,
                        config_uid=config_uid,
                        source=member,
                        desired_user_refs=desired_user_refs,
                    )
                    membership_key = (
                        config_uid,
                        _privileged_access_norm(username),
                        _privileged_access_norm(group_name or group_id),
                    )
                    if membership_key in memberships_by_key:
                        continue
                    user_ref = _privileged_access_user_ref(
                        desired_user_refs,
                        config_uid=config_uid,
                        username=username,
                    )
                    membership_uid_ref = desired_membership_refs.get(membership_key)
                    if not membership_uid_ref:
                        membership_uid_ref = f"{user_ref}:{group_ref}"
                    membership_out: dict[str, Any] = {
                        "uid_ref": membership_uid_ref,
                        "user_uid_ref": _privileged_access_full_user_ref(user_ref),
                        "group_uid_ref": _privileged_access_full_group_ref(group_ref),
                        "pam_configuration_uid_ref": config_uid,
                        "username": username,
                        "group": group_name or group_id,
                    }
                    if group_id:
                        membership_out["group_id"] = group_id
                    membership_out["keeper_uid"] = f"{group_id or group_name}:{username}"
                    memberships_by_key[membership_key] = membership_out

        return {
            "users": list(users_by_key.values()),
            "groups": list(groups_by_key.values()),
            "group_memberships": list(memberships_by_key.values()),
        }

    try:
        # An override is the caller's already-refreshed mutation session. Never
        # authenticate a second session between its identity read and write.
        return (
            _run() if params_override is not None else provider._with_keeper_session_refresh(_run)
        )
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError(
            reason=f"Commander privileged-access discovery failed: {type(exc).__name__}: {exc}",
            resource_type="privileged_access",
            next_action="verify PAM configuration UID, gateway reachability, and IdP permissions",
        ) from exc


def apply_privileged_access_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply keeper-privileged-access.v1 rows via Commander pam access verbs."""
    outcomes: list[ApplyOutcome] = []
    command_classes: dict[str, Any] = {}
    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
            )
            continue

        if change.resource_type == "privileged_group":
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={
                        "reason": "no Commander verb for privileged_group creation; add users via group_memberships"
                    },
                )
            )
            continue

        if change.resource_type == "privileged_user":
            apply_privileged_user(provider, change, dry_run, command_classes, outcomes)
            continue

        if change.resource_type == "privileged_group_membership":
            apply_privileged_group_membership(provider, change, dry_run, command_classes, outcomes)
            continue

        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details={"dry_run": dry_run, "skipped": change.resource_type},
            )
        )
    return outcomes


def apply_privileged_user(
    provider: Any,
    change: Change,
    dry_run: bool,
    command_classes: dict[str, Any],
    outcomes: list[ApplyOutcome],
) -> None:
    """Handle privileged_user CREATE / DELETE via PAMAccessUser provision verbs."""
    config_uid = change.after.get("_pam_config_uid") or change.after.get("pam_config_uid") or None
    if not config_uid:
        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details={
                    "reason": "pam_config_uid not set on PrivilegedUser - set it to enable provisioning"
                },
            )
        )
        return

    principal = change.after.get("principal", "")
    if change.kind in (ChangeKind.CREATE, ChangeKind.DELETE):
        kwargs = {"config_uid": config_uid, "username": principal}
        if change.kind is ChangeKind.CREATE:
            kwargs["save_record"] = True
        else:
            kwargs["force"] = True
        if dry_run:
            outcomes.append(_privileged_access_dry_run_outcome(change, kwargs, change.kind.value))
            return
        # Pinned Commander user-list is derived from group memberships, not an
        # authoritative user inventory. Absence cannot authorize provision;
        # deprovision accepts a username and has no provable UID-bound route.
        raise _identity_error(
            "privileged user mutation requires an authoritative user inventory and supported ID-bound route"
        )
    outcomes.append(
        ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=change.keeper_uid or "",
            action="noop",
            details={"dry_run": dry_run, "skipped": change.kind.value},
        )
    )


def apply_privileged_group_membership(
    provider: Any,
    change: Change,
    dry_run: bool,
    command_classes: dict[str, Any],
    outcomes: list[ApplyOutcome],
) -> None:
    """Handle privileged_group_membership CREATE / DELETE via PAMAccessGroup verbs."""
    if change.kind not in (ChangeKind.CREATE, ChangeKind.DELETE):
        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details={"dry_run": dry_run, "skipped": change.kind.value},
            )
        )
        return
    config_uid = _native_id(
        change.after.get("_pam_config_uid") or change.after.get("pam_config_uid")
    )
    username = _native_id(change.after.get("_resolved_principal"))
    group_name = _native_id(change.after.get("_resolved_group_name"))
    group_id = _native_id(change.after.get("_resolved_group_id"))
    if not config_uid or not username or not group_name or not group_id:
        raise _identity_error(
            "membership requires explicit PAM configuration, principal, and unique native group ID"
        )
    config_uid = _privileged_access_config_uid(config_uid)
    kwargs = {"config_uid": config_uid, "username": username, "group_id": group_id}
    if dry_run:
        outcomes.append(_privileged_access_dry_run_outcome(change, kwargs, change.kind.value))
        return

    import importlib

    _run_ensure_commander_version(provider)
    attempted = False

    def _run() -> None:
        nonlocal attempted
        if attempted:
            raise _identity_error(
                "privileged membership mutation outcome is uncertain; automatic replay refused"
            )
        params = provider._get_keeper_params()
        live = discover_privileged_access(
            provider, {"pam_configuration_uid_ref": config_uid}, params_override=params
        )
        groups = [
            row
            for row in live["groups"]
            if _privileged_access_norm(row["name"]) == _privileged_access_norm(group_name)
        ]
        if len(groups) != 1 or groups[0].get("group_id") != group_id:
            raise _identity_error(
                "native group identity changed or is unresolved in the selected configuration"
            )
        users = [
            row
            for row in live["users"]
            if _privileged_access_norm(row["principal"]) == _privileged_access_norm(username)
        ]
        if len(users) != 1 or not _native_id(users[0].get("idp_user_id")):
            raise _identity_error(
                "unique native user ID is unresolved in the selected configuration"
            )
        user_id = users[0]["idp_user_id"]
        planned_user_id = change.after.get("_resolved_user_id")
        if planned_user_id is not None and planned_user_id != user_id:
            raise _identity_error("native user identity changed; re-plan")
        kwargs["username"] = user_id
        command_name = (
            "PAMAccessGroupAddUserCommand"
            if change.kind is ChangeKind.CREATE
            else "PAMAccessGroupRemoveUserCommand"
        )
        try:
            cls = getattr(importlib.import_module(_PRIVILEGED_ACCESS_COMMAND_MODULE), command_name)
        except (ImportError, AttributeError):
            raise _identity_error("UID-bound privileged membership command unavailable") from None
        attempted = True
        try:
            cls().execute(params, **kwargs)
        except Exception:
            # Never let auth-looking post-dispatch exceptions trigger replay.
            raise _identity_error(
                "privileged membership mutation outcome is uncertain; inspect and re-plan"
            ) from None

    provider._with_keeper_session_refresh(_run)
    outcomes.append(
        ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=change.keeper_uid or "",
            action=change.kind.value,
            details={"dry_run": False, "kwargs": kwargs},
        )
    )


class PrivilegedAccessHandler:
    """Commander plan/apply + discover handler for ``keeper-privileged-access.v1``."""

    def __init__(
        self,
        *,
        get_keeper_params: Callable[[], Any],
        with_keeper_session_refresh: Callable[[Callable[[], Any]], Any],
        ensure_commander_version: Callable[[], None] = _ensure_keepercommander_version_for_apply,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._ensure_commander_version = ensure_commander_version

    def discover_privileged_access(
        self,
        manifest_source: Any,
        params_override: Any | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Read privileged IdP users/groups for declared PAM configurations."""
        return discover_privileged_access(
            self,
            manifest_source,
            params_override=params_override,
        )

    def apply_privileged_access_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply keeper-privileged-access.v1 rows via Commander pam access verbs."""
        return apply_privileged_access_plan(self, plan, dry_run=dry_run)

    def apply_privileged_user(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        """Handle privileged_user CREATE / DELETE via PAMAccessUser provision verbs."""
        apply_privileged_user(self, change, dry_run, command_classes, outcomes)

    def apply_privileged_group_membership(
        self,
        change: Change,
        dry_run: bool,
        command_classes: dict[str, Any],
        outcomes: list[ApplyOutcome],
    ) -> None:
        """Handle privileged_group_membership CREATE / DELETE via PAMAccessGroup verbs."""
        apply_privileged_group_membership(self, change, dry_run, command_classes, outcomes)

    _apply_privileged_user = apply_privileged_user
    _apply_privileged_group_membership = apply_privileged_group_membership


__all__ = [
    "PrivilegedAccessHandler",
    "_PRIVILEGED_ACCESS_COMMAND_MODULE",
    "_UPGRADE_KEEPERCOMMANDER",
    "_collect_privileged_rows",
    "_ensure_keepercommander_version_for_apply",
    "_merge_privileged_row",
    "_normalize_privileged_resource_type",
    "_privileged_access_command_rows",
    "_privileged_access_config_uid",
    "_privileged_access_config_uids",
    "_privileged_access_desired_refs",
    "_privileged_access_dry_run_outcome",
    "_privileged_access_empty_state",
    "_privileged_access_first",
    "_privileged_access_full_group_ref",
    "_privileged_access_full_user_ref",
    "_privileged_access_group_name",
    "_privileged_access_group_ref",
    "_privileged_access_idp_user_id",
    "_privileged_access_keeper_uid",
    "_privileged_access_merge_user",
    "_privileged_access_norm",
    "_privileged_access_rows_from_command_output",
    "_privileged_access_rows_from_value",
    "_privileged_access_user_list_unimplemented",
    "_privileged_access_user_name",
    "_privileged_access_user_ref",
    "_privileged_bool",
    "_privileged_dict",
    "_privileged_int",
    "_privileged_str_list",
    "apply_privileged_access_plan",
    "apply_privileged_group_membership",
    "apply_privileged_user",
    "discover_privileged_access",
]
