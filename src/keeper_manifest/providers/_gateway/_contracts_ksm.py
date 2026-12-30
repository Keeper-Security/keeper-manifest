"""Sealed contracts, intents, and readback verifiers for KSM operations."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.providers._gateway._contract_base import (
    _MISSING,
    EffectFieldProjection,
    FolderScopeMode,
    ResultContract,
    SealedIntent,
    SealedOperationContract,
    UncertainWriteEffectError,
    _assert_raw_tenant_matches_scope,
    _MissingSentinel,
    _normalize_optional_non_empty_str,
    _require_native_token,
    _require_non_empty_str,
    _resolve_static_target_uid,
    _verify_effect_projections,
    _verify_intent_scope_precondition,
)
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    assert_scope_preserved,
    resolve_ksm_secret_typed_targets,
)

_CANONICAL_KSM_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_CANONICAL_KSM_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{22,128}$")
_VALID_KSM_SHARE_ACTIONS: frozenset[str] = frozenset({"add", "update", "remove"})
_VALID_KSM_CLIENT_ACTIONS: frozenset[str] = frozenset({"add", "remove"})
KsmShareAction = Literal["add", "update", "remove"]
KsmClientAction = Literal["add", "remove"]


def _require_canonical_ksm_uid_strict(value: Any, *, field_name: str) -> str:
    """Require an exact 22-character canonical Keeper base64url UID (no names/flags)."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a canonical 22-character Keeper UID string")
    if not value or value != value.strip() or value.startswith("-"):
        raise ValueError(f"{field_name} rejected malformed or option-like UID {value!r}")
    if not _CANONICAL_KSM_UID_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a canonical 22-character Keeper UID")
    try:
        canonical = (
            base64.urlsafe_b64encode(base64.urlsafe_b64decode(value + "=="))
            .decode("ascii")
            .rstrip("=")
        )
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"{field_name} is not valid base64url") from exc
    if canonical != value:
        raise ValueError(f"{field_name} is not a canonical 22-character Keeper UID")
    return value


def _require_unique_ksm_uid_tuple(value: Any, *, field_name: str) -> tuple[str, ...]:
    """Require a non-empty tuple of distinct canonical 22-character Keeper UIDs."""
    if not isinstance(value, tuple):
        raise TypeError(f"{field_name} must be a tuple of canonical UID strings")
    if not value:
        raise ValueError(f"{field_name} must contain at least one canonical UID")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in value:
        uid = _require_canonical_ksm_uid_strict(item, field_name=field_name)
        if uid in seen:
            raise ValueError(f"{field_name} contains duplicate UID {uid!r}")
        seen.add(uid)
        cleaned.append(uid)
    return tuple(cleaned)


def _require_canonical_ksm_client_id_strict(value: Any, *, field_name: str) -> str:
    """Require a canonical base64url full KSM client ID (>=16 decoded bytes; no names/flags/wildcards)."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a canonical base64url client ID string")
    if (
        not value
        or value != value.strip()
        or value.startswith("-")
        or "*" in value
        or value.casefold() in {"all", "*"}
    ):
        raise ValueError(f"{field_name} rejected malformed, wildcard, or option-like client ID")
    if not _CANONICAL_KSM_CLIENT_ID_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a canonical 22-128 character base64url client ID")
    padded = value + "=" * (-len(value) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded)
        canonical = base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=")
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"{field_name} is not valid base64url") from exc
    if len(decoded) < 16 or canonical != value:
        raise ValueError(f"{field_name} must be a canonical base64url full client ID")
    return value


def _require_unique_ksm_client_id_tuple(value: Any, *, field_name: str) -> tuple[str, ...]:
    """Require a non-empty tuple of distinct canonical full KSM client IDs."""
    if not isinstance(value, tuple):
        raise TypeError(f"{field_name} must be a tuple of canonical client ID strings")
    if not value:
        raise ValueError(f"{field_name} must contain at least one canonical client ID")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in value:
        cid = _require_canonical_ksm_client_id_strict(item, field_name=field_name)
        if cid in seen:
            raise ValueError(f"{field_name} contains duplicate client ID")
        seen.add(cid)
        cleaned.append(cid)
    return tuple(cleaned)


def _require_unique_client_id_baseline_tuple(value: Any, *, field_name: str) -> tuple[str, ...]:
    """Require a tuple (possibly empty) of distinct non-empty non-option client ID strings."""
    if not isinstance(value, tuple):
        raise TypeError(f"{field_name} must be a tuple of client ID strings")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            raise TypeError(f"{field_name} entries must be strings")
        if (
            not item
            or item != item.strip()
            or item.startswith("-")
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in item)
        ):
            raise ValueError(f"{field_name} contains malformed or option-like client ID")
        if item in seen:
            raise ValueError(f"{field_name} contains duplicate client ID")
        seen.add(item)
        cleaned.append(item)
    return tuple(cleaned)


def _normalize_optional_client_token_str(
    value: Any, *, field_name: str, reject_whitespace: bool = False
) -> str | None:
    """Validate optional client string fields without echoing secret material."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string or None")
    if (
        not value
        or value != value.strip()
        or value.startswith("-")
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise ValueError(f"{field_name} must be a non-empty non-option printable string")
    if reject_whitespace and any(ch.isspace() for ch in value):
        raise ValueError(f"{field_name} must not contain whitespace")
    return value


def _nonempty_ksm_token_value(value: Any) -> bool:
    if isinstance(value, bytes | bytearray):
        return len(value) > 0
    if isinstance(value, str):
        return bool(value.strip())
    return False


def _count_ksm_client_tokens_strict(
    tokens: Any, *, config_init: str | None = None
) -> tuple[int, int]:
    """Return ``(raw_row_count, valid_token_count)`` without retaining or echoing token material."""
    if tokens is None or isinstance(tokens, str | bytes | bytearray):
        return 0, 0
    if not isinstance(tokens, list | tuple):
        return 0, 0
    rows = list(tokens)
    secret_key = "config" if config_init else "oneTimeToken"  # pragma: allowlist secret
    valid = sum(
        1
        for row in rows
        if isinstance(row, Mapping)
        and _nonempty_ksm_token_value(row.get(secret_key))
        and _nonempty_ksm_token_value(row.get("deviceToken"))
    )
    return len(rows), valid


def _extract_ksm_clients_strict(
    app_info: Any,
    target_uid: str,
    *,
    label: str,
) -> dict[str, str] | _MissingSentinel:
    """Parse ``get_app_info`` clients strictly, rejecting missing, wrong app UID, empty, or duplicate IDs."""
    if app_info is None or isinstance(app_info, bool | str | bytes):
        return _MISSING
    entries = list(app_info) if isinstance(app_info, list | tuple) else [app_info]
    if not entries:
        return _MISSING
    clients_map: dict[str, str] = {}
    for ai in entries:
        if ai is None or isinstance(ai, bool | str | bytes):
            return _MISSING
        raw_app_uid = (
            ai.get("appRecordUid") if isinstance(ai, Mapping) else getattr(ai, "appRecordUid", None)
        )
        if raw_app_uid is not None:
            encoded_app_uid = _encode_ksm_raw_uid(raw_app_uid)
            if encoded_app_uid and encoded_app_uid != target_uid:
                raise UncertainWriteEffectError(
                    reason=(
                        f"{label}: get_app_info returned mismatched appRecordUid for target app"
                    ),
                    resource_type="ksm_client",
                    next_action="inspect live KSM application clients by exact UID before retrying",
                )
        if isinstance(ai, Mapping):
            if "clients" not in ai or ai["clients"] is None:
                return _MISSING
            raw_clients = ai["clients"]
        else:
            raw_clients = getattr(ai, "clients", None)
            if raw_clients is None:
                return _MISSING
        if isinstance(raw_clients, str | bytes | Mapping):
            return _MISSING
        for client in raw_clients:
            if isinstance(client, Mapping):
                raw_cid = (
                    client.get("clientId") if "clientId" in client else client.get("client_id")
                )
                cname = str(
                    client.get("id") or client.get("name") or client.get("clientName") or ""
                )
            else:
                raw_cid = getattr(client, "clientId", None)
                cname = str(
                    getattr(client, "id", None) or getattr(client, "clientName", None) or ""
                )
            cid = _encode_ksm_raw_uid(raw_cid)
            if not cid:
                raise UncertainWriteEffectError(
                    reason=f"{label}: get_app_info returned a client entry with empty clientId",
                    resource_type="ksm_client",
                    next_action="inspect live KSM application clients by exact UID before retrying",
                )
            if cid in clients_map:
                raise UncertainWriteEffectError(
                    reason=f"{label}: get_app_info returned duplicate clientId entries",
                    resource_type="ksm_client",
                    next_action="inspect live KSM application clients by exact UID before retrying",
                )
            clients_map[cid] = cname.strip()
    return clients_map


def _encode_ksm_raw_uid(value: Any) -> str:
    if isinstance(value, bytes | bytearray):
        return base64.urlsafe_b64encode(bytes(value)).decode("ascii").rstrip("=")
    if isinstance(value, str):
        return value.strip()
    return ""


def _verify_ksm_app_owned(
    params: Any,
    ksm_command: Any | None,
    app_uid: str,
    *,
    label: str,
    require_command_identity: bool = True,
) -> Mapping[str, Any]:
    """Enforce strict v5 native KSM app ownership and optional ``get_app_record`` identity."""
    checked_uid = _require_canonical_ksm_uid_strict(app_uid, field_name="app_uid")
    if params is None:
        raise OwnershipError(
            reason=f"{label}: live session params are required to verify KSM app ownership",
            live_identifier=checked_uid,
        )
    owners = getattr(params, "record_owner_cache", None)
    owner = owners.get(checked_uid) if isinstance(owners, Mapping) else None
    records = getattr(params, "record_cache", None)
    record = records.get(checked_uid) if isinstance(records, Mapping) else None
    if (
        getattr(owner, "owner", None) is not True
        or not isinstance(record, Mapping)
        or record.get("version") != 5
        or record.get("record_uid") != checked_uid
        or record.get("shared") is True
    ):
        raise OwnershipError(
            reason=(
                f"{label}: KSM native application ownership or exact UID identity is unverified"
            ),
            live_identifier=checked_uid,
        )
    if require_command_identity:
        get_app_rec = getattr(ksm_command, "get_app_record", None)
        if not callable(get_app_rec) or get_app_rec(params, checked_uid) is not record:
            raise OwnershipError(
                reason=(f"{label}: KSM native application get_app_record identity check failed"),
                live_identifier=checked_uid,
            )
    return record


def _assert_ksm_scope_and_target_mc(
    scope: ImmutableStartupScope,
    params: Any,
    *,
    target_mc: str | None,
    label: str,
) -> None:
    assert_scope_preserved(scope, params=params, target_mc=target_mc)
    if (
        target_mc is not None
        and target_mc != scope.mc_context_id
        and target_mc not in scope.allowed_target_mcs
    ):
        raise PermissionError(f"{label} target_mc {target_mc!r} is outside allowed_target_mcs")


def _extract_ksm_shares_map_strict(
    app_info: Any,
    target_uid: str,
    *,
    label: str,
) -> dict[str, bool] | _MissingSentinel:
    """Parse ``get_app_info`` strictly, rejecting missing entries, wrong app UID, duplicates, or non-bool ``editable``."""
    if app_info is None or isinstance(app_info, bool | str | bytes):
        return _MISSING
    entries = list(app_info) if isinstance(app_info, list | tuple) else [app_info]
    if not entries:
        return _MISSING
    shares_map: dict[str, bool] = {}
    for ai in entries:
        if ai is None or isinstance(ai, bool | str | bytes):
            return _MISSING
        raw_app_uid = (
            ai.get("appRecordUid") if isinstance(ai, Mapping) else getattr(ai, "appRecordUid", None)
        )
        if raw_app_uid is not None:
            encoded_app_uid = _encode_ksm_raw_uid(raw_app_uid)
            if encoded_app_uid and encoded_app_uid != target_uid:
                raise UncertainWriteEffectError(
                    reason=(
                        f"{label}: get_app_info returned mismatched appRecordUid for target app"
                    ),
                    resource_type="ksm_share",
                    next_action="inspect live KSM application shares by exact UID before retrying",
                )
        if isinstance(ai, Mapping):
            if "shares" not in ai or ai["shares"] is None:
                return _MISSING
            raw_shares = ai["shares"]
        else:
            raw_shares = getattr(ai, "shares", None)
            if raw_shares is None:
                return _MISSING
        if isinstance(raw_shares, str | bytes | Mapping):
            return _MISSING
        for share in raw_shares:
            if isinstance(share, Mapping):
                raw_sec = share.get("secretUid") or share.get("secret_uid")
                raw_edit = share.get("editable", _MISSING)
            else:
                raw_sec = getattr(share, "secretUid", None)
                raw_edit = getattr(share, "editable", _MISSING)
            sec_uid = _encode_ksm_raw_uid(raw_sec)
            if not sec_uid:
                raise UncertainWriteEffectError(
                    reason=f"{label}: get_app_info returned a share entry with empty secretUid",
                    resource_type="ksm_share",
                    next_action="inspect live KSM application shares by exact UID before retrying",
                )
            if sec_uid in shares_map:
                raise UncertainWriteEffectError(
                    reason=(
                        f"{label}: get_app_info returned duplicate share entries for secret UID"
                    ),
                    resource_type="ksm_share",
                    next_action="inspect live KSM application shares by exact UID before retrying",
                )
            if not isinstance(raw_edit, bool):
                raise UncertainWriteEffectError(
                    reason=(
                        f"{label}: get_app_info returned missing or non-boolean editable state"
                    ),
                    resource_type="ksm_share",
                    next_action="inspect live KSM application shares by exact UID before retrying",
                )
            shares_map[sec_uid] = raw_edit
    return shares_map


@dataclass(frozen=True, kw_only=True)
class KsmAppReadbackSnapshot:
    """Typed raw readback snapshot for ``KsmAppCreateIntent``."""

    params: Any
    ksm_command: Any


@dataclass(frozen=True, kw_only=True)
class KsmAppCreateIntent(SealedIntent):
    """Typed intent for creating a KSM v5 application via ``KSMCommand.add_new_v5_app``."""

    name: str
    uid_ref: str | None = None
    target_mc: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _require_non_empty_str(self.name, field_name="name"))
        object.__setattr__(
            self,
            "uid_ref",
            _normalize_optional_non_empty_str(self.uid_ref, field_name="uid_ref"),
        )
        object.__setattr__(
            self,
            "target_mc",
            _normalize_optional_non_empty_str(self.target_mc, field_name="target_mc"),
        )


def _build_ksm_app_create_cmd(intent: KsmAppCreateIntent) -> tuple[str, ...]:
    return ("secrets-manager", "app", "create", "--name", intent.name)


def _precondition_ksm_app_create(
    intent: KsmAppCreateIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    _verify_intent_scope_precondition(intent, scope, params)
    _assert_ksm_scope_and_target_mc(
        scope, params, target_mc=intent.target_mc, label="ksm.app.lifecycle"
    )


def _resolve_ksm_app_create_uid(_intent: KsmAppCreateIntent, write_output: Any) -> str:
    if isinstance(write_output, str):
        uid_str = write_output.strip()
    elif isinstance(write_output, bytes):
        uid_str = write_output.decode("utf-8", errors="replace").strip()
    elif write_output is not None:
        uid_str = str(write_output).strip()
    else:
        uid_str = ""
    if not uid_str:
        raise CapabilityError.from_command(
            family="keeper-ksm.v1",
            command="KSMCommand.add_new_v5_app",
            reason="KSM app create did not return a native UID",
            next_action="inspect live KSM applications by exact UID before retrying",
        )
    return _require_native_token(uid_str, field_name="created KSM app UID")


def _extract_ksm_app_name(
    ctx: Mapping[str, Any], _intent: KsmAppCreateIntent, target_id: str, raw: Any
) -> Any:
    if not isinstance(raw, KsmAppReadbackSnapshot):
        return _MISSING
    active_params = raw.params
    cmd = raw.ksm_command
    if active_params is None:
        return _MISSING
    owners = getattr(active_params, "record_owner_cache", None)
    owner = owners.get(target_id) if isinstance(owners, Mapping) else None
    records = getattr(active_params, "record_cache", None)
    record = records.get(target_id) if isinstance(records, Mapping) else None
    if (
        getattr(owner, "owner", None) is not True
        or not isinstance(record, Mapping)
        or record.get("version") != 5
        or record.get("record_uid") != target_id
        or not callable(getattr(cmd, "get_app_record", None))
        or cmd.get_app_record(active_params, target_id) is not record
    ):
        raise CapabilityError(
            reason="KSM native application ownership or exact UID identity is unverified",
            resource_type="ksm_app",
            next_action="use a native application owned by the signed-in account; markers are not proof",
        )
    raw_data = record.get("data_unencrypted")
    if isinstance(raw_data, bytes):
        try:
            raw_data = raw_data.decode("utf-8")
        except UnicodeDecodeError:
            return _MISSING
    if isinstance(raw_data, str):
        try:
            parsed = json.loads(raw_data)
        except (ValueError, TypeError):
            return _MISSING
    elif isinstance(raw_data, Mapping):
        parsed = raw_data
    else:
        return _MISSING
    if not isinstance(parsed, Mapping) or parsed.get("type") != "app":
        return _MISSING
    title = parsed.get("title")
    _ = ctx
    return title if isinstance(title, str) else _MISSING


_KSM_APP_CREATE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="name",
        readback_key="app.title",
        is_requested=lambda _intent: True,
        extract=_extract_ksm_app_name,
        compare=lambda req, obs, _intent, _ctx: isinstance(obs, str) and obs == req,
        description="Created KSM v5 application exists, is owned, and matches exact title",
    ),
)


def _verify_ksm_app_create_raw(
    intent: KsmAppCreateIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if isinstance(raw, KsmAppReadbackSnapshot) and raw.params is not None:
        if intent.target_mc is None:
            _assert_raw_tenant_matches_scope(raw.params, scope, label="ksm.app.lifecycle")
        else:
            _assert_ksm_scope_and_target_mc(
                scope, raw.params, target_mc=intent.target_mc, label="ksm.app.lifecycle"
            )
    _verify_effect_projections(_KSM_APP_CREATE_CONTRACT, intent, target_uid, {}, raw)


_KSM_APP_CREATE_CONTRACT = SealedOperationContract(
    intent_type=KsmAppCreateIntent,
    operation_name="ksm.app.lifecycle",
    result_contract=ResultContract.UID_RETURN,
    transport_kind="ksm_app_create_sdk",
    lease_kind="create",
    verb="ksm-app-create",
    build_command=_build_ksm_app_create_cmd,
    verify_precondition=_precondition_ksm_app_create,
    resolve_target_id=_resolve_ksm_app_create_uid,
    verify_raw_readback=_verify_ksm_app_create_raw,
    folder_scope_mode=FolderScopeMode.NON_FOLDER_SCOPED,
    non_folder_scope_reason=(
        "KSM v5 application creation is tenant/MC-wide lifecycle state by design, "
        "not scoped to a vault folder tree (tenant/MC scope and ownership still enforced)."
    ),
    effect_projections=_KSM_APP_CREATE_PROJECTIONS,
    non_effect_fields=frozenset({"uid_ref", "target_mc"}),
    default_action="create",
    requires_ownership=False,
    resource_type="ksm_app",
    family="keeper-ksm.v1",
    next_action="inspect live KSM applications by exact UID before retrying",
)


# ---------------------------------------------------------------------------
# KsmAppDeleteIntent (ksm.app.lifecycle / ksm_app_sdk)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class KsmAppDeleteReadbackSnapshot:
    """Typed raw readback snapshot for ``KsmAppDeleteIntent``."""

    params: Any
    app_rows: tuple[Mapping[str, Any], ...] | None = None


@dataclass(frozen=True, kw_only=True)
class KsmAppDeleteIntent(SealedIntent):
    """Typed intent for deleting a KSM v5 application via ``KSMCommand.remove_v5_app``."""

    target_uid: str
    purge: bool = False
    force: bool = False
    target_mc: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "target_uid",
            _require_canonical_ksm_uid_strict(self.target_uid, field_name="target_uid"),
        )
        if not isinstance(self.purge, bool):
            raise TypeError("purge must be a strict bool")
        if not isinstance(self.force, bool):
            raise TypeError("force must be a strict bool")
        object.__setattr__(
            self,
            "target_mc",
            _normalize_optional_non_empty_str(self.target_mc, field_name="target_mc"),
        )


def _build_ksm_app_delete_cmd(intent: KsmAppDeleteIntent) -> tuple[str, ...]:
    cmd = ["secrets-manager", "app", "remove"]
    if intent.purge:
        cmd.append("--purge")
    if intent.force:
        cmd.append("--force")
    cmd.extend(["--", intent.target_uid])
    return tuple(cmd)


def _precondition_ksm_app_delete(
    intent: KsmAppDeleteIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    _assert_ksm_scope_and_target_mc(
        scope, params, target_mc=intent.target_mc, label="ksm.app.lifecycle"
    )
    _verify_ksm_app_owned(
        params,
        None,
        intent.target_uid,
        label="ksm.app.lifecycle",
        require_command_identity=False,
    )


def _extract_ksm_app_absent(
    _ctx: Mapping[str, Any], _intent: KsmAppDeleteIntent, target_id: str, raw: Any
) -> Any:
    if not isinstance(raw, KsmAppDeleteReadbackSnapshot) or raw.params is None:
        return _MISSING
    records = getattr(raw.params, "record_cache", None)
    if not isinstance(records, Mapping):
        return _MISSING
    if target_id in records:
        return "PRESENT"
    if raw.app_rows is not None:
        for row in raw.app_rows:
            if not isinstance(row, Mapping):
                return _MISSING
            row_uid = _encode_ksm_raw_uid(row.get("app_uid") or row.get("record_uid"))
            if row_uid == target_id:
                return "PRESENT"
    return "ABSENT"


_KSM_APP_DELETE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="target_uid",
        readback_key="record_cache.absence|app_rows.absence",
        is_requested=lambda _intent: True,
        extract=_extract_ksm_app_absent,
        compare=lambda _req, obs, _intent, _ctx: obs == "ABSENT",
        description="Removed KSM v5 application is absent from record_cache and app list",
    ),
)


def _verify_ksm_app_delete_raw(
    intent: KsmAppDeleteIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if isinstance(raw, KsmAppDeleteReadbackSnapshot) and raw.params is not None:
        if intent.target_mc is None:
            _assert_raw_tenant_matches_scope(raw.params, scope, label="ksm.app.lifecycle")
        else:
            _assert_ksm_scope_and_target_mc(
                scope, raw.params, target_mc=intent.target_mc, label="ksm.app.lifecycle"
            )
    _verify_effect_projections(_KSM_APP_DELETE_CONTRACT, intent, target_uid, {}, raw)


_KSM_APP_DELETE_CONTRACT = SealedOperationContract(
    intent_type=KsmAppDeleteIntent,
    operation_name="ksm.app.lifecycle",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="ksm_app_sdk",
    lease_kind="write",
    verb="ksm-app-remove",
    build_command=_build_ksm_app_delete_cmd,
    verify_precondition=_precondition_ksm_app_delete,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_ksm_app_delete_raw,
    folder_scope_mode=FolderScopeMode.NON_FOLDER_SCOPED,
    non_folder_scope_reason=(
        "KSM v5 application deletion is tenant/MC-wide lifecycle state by design, "
        "not scoped to a vault folder tree (tenant/MC scope and app ownership still enforced)."
    ),
    effect_projections=_KSM_APP_DELETE_PROJECTIONS,
    non_effect_fields=frozenset({"purge", "force", "target_mc"}),
    default_action="delete",
    # Ownership is enforced strictly in verify_precondition and _dispatch_ksm_app_sdk
    # (including get_app_record identity) prior to lease consumption; authority.py is
    # intentionally unchanged pending separate ownership-typing audit.
    requires_ownership=False,
    resource_type="ksm_app",
    family="keeper-ksm.v1",
    next_action="inspect live KSM application state and re-plan before retrying",
)


# ---------------------------------------------------------------------------
# KsmShareMutateIntent (ksm.share.mutate / ksm_share_sdk)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class KsmShareReadbackSnapshot:
    """Typed raw readback snapshot for ``KsmShareMutateIntent``."""

    params: Any
    ksm_command: Any
    app_info: Any


@dataclass(frozen=True, kw_only=True)
class KsmShareMutateIntent(SealedIntent):
    """Typed intent for KSM application share add/update/remove mutations."""

    action: KsmShareAction
    target_uid: str
    secret_uids: tuple[str, ...]
    editable: bool | None = None
    family: str = "keeper-ksm.v1"
    use_add_app_share: bool = False
    target_mc: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or self.action not in _VALID_KSM_SHARE_ACTIONS:
            raise ValueError(
                f"action must be one of {sorted(_VALID_KSM_SHARE_ACTIONS)}, got {self.action!r}"
            )
        object.__setattr__(
            self,
            "target_uid",
            _require_canonical_ksm_uid_strict(self.target_uid, field_name="target_uid"),
        )
        object.__setattr__(
            self,
            "secret_uids",
            _require_unique_ksm_uid_tuple(self.secret_uids, field_name="secret_uids"),
        )
        if not isinstance(self.use_add_app_share, bool):
            raise TypeError("use_add_app_share must be a strict bool")
        if self.use_add_app_share and self.action != "add":
            raise ValueError("use_add_app_share is only permitted when action == 'add'")
        if self.action in {"add", "update"}:
            if not isinstance(self.editable, bool):
                raise TypeError(f"editable must be a strict bool for action={self.action!r}")
        elif self.editable is not None:
            raise ValueError("editable must be None for action='remove'")
        object.__setattr__(self, "family", _require_non_empty_str(self.family, field_name="family"))
        object.__setattr__(
            self,
            "target_mc",
            _normalize_optional_non_empty_str(self.target_mc, field_name="target_mc"),
        )


def _build_ksm_share_mutate_cmd(intent: KsmShareMutateIntent) -> tuple[str, ...]:
    cmd = ["secrets-manager", "share", intent.action, "--app", intent.target_uid]
    if intent.action in {"add", "update"} and intent.editable:
        cmd.append("--editable")
    cmd.append("--")
    cmd.extend(intent.secret_uids)
    return tuple(cmd)


def _precondition_ksm_share_mutate(
    intent: KsmShareMutateIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    _assert_ksm_scope_and_target_mc(
        scope, params, target_mc=intent.target_mc, label="ksm.share.mutate"
    )
    _verify_ksm_app_owned(
        params,
        None,
        intent.target_uid,
        label="ksm.share.mutate",
        require_command_identity=False,
    )


def _extract_ksm_shares_projection(
    _ctx: Mapping[str, Any], intent: KsmShareMutateIntent, target_id: str, raw: Any
) -> Any:
    if not isinstance(raw, KsmShareReadbackSnapshot):
        return _MISSING
    _verify_ksm_app_owned(
        raw.params,
        raw.ksm_command,
        target_id,
        label="ksm.share.mutate",
        require_command_identity=True,
    )
    return _extract_ksm_shares_map_strict(
        raw.app_info,
        target_id,
        label="ksm.share.mutate",
    )


def _compare_ksm_share_membership(
    requested_uids: tuple[str, ...],
    observed_map: Any,
    intent: KsmShareMutateIntent,
    _ctx: Mapping[str, Any],
) -> bool:
    if not isinstance(observed_map, Mapping):
        return False
    if intent.action == "remove":
        return all(sec_uid not in observed_map for sec_uid in requested_uids)
    return all(sec_uid in observed_map for sec_uid in requested_uids)


def _extract_ksm_share_editable_map(
    ctx: Mapping[str, Any], intent: KsmShareMutateIntent, target_id: str, raw: Any
) -> Any:
    if "shares_map" in ctx:
        return ctx["shares_map"]
    return _extract_ksm_shares_projection(ctx, intent, target_id, raw)


def _compare_ksm_share_editable(
    requested_editable: bool,
    observed_map: Any,
    intent: KsmShareMutateIntent,
    _ctx: Mapping[str, Any],
) -> bool:
    if not isinstance(observed_map, Mapping):
        return False
    return all(
        sec_uid in observed_map and observed_map[sec_uid] is requested_editable
        for sec_uid in intent.secret_uids
    )


_KSM_SHARE_MUTATE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="secret_uids",
        readback_key="KSMCommand.get_app_info.shares.secretUid",
        is_requested=lambda _intent: True,
        extract=_extract_ksm_shares_projection,
        compare=_compare_ksm_share_membership,
        description="Requested secret UIDs are present (add/update) or absent (remove) in get_app_info",
    ),
    EffectFieldProjection(
        intent_field="editable",
        readback_key="KSMCommand.get_app_info.shares.editable",
        is_requested=lambda intent: intent.action in {"add", "update"},
        extract=_extract_ksm_share_editable_map,
        compare=_compare_ksm_share_editable,
        description="Every requested secret share matches exact boolean editable state",
    ),
)


def _verify_ksm_share_mutate_raw(
    intent: KsmShareMutateIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if not isinstance(raw, KsmShareReadbackSnapshot):
        raise UncertainWriteEffectError(
            reason="ksm.share.mutate: missing typed KsmShareReadbackSnapshot",
            resource_type="ksm_share",
            next_action="inspect live KSM application shares by exact UID before retrying",
        )
    if raw.params is not None:
        if intent.target_mc is None:
            _assert_raw_tenant_matches_scope(raw.params, scope, label="ksm.share.mutate")
        else:
            _assert_ksm_scope_and_target_mc(
                scope, raw.params, target_mc=intent.target_mc, label="ksm.share.mutate"
            )
    _verify_ksm_app_owned(
        raw.params,
        raw.ksm_command,
        target_uid,
        label="ksm.share.mutate",
        require_command_identity=True,
    )
    shares_map = _extract_ksm_shares_map_strict(
        raw.app_info,
        target_uid,
        label="ksm.share.mutate",
    )
    if shares_map is _MISSING:
        raise UncertainWriteEffectError(
            reason="ksm.share.mutate: get_app_info returned missing or empty application state",
            resource_type="ksm_share",
            next_action="inspect live KSM application shares by exact UID before retrying",
        )
    _verify_effect_projections(
        _KSM_SHARE_MUTATE_CONTRACT,
        intent,
        target_uid,
        {"shares_map": shares_map},
        raw,
    )


def _resolve_ksm_share_typed_folder_scope(
    intent: KsmShareMutateIntent,
    params: Any,
) -> tuple[FolderScopeMode, tuple[tuple[str, str], ...]]:
    """Resolve authoritative typed ``(kind, native_uid)`` KSM share targets from live caches."""
    return (
        FolderScopeMode.BATCH_TARGETS_IN_PIN,
        resolve_ksm_secret_typed_targets(params, intent.secret_uids),
    )


_KSM_SHARE_MUTATE_CONTRACT = SealedOperationContract(
    intent_type=KsmShareMutateIntent,
    operation_name="ksm.share.mutate",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="ksm_share_sdk",
    lease_kind="write",
    verb="ksm-share-mutate",
    build_command=_build_ksm_share_mutate_cmd,
    verify_precondition=_precondition_ksm_share_mutate,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_ksm_share_mutate_raw,
    folder_scope_mode=FolderScopeMode.BATCH_TARGETS_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.BATCH_TARGETS_IN_PIN,
        "ksm_secret",
        tuple(intent.secret_uids),
    ),
    resolve_typed_folder_scope=_resolve_ksm_share_typed_folder_scope,
    effect_projections=_KSM_SHARE_MUTATE_PROJECTIONS,
    non_effect_fields=frozenset(
        {"action", "target_uid", "family", "use_add_app_share", "target_mc"}
    ),
    default_action="update",
    # Ownership is enforced strictly in verify_precondition and _dispatch_ksm_share_sdk
    # (including get_app_record identity) prior to lease consumption; authority.py is
    # intentionally unchanged pending separate ownership-typing audit.
    requires_ownership=False,
    resource_type="ksm_share",
    family="keeper-ksm.v1",
    next_action="inspect live application shares and permissions, then re-plan",
)

# ---------------------------------------------------------------------------
# KsmClientMutateIntent (ksm.client.mutate / ksm_client_sdk)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class KsmClientReadbackSnapshot:
    """Typed raw readback snapshot for ``KsmClientMutateIntent`` (never stores raw tokens)."""

    params: Any
    ksm_command: Any
    app_info: Any
    token_counts: tuple[int, int] | None = None


@dataclass(frozen=True, kw_only=True)
class KsmClientMutateIntent(SealedIntent):
    """Typed intent for KSM application client add/remove mutations."""

    action: KsmClientAction
    target_uid: str
    count: int | None = None
    client_ids: tuple[str, ...] = ()
    before_client_ids: tuple[str, ...] = ()
    client_name: str | None = None
    unlock_ip: bool = False
    first_access_expire_on: int = 60
    access_expire_in_min: int | None = None
    config_init: str | None = field(default=None, repr=False)
    client_type: int = 1
    force: bool = True
    use_keyword_app_arg: bool = False
    pass_client_type: bool = False
    silent: bool = True
    require_tokens: bool = False
    family: str = "keeper-ksm.v1"
    target_mc: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or self.action not in _VALID_KSM_CLIENT_ACTIONS:
            raise ValueError(
                f"action must be one of {sorted(_VALID_KSM_CLIENT_ACTIONS)}, got {self.action!r}"
            )
        object.__setattr__(
            self,
            "target_uid",
            _require_canonical_ksm_uid_strict(self.target_uid, field_name="target_uid"),
        )
        object.__setattr__(
            self,
            "before_client_ids",
            _require_unique_client_id_baseline_tuple(
                self.before_client_ids, field_name="before_client_ids"
            ),
        )
        for bool_field in (
            "unlock_ip",
            "force",
            "use_keyword_app_arg",
            "pass_client_type",
            "silent",
            "require_tokens",
        ):
            if not isinstance(getattr(self, bool_field), bool):
                raise TypeError(f"{bool_field} must be a strict bool")
        if self.action == "add":
            if isinstance(self.count, bool) or not isinstance(self.count, int):
                raise TypeError("count must be a strict positive int for action='add'")
            if self.count < 1:
                raise ValueError("count must be >= 1 for action='add'")
            if self.client_ids != ():
                raise ValueError("client_ids must be empty for action='add'")
            if isinstance(self.first_access_expire_on, bool) or not isinstance(
                self.first_access_expire_on, int
            ):
                raise TypeError("first_access_expire_on must be a strict int")
            if self.first_access_expire_on < 0:
                raise ValueError("first_access_expire_on must be >= 0")
            if self.access_expire_in_min is not None:
                if isinstance(self.access_expire_in_min, bool) or not isinstance(
                    self.access_expire_in_min, int
                ):
                    raise TypeError("access_expire_in_min must be a strict int or None")
                if self.access_expire_in_min < 0:
                    raise ValueError("access_expire_in_min must be >= 0")
            if isinstance(self.client_type, bool) or not isinstance(self.client_type, int):
                raise TypeError("client_type must be a strict int")
            if self.client_type < 0:
                raise ValueError("client_type must be >= 0")
            object.__setattr__(
                self,
                "client_name",
                _normalize_optional_client_token_str(self.client_name, field_name="client_name"),
            )
            object.__setattr__(
                self,
                "config_init",
                _normalize_optional_client_token_str(
                    self.config_init, field_name="config_init", reject_whitespace=True
                ),
            )
        else:
            if self.count is not None:
                raise ValueError("count must be None for action='remove'")
            object.__setattr__(
                self,
                "client_ids",
                _require_unique_ksm_client_id_tuple(self.client_ids, field_name="client_ids"),
            )
            if self.client_name is not None:
                raise ValueError("client_name must be None for action='remove'")
            if self.config_init is not None:
                raise ValueError("config_init must be None for action='remove'")
        object.__setattr__(self, "family", _require_non_empty_str(self.family, field_name="family"))
        object.__setattr__(
            self,
            "target_mc",
            _normalize_optional_non_empty_str(self.target_mc, field_name="target_mc"),
        )


def _build_ksm_client_mutate_cmd(intent: KsmClientMutateIntent) -> tuple[str, ...]:
    if intent.action == "add":
        cmd = [
            "secrets-manager",
            "client",
            "add",
            "--app",
            intent.target_uid,
            "--count",
            str(intent.count),
        ]
        if intent.unlock_ip:
            cmd.append("--unlock-ip")
        if intent.client_name is not None:
            cmd.extend(["--name", intent.client_name])
        return tuple(cmd)
    cmd = ["secrets-manager", "client", "remove", "--app", intent.target_uid]
    if intent.force:
        cmd.append("--force")
    cmd.extend(["--client", "--", *intent.client_ids])
    return tuple(cmd)


def _precondition_ksm_client_mutate(
    intent: KsmClientMutateIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    _assert_ksm_scope_and_target_mc(
        scope, params, target_mc=intent.target_mc, label="ksm.client.mutate"
    )
    _verify_ksm_app_owned(
        params,
        None,
        intent.target_uid,
        label="ksm.client.mutate",
        require_command_identity=False,
    )


def _extract_ksm_client_add_delta(
    ctx: Mapping[str, Any], intent: KsmClientMutateIntent, target_id: str, raw: Any
) -> Any:
    if "new_client_ids" in ctx:
        return ctx["new_client_ids"]
    if not isinstance(raw, KsmClientReadbackSnapshot):
        return _MISSING
    _verify_ksm_app_owned(
        raw.params,
        raw.ksm_command,
        target_id,
        label="ksm.client.mutate",
        require_command_identity=True,
    )
    clients_map = _extract_ksm_clients_strict(raw.app_info, target_id, label="ksm.client.mutate")
    if not isinstance(clients_map, Mapping):
        return _MISSING
    before_set = set(intent.before_client_ids)
    return tuple(cid for cid in clients_map if cid not in before_set)


def _compare_ksm_client_add_delta(
    expected_count: int,
    new_client_ids: Any,
    intent: KsmClientMutateIntent,
    ctx: Mapping[str, Any],
) -> bool:
    if not isinstance(new_client_ids, tuple):
        return False
    if len(new_client_ids) != expected_count or len(set(new_client_ids)) != len(new_client_ids):
        return False
    clients_map = ctx.get("clients_map")
    if isinstance(clients_map, Mapping):
        if set(intent.before_client_ids) - set(clients_map.keys()):
            return False
        if intent.client_name is not None:
            for cid in new_client_ids:
                obs_name = clients_map.get(cid, "")
                if obs_name and obs_name != intent.client_name:
                    return False
    return True


def _extract_ksm_client_remove_map(
    ctx: Mapping[str, Any], intent: KsmClientMutateIntent, target_id: str, raw: Any
) -> Any:
    _ = intent
    if "clients_map" in ctx:
        return ctx["clients_map"]
    if not isinstance(raw, KsmClientReadbackSnapshot):
        return _MISSING
    _verify_ksm_app_owned(
        raw.params,
        raw.ksm_command,
        target_id,
        label="ksm.client.mutate",
        require_command_identity=True,
    )
    return _extract_ksm_clients_strict(raw.app_info, target_id, label="ksm.client.mutate")


def _compare_ksm_client_remove_absent(
    requested_ids: tuple[str, ...],
    observed_map: Any,
    _intent: KsmClientMutateIntent,
    _ctx: Mapping[str, Any],
) -> bool:
    if not isinstance(observed_map, Mapping):
        return False
    return all(cid not in observed_map for cid in requested_ids)


_KSM_CLIENT_MUTATE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="count",
        readback_key="KSMCommand.get_app_info.clients.delta_count",
        is_requested=lambda intent: intent.action == "add",
        extract=_extract_ksm_client_add_delta,
        compare=_compare_ksm_client_add_delta,
        description="Exact count of unique new client IDs added with no unexpected removals",
    ),
    EffectFieldProjection(
        intent_field="client_ids",
        readback_key="KSMCommand.get_app_info.clients.absence",
        is_requested=lambda intent: intent.action == "remove",
        extract=_extract_ksm_client_remove_map,
        compare=_compare_ksm_client_remove_absent,
        description="Requested full client IDs are absent from get_app_info",
    ),
)


def _verify_ksm_client_mutate_raw(
    intent: KsmClientMutateIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if not isinstance(raw, KsmClientReadbackSnapshot):
        raise UncertainWriteEffectError(
            reason="ksm.client.mutate: missing typed KsmClientReadbackSnapshot",
            resource_type="ksm_client",
            next_action="inspect live KSM application clients by exact UID before retrying",
        )
    if raw.params is not None:
        if intent.target_mc is None:
            _assert_raw_tenant_matches_scope(raw.params, scope, label="ksm.client.mutate")
        else:
            _assert_ksm_scope_and_target_mc(
                scope, raw.params, target_mc=intent.target_mc, label="ksm.client.mutate"
            )
    _verify_ksm_app_owned(
        raw.params,
        raw.ksm_command,
        target_uid,
        label="ksm.client.mutate",
        require_command_identity=True,
    )
    clients_map = _extract_ksm_clients_strict(
        raw.app_info,
        target_uid,
        label="ksm.client.mutate",
    )
    if not isinstance(clients_map, Mapping):
        if intent.action == "add" and intent.require_tokens:
            raw_count, valid_count = (
                raw.token_counts
                if (
                    isinstance(raw.token_counts, tuple)
                    and len(raw.token_counts) == 2
                    and all(
                        not isinstance(v, bool) and isinstance(v, int) for v in raw.token_counts
                    )
                )
                else (0, 0)
            )
            if raw_count != intent.count or valid_count != intent.count:
                raise UncertainWriteEffectError(
                    reason=(
                        f"KSM client create returned {valid_count} valid token(s) "
                        f"({raw_count} row(s)) for requested count={intent.count}; "
                        "effect is partial or uncertain"
                    ),
                    resource_type="ksm_client",
                    next_action=(
                        "inspect exact client IDs in the live KSM application before retrying; "
                        "do not blindly replay client creation"
                    ),
                )
        raise UncertainWriteEffectError(
            reason="ksm.client.mutate: get_app_info returned missing or empty application state",
            resource_type="ksm_client",
            next_action=(
                "inspect exact client IDs in the live KSM application before retrying; "
                "do not blindly replay client creation"
            ),
        )
    ctx: dict[str, Any] = {"clients_map": clients_map}
    if intent.action == "add":
        before_set = set(intent.before_client_ids)
        removed_ids = before_set - set(clients_map.keys())
        new_client_ids = tuple(cid for cid in clients_map if cid not in before_set)
        ctx["new_client_ids"] = new_client_ids
        if intent.require_tokens:
            if (
                not isinstance(raw.token_counts, tuple)
                or len(raw.token_counts) != 2
                or any(isinstance(v, bool) or not isinstance(v, int) for v in raw.token_counts)
            ):
                raw_count, valid_count = 0, 0
            else:
                raw_count, valid_count = raw.token_counts
            if raw_count != intent.count or valid_count != intent.count:
                raise UncertainWriteEffectError(
                    reason=(
                        f"KSM client create returned {valid_count} valid token(s) "
                        f"({raw_count} row(s)) for requested count={intent.count}; "
                        f"effect is partial or uncertain "
                        f"(fresh readback observed {len(new_client_ids)} new client ID(s))"
                    ),
                    resource_type="ksm_client",
                    next_action=(
                        "inspect exact client IDs in the live KSM application before retrying; "
                        "do not blindly replay client creation"
                    ),
                )
        if removed_ids:
            raise UncertainWriteEffectError(
                reason=(
                    "KSM client create readback observed unexpected client removal(s); "
                    "effect is partial or uncertain"
                ),
                resource_type="ksm_client",
                next_action=(
                    "inspect exact client IDs in the live KSM application before retrying; "
                    "do not blindly replay client creation"
                ),
            )
        if len(new_client_ids) != intent.count:
            raise UncertainWriteEffectError(
                reason=(
                    f"KSM client create readback observed {len(new_client_ids)} new client ID(s) "
                    f"for requested count={intent.count}; effect is partial or uncertain"
                ),
                resource_type="ksm_client",
                next_action=(
                    "inspect exact client IDs in the live KSM application before retrying; "
                    "do not blindly replay client creation"
                ),
            )
    _verify_effect_projections(
        _KSM_CLIENT_MUTATE_CONTRACT,
        intent,
        target_uid,
        ctx,
        raw,
    )


_KSM_CLIENT_MUTATE_CONTRACT = SealedOperationContract(
    intent_type=KsmClientMutateIntent,
    operation_name="ksm.client.mutate",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="ksm_client_sdk",
    lease_kind="write",
    verb="ksm-client-mutate",
    build_command=_build_ksm_client_mutate_cmd,
    verify_precondition=_precondition_ksm_client_mutate,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_ksm_client_mutate_raw,
    folder_scope_mode=FolderScopeMode.NON_FOLDER_SCOPED,
    non_folder_scope_reason=(
        "KSM v5 application client credential management is tenant/MC-wide lifecycle state "
        "by design, not scoped to a vault folder tree (tenant/MC scope and app ownership "
        "still enforced)."
    ),
    effect_projections=_KSM_CLIENT_MUTATE_PROJECTIONS,
    non_effect_fields=frozenset(
        {
            "action",
            "target_uid",
            "before_client_ids",
            "client_name",
            "unlock_ip",
            "first_access_expire_on",
            "access_expire_in_min",
            "config_init",
            "client_type",
            "force",
            "use_keyword_app_arg",
            "pass_client_type",
            "silent",
            "require_tokens",
            "family",
            "target_mc",
        }
    ),
    default_action="update",
    # Ownership is enforced strictly in verify_precondition and _dispatch_ksm_client_sdk
    # (including get_app_record identity) prior to lease consumption; authority.py is
    # intentionally unchanged pending separate ownership-typing audit.
    requires_ownership=False,
    resource_type="ksm_client",
    family="keeper-ksm.v1",
    next_action=(
        "inspect exact client IDs in the live KSM application before retrying; "
        "do not blindly replay client creation"
    ),
)

KSM_CONTRACTS: dict[type[SealedIntent], SealedOperationContract] = {
    KsmAppCreateIntent: _KSM_APP_CREATE_CONTRACT,
    KsmAppDeleteIntent: _KSM_APP_DELETE_CONTRACT,
    KsmShareMutateIntent: _KSM_SHARE_MUTATE_CONTRACT,
    KsmClientMutateIntent: _KSM_CLIENT_MUTATE_CONTRACT,
}

__all__ = [
    "KSM_CONTRACTS",
    "KsmAppCreateIntent",
    "KsmAppDeleteIntent",
    "KsmAppDeleteReadbackSnapshot",
    "KsmAppReadbackSnapshot",
    "KsmClientAction",
    "KsmClientMutateIntent",
    "KsmClientReadbackSnapshot",
    "KsmShareAction",
    "KsmShareMutateIntent",
    "KsmShareReadbackSnapshot",
    "_assert_ksm_scope_and_target_mc",
    "_count_ksm_client_tokens_strict",
    "_encode_ksm_raw_uid",
    "_extract_ksm_clients_strict",
    "_require_canonical_ksm_client_id_strict",
    "_require_canonical_ksm_uid_strict",
    "_verify_ksm_app_owned",
]
