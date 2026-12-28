"""Sealed contracts, intents, and readback verifiers for Sharing operations."""

from __future__ import annotations

import base64
import datetime
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.providers._gateway._contract_base import (
    _MISSING,
    EffectFieldProjection,
    FolderScopeMode,
    NotFoundReadbackSentinel,
    ResultContract,
    SealedIntent,
    SealedOperationContract,
    UncertainWriteEffectError,
    _assert_raw_tenant_matches_scope,
    _extract_record_cache,
    _normalize_optional_non_empty_str,
    _precondition_target_uid,
    _require_native_token,
    _require_non_empty_str,
    _resolve_static_target_uid,
    _verify_effect_projections,
)
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    assert_scope_preserved,
)

SharingAclMode = Literal[
    "rndir",
    "share-folder",
    "rmdir",
    "share-record-grant",
    "share-record-revoke",
    "ksm-share-add",
]
SharingAclResourceType = Literal[
    "sharing_folder",
    "sharing_shared_folder",
    "sharing_record_share",
]

_VALID_SHARING_ACL_MODES: frozenset[str] = frozenset(
    {
        "rndir",
        "share-folder",
        "rmdir",
        "share-record-grant",
        "share-record-revoke",
        "ksm-share-add",
    }
)
_VALID_SHARING_RESOURCE_TYPES: frozenset[str] = frozenset(
    {
        "sharing_folder",
        "sharing_shared_folder",
        "sharing_record_share",
    }
)
_SHARING_ACL_TRANSPORT_VERBS: Mapping[str, str] = {
    "rndir": "rndir",
    "share-folder": "share-folder",
    "rmdir": "rmdir",
    "share-record-grant": "share-record",
    "share-record-revoke": "share-record",
    "ksm-share-add": "secrets-manager-share-add",
}
_SHARING_ACL_LEASE_ACTIONS: Mapping[str, str] = {
    "rndir": "update",
    "share-folder": "update",
    "rmdir": "delete",
    "share-record-grant": "update",
    "share-record-revoke": "delete",
    "ksm-share-add": "update",
}
_SHARING_ACL_NATIVE_MODES: frozenset[str] = frozenset({"rndir", "share-folder", "rmdir"})
_SHARING_ACL_CLI_MODES: frozenset[str] = frozenset(
    {"share-record-grant", "share-record-revoke", "ksm-share-add"}
)


def _require_non_option_native_token(value: Any, *, field_name: str) -> str:
    token = _require_native_token(value, field_name=field_name)
    if token.startswith("-"):
        raise ValueError(f"{field_name} rejected option-like identifier {token!r}")
    return token


def _require_non_option_str(value: Any, *, field_name: str) -> str:
    text = _require_non_empty_str(value, field_name=field_name)
    if text.startswith("-") or any(ord(ch) < 32 for ch in text):
        raise ValueError(f"{field_name} rejected unsafe value {text!r}")
    return text


def _require_email_token(value: Any, *, field_name: str) -> str:
    text = _require_non_option_str(value, field_name=field_name)
    if "@" not in text or any(ch.isspace() for ch in text):
        raise ValueError(f"{field_name} must be a valid email address without whitespace")
    return text


def _require_unique_grantee_tuple(
    value: Any,
    *,
    field_name: str,
    allow_wildcard: bool,
    fold_emails: bool,
) -> tuple[str, ...]:
    if not isinstance(value, tuple):
        raise TypeError(f"{field_name} must be a tuple of strings")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            raise TypeError(f"{field_name} entries must be strings")
        token = item.strip()
        if not token or token.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in token):
            raise ValueError(f"{field_name} rejected unsafe entry {item!r}")
        if token == "*":  # nosec B105 -- wildcard sentinel check, not a secret
            if not allow_wildcard:
                raise ValueError(f"{field_name} does not allow wildcard '*'")
        elif ":" in token:
            raise ValueError(f"{field_name} rejected non-native entry {token!r}")
        dedup_key = token.casefold() if (fold_emails and "@" in token) else token
        if dedup_key in seen:
            raise ValueError(f"{field_name} contains duplicate entry {token!r}")
        seen.add(dedup_key)
        cleaned.append(token)
    return tuple(cleaned)


def _require_expiration_token(value: Any, *, field_name: str) -> str | None:
    if value is None:
        return None
    text = _require_non_option_str(value, field_name=field_name)
    if text.casefold() == "never":
        return text
    iso_norm = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        datetime.datetime.fromisoformat(iso_norm)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be 'never' or a valid ISO timestamp") from exc
    return text


def _matches_exact_bool(mapping: Mapping[str, Any], key: str, expected: bool) -> bool:
    return key in mapping and isinstance(mapping[key], bool) and mapping[key] is expected


def _encode_uid_bytes_or_str(raw_uid: Any) -> str | None:
    if isinstance(raw_uid, (bytes, bytearray)):
        return base64.urlsafe_b64encode(bytes(raw_uid)).decode("ascii").rstrip("=")
    if isinstance(raw_uid, str) and raw_uid.strip():
        return raw_uid.strip()
    return None


@dataclass(frozen=True, kw_only=True)
class SharingAclReadbackSnapshot:
    """Typed raw readback snapshot for ``SharingAclMutateIntent``."""

    params: Any
    app_info: Any = None


@dataclass(frozen=True, kw_only=True)
class SharingAclMutateIntent(SealedIntent):
    """Unified typed intent for all Sharing ACL, folder rename/delete, and KSM share mutations."""

    mode: SharingAclMode
    target_uid: str
    resource_type: SharingAclResourceType
    target_mc: str | None = None
    # Native rndir
    folder_name: str | None = None
    folder_color: str | None = None
    # Native share-folder
    acl_action: Literal["grant", "remove"] | None = None
    grantees: tuple[str, ...] = ()
    record_uids: tuple[str, ...] = ()
    # Shared permission flags (share-folder + share-record-grant)
    manage_records: bool | None = None
    manage_users: bool | None = None
    can_edit: bool | None = None
    can_share: bool | None = None
    force: bool = False
    # CLI share-record
    user_email: str | None = None
    contacts_only: bool = False
    recursive: bool = False
    expiration_iso: str | None = None
    # CLI secrets-manager share add
    ksm_app_uid: str | None = None
    ksm_editable: bool | None = None

    @property
    def transport_verb(self) -> str:
        return _SHARING_ACL_TRANSPORT_VERBS[self.mode]

    @property
    def lease_action(self) -> str:
        return _SHARING_ACL_LEASE_ACTIONS[self.mode]

    def __post_init__(self) -> None:
        if not isinstance(self.mode, str) or self.mode not in _VALID_SHARING_ACL_MODES:
            raise ValueError(f"unsupported sharing.acl.mutate mode {self.mode!r}")
        if (
            not isinstance(self.resource_type, str)
            or self.resource_type not in _VALID_SHARING_RESOURCE_TYPES
        ):
            raise ValueError(f"unsupported sharing.acl.mutate resource_type {self.resource_type!r}")
        object.__setattr__(
            self,
            "target_uid",
            _require_non_option_native_token(self.target_uid, field_name="target_uid"),
        )
        object.__setattr__(
            self,
            "target_mc",
            _normalize_optional_non_empty_str(self.target_mc, field_name="target_mc"),
        )
        for bool_field in ("force", "contacts_only", "recursive"):
            val = getattr(self, bool_field)
            if not isinstance(val, bool):
                raise TypeError(f"{bool_field} must be a bool")
        for opt_bool_field in (
            "manage_records",
            "manage_users",
            "can_edit",
            "can_share",
            "ksm_editable",
        ):
            val = getattr(self, opt_bool_field)
            if val is not None and not isinstance(val, bool):
                raise TypeError(f"{opt_bool_field} must be a bool or None")
        object.__setattr__(
            self,
            "grantees",
            _require_unique_grantee_tuple(
                self.grantees, field_name="grantees", allow_wildcard=True, fold_emails=True
            ),
        )
        object.__setattr__(
            self,
            "record_uids",
            _require_unique_grantee_tuple(
                self.record_uids, field_name="record_uids", allow_wildcard=True, fold_emails=False
            ),
        )
        if self.folder_name is not None:
            object.__setattr__(
                self,
                "folder_name",
                _require_non_option_str(self.folder_name, field_name="folder_name"),
            )
        if self.folder_color is not None:
            object.__setattr__(
                self,
                "folder_color",
                _require_non_option_str(self.folder_color, field_name="folder_color"),
            )
        if self.user_email is not None:
            object.__setattr__(
                self,
                "user_email",
                _require_email_token(self.user_email, field_name="user_email"),
            )
        if self.expiration_iso is not None:
            object.__setattr__(
                self,
                "expiration_iso",
                _require_expiration_token(self.expiration_iso, field_name="expiration_iso"),
            )
        if self.ksm_app_uid is not None:
            object.__setattr__(
                self,
                "ksm_app_uid",
                _require_non_option_native_token(self.ksm_app_uid, field_name="ksm_app_uid"),
            )
        if self.acl_action is not None and self.acl_action not in {"grant", "remove"}:
            raise ValueError(f"unsupported acl_action {self.acl_action!r}")

        self._validate_mode_invariants()

    def _validate_mode_invariants(self) -> None:
        if self.mode == "rndir":
            if self.resource_type != "sharing_folder":
                raise ValueError("rndir requires resource_type='sharing_folder'")
            if self.folder_name is None and self.folder_color is None:
                raise ValueError("rndir requires folder_name or folder_color")
            if (
                self.acl_action is not None
                or self.grantees
                or self.record_uids
                or self.user_email is not None
                or self.ksm_app_uid is not None
                or self.expiration_iso is not None
                or self.ksm_editable is not None
                or self.manage_records is not None
                or self.manage_users is not None
                or self.can_edit is not None
                or self.can_share is not None
                or self.contacts_only
                or self.recursive
            ):
                raise ValueError("rndir rejects unrelated ACL/share fields")
        elif self.mode == "rmdir":
            if self.resource_type not in {"sharing_folder", "sharing_shared_folder"}:
                raise ValueError(
                    "rmdir requires resource_type in {'sharing_folder', 'sharing_shared_folder'}"
                )
            if (
                self.folder_name is not None
                or self.folder_color is not None
                or self.acl_action is not None
                or self.grantees
                or self.record_uids
                or self.user_email is not None
                or self.ksm_app_uid is not None
                or self.expiration_iso is not None
                or self.ksm_editable is not None
                or self.manage_records is not None
                or self.manage_users is not None
                or self.can_edit is not None
                or self.can_share is not None
                or self.contacts_only
                or self.recursive
            ):
                raise ValueError("rmdir rejects unrelated ACL/share fields")
        elif self.mode == "share-folder":
            if self.resource_type != "sharing_shared_folder":
                raise ValueError("share-folder requires resource_type='sharing_shared_folder'")
            if self.acl_action not in {"grant", "remove"}:
                raise ValueError("share-folder requires acl_action in {'grant', 'remove'}")
            if not self.grantees and not self.record_uids:
                raise ValueError("share-folder requires at least one grantee or record_uid")
            if self.expiration_iso is not None:
                raise ValueError("share-folder expiration is unsupported on native SDK path")
            if (
                self.folder_name is not None
                or self.folder_color is not None
                or self.user_email is not None
                or self.ksm_app_uid is not None
                or self.ksm_editable is not None
                or self.contacts_only
                or self.recursive
            ):
                raise ValueError("share-folder rejects unrelated rename/record/KSM fields")
        elif self.mode == "share-record-grant":
            if self.resource_type != "sharing_record_share":
                raise ValueError("share-record-grant requires resource_type='sharing_record_share'")
            if self.user_email is None:
                raise ValueError("share-record-grant requires user_email")
            if not isinstance(self.can_edit, bool) or not isinstance(self.can_share, bool):
                raise TypeError("share-record-grant requires bool can_edit and can_share")
            if (
                self.folder_name is not None
                or self.folder_color is not None
                or self.acl_action is not None
                or self.grantees
                or self.record_uids
                or self.ksm_app_uid is not None
                or self.ksm_editable is not None
                or self.manage_records is not None
                or self.manage_users is not None
            ):
                raise ValueError("share-record-grant rejects unrelated folder/KSM fields")
        elif self.mode == "share-record-revoke":
            if self.resource_type != "sharing_record_share":
                raise ValueError(
                    "share-record-revoke requires resource_type='sharing_record_share'"
                )
            if self.user_email is None:
                raise ValueError("share-record-revoke requires user_email")
            if (
                self.folder_name is not None
                or self.folder_color is not None
                or self.acl_action is not None
                or self.grantees
                or self.record_uids
                or self.ksm_app_uid is not None
                or self.ksm_editable is not None
                or self.expiration_iso is not None
                or self.manage_records is not None
                or self.manage_users is not None
                or self.can_edit is not None
                or self.can_share is not None
                or self.contacts_only
                or self.recursive
            ):
                raise ValueError("share-record-revoke rejects unrelated fields")
        elif self.mode == "ksm-share-add":
            if self.resource_type != "sharing_shared_folder":
                raise ValueError("ksm-share-add requires resource_type='sharing_shared_folder'")
            if self.ksm_app_uid is None:
                raise ValueError("ksm-share-add requires ksm_app_uid")
            if (
                self.folder_name is not None
                or self.folder_color is not None
                or self.acl_action is not None
                or self.grantees
                or self.record_uids
                or self.user_email is not None
                or self.expiration_iso is not None
                or self.manage_records is not None
                or self.manage_users is not None
                or self.can_edit is not None
                or self.can_share is not None
                or self.contacts_only
                or self.recursive
            ):
                raise ValueError("ksm-share-add rejects unrelated folder/record fields")


def _extract_raw_params(raw: Any) -> Any:
    if isinstance(raw, SharingAclReadbackSnapshot):
        return raw.params
    return raw


def _verify_sharing_record_owner(params: Any, record_uid: str, *, label: str) -> None:
    rec_cache = getattr(params, "record_cache", None)
    owner_cache = getattr(params, "record_owner_cache", None)
    rec = rec_cache.get(record_uid) if isinstance(rec_cache, Mapping) else None
    owner_entry = owner_cache.get(record_uid) if isinstance(owner_cache, Mapping) else None
    if not isinstance(rec, Mapping):
        raise OwnershipError(
            reason=f"{label}: {record_uid!r} is absent from live record_cache",
            live_identifier=record_uid,
        )
    raw_rec_uid = rec.get("record_uid")
    if raw_rec_uid is not None and str(raw_rec_uid) != record_uid:
        raise OwnershipError(
            reason=f"{label}: live record_uid mismatch for {record_uid!r}",
            live_identifier=record_uid,
        )
    if getattr(owner_entry, "owner", None) is not True:
        raise OwnershipError(
            reason=f"{label}: native ownership is unverified in record_owner_cache for {record_uid!r}",
            live_identifier=record_uid,
        )


def _verify_sharing_folder_owner(
    params: Any, folder_uid: str, resource_type: str, *, label: str
) -> None:
    from keeper_manifest.providers._commander_cli_helpers import (  # noqa: PLC0415
        _pam_shared_folder_owner_uids,
    )
    from keeper_manifest.providers._commander_handlers._sharing_discover import (  # noqa: PLC0415
        _SharingDiscoverMixin,
    )

    owners: Mapping[str, str] = {}
    if resource_type == "sharing_shared_folder":
        try:
            owners = _pam_shared_folder_owner_uids(params)
        except (PermissionError, OwnershipError):
            raise
        except Exception as exc:  # noqa: BLE001
            raise OwnershipError(
                reason=f"{label}: shared-folder ownership cannot be verified ({type(exc).__name__})",
                live_identifier=folder_uid,
            ) from exc
    if not _SharingDiscoverMixin._sharing_native_folder_owned(
        params, folder_uid, resource_type, owners
    ):
        raise OwnershipError(
            reason=f"{label}: folder {folder_uid!r} native ownership is unverified",
            live_identifier=folder_uid,
        )


def _verify_sharing_acl_ownership(
    intent: SharingAclMutateIntent,
    scope: ImmutableStartupScope,
    params: Any,
) -> None:
    """Enforce scope preservation + exact live ownership for every ``sharing.acl.mutate`` mode."""
    assert_scope_preserved(
        scope,
        params=params,
        target_mc=intent.target_mc,
    )
    if params is None:
        raise PermissionError(
            f"sharing.acl.mutate ({intent.mode}): live session params are required to prove ownership"
        )
    if intent.mode in _SHARING_ACL_NATIVE_MODES:
        _verify_sharing_folder_owner(
            params,
            intent.target_uid,
            intent.resource_type,
            label=f"sharing.acl.mutate ({intent.mode})",
        )
        return
    if intent.mode in {"share-record-grant", "share-record-revoke"}:
        _verify_sharing_record_owner(
            params,
            intent.target_uid,
            label=f"sharing.acl.mutate ({intent.mode})",
        )
        return
    if intent.mode == "ksm-share-add":
        assert intent.ksm_app_uid is not None
        _verify_sharing_folder_owner(
            params,
            intent.target_uid,
            "sharing_shared_folder",
            label="sharing.acl.mutate (ksm-share-add folder)",
        )
        rec_cache = getattr(params, "record_cache", None)
        app_rec = rec_cache.get(intent.ksm_app_uid) if isinstance(rec_cache, Mapping) else None
        if not isinstance(app_rec, Mapping) or app_rec.get("record_uid") != intent.ksm_app_uid:
            raise OwnershipError(
                reason=(
                    f"sharing.acl.mutate (ksm-share-add): KSM app {intent.ksm_app_uid!r} "
                    "native ownership is unverified in record_cache"
                ),
                live_identifier=intent.ksm_app_uid,
            )
        if "version" in app_rec and app_rec.get("version") != 5:
            raise OwnershipError(
                reason=(
                    f"sharing.acl.mutate (ksm-share-add): KSM app {intent.ksm_app_uid!r} "
                    "must be a v5 application record"
                ),
                live_identifier=intent.ksm_app_uid,
            )
        if "data_unencrypted" in app_rec:
            ksm_mod = sys.modules.get("keepercommander.commands.ksm")
            ksm_cmd = getattr(ksm_mod, "KSMCommand", None) if ksm_mod is not None else None
            get_app_rec = getattr(ksm_cmd, "get_app_record", None) if ksm_cmd is not None else None
            if callable(get_app_rec) and get_app_rec(params, intent.ksm_app_uid) is not app_rec:
                raise OwnershipError(
                    reason=(
                        f"sharing.acl.mutate (ksm-share-add): KSM app {intent.ksm_app_uid!r} "
                        "get_app_record identity check failed"
                    ),
                    live_identifier=intent.ksm_app_uid,
                )
        _verify_sharing_record_owner(
            params,
            intent.ksm_app_uid,
            label="sharing.acl.mutate (ksm-share-add app)",
        )
        return
    raise ValueError(f"unsupported sharing.acl.mutate mode {intent.mode!r}")


def _build_sharing_acl_cmd(intent: SharingAclMutateIntent) -> tuple[str, ...]:
    if intent.mode == "rndir":
        parts = ["rndir", "--quiet"]
        if intent.folder_name is not None:
            parts.extend(["--name", intent.folder_name])
        if intent.folder_color is not None:
            parts.extend(["--color", intent.folder_color])
        parts.append(intent.target_uid)
        return tuple(parts)
    if intent.mode == "rmdir":
        return ("rmdir", "-f", "--quiet", intent.target_uid)
    if intent.mode == "share-folder":
        assert intent.acl_action is not None
        parts = ["share-folder", "-a", intent.acl_action]
        for grantee in intent.grantees:
            parts.extend(["-e", grantee])
        for rec_uid in intent.record_uids:
            parts.extend(["-r", rec_uid])
        if intent.force:
            parts.append("-f")
        if intent.manage_records is not None:
            parts.extend(["-p", "on" if intent.manage_records else "off"])
        if intent.manage_users is not None:
            parts.extend(["-o", "on" if intent.manage_users else "off"])
        if intent.can_edit is not None:
            parts.extend(["-d", "on" if intent.can_edit else "off"])
        if intent.can_share is not None:
            parts.extend(["-s", "on" if intent.can_share else "off"])
        parts.append(intent.target_uid)
        return tuple(parts)
    if intent.mode == "share-record-grant":
        assert intent.user_email is not None
        parts = ["share-record", "-a", "grant", "-e", intent.user_email, "-f"]
        if intent.contacts_only:
            parts.append("--contacts-only")
        if intent.can_edit:
            parts.append("-w")
        if intent.can_share:
            parts.append("-s")
        if intent.recursive:
            parts.append("-R")
        if intent.expiration_iso is not None:
            parts.extend(["--expire-at", intent.expiration_iso])
        parts.append(intent.target_uid)
        return tuple(parts)
    if intent.mode == "share-record-revoke":
        assert intent.user_email is not None
        return ("share-record", "-a", "revoke", "-e", intent.user_email, intent.target_uid)
    if intent.mode == "ksm-share-add":
        assert intent.ksm_app_uid is not None
        parts = [
            "secrets-manager",
            "share",
            "add",
            "--app",
            intent.ksm_app_uid,
            "--secret",
            intent.target_uid,
        ]
        if intent.ksm_editable is not False:
            parts.append("--editable")
        return tuple(parts)
    raise ValueError(f"unsupported sharing.acl.mutate mode {intent.mode!r}")


def _extract_ksm_app_share_matches(raw: Any, *, app_uid: str, secret_uid: str) -> list[Any] | None:
    app_info = raw.app_info if isinstance(raw, SharingAclReadbackSnapshot) else raw
    if not app_info:
        return None
    entries = app_info if isinstance(app_info, (list, tuple)) else [app_info]
    matching_apps: list[Any] = []
    for info in entries:
        raw_app_uid = (
            info.get("appRecordUid")
            if isinstance(info, Mapping)
            else getattr(info, "appRecordUid", None)
        )
        if _encode_uid_bytes_or_str(raw_app_uid) == app_uid:
            matching_apps.append(info)
    if len(matching_apps) != 1:
        return None
    info = matching_apps[0]
    shares = info.get("shares") if isinstance(info, Mapping) else getattr(info, "shares", None)
    if not isinstance(shares, (list, tuple)):
        return None
    matching_shares: list[Any] = []
    for share in shares:
        raw_sec_uid = (
            share.get("secretUid")
            if isinstance(share, Mapping)
            else getattr(share, "secretUid", None)
        )
        if _encode_uid_bytes_or_str(raw_sec_uid) == secret_uid:
            matching_shares.append(share)
    return matching_shares


def _verify_record_share_expiration(expiration_iso: str, live_exp: Any) -> bool:
    raw_exp_arg = expiration_iso.strip()
    if raw_exp_arg.casefold() == "never":
        return live_exp in (None, 0, -1)
    try:
        iso_norm = raw_exp_arg[:-1] + "+00:00" if raw_exp_arg.endswith("Z") else raw_exp_arg
        expected_ms = (
            int(datetime.datetime.fromisoformat(iso_norm).timestamp() * 1000) // 1000
        ) * 1000
    except ValueError:
        return False
    return (
        isinstance(live_exp, int)
        and not isinstance(live_exp, bool)
        and abs(live_exp - expected_ms) <= 2000
    )


def _extract_record_user_perm_matches(
    raw: Any, target_uid: str, user_email: str
) -> list[Mapping[str, Any]] | None:
    params = _extract_raw_params(raw)
    rec_cache = _extract_record_cache(params)
    if not isinstance(rec_cache, Mapping):
        return None
    rec = rec_cache.get(target_uid)
    if not isinstance(rec, Mapping):
        return None
    shares = rec.get("shares")
    if not isinstance(shares, Mapping):
        return None
    user_perms = shares.get("user_permissions")
    if not isinstance(user_perms, list):
        return None
    target_email = user_email.casefold()
    return [
        perm
        for perm in user_perms
        if isinstance(perm, Mapping) and str(perm.get("username") or "").casefold() == target_email
    ]


def _extract_sharing_acl_target(
    ctx: Mapping[str, Any], intent: SharingAclMutateIntent, target_uid: str, raw: Any
) -> Any:
    if raw is None or isinstance(raw, bool):
        return _MISSING
    scope: ImmutableStartupScope = ctx["scope"]
    params = _extract_raw_params(raw)
    try:
        _assert_raw_tenant_matches_scope(params, scope, label="sharing.acl.mutate")
    except PermissionError:
        return _MISSING

    if intent.mode == "rmdir":
        folders_after = getattr(params, "folder_cache", None)
        shared_after = getattr(params, "shared_folder_cache", None)
        if not isinstance(folders_after, Mapping):
            return _MISSING
        if target_uid in folders_after:
            return "PRESENT"
        if intent.resource_type == "sharing_shared_folder":
            if not isinstance(shared_after, Mapping):
                return _MISSING
            return "PRESENT" if target_uid in shared_after else "ABSENT"
        return "ABSENT"

    if intent.mode == "rndir":
        folders_after = getattr(params, "folder_cache", None)
        if not isinstance(folders_after, Mapping) or target_uid not in folders_after:
            return _MISSING
        return "PRESENT"

    if intent.mode == "share-folder":
        shared_after = getattr(params, "shared_folder_cache", None)
        if not isinstance(shared_after, Mapping):
            return _MISSING
        sf_entry = shared_after.get(target_uid)
        if not isinstance(sf_entry, Mapping):
            return _MISSING
        return "PRESENT"

    if intent.mode in {"share-record-grant", "share-record-revoke"}:
        assert intent.user_email is not None
        matches = _extract_record_user_perm_matches(raw, target_uid, intent.user_email)
        if matches is None:
            return _MISSING
        if intent.mode == "share-record-revoke":
            return "ABSENT" if len(matches) == 0 else "PRESENT"
        return "PRESENT" if len(matches) == 1 else _MISSING

    if intent.mode == "ksm-share-add":
        assert intent.ksm_app_uid is not None
        matches = _extract_ksm_app_share_matches(
            raw, app_uid=intent.ksm_app_uid, secret_uid=target_uid
        )
        if matches is None or len(matches) != 1:
            return _MISSING
        return "PRESENT"

    return _MISSING


def _extract_rndir_attr(attr: str) -> Any:
    def _extract(
        _ctx: Mapping[str, Any], _intent: SharingAclMutateIntent, target_uid: str, raw: Any
    ) -> Any:
        params = _extract_raw_params(raw)
        folders_after = getattr(params, "folder_cache", None)
        if not isinstance(folders_after, Mapping) or target_uid not in folders_after:
            return _MISSING
        val = getattr(folders_after[target_uid], attr, None)
        if not isinstance(val, str) or not val:
            return _MISSING
        return val

    return _extract


def _extract_sf_entry(raw: Any, target_uid: str) -> Mapping[str, Any] | None:
    params = _extract_raw_params(raw)
    shared_after = getattr(params, "shared_folder_cache", None)
    if not isinstance(shared_after, Mapping):
        return None
    sf_entry = shared_after.get(target_uid)
    return sf_entry if isinstance(sf_entry, Mapping) else None


def _verify_sf_grantees(intent: SharingAclMutateIntent, sf_entry: Mapping[str, Any]) -> bool:
    action_val = intent.acl_action
    want_mr = intent.manage_records
    want_mu = intent.manage_users
    for grantee in intent.grantees:
        if grantee == "*":
            if action_val == "grant":
                if want_mr is None and want_mu is None:
                    return False
                if want_mr is not None and not _matches_exact_bool(
                    sf_entry, "default_manage_records", want_mr
                ):
                    return False
                if want_mu is not None and not _matches_exact_bool(
                    sf_entry, "default_manage_users", want_mu
                ):
                    return False
            else:
                if not _matches_exact_bool(
                    sf_entry, "default_manage_records", False
                ) or not _matches_exact_bool(sf_entry, "default_manage_users", False):
                    return False
        elif "@" in grantee:
            users_list = sf_entry.get("users")
            if not isinstance(users_list, list):
                return False
            matches = [
                u
                for u in users_list
                if isinstance(u, Mapping)
                and str(u.get("username") or "").casefold() == grantee.casefold()
            ]
            if action_val == "remove":
                if matches:
                    return False
            else:
                if len(matches) != 1:
                    return False
                entry = matches[0]
                if want_mr is not None and not _matches_exact_bool(
                    entry, "manage_records", want_mr
                ):
                    return False
                if want_mu is not None and not _matches_exact_bool(entry, "manage_users", want_mu):
                    return False
        else:
            teams_list = sf_entry.get("teams")
            if not isinstance(teams_list, list):
                return False
            matches = [
                t
                for t in teams_list
                if isinstance(t, Mapping) and str(t.get("team_uid") or "") == grantee
            ]
            if action_val == "remove":
                if matches:
                    return False
            else:
                if len(matches) != 1:
                    return False
                entry = matches[0]
                if want_mr is not None and not _matches_exact_bool(
                    entry, "manage_records", want_mr
                ):
                    return False
                if want_mu is not None and not _matches_exact_bool(entry, "manage_users", want_mu):
                    return False
    return True


def _verify_sf_records(intent: SharingAclMutateIntent, sf_entry: Mapping[str, Any]) -> bool:
    action_val = intent.acl_action
    want_ce = intent.can_edit
    want_cs = intent.can_share
    for rec_uid in intent.record_uids:
        if rec_uid == "*":
            if action_val == "grant":
                if want_ce is None and want_cs is None:
                    return False
                if want_ce is not None and not _matches_exact_bool(
                    sf_entry, "default_can_edit", want_ce
                ):
                    return False
                if want_cs is not None and not _matches_exact_bool(
                    sf_entry, "default_can_share", want_cs
                ):
                    return False
            else:
                if not _matches_exact_bool(
                    sf_entry, "default_can_edit", False
                ) or not _matches_exact_bool(sf_entry, "default_can_share", False):
                    return False
        else:
            recs_list = sf_entry.get("records")
            if not isinstance(recs_list, list):
                return False
            matches = [
                r
                for r in recs_list
                if isinstance(r, Mapping) and str(r.get("record_uid") or "") == rec_uid
            ]
            if action_val == "remove":
                if matches:
                    return False
            else:
                if len(matches) != 1:
                    return False
                entry = matches[0]
                if want_ce is not None and not _matches_exact_bool(entry, "can_edit", want_ce):
                    return False
                if want_cs is not None and not _matches_exact_bool(entry, "can_share", want_cs):
                    return False
    return True


def _extract_sf_grantees_ok(
    _ctx: Mapping[str, Any], intent: SharingAclMutateIntent, target_uid: str, raw: Any
) -> Any:
    sf_entry = _extract_sf_entry(raw, target_uid)
    if sf_entry is None:
        return _MISSING
    return _verify_sf_grantees(intent, sf_entry)


def _extract_sf_records_ok(
    _ctx: Mapping[str, Any], intent: SharingAclMutateIntent, target_uid: str, raw: Any
) -> Any:
    sf_entry = _extract_sf_entry(raw, target_uid)
    if sf_entry is None:
        return _MISSING
    return _verify_sf_records(intent, sf_entry)


def _extract_record_share_bool(key: str) -> Any:
    def _extract(
        _ctx: Mapping[str, Any], intent: SharingAclMutateIntent, target_uid: str, raw: Any
    ) -> Any:
        assert intent.user_email is not None
        matches = _extract_record_user_perm_matches(raw, target_uid, intent.user_email)
        if matches is None or len(matches) != 1:
            return _MISSING
        val = matches[0].get(key)
        if not isinstance(val, bool):
            return _MISSING
        return val

    return _extract


def _extract_record_share_expiration(
    _ctx: Mapping[str, Any], intent: SharingAclMutateIntent, target_uid: str, raw: Any
) -> Any:
    assert intent.user_email is not None
    matches = _extract_record_user_perm_matches(raw, target_uid, intent.user_email)
    if matches is None or len(matches) != 1:
        return _MISSING
    return matches[0].get("expiration")


def _extract_ksm_share_present(
    _ctx: Mapping[str, Any], intent: SharingAclMutateIntent, target_uid: str, raw: Any
) -> Any:
    assert intent.ksm_app_uid is not None
    matches = _extract_ksm_app_share_matches(raw, app_uid=intent.ksm_app_uid, secret_uid=target_uid)
    if matches is None or len(matches) != 1:
        return _MISSING
    return True


def _extract_ksm_share_editable(
    _ctx: Mapping[str, Any], intent: SharingAclMutateIntent, target_uid: str, raw: Any
) -> Any:
    assert intent.ksm_app_uid is not None
    matches = _extract_ksm_app_share_matches(raw, app_uid=intent.ksm_app_uid, secret_uid=target_uid)
    if matches is None or len(matches) != 1:
        return _MISSING
    share = matches[0]
    if isinstance(share, Mapping):
        if "editable" not in share or not isinstance(share["editable"], bool):
            return _MISSING
        return share["editable"]
    if not hasattr(share, "editable"):
        return _MISSING
    val = getattr(share, "editable")
    if not isinstance(val, bool):
        return _MISSING
    return val


_SHARING_ACL_MUTATE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="target_uid",
        readback_key="folder_cache|shared_folder_cache|record_cache|app_info",
        is_requested=lambda _i: True,
        extract=_extract_sharing_acl_target,
        compare=lambda _req, obs, i, _c: (
            obs == "ABSENT" if i.mode in {"rmdir", "share-record-revoke"} else obs == "PRESENT"
        ),
    ),
    EffectFieldProjection(
        intent_field="folder_name",
        readback_key="folder_cache[uid].name",
        is_requested=lambda i: i.mode == "rndir" and i.folder_name is not None,
        extract=_extract_rndir_attr("name"),
        compare=lambda req, obs, _i, _c: obs == req,
    ),
    EffectFieldProjection(
        intent_field="folder_color",
        readback_key="folder_cache[uid].color",
        is_requested=lambda i: i.mode == "rndir" and i.folder_color is not None,
        extract=_extract_rndir_attr("color"),
        compare=lambda req, obs, _i, _c: obs == req,
    ),
    EffectFieldProjection(
        intent_field="grantees",
        readback_key="shared_folder_cache[uid].users|teams|defaults",
        is_requested=lambda i: i.mode == "share-folder" and bool(i.grantees),
        extract=_extract_sf_grantees_ok,
        compare=lambda _req, obs, _i, _c: obs is True,
    ),
    EffectFieldProjection(
        intent_field="record_uids",
        readback_key="shared_folder_cache[uid].records|defaults",
        is_requested=lambda i: i.mode == "share-folder" and bool(i.record_uids),
        extract=_extract_sf_records_ok,
        compare=lambda _req, obs, _i, _c: obs is True,
    ),
    EffectFieldProjection(
        intent_field="manage_records",
        readback_key="shared_folder_cache[uid].manage_records",
        is_requested=lambda i: i.mode == "share-folder" and i.manage_records is not None,
        extract=_extract_sf_grantees_ok,
        compare=lambda _req, obs, _i, _c: obs is True,
    ),
    EffectFieldProjection(
        intent_field="manage_users",
        readback_key="shared_folder_cache[uid].manage_users",
        is_requested=lambda i: i.mode == "share-folder" and i.manage_users is not None,
        extract=_extract_sf_grantees_ok,
        compare=lambda _req, obs, _i, _c: obs is True,
    ),
    EffectFieldProjection(
        intent_field="user_email",
        readback_key="record_cache[uid].shares.user_permissions",
        is_requested=lambda i: i.mode in {"share-record-grant", "share-record-revoke"},
        extract=_extract_sharing_acl_target,
        compare=lambda _req, obs, i, _c: (
            obs == "ABSENT" if i.mode == "share-record-revoke" else obs == "PRESENT"
        ),
    ),
    EffectFieldProjection(
        intent_field="can_edit",
        readback_key="record_cache[uid].shares.user_permissions.editable|shared_folder_cache",
        is_requested=lambda i: (
            (i.mode == "share-record-grant" and i.can_edit is not None)
            or (i.mode == "share-folder" and i.can_edit is not None)
        ),
        extract=lambda ctx, i, tid, raw: (
            _extract_record_share_bool("editable")(ctx, i, tid, raw)
            if i.mode == "share-record-grant"
            else _extract_sf_records_ok(ctx, i, tid, raw)
        ),
        compare=lambda req, obs, i, _c: (
            obs is req if i.mode == "share-record-grant" else obs is True
        ),
    ),
    EffectFieldProjection(
        intent_field="can_share",
        readback_key="record_cache[uid].shares.user_permissions.shareable|shared_folder_cache",
        is_requested=lambda i: (
            (i.mode == "share-record-grant" and i.can_share is not None)
            or (i.mode == "share-folder" and i.can_share is not None)
        ),
        extract=lambda ctx, i, tid, raw: (
            _extract_record_share_bool("shareable")(ctx, i, tid, raw)
            if i.mode == "share-record-grant"
            else _extract_sf_records_ok(ctx, i, tid, raw)
        ),
        compare=lambda req, obs, i, _c: (
            obs is req if i.mode == "share-record-grant" else obs is True
        ),
    ),
    EffectFieldProjection(
        intent_field="expiration_iso",
        readback_key="record_cache[uid].shares.user_permissions.expiration",
        is_requested=lambda i: i.mode == "share-record-grant" and i.expiration_iso is not None,
        extract=_extract_record_share_expiration,
        compare=lambda req, obs, _i, _c: _verify_record_share_expiration(req, obs),
    ),
    EffectFieldProjection(
        intent_field="ksm_app_uid",
        readback_key="KSMCommand.get_app_info.shares.secretUid",
        is_requested=lambda i: i.mode == "ksm-share-add",
        extract=_extract_ksm_share_present,
        compare=lambda _req, obs, _i, _c: obs is True,
    ),
    EffectFieldProjection(
        intent_field="ksm_editable",
        readback_key="KSMCommand.get_app_info.shares.editable",
        is_requested=lambda i: i.mode == "ksm-share-add" and i.ksm_editable is not None,
        extract=_extract_ksm_share_editable,
        compare=lambda req, obs, _i, _c: obs is req,
    ),
)


def _precondition_sharing_acl_mutate(
    intent: SharingAclMutateIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    _verify_sharing_acl_ownership(intent, scope, params)


def _verify_sharing_acl_raw(
    intent: SharingAclMutateIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    params = _extract_raw_params(raw)
    _assert_raw_tenant_matches_scope(params, scope, label="sharing.acl.mutate")
    try:
        _verify_effect_projections(
            _SHARING_ACL_MUTATE_CONTRACT, intent, target_uid, {"scope": scope}, raw
        )
    except UncertainWriteEffectError as exc:
        raise UncertainWriteEffectError(
            reason=(
                f"sharing.acl.mutate ({intent.mode}) post-write readback verification failed: "
                f"{exc.reason}"
            ),
            resource_type=intent.resource_type,
            next_action="inspect live sharing/ACL state by exact UID before retrying",
        ) from exc


def _resolve_sharing_acl_folder_scope(
    intent: SharingAclMutateIntent,
) -> tuple[FolderScopeMode, str, tuple[str, ...]]:
    """Resolve closed folder-scope witness parameters for every sharing ACL mode."""
    if intent.mode in {"rndir", "rmdir", "share-folder", "ksm-share-add"}:
        return (FolderScopeMode.TARGET_IN_PIN, "folder", (intent.target_uid,))
    if intent.mode in {"share-record-grant", "share-record-revoke"}:
        return (FolderScopeMode.TARGET_IN_PIN, "record", (intent.target_uid,))
    raise PermissionError(f"startup scope violation: unsupported sharing ACL mode {intent.mode!r}")


_SHARING_ACL_MUTATE_CONTRACT = SealedOperationContract(
    intent_type=SharingAclMutateIntent,
    operation_name="sharing.acl.mutate",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="sharing_folder_native_sdk",
    lease_kind="write",
    verb="share-folder",
    build_command=_build_sharing_acl_cmd,
    verify_precondition=_precondition_sharing_acl_mutate,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_sharing_acl_raw,
    folder_scope_mode=FolderScopeMode.MODE_DYNAMIC,
    resolve_folder_scope=_resolve_sharing_acl_folder_scope,
    effect_projections=_SHARING_ACL_MUTATE_PROJECTIONS,
    non_effect_fields=frozenset(
        {"mode", "resource_type", "target_mc", "acl_action", "force", "contacts_only", "recursive"}
    ),
    default_action="update",
    # authority.py branches strictly on resource_type=="folder" vs record_owner_cache;
    # SharingAclMutateIntent spans folder, shared_folder, record, and KSM app targets,
    # so ownership is enforced strictly in verify_precondition and inside the dispatcher.
    requires_ownership=False,
    require_unshared=False,
    resource_type="sharing_acl",
    family="keeper-vault-sharing.v1",
    next_action="inspect live sharing/ACL state by exact UID before retrying",
)


def _canonical_sharing_kwargs_bytes(kwargs: Mapping[str, Any]) -> bytes:
    """Serialize parsed native sharing command kwargs deterministically."""
    return json.dumps(dict(kwargs), sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True, kw_only=True)
class SharingSidecarDeleteIntent(SealedIntent):
    """Typed intent for deleting a sharing sidecar record via ``rm --force``."""

    target_uid: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "target_uid", _require_native_token(self.target_uid, field_name="target_uid")
        )


# -- 5. SharingSidecarDeleteIntent -----------------------------------------


def _build_sidecar_delete_cmd(intent: SharingSidecarDeleteIntent) -> tuple[str, ...]:
    if intent.target_uid.startswith("-"):
        return ("rm", "--force", "--", intent.target_uid)
    return ("rm", "--force", intent.target_uid)


def _extract_sidecar_absence(
    ctx: Mapping[str, Any], _intent: SharingSidecarDeleteIntent, target_uid: str, raw: Any
) -> Any:
    if raw is None or isinstance(raw, bool):
        return _MISSING
    scope: ImmutableStartupScope = ctx["scope"]
    if isinstance(raw, NotFoundReadbackSentinel):
        if raw.target_uid != target_uid:
            return _MISSING
        if raw.tenant_id != scope.tenant_id or raw.mc_context_id != scope.mc_context_id:
            return _MISSING
        return "ABSENT"
    try:
        _assert_raw_tenant_matches_scope(raw, scope, label="sharing delete sidecar")
    except PermissionError:
        return _MISSING
    rec_cache = _extract_record_cache(raw)
    if not isinstance(rec_cache, Mapping):
        return _MISSING
    return "PRESENT" if target_uid in rec_cache else "ABSENT"


_SHARING_SIDECAR_DELETE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="target_uid",
        readback_key="record_cache.absence|NotFoundReadbackSentinel",
        is_requested=lambda _i: True,
        extract=_extract_sidecar_absence,
        compare=lambda _req, obs, _i, _c: obs == "ABSENT",
    ),
)


def _verify_sidecar_delete_raw(
    intent: SharingSidecarDeleteIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    contract = _SHARING_SIDECAR_DELETE_CONTRACT
    _verify_effect_projections(contract, intent, target_uid, {"scope": scope}, raw)


_SHARING_SIDECAR_DELETE_CONTRACT = SealedOperationContract(
    intent_type=SharingSidecarDeleteIntent,
    operation_name="sharing.sidecar.delete",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="sharing_cli",
    lease_kind="write",
    verb="rm-sidecar",
    build_command=_build_sidecar_delete_cmd,
    verify_precondition=_precondition_target_uid,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_sidecar_delete_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "record",
        (intent.target_uid,),
    ),
    effect_projections=_SHARING_SIDECAR_DELETE_PROJECTIONS,
    non_effect_fields=frozenset(),
    default_action="delete",
    requires_ownership=True,
    require_unshared=True,
    resource_type="sharing_sidecar",
    family="keeper-vault-sharing.v1",
    next_action="inspect the sharing sidecar record in Keeper before retrying",
)

SHARING_CONTRACTS: dict[type[SealedIntent], SealedOperationContract] = {
    SharingAclMutateIntent: _SHARING_ACL_MUTATE_CONTRACT,
    SharingSidecarDeleteIntent: _SHARING_SIDECAR_DELETE_CONTRACT,
}

__all__ = [
    "SHARING_CONTRACTS",
    "SharingAclMutateIntent",
    "SharingAclReadbackSnapshot",
    "SharingSidecarDeleteIntent",
    "_canonical_sharing_kwargs_bytes",
    "_verify_sharing_acl_ownership",
]
