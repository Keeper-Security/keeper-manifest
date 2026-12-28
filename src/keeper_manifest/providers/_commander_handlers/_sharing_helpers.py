"""Helper constants and functions for the sharing Commander resource family."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import (
    _SHARING_MARKER_TITLE_PREFIX,
)

_SHARED_FOLDER_DEFAULT_SPECS: tuple[tuple[str, str, str], ...] = (
    ("default_manage_records", "manage_records", "-p"),
    ("default_manage_users", "manage_users", "-o"),
    ("default_can_edit", "can_edit", "-d"),
    ("default_can_share", "can_share", "-s"),
)
_DUAL_KEY_DEFAULTS_CONFLICT_REASON = (
    "authoritative shared-folder defaults conflict between native keys; refusing ACL normalization"
)


class _SharingExecutionChange(Change):
    """Invocation-local intent; its complete payload must not be merged after intent."""

    _requested_default_keys: frozenset[str] = frozenset()


def _sharing_delete_order(changes: list[Change]) -> list[Change]:
    rank = {
        "sharing_share_folder": 0,
        "sharing_record_share": 1,
        "sharing_shared_folder": 2,
        "sharing_folder": 3,
    }
    return sorted(changes, key=lambda change: (rank.get(change.resource_type, 99), change.title))


def _require_payload_str(payload: Mapping[str, Any], key: str, change: Change) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise CapabilityError.from_command(
            family="keeper-vault-sharing.v1",
            reason=f"{change.resource_type} {change.uid_ref or change.title} missing {key}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=f"fix {key} in the sharing manifest and retry",
        )
    return value


def _payload_bool(payload: Mapping[str, Any], key: str, default: bool) -> bool:
    value = payload.get(key)
    return default if value is None else bool(value)


def _payload_expiration_iso(payload: Mapping[str, Any]) -> str | None:
    from keeper_manifest.core.domains.vault.sharing_diff import (
        _normalize_expires_at,  # noqa: PLC0415
    )

    raw = payload.get("expires_at")
    if raw is None:
        permissions = payload.get("permissions")
        if isinstance(permissions, Mapping):
            raw = permissions.get("expires_at")
    normalized = _normalize_expires_at(raw)
    if normalized is None:
        return None
    # Commander parses --expire-at with datetime.fromisoformat() and calls
    # .timestamp() on the result, so a NAIVE value is interpreted as *local*
    # time. Keep the value offset-aware: rewrite the trailing "Z" produced by
    # _normalize_expires_at into "+00:00" (accepted by fromisoformat on every
    # supported Python) and never strip the offset.
    if normalized.endswith("Z"):
        return normalized[:-1] + "+00:00"
    return normalized


def _payload_expiration_argv(payload: Mapping[str, Any], *, change: Change) -> str | None:
    """Return the ``--expire-at`` value for a share grant, or ``None`` to omit it.

    Commander only clears a live ACL expiration when explicitly told
    ``--expire-at never`` (mapped to ``-1`` in ``get_share_expiration``);
    omitting the flag leaves the live expiration in place. So on UPDATE rows
    whose desired state carries no expiration, emit ``"never"`` to converge
    the tenant with the manifest instead of silently keeping the old value.
    """
    iso = _payload_expiration_iso(payload)
    if iso is not None:
        return iso
    if change.kind == ChangeKind.UPDATE:
        return "never"
    return None


def _sharing_grantee(
    payload: Mapping[str, Any],
) -> tuple[Literal["user", "team"], str]:
    grantee = payload.get("grantee")
    if isinstance(grantee, Mapping):
        kind = grantee.get("kind")
        if kind == "user" and grantee.get("user_email"):
            return "user", str(grantee["user_email"])
        if kind == "team" and grantee.get("team_uid_ref"):
            return "team", str(grantee["team_uid_ref"])
    if payload.get("user_email"):
        return "user", str(payload["user_email"])
    if payload.get("team_uid_ref"):
        return "team", str(payload["team_uid_ref"])
    raise CapabilityError.from_command(
        family="keeper-vault-sharing.v1",
        command="share-folder",
        reason="share_folder grantee row is missing a user_email or team_uid_ref",
        next_action="add grantee.user_email or grantee.team_uid_ref and retry",
    )


def _sharing_uid_ref_from_ref(ref: str) -> str:
    for prefix in (
        "keeper-vault:records:",
        "keeper-vault-sharing:folders:",
        "keeper-vault-sharing:shared_folders:",
        "folder:",
    ):
        if ref.startswith(prefix):
            value = ref[len(prefix) :]
            if value:
                return value
            raise CapabilityError(reason="sharing reference has an empty identity")
    if ref.startswith("keeper-"):
        raise CapabilityError(reason="unsupported sharing reference namespace")
    return ref


def _sharing_sidecar_title(marker: Mapping[str, Any], fallback: str) -> str:
    manifest = str(marker.get("manifest") or "vault-sharing")
    uid_ref = str(marker.get("uid_ref") or fallback)
    return f"{_SHARING_MARKER_TITLE_PREFIX}: {manifest}: {uid_ref}"


def _share_folder_grantee_arg(
    *,
    grantee_kind: Literal["user", "team", "default"],
    identifier: str | None,
) -> str:
    if grantee_kind == "default":
        if identifier is not None:
            raise ValueError("default shared-folder grantee must not specify identifier")
        return "*"
    if grantee_kind in {"user", "team"}:
        if not identifier or not identifier.strip():
            raise ValueError(f"{grantee_kind} shared-folder grantee requires identifier")
        if identifier.lstrip().startswith("-") or any(
            ord(ch) < 0x20 or ord(ch) == 0x7F for ch in identifier
        ):
            raise ValueError(
                f"{grantee_kind} shared-folder grantee identifier must not start with '-' "
                "or contain control characters"
            )
        return identifier
    raise ValueError(f"unsupported shared-folder grantee kind: {grantee_kind}")


def _sharing_missing_folder_error(exc: CapabilityError) -> bool:
    text = f"{exc.reason}\n{exc.context.get('stderr', '')}"
    return "Enter name of at least one existing folder" in text


__all__ = [
    "_payload_bool",
    "_require_payload_str",
    "_share_folder_grantee_arg",
    "_sharing_delete_order",
    "_sharing_grantee",
    "_sharing_missing_folder_error",
    "_sharing_sidecar_title",
    "_sharing_uid_ref_from_ref",
]
