"""Desired-vs-live diff for ``keeper-privileged-access.v1``."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.canonical_ref import canonical_ref_key
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.pam.models_privileged_access import PrivilegedAccessManifestV1
from keeper_manifest.core.errors import CapabilityError


def compute_privileged_access_diff(
    manifest: PrivilegedAccessManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - native delete planning remains explicit only
) -> list[Change]:
    """Classify declared privileged-access objects against optional readback."""
    _ = allow_delete
    name = manifest_name or "keeper-privileged-access"
    live_index = _LivePrivilegedAccessIndex(live)
    desired_users: dict[Any, dict[str, Any]] = {}
    desired_groups: dict[Any, dict[str, Any]] = {}
    for user in manifest.users:
        _index_put(
            desired_users,
            (
                _config_uid(user.pam_configuration_uid_ref or manifest.pam_configuration_uid_ref),
                _norm(user.principal),
            ),
            user.model_dump(),
        )
    for group in manifest.groups:
        _index_put(desired_groups, _norm(group.name), group.model_dump())

    # Build lookup indices for resolving references in group memberships.
    user_by_uid: dict[str, Any] = {user.uid_ref: user for user in manifest.users}
    group_by_uid: dict[str, Any] = {group.uid_ref: group for group in manifest.groups}

    changes: list[Change] = []
    for user in manifest.users:
        payload = user.model_dump(mode="python", exclude_none=True)
        # Attach pam_config_uid context for the apply layer.
        effective_pam_config_uid = (
            user.pam_configuration_uid_ref or manifest.pam_configuration_uid_ref or None
        )
        if effective_pam_config_uid is not None:
            payload["_pam_config_uid"] = effective_pam_config_uid
        live_user = live_index.user(
            uid_ref=user.uid_ref,
            config_uid=effective_pam_config_uid,
            principal=user.principal,
            keeper_uid=payload.get("keeper_uid"),
        )
        if live_user is not None:
            changes.append(
                Change(
                    kind=ChangeKind.NOOP,
                    uid_ref=user.uid_ref,
                    resource_type="privileged_user",
                    title=user.principal,
                    keeper_uid=_row_keeper_uid(live_user),
                    before=_privileged_user_before(live_user, payload),
                    after=payload,
                    reason="no drift",
                    manifest_name=name,
                )
            )
            continue
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=user.uid_ref,
                resource_type="privileged_user",
                title=user.principal,
                before={},
                after=payload,
                manifest_name=name,
            )
        )
    for group in manifest.groups:
        payload = group.model_dump(mode="python", exclude_none=True)
        live_group = live_index.group(
            uid_ref=group.uid_ref, name=group.name, config_uid=manifest.pam_configuration_uid_ref
        )
        if live_group is not None:
            changes.append(
                Change(
                    kind=ChangeKind.NOOP,
                    uid_ref=group.uid_ref,
                    resource_type="privileged_group",
                    title=group.name,
                    keeper_uid=_row_keeper_uid(live_group),
                    before=_privileged_group_before(live_group, payload),
                    after=payload,
                    reason="no drift",
                    manifest_name=name,
                )
            )
            continue
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=group.uid_ref,
                resource_type="privileged_group",
                title=group.name,
                before={},
                after=payload,
                manifest_name=name,
            )
        )
    desired_memberships: dict[Any, dict[str, Any]] = {}
    for membership in manifest.group_memberships:
        payload = membership.model_dump(mode="python", exclude_none=True)
        title = membership.uid_ref

        # Resolve user principal from the users list.
        user_leaf = canonical_ref_key(membership.user_uid_ref)
        group_leaf = canonical_ref_key(membership.group_uid_ref)
        resolved_user = user_by_uid.get(user_leaf)
        resolved_group = group_by_uid.get(group_leaf)
        if resolved_user is not None:
            payload["_resolved_principal"] = resolved_user.principal
            # Derive effective pam_config_uid: user-level > manifest-level.
            effective = (
                resolved_user.pam_configuration_uid_ref
                or manifest.pam_configuration_uid_ref
                or None
            )
            if effective is not None:
                payload["_pam_config_uid"] = effective
        else:
            effective = None
        if resolved_group is not None:
            payload["_resolved_group_name"] = resolved_group.name
            group_name = resolved_group.name
        else:
            group_name = group_leaf

        _index_put(
            desired_memberships,
            (_config_uid(effective), _norm(payload.get("_resolved_principal")), _norm(group_name)),
            payload,
        )
        native_group = live_index.group(
            uid_ref=group_leaf, name=str(group_name), config_uid=effective
        )
        group_id = _row_first(native_group, "group_id", "id") if native_group is not None else None
        if not isinstance(group_id, str) or not group_id.strip() or not effective:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=membership.uid_ref,
                    resource_type="privileged_group_membership",
                    title=title,
                    after=payload,
                    reason="unique native group ID in the user's PAM configuration is required",
                    manifest_name=name,
                )
            )
            continue
        payload["_resolved_group_id"] = group_id
        principal = payload.get("_resolved_principal") or user_leaf
        native_user = live_index.user(
            uid_ref=user_leaf, config_uid=effective, principal=str(principal), keeper_uid=None
        )
        if native_user is not None:
            user_id = _row_first(native_user, "idp_user_id", "user_id", "id")
            if isinstance(user_id, str) and user_id.strip():
                payload["_resolved_user_id"] = user_id
        live_membership = live_index.membership(
            uid_ref=membership.uid_ref,
            config_uid=payload.get("_pam_config_uid") or effective,
            username=str(principal),
            group=str(group_name),
            keeper_uid=payload.get("keeper_uid"),
        )
        if live_membership is not None:
            changes.append(
                Change(
                    kind=ChangeKind.NOOP,
                    uid_ref=membership.uid_ref,
                    resource_type="privileged_group_membership",
                    title=title,
                    keeper_uid=_row_keeper_uid(live_membership),
                    before=_privileged_membership_before(live_membership, payload),
                    after=payload,
                    reason="no drift",
                    manifest_name=name,
                )
            )
            continue

        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=membership.uid_ref,
                resource_type="privileged_group_membership",
                title=title,
                before={},
                after=payload,
                manifest_name=name,
            )
        )
    return changes


def _rows(live: Mapping[str, Any] | None, key: str) -> list[dict[str, Any]]:
    if not live:
        return []
    value = live.get(key)
    if not isinstance(value, list):
        return []
    return [dict(row) for row in value if isinstance(row, Mapping)]


def _row_first(row: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return value
    return None


def _norm(value: Any) -> str:
    return str(value or "").strip().casefold()


def _config_uid(value: Any) -> str:
    return str(value or "").removeprefix("keeper-vault:records:").strip()


def _row_config(row: Mapping[str, Any]) -> str:
    return _config_uid(
        _row_first(
            row,
            "pam_configuration_uid_ref",
            "pam_config_uid",
            "config_uid",
            "configuration_uid",
        )
    )


def _row_keeper_uid(row: Mapping[str, Any]) -> str | None:
    value = _row_first(
        row,
        "keeper_uid",
        "record_uid",
        "user_record_uid",
        "group_uid",
        "group_id",
        "id",
    )
    return None if value in (None, "") else str(value)


def _row_user(row: Mapping[str, Any]) -> str:
    return str(
        _row_first(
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
        or ""
    )


def _row_group(row: Mapping[str, Any]) -> str:
    return str(_row_first(row, "name", "group", "group_name", "group_id", "id", "keeper_uid") or "")


def _index_put(index: dict[Any, dict[str, Any]], key: Any, row: dict[str, Any]) -> None:
    if isinstance(key, tuple):
        valid = all(part not in (None, "") for part in key)
    else:
        valid = key not in (None, "")
    if not valid:
        return
    if key in index:
        raise CapabilityError(
            reason="ambiguous privileged-access identity",
            resource_type="privileged_access",
            next_action="resolve duplicate identities within each PAM configuration and re-plan",
        )
    index[key] = row


class _LivePrivilegedAccessIndex:
    def __init__(self, live: Mapping[str, Any] | None) -> None:
        self.users_by_identity: dict[Any, dict[str, Any]] = {}
        self.groups_by_name: dict[Any, dict[str, Any]] = {}
        self.memberships_by_identity: dict[Any, dict[str, Any]] = {}
        for kind, index in (
            ("users", self.users_by_identity),
            ("groups", self.groups_by_name),
            ("group_memberships", self.memberships_by_identity),
        ):
            native_ids: dict[Any, dict[str, Any]] = {}
            refs: dict[Any, dict[str, Any]] = {}
            for row in _rows(live, kind):
                config = _row_config(row)
                identity: tuple[str, ...]
                if kind == "users":
                    identity = (config, _norm(_row_user(row)))
                elif kind == "groups":
                    identity = (config, _norm(_row_group(row)))
                else:
                    identity = (config, _norm(_row_user(row)), _norm(_row_group(row)))
                _index_put(index, identity, row)
                native_id = (
                    _row_first(row, "idp_user_id", "user_id", "id")
                    if kind == "users"
                    else _row_keeper_uid(row)
                )
                _index_put(native_ids, (config, native_id), row)
                _index_put(refs, (config, row.get("uid_ref")), row)

    def user(
        self, *, uid_ref: str, config_uid: Any, principal: str, keeper_uid: Any
    ) -> dict[str, Any] | None:
        # Editable references and unrelated record UIDs never override native scope/principal.
        return self.users_by_identity.get((_config_uid(config_uid), _norm(principal)))

    def group(self, *, uid_ref: str, name: str, config_uid: Any) -> dict[str, Any] | None:
        return self.groups_by_name.get((_config_uid(config_uid), _norm(name)))

    def membership(
        self, *, uid_ref: str, config_uid: Any, username: str, group: str, keeper_uid: Any
    ) -> dict[str, Any] | None:
        return self.memberships_by_identity.get(
            (_config_uid(config_uid), _norm(username), _norm(group))
        )


def _privileged_user_before(
    live_row: Mapping[str, Any],
    desired: Mapping[str, Any],
) -> dict[str, Any]:
    before = {"principal": _row_user(live_row)}
    config_uid = _row_config(live_row)
    if config_uid:
        before["pam_configuration_uid_ref"] = config_uid
    for field in ("provider", "enabled"):
        if field in desired:
            before[field] = desired[field]
    return before


def _privileged_group_before(
    live_row: Mapping[str, Any],
    desired: Mapping[str, Any],
) -> dict[str, Any]:
    before = {"name": str(live_row.get("name") or _row_group(live_row))}
    for field in ("provider", "enabled"):
        if field in desired:
            before[field] = desired[field]
    return before


def _privileged_membership_before(
    live_row: Mapping[str, Any],
    desired: Mapping[str, Any],
) -> dict[str, Any]:
    before = {
        "user_uid_ref": desired.get("user_uid_ref"),
        "group_uid_ref": desired.get("group_uid_ref"),
    }
    config_uid = _row_config(live_row)
    if config_uid:
        before["pam_configuration_uid_ref"] = config_uid
    return before


__all__ = ["compute_privileged_access_diff"]
