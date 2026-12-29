"""Pure data-shaping and ref-resolution helpers for ``EnterpriseHandler``.

Private implementation module. Re-exported by ``enterprise.py`` for backward compatibility.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import _commander_on_off

_ENTERPRISE_ROLE_REF_PREFIX = "keeper-enterprise:roles:"
_ENTERPRISE_TEAM_REF_PREFIX = "keeper-enterprise:teams:"
_ENTERPRISE_NODE_REF_PREFIX = "keeper-enterprise:nodes:"
_ENTERPRISE_USER_REF_PREFIX = "keeper-enterprise:users:"


@dataclass(frozen=True)
class _EnterpriseApplyCtx:
    """Shared context for keeper-enterprise.v1 per-change apply helpers."""

    manifest: Any
    active_params: Callable[[], Any]
    dry_run: bool
    external_role_uids: set[str]
    external_node_uids: set[str]
    node_uid_to_name: dict[str, str] = field(default_factory=dict)
    node_uid_to_keeper_uid: dict[str, str] = field(default_factory=dict)
    created_team_uids: dict[str, str] = field(default_factory=dict)
    team_uid_to_keeper_uid: dict[str, str] = field(default_factory=dict)
    role_uid_to_keeper_uid: dict[str, str] = field(default_factory=dict)
    role_uid_to_planned_admin: dict[str, bool] = field(default_factory=dict)
    manifest_name: str = "keeper-enterprise"
    adopt: bool = False
    ownership_cache: dict[str, dict[str, set[str]]] = field(default_factory=dict)
    created_ids_by_block: dict[str, set[str]] = field(
        default_factory=lambda: {"nodes": set(), "roles": set(), "teams": set(), "users": set()}
    )
    adopted_ids_by_block: dict[str, set[str]] = field(
        default_factory=lambda: {"nodes": set(), "roles": set(), "teams": set(), "users": set()}
    )


def _reject_file_enforcement_value(value: Any, *, key: str) -> None:
    if isinstance(value, str) and value.lstrip("\ufeff \t\r\n").upper().startswith("$FILE="):
        raise CapabilityError(
            reason=f"enforcement {key!r} must not use '$FILE=' local file expansion prefix"
        )
    if isinstance(value, (list, tuple)):
        for item in value:
            _reject_file_enforcement_value(item, key=key)
    elif isinstance(value, dict):
        for k, v in value.items():
            _reject_enforcement_flag_key(str(k))
            _reject_file_enforcement_value(v, key=f"{key}.{k}")


def _reject_enforcement_flag_key(key: str) -> None:
    text = str(key or "").lstrip("\ufeff \t\r\n").strip()
    if ":" in text:
        raise CapabilityError(reason=f"enforcement key {key!r} must not contain ':'")
    if text.upper().startswith("$FILE="):
        raise CapabilityError(reason=f"enforcement key {key!r} must not use '$FILE=' prefix")


def _build_enforcement_flags(
    desired: dict[str, Any],
    before: dict[str, Any],
) -> list[str]:
    """Build Commander ``--enforcement`` flag strings from desired/before maps."""
    flags: list[str] = []
    for key, value in desired.items():
        _reject_enforcement_flag_key(str(key))
        _reject_file_enforcement_value(value, key=str(key))
        if value is True:
            flags.append(f"{key}:true")
        elif value is False:
            flags.append(f"{key}:false")
        elif value is not None:
            flags.append(f"{key}:{value}")
    for key in before:
        _reject_enforcement_flag_key(str(key))
        if key not in desired:
            flags.append(f"{key}:")
    return flags


def _team_create_execute_kwargs(
    team_name: str,
    payload_after: dict[str, Any],
    *,
    manifest: Any = None,
    node_map: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    raw_node_ref = str(payload_after.get("node_uid_ref") or "").strip()
    resolved_node = ""
    if raw_node_ref:
        resolved_node = _resolve_node_ref_to_display_name(
            manifest, raw_node_ref, node_map=node_map
        ) or _strip_node_ref(raw_node_ref)
    return {
        **({"node": resolved_node} if resolved_node else {}),
        "add": True,
        "team": [team_name],
        "team_name": team_name,
        "restrict_edit": _commander_on_off(bool(payload_after.get("restrict_edit"))),
        "restrict_share": _commander_on_off(bool(payload_after.get("restrict_share"))),
        "restrict_view": _commander_on_off(bool(payload_after.get("restrict_view"))),
    }


def _team_update_execute_kwargs(
    change: Change,
    team_name: str,
    payload_after: dict[str, Any],
) -> dict[str, Any]:
    team_id = str(change.keeper_uid or "").strip()
    if not team_id:
        raise CapabilityError(
            reason="enterprise team update requires a planned native UID",
            uid_ref=change.uid_ref,
        )
    upd_kwargs: dict[str, Any] = {"team": [team_id], "force": True}
    new_name = payload_after.get("name")
    if new_name and new_name != (change.before or {}).get("name"):
        upd_kwargs["name"] = str(new_name)
    for flag in ("restrict_edit", "restrict_share", "restrict_view"):
        if flag in payload_after:
            upd_kwargs[flag] = _commander_on_off(bool(payload_after[flag]))
    if "node_uid_ref" in payload_after:
        upd_kwargs["node"] = _strip_node_ref(str(payload_after["node_uid_ref"]))
    return upd_kwargs


_EMAIL_RE = re.compile(r"^[!-?A-~]+@[!-?A-~]+$")


def _live_node_displayname(row: Mapping[str, Any]) -> str:
    raw_data = row.get("data")
    if isinstance(raw_data, Mapping) and raw_data.get("displayname") is not None:
        return str(raw_data.get("displayname") or "").strip()
    return str(row.get("name") or "").strip()


def _resolve_and_verify_enterprise_node_target(
    enterprise: Any,
    node_ref: str,
    *,
    manifest: Any,
    node_uid_to_keeper_uid: Mapping[str, str],
    uid_ref: str | None,
) -> str:
    """Resolve a manifest node reference to a verified native ``node_id``."""
    slug = _strip_node_ref(node_ref)
    if not slug:
        raise CapabilityError(reason=f"empty node reference {node_ref!r}", uid_ref=uid_ref)
    if not isinstance(enterprise, Mapping) or not isinstance(enterprise.get("nodes"), list):
        raise CapabilityError(
            reason="enterprise node native ID readback is unavailable",
            uid_ref=uid_ref,
        )
    live_nodes = enterprise["nodes"]
    if any(
        not isinstance(n, Mapping)
        or (n.get("data") is not None and not isinstance(n.get("data"), Mapping))
        for n in live_nodes
    ):
        raise CapabilityError(
            reason="enterprise node native ID readback is malformed",
            uid_ref=uid_ref,
        )

    nodes_iter: Any = None
    if manifest is not None:
        if hasattr(manifest, "nodes"):
            nodes_iter = getattr(manifest, "nodes", None)
        elif isinstance(manifest, Mapping):
            nodes_iter = manifest.get("nodes")
    declared_row: Any = None
    if nodes_iter:
        matches = [n for n in nodes_iter if str(_row_field(n, "uid_ref") or "") == slug]
        if len(matches) == 1:
            declared_row = matches[0]
        elif len(matches) > 1:
            raise CapabilityError(
                reason=f"node reference {node_ref!r} is duplicated in manifest nodes",
                uid_ref=uid_ref,
            )

    is_external = (
        bool(_row_field(declared_row, "external", False)) if declared_row is not None else False
    )
    declared_name = (
        str(_row_field(declared_row, "name") or "").strip() if declared_row is not None else ""
    )
    planned_node_id = str(node_uid_to_keeper_uid.get(slug) or "").strip()

    if is_external or (not planned_node_id and declared_name):
        if not declared_name:
            raise CapabilityError(
                reason=f"external node {slug!r} requires a non-empty display name",
                uid_ref=uid_ref,
            )
        folded = declared_name.casefold()
        found = [n for n in live_nodes if _live_node_displayname(n).casefold() == folded]
        if len(found) != 1:
            raise CapabilityError(
                reason=(
                    f"node {declared_name!r} matched {len(found)} live nodes by displayname "
                    "(expected exactly 1)"
                ),
                uid_ref=uid_ref,
            )
        target_id = str(found[0].get("node_id") or "").strip()
        if not target_id:
            raise CapabilityError(
                reason=f"node {declared_name!r} has empty native node_id",
                uid_ref=uid_ref,
            )
        if any(
            str(n.get("node_id") or "").strip() != target_id
            and str(n.get("node_id") or "").strip().casefold() == folded
            for n in live_nodes
        ):
            raise CapabilityError(
                reason=f"node name {declared_name!r} collides with another node's node_id",
                uid_ref=uid_ref,
            )
        if planned_node_id and planned_node_id != target_id:
            raise CapabilityError(
                reason=(
                    f"node {slug!r} resolved to node_id {target_id!r}, "
                    f"expected planned {planned_node_id!r}"
                ),
                uid_ref=uid_ref,
            )
    else:
        if not planned_node_id:
            # Allow direct native node_id only if it uniquely exists without collision.
            if sum(
                str(n.get("node_id") or "").strip() == slug for n in live_nodes
            ) == 1 and not any(
                str(n.get("node_id") or "").strip() != slug
                and _live_node_displayname(n).casefold() == slug.casefold()
                for n in live_nodes
            ):
                return slug
            raise CapabilityError(
                reason=f"node {slug!r} has no verified native node_id from plan/create",
                uid_ref=uid_ref,
            )
        target_id = planned_node_id
        exact = [n for n in live_nodes if str(n.get("node_id") or "").strip() == target_id]
        if len(exact) != 1:
            raise CapabilityError(
                reason=f"enterprise node native ID {target_id!r} is missing or ambiguous",
                uid_ref=uid_ref,
            )
        if (
            declared_name
            and _live_node_displayname(exact[0]).casefold() != declared_name.casefold()
        ):
            raise CapabilityError(
                reason=(
                    f"enterprise node native ID {target_id!r} displayname does not match "
                    f"manifest name {declared_name!r}"
                ),
                uid_ref=uid_ref,
            )
    if any(
        str(n.get("node_id") or "").strip() != target_id
        and _live_node_displayname(n).casefold() == target_id.casefold()
        for n in live_nodes
    ):
        raise CapabilityError(
            reason=f"enterprise node native ID {target_id!r} collides with another node displayname",
            uid_ref=uid_ref,
        )
    return target_id


def _resolve_and_verify_enterprise_team_target(
    enterprise: Any,
    team_ref: str,
    *,
    manifest: Any,
    team_uid_to_keeper_uid: Mapping[str, str],
    uid_ref: str | None,
) -> str:
    """Resolve a manifest team reference to a verified native ``team_uid``."""
    slug = _strip_team_ref(team_ref)
    if not slug:
        raise CapabilityError(reason=f"empty team reference {team_ref!r}", uid_ref=uid_ref)
    teams_iter: Any = None
    if manifest is not None:
        if hasattr(manifest, "teams"):
            teams_iter = getattr(manifest, "teams", None)
        elif isinstance(manifest, Mapping):
            teams_iter = manifest.get("teams")
    declared_row: Any = None
    if teams_iter:
        matches = [t for t in teams_iter if str(_row_field(t, "uid_ref") or "") == slug]
        if len(matches) != 1:
            raise CapabilityError(
                reason=f"team reference {team_ref!r} is not uniquely declared in manifest teams",
                uid_ref=uid_ref,
            )
        declared_row = matches[0]
    declared_name = (
        str(_row_field(declared_row, "name") or "").strip() if declared_row is not None else ""
    )
    target_team_uid = str(team_uid_to_keeper_uid.get(slug) or "").strip()
    if not target_team_uid:
        raise CapabilityError(
            reason=f"team {slug!r} has no verified native team_uid from plan/create",
            uid_ref=uid_ref,
        )
    _verify_enterprise_team_target(enterprise, target_team_uid, uid_ref=uid_ref)
    rows = [*enterprise.get("teams", []), *enterprise.get("queued_teams", [])]
    matched = [r for r in rows if str(r.get("team_uid") or "").strip() == target_team_uid]
    if len(matched) != 1:
        raise CapabilityError(
            reason=f"enterprise team native UID {target_team_uid!r} is missing or ambiguous",
            uid_ref=uid_ref,
        )
    live_name = str(matched[0].get("name") or "").strip()
    if declared_name and live_name.casefold() != declared_name.casefold():
        raise CapabilityError(
            reason=(
                f"enterprise team native UID {target_team_uid!r} name {live_name!r} "
                f"does not match manifest name {declared_name!r}"
            ),
            uid_ref=uid_ref,
        )
    return target_team_uid


def _live_role_displayname(row: Mapping[str, Any]) -> str:
    raw_data = row.get("data")
    if isinstance(raw_data, Mapping) and raw_data.get("displayname") is not None:
        return str(raw_data.get("displayname") or "").strip()
    return str(row.get("name") or "").strip()


def _verify_enterprise_user_target(
    enterprise: Any,
    email: str,
    *,
    keeper_uid: str | None = None,
    is_create: bool,
    uid_ref: str | None,
) -> dict[str, Any] | None:
    """Reject pseudo-users like ``@all`` and verify exact live user identity."""
    candidate = str(email or "")
    if not candidate or candidate.startswith("@") or not _EMAIL_RE.fullmatch(candidate):
        raise CapabilityError(
            reason=f"invalid enterprise user email {candidate!r}: must match local@domain with no whitespace or leading '@'",
            uid_ref=uid_ref,
        )
    if not isinstance(enterprise, Mapping):
        return None
    users = enterprise.get("users")
    if not isinstance(users, list):
        return None
    if any(not isinstance(row, Mapping) for row in users):
        raise CapabilityError(
            reason="enterprise user native readback is malformed",
            uid_ref=uid_ref,
        )
    aliases = enterprise.get("user_aliases", [])
    if not isinstance(aliases, list) or any(not isinstance(row, Mapping) for row in aliases):
        raise CapabilityError(
            reason="enterprise user alias readback is malformed",
            uid_ref=uid_ref,
        )
    folded = candidate.casefold()
    if is_create:
        if any(
            str(row.get("enterprise_user_id") or "").strip().casefold() == folded for row in users
        ):
            raise CapabilityError(
                reason=f"enterprise user email {candidate!r} collides with an existing enterprise_user_id",
                uid_ref=uid_ref,
            )
        return None
    matches = [row for row in users if str(row.get("username") or "").strip().casefold() == folded]
    if len(matches) != 1:
        raise CapabilityError(
            reason=f"enterprise user {candidate!r} matched {len(matches)} live users (expected exactly 1)",
            uid_ref=uid_ref,
        )
    matched = dict(matches[0])
    matched_id = str(matched.get("enterprise_user_id") or "").strip()
    if not matched_id:
        raise CapabilityError(
            reason=f"enterprise user {candidate!r} has missing enterprise_user_id",
            uid_ref=uid_ref,
        )
    if keeper_uid is not None and str(keeper_uid).strip() and str(keeper_uid).strip() != matched_id:
        # Allow legacy tests/plans where keeper_uid is only populated from real native IDs.
        raise CapabilityError(
            reason=f"enterprise user {candidate!r} resolved to enterprise_user_id {matched_id!r}, expected planned {str(keeper_uid).strip()!r}",
            uid_ref=uid_ref,
        )
    if any(
        str(row.get("enterprise_user_id") or "").strip() != matched_id
        and str(row.get("enterprise_user_id") or "").strip().casefold() == folded
        for row in users
    ):
        raise CapabilityError(
            reason=f"enterprise user {candidate!r} collides with another user's enterprise_user_id",
            uid_ref=uid_ref,
        )
    if any(
        str(row.get("enterprise_user_id") or "").strip() != matched_id
        and str(row.get("username") or "").strip().casefold() == matched_id.casefold()
        for row in [*users, *aliases]
    ):
        raise CapabilityError(
            reason=f"enterprise user native ID {matched_id!r} collides with another username or alias",
            uid_ref=uid_ref,
        )
    return matched


def _resolve_and_verify_enterprise_role_target(
    enterprise: Any,
    role_ref: str,
    *,
    manifest: Any,
    role_uid_to_keeper_uid: Mapping[str, str],
    role_uid_to_planned_admin: Mapping[str, bool],
    is_add: bool,
    uid_ref: str | None,
) -> str:
    """Resolve a manifest role reference to a verified native ``role_id``."""
    slug = _strip_role_ref(role_ref)
    if not slug:
        raise CapabilityError(
            reason=f"empty role reference {role_ref!r}",
            uid_ref=uid_ref,
        )

    roles_iter: Any = None
    if manifest is not None:
        if hasattr(manifest, "roles"):
            roles_iter = getattr(manifest, "roles", None)
        elif isinstance(manifest, Mapping):
            roles_iter = manifest.get("roles")

    declared_row: Any = None
    if roles_iter:
        declared_matches = [
            row for row in roles_iter if str(_row_field(row, "uid_ref") or "") == slug
        ]
        if len(declared_matches) != 1:
            raise CapabilityError(
                reason=f"role reference {role_ref!r} is not uniquely declared in manifest roles",
                uid_ref=uid_ref,
            )
        declared_row = declared_matches[0]

    is_external = (
        bool(_row_field(declared_row, "external", False)) if declared_row is not None else False
    )
    declared_name = (
        str(_row_field(declared_row, "name") or "").strip() if declared_row is not None else ""
    )

    if not isinstance(enterprise, Mapping):
        raise CapabilityError(
            reason="enterprise role native ID readback is unavailable",
            uid_ref=uid_ref,
        )
    live_roles = enterprise.get("roles")
    if not isinstance(live_roles, list) or any(
        not isinstance(r, Mapping)
        or (r.get("data") is not None and not isinstance(r.get("data"), Mapping))
        for r in live_roles
    ):
        raise CapabilityError(
            reason="enterprise role native ID readback is unavailable",
            uid_ref=uid_ref,
        )

    planned_role_id = str(role_uid_to_keeper_uid.get(slug) or "").strip()

    if is_external:
        if not declared_name:
            raise CapabilityError(
                reason=f"external role {slug!r} requires a non-empty display name",
                uid_ref=uid_ref,
            )
        folded_name = declared_name.casefold()
        matches = [r for r in live_roles if _live_role_displayname(r).casefold() == folded_name]
        if len(matches) != 1:
            raise CapabilityError(
                reason=(
                    f"external role {declared_name!r} matched {len(matches)} live roles "
                    "by displayname (expected exactly 1)"
                ),
                uid_ref=uid_ref,
            )
        target_role_id = str(matches[0].get("role_id") or "").strip()
        if not target_role_id:
            raise CapabilityError(
                reason=f"external role {declared_name!r} has empty native role_id",
                uid_ref=uid_ref,
            )
        if any(
            str(r.get("role_id") or "").strip() != target_role_id
            and str(r.get("role_id") or "").strip().casefold() == folded_name
            for r in live_roles
        ):
            raise CapabilityError(
                reason=(
                    f"external role name {declared_name!r} collides with another role's "
                    "native role_id"
                ),
                uid_ref=uid_ref,
            )
        if planned_role_id and planned_role_id != target_role_id:
            raise CapabilityError(
                reason=(
                    f"external role {slug!r} resolved to role_id {target_role_id!r}, "
                    f"expected planned {planned_role_id!r}"
                ),
                uid_ref=uid_ref,
            )
        if any(
            str(r.get("role_id") or "").strip() != target_role_id
            and _live_role_displayname(r).casefold() == target_role_id.casefold()
            for r in live_roles
        ):
            raise CapabilityError(
                reason=(
                    f"external role native ID {target_role_id!r} collides with another "
                    "role displayname"
                ),
                uid_ref=uid_ref,
            )
    else:
        if not planned_role_id:
            raise CapabilityError(
                reason=(
                    f"non-external role {slug!r} has no verified native role_id from plan/create"
                ),
                uid_ref=uid_ref,
            )
        target_role_id = planned_role_id
        exact = [r for r in live_roles if str(r.get("role_id") or "").strip() == target_role_id]
        if len(exact) != 1:
            raise CapabilityError(
                reason=f"enterprise role native ID {target_role_id!r} is missing or ambiguous",
                uid_ref=uid_ref,
            )
        if declared_name:
            live_name = _live_role_displayname(exact[0])
            if live_name.casefold() != declared_name.casefold():
                raise CapabilityError(
                    reason=(
                        f"enterprise role native ID {target_role_id!r} displayname {live_name!r} "
                        f"does not match manifest name {declared_name!r}"
                    ),
                    uid_ref=uid_ref,
                )
        if any(
            str(r.get("role_id") or "").strip() != target_role_id
            and _live_role_displayname(r).casefold() == target_role_id.casefold()
            for r in live_roles
        ):
            raise CapabilityError(
                reason=(
                    f"enterprise role native ID {target_role_id!r} collides with another "
                    "role displayname"
                ),
                uid_ref=uid_ref,
            )

    if is_add:
        managed_nodes = enterprise.get("managed_nodes")
        if not isinstance(managed_nodes, list) or any(
            not isinstance(mn, Mapping) for mn in managed_nodes
        ):
            raise CapabilityError(
                reason="enterprise managed_nodes readback is unavailable for role grant",
                uid_ref=uid_ref,
            )
        live_is_managed = any(
            str(mn.get("role_id") or "").strip() == target_role_id for mn in managed_nodes
        )
        if live_is_managed and not role_uid_to_planned_admin.get(slug, False):
            raise CapabilityError(
                reason=(
                    "refusing unplanned admin/managed role grant that would transfer "
                    f"enterprise key (role_id={target_role_id}, uid_ref={slug})"
                ),
                uid_ref=uid_ref,
            )

    return target_role_id


def _verify_enterprise_team_target(enterprise: Any, team_uid: str, *, uid_ref: str | None) -> None:
    """Preflight Commander's shared UID/name lookup against a fresh native snapshot."""
    if not team_uid or not isinstance(enterprise, Mapping):
        raise CapabilityError(
            reason="enterprise team mutation requires an exact native UID and readback",
            uid_ref=uid_ref,
        )
    active = enterprise.get("teams")
    queued = enterprise.get("queued_teams", [])
    if (
        not isinstance(active, list)
        or not isinstance(queued, list)
        or any(not isinstance(row, Mapping) for row in [*active, *queued])
    ):
        raise CapabilityError(
            reason="enterprise team native UID readback is unavailable",
            uid_ref=uid_ref,
        )
    rows = [*active, *queued]
    if sum(str(row.get("team_uid") or "") == team_uid for row in rows) != 1:
        raise CapabilityError(
            reason="enterprise team native UID is missing or ambiguous",
            uid_ref=uid_ref,
        )
    # Pinned Commander adds both UID and lowercased name to one lookup. A
    # second team's name can shadow even an exact UID, depending on row order.
    if any(
        str(row.get("team_uid") or "") != team_uid
        and str(row.get("name") or "").casefold() == team_uid.casefold()
        for row in rows
    ):
        raise CapabilityError(
            reason="enterprise team native UID is ambiguous with another team name",
            uid_ref=uid_ref,
        )


def _raise_if_scim_role_legacy_enforcement_flags(
    change: Change,
    payload_after: dict[str, Any],
) -> None:
    if not any(
        bool(payload_after.get(key))
        for key in ("enforce_2fa", "restrict_vault_ip", "disable_offline_mode")
    ):
        return
    raise CapabilityError.from_command(
        family="keeper-scim.v1",
        command="enterprise-role",
        reason=(
            "keeper-scim.v1 role apply does not wire enforcement flags "
            "(enforce_2fa / restrict_vault_ip / disable_offline_mode) to "
            "Commander EnterpriseRoleCommand yet"
        ),
        uid_ref=change.uid_ref or "",
        resource_type=change.resource_type,
        next_action=(
            "use `keeper enterprise-role` enforcements or Admin Console, "
            "or extend CommanderCliProvider.apply_scim_plan to map flags"
        ),
    )


def _build_scim_role_command_kwargs(
    change: Change,
    payload_after: dict[str, Any],
    *,
    role_name: str,
    node_ref: str,
) -> dict[str, Any]:
    role_kwargs: dict[str, Any] = {
        "role": [role_name],
        "force": True,
    }
    if change.kind is ChangeKind.CREATE:
        role_kwargs["add"] = True
        if node_ref:
            role_kwargs["node"] = node_ref
        new_user = payload_after.get("new_user_inherit")
        if new_user is not None:
            role_kwargs["new_user"] = "on" if new_user else "off"
        return role_kwargs
    before_name = str((change.before or {}).get("name") or "").strip()
    role_id = str(change.keeper_uid or "").strip()
    if not role_id:
        raise CapabilityError(
            reason="SCIM role update requires a verified native role_id (keeper_uid)",
            uid_ref=change.uid_ref,
        )
    role_kwargs["role"] = [role_id]
    new_role_name = payload_after.get("name")
    if new_role_name and new_role_name != before_name:
        role_kwargs["name"] = str(new_role_name)
    visible_below = payload_after.get("visible_below")
    if visible_below is not None:
        role_kwargs["visible_below"] = "on" if visible_below else "off"
    new_user = payload_after.get("new_user_inherit")
    if new_user is not None:
        role_kwargs["new_user"] = "on" if new_user else "off"
    return role_kwargs


def _build_enterprise_role_command_kwargs(
    change: Change,
    payload_after: dict[str, Any],
    *,
    role_name: str,
    node_ref: str,
) -> dict[str, Any]:
    role_kwargs: dict[str, Any] = {
        "role": [role_name],
        "force": True,
    }
    if change.kind is ChangeKind.CREATE:
        role_kwargs["add"] = True
        if node_ref:
            role_kwargs["node"] = node_ref
        if "visible_below" in payload_after:
            role_kwargs["visible_below"] = "on" if payload_after["visible_below"] else "off"
        new_user = payload_after.get("new_user_inherit")
        if new_user is not None:
            role_kwargs["new_user"] = "on" if new_user else "off"
        return role_kwargs
    before_name = str((change.before or {}).get("name") or "").strip()
    role_id = str(change.keeper_uid or before_name or role_name)
    role_kwargs["role"] = [role_id]
    if node_ref:
        role_kwargs["node"] = node_ref
    new_role_name = payload_after.get("name")
    if new_role_name and new_role_name != before_name:
        role_kwargs["name"] = str(new_role_name)
    visible_below = payload_after.get("visible_below")
    if visible_below is not None:
        role_kwargs["visible_below"] = "on" if visible_below else "off"
    new_user = payload_after.get("new_user_inherit")
    if new_user is not None:
        role_kwargs["new_user"] = "on" if new_user else "off"
    return role_kwargs


def _enterprise_user_membership_kwargs(
    manifest: Any,
    payload_after: dict[str, Any],
    payload_before: dict[str, Any],
    *,
    email: str,
) -> dict[str, Any]:
    before_roles = set(payload_before.get("role_uid_refs") or [])
    after_roles = set(payload_after.get("role_uid_refs", payload_before.get("role_uid_refs")) or [])
    add_roles = sorted(after_roles - before_roles)
    remove_roles = sorted(before_roles - after_roles)

    before_teams = set(payload_before.get("team_uid_refs") or [])
    after_teams = set(payload_after.get("team_uid_refs", payload_before.get("team_uid_refs")) or [])
    add_teams = sorted(after_teams - before_teams)
    remove_teams = sorted(before_teams - after_teams)

    user_update_kwargs: dict[str, Any] = {
        "email": [email],
        "force": True,
    }
    if add_roles:
        user_update_kwargs["add_role"] = [
            _resolve_role_label(role_ref, manifest) for role_ref in add_roles
        ]
    if remove_roles:
        user_update_kwargs["remove_role"] = [
            _resolve_role_label(role_ref, manifest) for role_ref in remove_roles
        ]
    if add_teams:
        user_update_kwargs["add_team"] = [_strip_team_ref(team_ref) for team_ref in add_teams]
    if remove_teams:
        user_update_kwargs["remove_team"] = [_strip_team_ref(team_ref) for team_ref in remove_teams]
    return user_update_kwargs


def _apply_enterprise_user_account_state_kwargs(
    user_update_kwargs: dict[str, Any],
    payload_after: dict[str, Any],
    payload_before: dict[str, Any],
) -> None:
    before_lock = payload_before.get("lock_status")
    after_lock = payload_after.get("lock_status")
    if after_lock == "locked" and before_lock != "locked":
        user_update_kwargs["lock"] = True
    elif after_lock == "unlocked" and before_lock == "locked":
        user_update_kwargs["unlock"] = True

    if payload_after.get("expire_master_password") and not payload_before.get(
        "expire_master_password"
    ):
        user_update_kwargs["expire"] = True
    if payload_after.get("disable_2fa") and not payload_before.get("disable_2fa"):
        user_update_kwargs["disable_2fa"] = True


def _enterprise_user_alias_diff(
    payload_before: dict[str, Any],
    payload_after: dict[str, Any],
) -> tuple[list[str], list[str]]:
    before_user_aliases = {
        str(alias) for alias in (payload_before.get("aliases") or []) if str(alias)
    }
    after_user_aliases = {
        str(alias)
        for alias in (payload_after.get("aliases", payload_before.get("aliases")) or [])
        if str(alias)
    }
    return (
        sorted(after_user_aliases - before_user_aliases),
        sorted(before_user_aliases - after_user_aliases),
    )


def _enterprise_user_update_plan(
    change: Change,  # noqa: ARG001
    manifest: Any,
    payload_after: dict[str, Any],
    payload_before: dict[str, Any],
    *,
    email: str,
) -> tuple[dict[str, Any], list[str], list[str]]:
    user_update_kwargs = _enterprise_user_membership_kwargs(
        manifest, payload_after, payload_before, email=email
    )
    for source, dest in (
        ("name", "displayname"),
        ("display_name", "displayname"),
        ("job_title", "jobtitle"),
        ("node_uid_ref", "node"),
    ):
        if source in payload_after:
            value = payload_after[source]
            if source == "node_uid_ref":
                if value is not None and str(value).strip():
                    user_update_kwargs[dest] = _strip_node_ref(str(value))
            else:
                user_update_kwargs[dest] = value
    _apply_enterprise_user_account_state_kwargs(user_update_kwargs, payload_after, payload_before)
    add_user_aliases, delete_user_aliases = _enterprise_user_alias_diff(
        payload_before, payload_after
    )
    return user_update_kwargs, add_user_aliases, delete_user_aliases


def _raise_if_scim_user_role_team_refs(change: Change, payload_after: dict[str, Any]) -> None:
    role_refs = list(payload_after.get("role_uid_refs") or [])
    team_refs = list(payload_after.get("team_uid_refs") or [])
    if not role_refs and not team_refs:
        return
    raise CapabilityError.from_command(
        family="keeper-scim.v1",
        command="enterprise-user",
        reason=(
            "keeper-scim.v1 user apply does not wire role_uid_refs / team_uid_refs "
            "to Commander EnterpriseUserCommand on live apply "
            "(invite path cannot attach roles/teams atomically)"
        ),
        uid_ref=change.uid_ref or "",
        resource_type=change.resource_type,
        next_action=(
            "provision the user via this row, then assign roles/teams with "
            "`keeper enterprise-user --add-role/--add-team` or Admin Console"
        ),
    )


def _build_scim_user_invite_kwargs(
    payload_after: dict[str, Any],
    *,
    email: str,
) -> dict[str, Any]:
    scim_user_kwargs: dict[str, Any] = {
        "add": True,
        "invite": True,
        "email": [email],
        "force": True,
    }
    display_name = payload_after.get("display_name")
    node_hint = str(payload_after.get("node_uid_ref") or "")
    if display_name:
        scim_user_kwargs["displayname"] = str(display_name)
    if node_hint:
        scim_user_kwargs["node"] = node_hint
    return scim_user_kwargs


def _resolve_enterprise_alias_payload(
    change: Change,
    payload_after: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], str, str, str]:
    payload_before = dict(change.before) if change.before else {}
    payload_alias = payload_before if change.kind is ChangeKind.DELETE else dict(payload_after)
    for key, value in payload_before.items():
        payload_alias.setdefault(key, value)
    alias_email = str(payload_alias.get("email") or change.title or change.uid_ref or "")
    user_ref = str(payload_alias.get("user_uid_ref") or "")
    action = (
        "delete"
        if change.kind is ChangeKind.DELETE
        else ("create" if change.kind is ChangeKind.CREATE else "update")
    )
    return payload_before, payload_alias, alias_email, user_ref, action


def _strip_role_ref(ref: str) -> str:
    """Strip the ``keeper-enterprise:roles:`` prefix; pass-through if absent."""
    s = str(ref or "")
    return s[len(_ENTERPRISE_ROLE_REF_PREFIX) :] if s.startswith(_ENTERPRISE_ROLE_REF_PREFIX) else s


def _strip_node_ref(ref: str) -> str:
    """Strip the ``keeper-enterprise:nodes:`` prefix; pass-through if absent."""
    s = str(ref or "")
    return s[len(_ENTERPRISE_NODE_REF_PREFIX) :] if s.startswith(_ENTERPRISE_NODE_REF_PREFIX) else s


def _resolve_node_ref_to_display_name(
    manifest: Any,
    ref: str,
    *,
    node_map: Mapping[str, str] | None = None,
) -> str:
    """Resolve a node cross-ref to the live node's display name."""
    s = str(ref or "")
    if not s:
        return ""
    bare = s[len(_ENTERPRISE_NODE_REF_PREFIX) :] if s.startswith(_ENTERPRISE_NODE_REF_PREFIX) else s
    if node_map:
        mapped = node_map.get(bare) or node_map.get(s)
        if mapped:
            return str(mapped)
    nodes_iter: Any = None
    if manifest is None:
        return bare
    if hasattr(manifest, "nodes"):
        nodes_iter = getattr(manifest, "nodes", None)
    elif isinstance(manifest, dict):
        nodes_iter = manifest.get("nodes")
    if not nodes_iter:
        return bare
    for node in nodes_iter:
        node_uid = (
            getattr(node, "uid_ref", None) if not isinstance(node, dict) else node.get("uid_ref")
        )
        if node_uid == bare:
            node_name = (
                getattr(node, "name", None) if not isinstance(node, dict) else node.get("name")
            )
            if node_name:
                return str(node_name)
            break
    return bare


def _strip_team_ref(ref: str) -> str:
    """Strip the ``keeper-enterprise:teams:`` prefix; pass-through if absent."""
    s = str(ref or "")
    return s[len(_ENTERPRISE_TEAM_REF_PREFIX) :] if s.startswith(_ENTERPRISE_TEAM_REF_PREFIX) else s


def _row_field(row: Any, field: str, default: Any = None) -> Any:
    """Read ``field`` from a Pydantic row OR a raw dict (defensive)."""
    if isinstance(row, dict):
        return row.get(field, default)
    return getattr(row, field, default)


def _resolve_role_label(ref: str, manifest: Any) -> str:
    """Resolve a ``role_uid_ref`` to its declared display name when present."""
    slug = _strip_role_ref(ref)
    if manifest is None:
        return slug
    roles = getattr(manifest, "roles", None)
    if not roles:
        return slug
    for row in roles:
        row_uid = _row_field(row, "uid_ref")
        if row_uid == slug:
            name = _row_field(row, "name")
            if name:
                return str(name)
            return slug
    return slug


def _strip_user_ref(ref: str) -> str:
    """Strip ``keeper-enterprise:users:`` prefix; pass-through if absent."""
    s = str(ref or "")
    return s[len(_ENTERPRISE_USER_REF_PREFIX) :] if s.startswith(_ENTERPRISE_USER_REF_PREFIX) else s


def _resolve_user_email(manifest: Any, user_uid_ref: str) -> str:
    """Resolve a user cross-ref to the user's email address."""
    s = str(user_uid_ref or "")
    if not s:
        return ""
    if "@" in s and not s.startswith(_ENTERPRISE_USER_REF_PREFIX):
        return s
    bare = _strip_user_ref(s)
    users_iter: Any = None
    if manifest is None:
        return bare
    if hasattr(manifest, "users"):
        users_iter = getattr(manifest, "users", None)
    elif isinstance(manifest, dict):
        users_iter = manifest.get("users")
    if not users_iter:
        return bare
    for user in users_iter:
        user_uid = (
            getattr(user, "uid_ref", None) if not isinstance(user, dict) else user.get("uid_ref")
        )
        if str(user_uid or "") == bare:
            email = (
                getattr(user, "email", None) if not isinstance(user, dict) else user.get("email")
            )
            if email:
                return str(email)
    return bare


def _resolve_external_role_uid_refs(manifest: Any) -> set[str]:
    """Return the set of role ``uid_ref`` slugs flagged ``external: true``."""
    out: set[str] = set()
    if manifest is None:
        return out
    for row in getattr(manifest, "roles", None) or []:
        if bool(_row_field(row, "external", False)):
            uid_ref = _row_field(row, "uid_ref")
            if uid_ref:
                out.add(str(uid_ref))
    return out


def _resolve_external_node_uid_refs(manifest: Any) -> set[str]:
    """Return the set of node ``uid_ref`` slugs flagged ``external: true``."""
    out: set[str] = set()
    if manifest is None:
        return out
    for row in getattr(manifest, "nodes", None) or []:
        if bool(_row_field(row, "external", False)):
            uid_ref = _row_field(row, "uid_ref")
            if uid_ref:
                out.add(str(uid_ref))
    return out


_ENTERPRISE_BLOCK_BY_RESOURCE = {
    "enterprise_node": "nodes",
    "enterprise_role": "roles",
    "enterprise_team": "teams",
    "enterprise_user": "users",
}


def _ensure_enterprise_ownership_index(
    ctx: _EnterpriseApplyCtx,
    params: Any,
) -> dict[str, set[str]]:
    """Load and validate the enterprise ownership sidecar once per apply run."""
    cached = ctx.ownership_cache.get("owned")
    if cached is not None:
        return cached

    from keeper_manifest.core.domains.vault._diff_helpers import (  # noqa: PLC0415
        _owned_by_current_manifest,
    )
    from keeper_manifest.providers._commander.enterprise import (  # noqa: PLC0415
        _is_valid_enterprise_sidecar_entry,
        _load_enterprise_ownership_index,
    )

    manifest_name = (ctx.manifest_name or "").strip() or "keeper-enterprise"
    index = _load_enterprise_ownership_index(params, manifest_name)
    owned: dict[str, set[str]] = {"nodes": set(), "roles": set(), "teams": set(), "users": set()}
    for resource_type, block in _ENTERPRISE_BLOCK_BY_RESOURCE.items():
        entries = index.get(block) or {}
        for raw_key, entry in entries.items():
            key = str(raw_key or "").strip()
            if not _is_valid_enterprise_sidecar_entry(
                key,
                entry,
                block=block,
                params=params,
                manifest_name=manifest_name,
            ):
                continue
            marker = entry.get("marker") if isinstance(entry, Mapping) else None
            if _owned_by_current_manifest(
                marker,
                uid_ref=str(entry.get("uid_ref") or key),
                manifest_name=manifest_name,
                resource_type=resource_type,
            ):
                owned[block].add(key)
    ctx.ownership_cache["owned"] = owned
    return owned


def _require_enterprise_ownership(
    params: Any,
    ctx: _EnterpriseApplyCtx,
    *,
    block: str,
    keeper_uid: str,
    change: Change,
    allow_adoption: bool = True,
) -> None:
    """Fail closed unless *keeper_uid* is owned by this manifest or created/adopted in-run."""
    clean_uid = str(keeper_uid or "").strip()
    if not clean_uid:
        raise CapabilityError(
            reason=f"{change.resource_type} mutation requires an exact verified native UID",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
        )
    if clean_uid in ctx.created_ids_by_block.get(block, set()):
        return
    owned = _ensure_enterprise_ownership_index(ctx, params)
    if clean_uid in owned.get(block, set()):
        return

    if (
        allow_adoption
        and ctx.adopt
        and change.kind is ChangeKind.UPDATE
        and change.reason == "adoption: write ownership marker"
    ):
        before = change.before if isinstance(change.before, Mapping) else {}
        if before.get("manager") not in (None, "") or before.get("marker") not in (None, {}):
            raise CapabilityError(
                reason=(
                    f"{change.resource_type} {clean_uid!r} already carries ownership metadata; "
                    "refusing adoption"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
        from keeper_manifest.providers._commander.enterprise import (  # noqa: PLC0415
            _other_manifest_claims_enterprise_id,
        )

        other_manifest = _other_manifest_claims_enterprise_id(
            params, ctx.manifest_name, block, clean_uid
        )
        if other_manifest is not None:
            raise CapabilityError(
                reason=(
                    f"{change.resource_type} {clean_uid!r} is owned by other manifest "
                    f"{other_manifest!r}; refusing adoption"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
        ctx.adopted_ids_by_block.setdefault(block, set()).add(clean_uid)
        return

    raise CapabilityError(
        reason=(
            f"{change.resource_type} {clean_uid!r} is not owned by manifest "
            f"{ctx.manifest_name!r} in enterprise ownership sidecar"
        ),
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action="adopt the object with --adopt or mark external: true before applying",
    )


def _find_manifest_role(manifest: Any, uid_ref: str | None) -> Any:
    if manifest is None or not uid_ref:
        return None
    slug = _strip_role_ref(str(uid_ref))
    roles_iter = (
        getattr(manifest, "roles", None)
        if not isinstance(manifest, Mapping)
        else manifest.get("roles")
    )
    for row in roles_iter or []:
        if str(_row_field(row, "uid_ref") or "") == slug:
            return row
    return None


def _verify_role_live_identity_and_placement(
    ent: Mapping[str, Any],
    *,
    target_role_id: str,
    change: Change,
    ctx: _EnterpriseApplyCtx,
    payload_after: Mapping[str, Any],
) -> dict[str, Any]:
    """Verify live role displayname and node_id match planned/declared expectations."""
    live_roles = ent.get("roles")
    if not isinstance(live_roles, list):
        raise CapabilityError(
            reason="enterprise role native ID readback is unavailable",
            uid_ref=change.uid_ref,
        )
    matches = [
        r
        for r in live_roles
        if isinstance(r, Mapping) and str(r.get("role_id") or "").strip() == target_role_id
    ]
    if len(matches) != 1:
        raise CapabilityError(
            reason=f"enterprise role native ID {target_role_id!r} is missing or ambiguous",
            uid_ref=change.uid_ref,
        )
    matched_role = dict(matches[0])
    before_name = str((change.before or {}).get("name") or "").strip()
    live_displayname = _live_role_displayname(matched_role)
    if before_name and live_displayname.casefold() != before_name.casefold():
        raise CapabilityError(
            reason=(
                f"enterprise role native ID {target_role_id!r} displayname {live_displayname!r} "
                f"does not match planned before.name {before_name!r}"
            ),
            uid_ref=change.uid_ref,
        )

    manifest_role = _find_manifest_role(ctx.manifest, change.uid_ref)
    expected_node_refs: list[str] = []
    for candidate in (
        (change.before or {}).get("node_uid_ref"),
        _row_field(manifest_role, "node_uid_ref") if manifest_role is not None else None,
        payload_after.get("node_uid_ref"),
    ):
        ref_str = str(candidate or "").strip()
        if ref_str and ref_str not in expected_node_refs:
            expected_node_refs.append(ref_str)

    if expected_node_refs:
        live_role_node_id = str(matched_role.get("node_id") or "").strip()
        for ref_str in expected_node_refs:
            expected_nid = _resolve_and_verify_enterprise_node_target(
                ent,
                ref_str,
                manifest=ctx.manifest,
                node_uid_to_keeper_uid=ctx.node_uid_to_keeper_uid,
                uid_ref=change.uid_ref,
            )
            if not live_role_node_id or live_role_node_id != expected_nid:
                raise CapabilityError(
                    reason=(
                        f"enterprise role {target_role_id!r} live node_id {live_role_node_id!r} "
                        f"does not match expected node_id {expected_nid!r}"
                    ),
                    uid_ref=change.uid_ref,
                )
    return matched_role


def _verify_role_users_for_admin_grant(
    ent: Mapping[str, Any],
    *,
    target_role_id: str,
    change: Change,
    ctx: _EnterpriseApplyCtx,
) -> None:
    """Fail closed if live role_users/role_teams holds members not declared in the manifest."""
    role_users = ent.get("role_users")
    if not isinstance(role_users, list) or any(not isinstance(ru, Mapping) for ru in role_users):
        raise CapabilityError(
            reason="enterprise role_users readback is unavailable before granting admin/privileges",
            uid_ref=change.uid_ref,
        )
    role_teams = ent.get("role_teams")
    if not isinstance(role_teams, list) or any(not isinstance(rt, Mapping) for rt in role_teams):
        raise CapabilityError(
            reason="enterprise role_teams readback is unavailable before granting admin/privileges",
            uid_ref=change.uid_ref,
        )

    live_member_ids = {
        str(ru.get("enterprise_user_id") or "").strip()
        for ru in role_users
        if str(ru.get("role_id") or "").strip() == target_role_id
        and str(ru.get("enterprise_user_id") or "").strip()
    }
    live_team_ids = {
        str(rt.get("team_uid") or "").strip()
        for rt in role_teams
        if str(rt.get("role_id") or "").strip() == target_role_id
        and str(rt.get("team_uid") or "").strip()
    }
    if not live_member_ids and not live_team_ids:
        return

    if ctx.manifest is None or not change.uid_ref:
        raise CapabilityError(
            reason=(
                f"refusing to grant managed_node/privileges on role {target_role_id!r} "
                "with live members without an authoritative manifest binding"
            ),
            uid_ref=change.uid_ref,
        )

    role_slug = _strip_role_ref(str(change.uid_ref))
    manifest_role = _find_manifest_role(ctx.manifest, change.uid_ref)
    declared_user_refs: set[str] = set()
    declared_team_refs: set[str] = set()
    if manifest_role is not None:
        for ref in _row_field(manifest_role, "user_uid_refs") or []:
            if ref:
                declared_user_refs.add(_strip_user_ref(str(ref)))
        for ref in _row_field(manifest_role, "team_uid_refs") or []:
            if ref:
                declared_team_refs.add(_strip_team_ref(str(ref)))

    users_iter = (
        getattr(ctx.manifest, "users", None)
        if not isinstance(ctx.manifest, Mapping)
        else ctx.manifest.get("users")
    )
    user_email_by_slug: dict[str, str] = {}
    declared_team_user_slugs: dict[str, set[str]] = {}
    for user in users_iter or []:
        u_slug = str(_row_field(user, "uid_ref") or "").strip()
        u_email = str(_row_field(user, "email") or "").strip().casefold()
        if u_slug and u_email:
            user_email_by_slug[u_slug] = u_email
        for r_ref in _row_field(user, "role_uid_refs") or []:
            if _strip_role_ref(str(r_ref)) == role_slug and u_slug:
                declared_user_refs.add(u_slug)
        for t_ref in _row_field(user, "team_uid_refs") or []:
            if t_ref and u_slug:
                declared_team_user_slugs.setdefault(_strip_team_ref(str(t_ref)), set()).add(u_slug)

    ra_iter = (
        getattr(ctx.manifest, "role_assignments", None)
        if not isinstance(ctx.manifest, Mapping)
        else ctx.manifest.get("role_assignments")
    )
    for ra in ra_iter or []:
        if _strip_role_ref(str(_row_field(ra, "role_uid_ref") or "")) == role_slug:
            u_ref = str(_row_field(ra, "user_uid_ref") or "").strip()
            if u_ref:
                declared_user_refs.add(_strip_user_ref(u_ref))

    teams_iter = (
        getattr(ctx.manifest, "teams", None)
        if not isinstance(ctx.manifest, Mapping)
        else ctx.manifest.get("teams")
    )
    team_name_by_slug: dict[str, str] = {}
    for team in teams_iter or []:
        t_slug = str(_row_field(team, "uid_ref") or "").strip()
        t_name = str(_row_field(team, "name") or "").strip().casefold()
        if t_slug and t_name:
            team_name_by_slug[t_slug] = t_name
        for r_ref in _row_field(team, "role_uid_refs") or []:
            if _strip_role_ref(str(r_ref)) == role_slug and t_slug:
                declared_team_refs.add(t_slug)
        for u_ref in _row_field(team, "user_uid_refs") or []:
            if u_ref and t_slug:
                declared_team_user_slugs.setdefault(t_slug, set()).add(_strip_user_ref(str(u_ref)))

    live_users = ent.get("users")
    if not isinstance(live_users, list) or any(not isinstance(u, Mapping) for u in live_users):
        raise CapabilityError(
            reason="enterprise users readback is unavailable before granting admin/privileges",
            uid_ref=change.uid_ref,
        )
    live_uid_by_email = {
        str(u.get("username") or u.get("email") or "").strip().casefold(): str(
            u.get("enterprise_user_id") or ""
        ).strip()
        for u in live_users
        if str(u.get("enterprise_user_id") or "").strip()
    }
    live_uid_set = set(live_uid_by_email.values())

    def _resolve_declared_user_ids(u_slugs: set[str]) -> set[str]:
        resolved: set[str] = set()
        for u_slug in u_slugs:
            email = user_email_by_slug.get(u_slug)
            if email and email in live_uid_by_email:
                resolved.add(live_uid_by_email[email])
            elif u_slug in live_uid_set:
                resolved.add(u_slug)
        return resolved

    declared_user_ids = _resolve_declared_user_ids(declared_user_refs)
    undeclared_users = sorted(live_member_ids - declared_user_ids)
    if undeclared_users:
        raise CapabilityError(
            reason=(
                f"refusing to grant managed_node/privileges on role {target_role_id!r} "
                f"with undeclared live role_users {undeclared_users}"
            ),
            uid_ref=change.uid_ref,
        )

    if live_team_ids:
        live_teams = [
            *(ent.get("teams") or []),
            *(ent.get("queued_teams") or []),
        ]
        if not isinstance(ent.get("teams"), list) or any(
            not isinstance(t, Mapping) for t in live_teams
        ):
            raise CapabilityError(
                reason="enterprise teams readback is unavailable before granting admin/privileges",
                uid_ref=change.uid_ref,
            )
        team_uids_by_name: dict[str, list[str]] = {}
        for t in live_teams:
            tid = str(t.get("team_uid") or "").strip()
            tname = str(t.get("name") or "").strip().casefold()
            if tid and tname:
                team_uids_by_name.setdefault(tname, []).append(tid)

        declared_team_ids: set[str] = set()
        declared_members_by_tid: dict[str, set[str]] = {}
        for t_slug in declared_team_refs:
            mapped_tid = str(ctx.team_uid_to_keeper_uid.get(t_slug) or "").strip()
            if not mapped_tid:
                t_name = team_name_by_slug.get(t_slug, "")
                hits = team_uids_by_name.get(t_name, []) if t_name else []
                if len(hits) == 1:
                    mapped_tid = hits[0]
            if mapped_tid:
                declared_team_ids.add(mapped_tid)
                declared_members_by_tid[mapped_tid] = _resolve_declared_user_ids(
                    declared_team_user_slugs.get(t_slug, set())
                )

        undeclared_teams = sorted(live_team_ids - declared_team_ids)
        if undeclared_teams:
            raise CapabilityError(
                reason=(
                    f"refusing to grant managed_node/privileges on role {target_role_id!r} "
                    f"with undeclared live role_teams {undeclared_teams}"
                ),
                uid_ref=change.uid_ref,
            )

        team_users = ent.get("team_users")
        if not isinstance(team_users, list) or any(
            not isinstance(tu, Mapping) for tu in team_users
        ):
            raise CapabilityError(
                reason="enterprise team_users readback is unavailable before granting admin/privileges",
                uid_ref=change.uid_ref,
            )
        for tid in sorted(live_team_ids):
            live_team_members = {
                str(tu.get("enterprise_user_id") or "").strip()
                for tu in team_users
                if str(tu.get("team_uid") or "").strip() == tid
                and str(tu.get("enterprise_user_id") or "").strip()
            }
            undeclared_tm = sorted(live_team_members - declared_members_by_tid.get(tid, set()))
            if undeclared_tm:
                raise CapabilityError(
                    reason=(
                        f"refusing to grant managed_node/privileges on role {target_role_id!r} "
                        f"with undeclared live team_users {undeclared_tm} in team {tid!r}"
                    ),
                    uid_ref=change.uid_ref,
                )
