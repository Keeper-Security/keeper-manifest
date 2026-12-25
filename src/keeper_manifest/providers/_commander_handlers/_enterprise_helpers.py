"""Pure data-shaping and ref-resolution helpers for ``EnterpriseHandler``.

Private implementation module. Re-exported by ``enterprise.py`` for backward compatibility.
"""

from __future__ import annotations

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
    created_team_uids: dict[str, str] = field(default_factory=dict)


def _build_enforcement_flags(
    desired: dict[str, Any],
    before: dict[str, Any],
) -> list[str]:
    """Build Commander ``--enforcement`` flag strings from desired/before maps."""
    flags: list[str] = []
    for key, value in desired.items():
        if value is True:
            flags.append(f"{key}:true")
        elif value is False:
            flags.append(f"{key}:false")
        elif value is not None:
            flags.append(f"{key}:{value}")
    for key in before:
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
    role_id = before_name if before_name else role_name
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
            user_update_kwargs[dest] = (
                _strip_node_ref(str(value)) if source == "node_uid_ref" else value
            )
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
    """Resolve a ``role_uid_ref`` to the value Commander's ``--add-role`` expects."""
    slug = _strip_role_ref(ref)
    if manifest is None:
        return slug
    roles = getattr(manifest, "roles", None)
    if not roles:
        return slug
    for row in roles:
        row_uid = _row_field(row, "uid_ref")
        if row_uid == slug:
            if bool(_row_field(row, "external", False)):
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
