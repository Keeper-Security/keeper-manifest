"""Handler for the enterprise Commander resource families.

Holds the Commander-touching enterprise logic previously carried by
``keeper_manifest.providers._commander_mixins.enterprise._EnterpriseMixin``
(``keeper-enterprise.v1`` / ``keeper-scim.v1`` apply, governance ownership
transfer, role-enforcement writes, SCIM endpoint discovery, and device
approval). All provider state and cross-method dispatch is constructor-
injected as callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.governance import (
    GOVERNANCE_TRANSFER_RESOURCE,
    governance_transfer_from_change,
)
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
    skipped_kind_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_facade import (
    enterprise_node_command_class,
    enterprise_role_command_class,
    enterprise_team_command_class,
    enterprise_user_command_class,
    keeper_api_module,
    scim_list_command_class,
    scim_push_command_class,
    share_record_command_class,
)
from keeper_manifest.providers.commander_cli import (
    _ENTERPRISE_CONFIG_RESOURCE_TYPES,
    _ENTERPRISE_CONFIG_UNSUPPORTED_REASON,
    _GOVERNANCE_FOLDER_TRANSFER_UNSUPPORTED_REASON,
    _all_plan_changes,
    _commander_on_off,
)

if TYPE_CHECKING:
    from keeper_manifest.core.models_enterprise import EnterpriseManifestV1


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


def _team_create_execute_kwargs(team_name: str, payload_after: dict[str, Any]) -> dict[str, Any]:
    return {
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
    team_id = str(
        (change.before or {}).get("name") or change.keeper_uid or change.uid_ref or team_name
    )
    upd_kwargs: dict[str, Any] = {"team": [team_id], "force": True}
    new_name = payload_after.get("name")
    if new_name and new_name != (change.before or {}).get("name"):
        upd_kwargs["name"] = str(new_name)
    for flag in ("restrict_edit", "restrict_share", "restrict_view"):
        if flag in payload_after:
            upd_kwargs[flag] = _commander_on_off(bool(payload_after[flag]))
    return upd_kwargs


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


def _enterprise_user_membership_kwargs(
    manifest: Any,
    payload_after: dict[str, Any],
    payload_before: dict[str, Any],
    *,
    email: str,
) -> dict[str, Any]:
    before_roles = set(payload_before.get("role_uid_refs") or [])
    after_roles = set(payload_after.get("role_uid_refs") or [])
    add_roles = sorted(after_roles - before_roles)
    remove_roles = sorted(before_roles - after_roles)

    before_teams = set(payload_before.get("team_uid_refs") or [])
    after_teams = set(payload_after.get("team_uid_refs") or [])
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
        str(alias) for alias in (payload_after.get("aliases") or []) if str(alias)
    }
    return (
        sorted(after_user_aliases - before_user_aliases),
        sorted(before_user_aliases - after_user_aliases),
    )


def _enterprise_user_update_plan(
    change: Change,
    manifest: Any,
    payload_after: dict[str, Any],
    payload_before: dict[str, Any],
    *,
    email: str,
) -> tuple[dict[str, Any], list[str], list[str]]:
    user_update_kwargs = _enterprise_user_membership_kwargs(
        manifest, payload_after, payload_before, email=email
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
    """Strip the ``keeper-enterprise:roles:`` prefix; pass-through if absent.

    Commander's ``EnterpriseUserCommand --add-role/--remove-role`` expects the
    bare role name (or numeric role id), not the ``RoleRef`` form used inside
    keeper-enterprise.v1 manifests.
    """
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
    """Resolve a node cross-ref to the live node's display name.

    Commander's ``EnterpriseNodeCommand`` / ``EnterpriseRoleCommand`` /
    ``EnterpriseUserCommand`` accept the target/parent node by **name** (or
    numeric id) and reject unknown cross-ref slugs with
    ``CommandError: Cannot resolve parent node "<value>"`` or
    ``Node "<value>" is not found``. Manifests declare canonical
    ``keeper-enterprise:nodes:<uid>`` cross-refs (or symbolic ``<uid>`` refs)
    to keep the graph closed-world consistent (`external: true` nodes are still
    NAMED in the manifest so other rows can target them, per the schema
    docstring on `external`). This helper converts the canonical or symbolic
    form to the corresponding declared/created node's ``name`` field so
    apply-time can speak Commander's vocabulary without losing the structural
    integrity of the manifest.

    - empty input → empty output (no parent, root-of-enterprise sentinel).
    - canonical cross-ref or bare symbolic uid_ref matching a declared/created
      node → that node's ``name`` field.
    - if no such row is declared, falls back to the stripped uid_ref (or bare
      value) so callers that already pass node names / numeric ids continue to
      work verbatim.

    Accepts the typed ``EnterpriseManifestV1`` model (preferred - already in
    scope inside ``apply_enterprise_plan_inner``) or any object exposing a
    ``nodes`` iterable whose entries expose ``uid_ref`` + ``name`` attrs (or
    a plain ``dict`` shape ``{"uid_ref": ..., "name": ...}``), plus an optional
    per-apply ``node_map`` mapping ``uid_ref`` → ``name``.
    """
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


def _ensure_enterprise_snapshot_for_role_enforcement(
    params: Any,
    *,
    uid_ref: str = "",
    resource_type: str = "enterprise_role",
) -> None:
    """Hydrate ``params.enterprise`` before Commander role-enforcement writes."""

    if not hasattr(params, "enterprise"):
        return
    if isinstance(getattr(params, "enterprise", None), dict):
        return
    try:
        _api_role_enforcement_qe = keeper_api_module()
    except CapabilityError as exc:
        raise CapabilityError.from_command(
            family="keeper-enterprise.v1",
            command="enterprise-role",
            exc=exc,
            reason=f"role enforcement apply requires keepercommander API: {exc}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="pip install 'keepercommander>=18.0.0,<19'",
        ) from exc
    try:
        _api_role_enforcement_qe.query_enterprise(params)
    except Exception as exc:
        raise CapabilityError.from_command(
            family="keeper-enterprise.v1",
            command="enterprise-role",
            exc=exc,
            reason=(
                "role enforcement apply requires Commander enterprise snapshot: "
                f"query_enterprise failed: {type(exc).__name__}: {exc}"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=("ensure the Commander login is an enterprise administrator and retry"),
        ) from exc
    if not isinstance(getattr(params, "enterprise", None), dict):
        raise CapabilityError.from_command(
            family="keeper-enterprise.v1",
            command="enterprise-role",
            reason=(
                "role enforcement apply requires Commander enterprise snapshot "
                "(params.enterprise unset after api.query_enterprise)"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=("ensure the Commander login is an enterprise administrator and retry"),
        )


def _resolve_role_label(ref: str, manifest: Any) -> str:
    """Resolve a ``role_uid_ref`` to the value Commander's ``--add-role`` expects.

       For an internal role row (``external: false`` / unset) this is the bare slug
    - preserving the existing :func:`_strip_role_ref` behaviour.

       For an external row (``external: true``) this returns the row's display
       ``name`` so Commander can resolve the tenant-pre-existing role by display
       name (e.g. ``"Keeper Administrator"``). Falls back to the stripped slug if
       the manifest does not carry the row (defensive).
    """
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
    """Resolve a user cross-ref to the user's email address.

    Returns a bare email when ``user_uid_ref`` is already an email-shaped value,
    the declared user's ``email`` when the ref matches a manifest user row, or
    the stripped uid_ref as a last-resort identifier.
    """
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


GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
WithMcContext = Callable[[Any, Callable[[Any], Any]], Any]
ApplyEnterprisePlanInner = Callable[..., list[ApplyOutcome]]
ApplyRoleEnforcements = Callable[[str, list[str]], None]
EnsureCommanderVersion = Callable[[], None]


class EnterpriseHandler:
    """Commander apply/discover for the enterprise resource families.

    Cross-method dispatch (e.g. ``apply_role_enforcements`` from
    ``apply_scim_plan`` or ``apply_enterprise_plan_inner`` from
    ``apply_enterprise_plan``) routes through injected provider-bound
    callables so monkeypatched provider methods stay effective, mirroring
    the historical mixin's dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        with_mc_context: WithMcContext,
        apply_enterprise_plan_inner: ApplyEnterprisePlanInner,
        apply_role_enforcements: ApplyRoleEnforcements,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._with_mc_context = with_mc_context
        self._apply_enterprise_plan_inner = apply_enterprise_plan_inner
        self._apply_role_enforcements = apply_role_enforcements
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply

    def _validate_scim_push_source_creds(
        self,
        change: Change,
        *,
        source: str,
        creds_record_uid: Any,
        uid_key: str,
    ) -> None:
        if source == "google":
            if not creds_record_uid:
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="scim push",
                    reason=(
                        "keeper-scim.v1 apply: source=google requires creds_record_uid - "
                        "bind endpoints[].creds_record_uid to the vault record that holds "
                        "Google Workspace SCIM configuration (login + credentials.json "
                        "attachment per Commander scim push)"
                    ),
                    uid_ref=uid_key,
                    resource_type=change.resource_type,
                    next_action=(
                        "set creds_record_uid on the endpoint row (Commander: scim push "
                        "--source google --record <uid>)"
                    ),
                )
        elif source == "ad":
            if not creds_record_uid:
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="scim push",
                    reason=(
                        "keeper-scim.v1 apply: source=ad requires creds_record_uid - "
                        "bind endpoints[].creds_record_uid to the vault record that holds "
                        "Active Directory SCIM configuration for Commander scim push"
                    ),
                    uid_ref=uid_key,
                    resource_type=change.resource_type,
                    next_action=(
                        "set creds_record_uid on the endpoint row (Commander: scim push "
                        "--source ad --record <uid>)"
                    ),
                )

    def _apply_scim_push_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        uid_key = change.uid_ref or ""
        after = change.after or {}
        push_type = after.get("push_type", "all")
        source = after.get("source", "record")
        if dry_run:
            return outcome(
                change,
                "update",
                {"dry_run": True, "push_type": push_type, "source": source},
                uid_ref=uid_key,
                keeper_uid=str(after.get("node_id") or ""),
            )
        node_id = after.get("node_id")
        if not node_id:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim push",
                reason=(
                    "keeper-scim.v1 apply: node_id required on scim_push plan row - "
                    "set endpoints[].node_id (see scim list / scim create --node)"
                ),
                uid_ref=uid_key,
                resource_type=change.resource_type,
                next_action=(
                    "add node_id to the manifest endpoint or align the push change payload"
                ),
            )
        creds_record_uid = after.get("creds_record_uid")
        self._validate_scim_push_source_creds(
            change,
            source=str(source),
            creds_record_uid=creds_record_uid,
            uid_key=uid_key,
        )
        self._ensure_keepercommander_version_for_apply()

        def _run_push(
            creds_record_uid: Any = creds_record_uid,
            node_id: Any = node_id,
            source: Any = source,
        ) -> Any:
            scim_push_command_cls = scim_push_command_class()
            params = self._get_keeper_params()
            try:
                _km_api = keeper_api_module()
                try:
                    _km_api.sync_down(params)
                except Exception:  # noqa: BLE001 - best-effort cache refresh
                    pass
                try:
                    _km_api.query_enterprise(params)
                except Exception:  # noqa: BLE001 - best-effort enterprise warmup
                    pass
            except Exception:  # noqa: BLE001 - intentional broad catch: best-effort enterprise warmup
                pass
            cmd = scim_push_command_cls()
            exec_kwargs: dict[str, Any] = {
                "source": str(source),
                "dry_run": False,
                "auto_approve": "off",
            }
            if creds_record_uid:
                exec_kwargs["record"] = str(creds_record_uid)
            return cmd.execute(
                params,
                target=str(node_id),
                **exec_kwargs,
            )

        try:
            self._with_keeper_session_refresh(_run_push)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=change.resource_type,
                command="scim push",
                exc=exc,
                reason=f"SCIM push failed: {type(exc).__name__}: {exc}",
                uid_ref=uid_key,
                next_action=(
                    "verify SCIM endpoint vault record (URL + Bearer token), "
                    "source (google|ad|record), and scim push prerequisites"
                ),
            ) from exc
        return outcome(
            change,
            "update",
            {"push_type": push_type, "source": source},
            uid_ref=uid_key,
            keeper_uid=str(node_id),
        )

    def _apply_scim_node_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        rt = change.resource_type
        payload_after = dict(change.after) if change.after else {}
        node_name = str(payload_after.get("name") or change.uid_ref or "")
        parent_ref = str(payload_after.get("parent_uid_ref") or "").strip()
        if parent_ref.casefold() == "node.root":
            parent_ref = ""
        if dry_run:
            return outcome(
                change,
                "create" if change.kind == ChangeKind.CREATE else "update",
                {"dry_run": True, "node_name": node_name},
            )
        if change.kind is not ChangeKind.CREATE:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-node",
                reason="keeper-scim.v1 node update is not wired to Commander yet",
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "manage node renames/moves via Keeper Admin Console or "
                    "Commander enterprise-node verbs"
                ),
            )
        try:
            enterprise_node_command_cls = enterprise_node_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-node",
                exc=exc,
                reason=("keeper-scim.v1 node create requires Commander EnterpriseNodeCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseNodeCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        scim_node_kwargs: dict[str, Any] = {
            "node": [node_name],
            "add": True,
            "name": node_name,
            "force": True,
        }
        if parent_ref:
            scim_node_kwargs["parent"] = parent_ref

        def _run_scim_node_op(
            _scim_node_kwargs: Any = scim_node_kwargs,
            change: Any = change,
            enterprise_node_command_cls: Any = enterprise_node_command_cls,
            rt: Any = rt,
        ) -> Any:
            _api_scim_node_qe = keeper_api_module()
            _params = self._get_keeper_params()
            _api_scim_node_qe.query_enterprise(_params)
            _ent_snapshot = getattr(_params, "enterprise", None)
            if not isinstance(_ent_snapshot, dict):
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="enterprise-node",
                    reason=(
                        "keeper-scim.v1 node create requires Commander enterprise snapshot "
                        "(params.enterprise unset after api.query_enterprise)"
                    ),
                    uid_ref=change.uid_ref or "",
                    resource_type=rt,
                    next_action=(
                        "ensure login is enterprise administrator and rerun sync "
                        "(Commander enterprise-node prerequisites)"
                    ),
                )
            _cmd = enterprise_node_command_cls()
            return _cmd.execute(_params, **_scim_node_kwargs)

        try:
            self._with_keeper_session_refresh(_run_scim_node_op)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-node",
                exc=exc,
                reason=f"SCIM node create failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc
        return outcome(change, "create", {"node_name": node_name, "commander": "enterprise-node"})

    def _apply_scim_team_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        rt = change.resource_type
        payload_after = dict(change.after) if change.after else {}
        team_name = str(payload_after.get("name") or change.uid_ref or change.title or "")
        if dry_run:
            return outcome(
                change,
                "create" if change.kind == ChangeKind.CREATE else "update",
                {"dry_run": True, "team_name": team_name},
            )
        try:
            enterprise_team_command_cls = enterprise_team_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-team",
                exc=exc,
                reason=("keeper-scim.v1 team apply requires Commander EnterpriseTeamCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseTeamCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        is_scim_team_create = change.kind is ChangeKind.CREATE

        team_exec_kwargs = (
            _team_create_execute_kwargs(team_name, payload_after)
            if is_scim_team_create
            else _team_update_execute_kwargs(change, team_name, payload_after)
        )

        def _run_scim_team_op() -> Any:
            _params = self._get_keeper_params()
            _cmd = enterprise_team_command_cls()
            return _cmd.execute(_params, **team_exec_kwargs)

        try:
            self._with_keeper_session_refresh(_run_scim_team_op)
        except CapabilityError:
            raise
        except Exception as exc:
            op = "create" if is_scim_team_create else "update"
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-team",
                exc=exc,
                reason=f"SCIM team {op} failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc
        return outcome(
            change,
            "create" if is_scim_team_create else "update",
            {"team_name": team_name, "commander": "enterprise-team"},
        )

    def _apply_scim_role_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        rt = change.resource_type
        payload_after = dict(change.after) if change.after else {}
        role_name = str(payload_after.get("name") or change.title or change.uid_ref or "")
        node_ref = str(payload_after.get("node_uid_ref") or "")
        if dry_run:
            return outcome(
                change,
                "create" if change.kind == ChangeKind.CREATE else "update",
                {"dry_run": True, "role_name": role_name},
            )
        _raise_if_scim_role_legacy_enforcement_flags(change, payload_after)
        try:
            enterprise_role_command_cls = enterprise_role_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-role",
                exc=exc,
                reason=("keeper-scim.v1 role apply requires Commander EnterpriseRoleCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseRoleCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        is_scim_role_create = change.kind is ChangeKind.CREATE
        scim_role_kwargs = _build_scim_role_command_kwargs(
            change,
            payload_after,
            role_name=role_name,
            node_ref=node_ref,
        )

        def _run_scim_role_op(
            _scim_role_kwargs: Any = scim_role_kwargs,
            enterprise_role_command_cls: Any = enterprise_role_command_cls,
        ) -> Any:
            _params = self._get_keeper_params()
            _cmd = enterprise_role_command_cls()
            return _cmd.execute(_params, **_scim_role_kwargs)

        try:
            self._with_keeper_session_refresh(_run_scim_role_op)
        except CapabilityError:
            raise
        except Exception as exc:
            op = "create" if is_scim_role_create else "update"
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-role",
                exc=exc,
                reason=f"SCIM role {op} failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc

        self._apply_scim_role_enforcements_if_needed(change, payload_after, role_name)

        return outcome(
            change,
            "create" if is_scim_role_create else "update",
            {"role_name": role_name, "commander": "enterprise-role"},
        )

    def _apply_scim_role_enforcements_if_needed(
        self,
        change: Change,
        payload_after: dict[str, Any],
        role_name: str,
    ) -> None:
        desired_enf = payload_after.get("enforcements") or {}
        before_enf = (change.before or {}).get("enforcements") or {}
        if not desired_enf and not before_enf:
            return
        enf_flags = _build_enforcement_flags(desired_enf, before_enf)
        if enf_flags:
            self._apply_role_enforcements(role_name, enf_flags)

    def _apply_scim_user_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        rt = change.resource_type
        payload_after = dict(change.after) if change.after else {}
        email = str(payload_after.get("email") or change.uid_ref or "")
        if dry_run:
            return outcome(
                change,
                "create" if change.kind == ChangeKind.CREATE else "update",
                {"dry_run": True, "email": email},
            )
        _raise_if_scim_user_role_team_refs(change, payload_after)
        if change.kind is not ChangeKind.CREATE:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-user",
                reason="keeper-scim.v1 user update is not wired to Commander yet",
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=("use `keeper enterprise-user` management verbs or Admin Console"),
            )
        try:
            enterprise_user_command_cls = enterprise_user_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-user",
                exc=exc,
                reason=("keeper-scim.v1 user invite requires Commander EnterpriseUserCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseUserCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        scim_user_kwargs = _build_scim_user_invite_kwargs(payload_after, email=email)

        def _run_scim_user_invite(
            _scim_user_kwargs: Any = scim_user_kwargs,
            enterprise_user_command_cls: Any = enterprise_user_command_cls,
        ) -> Any:
            _params = self._get_keeper_params()
            _cmd = enterprise_user_command_cls()
            return _cmd.execute(_params, **_scim_user_kwargs)

        try:
            self._with_keeper_session_refresh(_run_scim_user_invite)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-user",
                exc=exc,
                reason=f"SCIM user invite failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc
        return outcome(change, "create", {"email": email, "commander": "enterprise-user"})

    def _apply_scim_unsupported_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        if dry_run:
            return outcome(
                change,
                "create" if change.kind == ChangeKind.CREATE else "update",
                {"dry_run": True},
            )
        raise CapabilityError.from_command(
            family="keeper-scim.v1",
            reason=(
                f"keeper-scim.v1 apply: unsupported resource_type {change.resource_type!r} "
                "for CommanderCliProvider.apply_scim_plan"
            ),
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action=(
                "limit manifest rows to scim_push and structural scim_* kinds, "
                "or extend CommanderCliProvider.apply_scim_plan"
            ),
        )

    def _scim_apply_handlers(self) -> dict[str, Callable[..., ApplyOutcome]]:
        return {
            "scim_push": self._apply_scim_push_change,
            "scim_node": self._apply_scim_node_change,
            "scim_team": self._apply_scim_team_change,
            "scim_role": self._apply_scim_role_change,
            "scim_user": self._apply_scim_user_change,
        }

    def apply_scim_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-scim.v1`` - SCIM sync via Commander :class:`ScimPushCommand`.

        Declarative ``endpoints[]`` rows become ``resource_type=scim_push`` plan changes.
        Each live apply calls ``scim push`` (full user/group/membership sync for that node).

        Structural ``nodes`` / ``roles`` / ``teams`` / ``users`` rows map to Commander
        ``enterprise-node`` / ``enterprise-role`` / ``enterprise-team`` / ``enterprise-user``
        (in-process), mirroring :meth:`apply_enterprise_plan` where shapes align. Role
        enforcement flags and user role/team membership lists are not wired on live apply
        yet and raise :class:`~keeper_manifest.core.errors.CapabilityError` with the missing hook.
        """
        outcomes: list[ApplyOutcome] = []
        handlers = self._scim_apply_handlers()
        for change in plan.changes:
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                continue
            handler = handlers.get(change.resource_type)
            if handler is not None:
                outcomes.append(handler(change, dry_run=dry_run))
                continue
            outcomes.append(self._apply_scim_unsupported_change(change, dry_run=dry_run))
        return outcomes

    def apply_enterprise_plan(
        self,
        plan: Plan,
        manifest: EnterpriseManifestV1 | None = None,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply ``keeper-enterprise.v1`` through Commander enterprise commands.

        When ``manifest.target_mc`` is set and not ``dry_run``, wraps the entire
        inner apply in ``with_mc_context(target_mc, ...)`` so every Commander
        verb runs against the managed-company tenant via switched session params.
        Dry-run short-circuits the switch - no live Commander state is touched.
        """
        target_mc = getattr(manifest, "target_mc", None) if manifest is not None else None
        if target_mc and not dry_run:
            return self._with_mc_context(
                target_mc,
                lambda mc_params: self._apply_enterprise_plan_inner(
                    plan, manifest, mc_params, dry_run=False
                ),
            )
        return self._apply_enterprise_plan_inner(plan, manifest, None, dry_run=dry_run)

    def _apply_enterprise_team_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
    ) -> ApplyOutcome:
        rt = change.resource_type
        team_name = str(payload_after.get("name") or change.uid_ref or change.title or "")
        if ctx.dry_run:
            return outcome(
                change,
                "create" if change.kind is ChangeKind.CREATE else "update",
                {"dry_run": True, "team_name": team_name},
            )
        try:
            enterprise_team_command_cls = enterprise_team_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-team",
                exc=exc,
                reason=("keeper-enterprise.v1 team apply requires Commander EnterpriseTeamCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseTeamCommand"
                ),
            ) from exc

        self._ensure_keepercommander_version_for_apply()
        is_team_create = change.kind is ChangeKind.CREATE

        team_exec_kwargs = (
            _team_create_execute_kwargs(team_name, payload_after)
            if is_team_create
            else _team_update_execute_kwargs(change, team_name, payload_after)
        )

        def _run_team_op() -> Any:
            _params = ctx.active_params()
            _cmd = enterprise_team_command_cls()
            return _cmd.execute(_params, **team_exec_kwargs)

        try:
            self._with_keeper_session_refresh(_run_team_op)
        except CapabilityError:
            raise
        except Exception as exc:
            op = "create" if is_team_create else "update"
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-team",
                exc=exc,
                reason=f"Enterprise team {op} failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc

        return outcome(
            change,
            "create" if is_team_create else "update",
            {"team_name": team_name},
        )

    def _apply_enterprise_user_create(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
        *,
        email: str,
        enterprise_user_command_cls: Any,
        rt: str,
    ) -> ApplyOutcome:
        role_refs = list(payload_after.get("role_uid_refs") or [])
        team_refs = list(payload_after.get("team_uid_refs") or [])
        if role_refs or team_refs:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-user",
                reason=(
                    "keeper-enterprise.v1 user CREATE cannot atomically attach "
                    "role_uid_refs / team_uid_refs (Commander invite path is single-"
                    "purpose; same constraint as keeper-scim.v1 - see "
                    "_commander_mixins/enterprise.py:473-486)"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "split into two manifest rows: one CREATE (invite) and a "
                    "subsequent UPDATE (post-acceptance) that attaches roles/teams "
                    "via `enterprise-user --add-role/--add-team`"
                ),
            )
        display_name = payload_after.get("name")
        raw_node_hint = payload_after.get("node_uid_ref")
        node_hint = (
            _resolve_node_ref_to_display_name(
                ctx.manifest,
                str(raw_node_hint or ""),
                node_map=ctx.node_uid_to_name,
            )
            if (ctx.manifest is not None or ctx.node_uid_to_name)
            else str(raw_node_hint or "")
        )
        job_title = payload_after.get("job_title")
        user_create_kwargs: dict[str, Any] = {
            "add": True,
            "invite": True,
            "email": [email],
            "force": True,
        }
        if display_name:
            user_create_kwargs["displayname"] = str(display_name)
        if node_hint:
            user_create_kwargs["node"] = str(node_hint)
        if job_title:
            user_create_kwargs["jobtitle"] = str(job_title)

        def _run_user_create(
            _user_create_kwargs: Any = user_create_kwargs,
            enterprise_user_command_cls: Any = enterprise_user_command_cls,
        ) -> Any:
            _params = ctx.active_params()
            _cmd = enterprise_user_command_cls()
            return _cmd.execute(_params, **_user_create_kwargs)

        try:
            self._with_keeper_session_refresh(_run_user_create)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-user",
                exc=exc,
                reason=(f"Enterprise user invite failed: {type(exc).__name__}: {exc}"),
                uid_ref=change.uid_ref or "",
                next_action=(
                    "verify Commander enterprise admin permissions, target node, "
                    "and that the email is not already provisioned, then retry"
                ),
            ) from exc
        return outcome(change, "create", {"email": email, "commander": "enterprise-user"})

    def _apply_enterprise_user_alias_mutations(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        *,
        email: str,
        delete_user_aliases: list[str],
        add_user_aliases: list[str],
        enterprise_user_command_cls: Any,
        rt: str,
    ) -> None:
        for alias_email in delete_user_aliases:

            def _run_user_alias_delete(
                _alias: str = alias_email,
                _email: str = email,
                enterprise_user_command_cls: Any = enterprise_user_command_cls,
            ) -> Any:
                _params = ctx.active_params()
                return enterprise_user_command_cls().execute(
                    _params, email=[_email], delete_alias=_alias, force=True
                )

            try:
                self._with_keeper_session_refresh(_run_user_alias_delete)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family=rt,
                    command="enterprise-user",
                    exc=exc,
                    reason=(f"Enterprise user alias delete failed: {type(exc).__name__}: {exc}"),
                    uid_ref=change.uid_ref or "",
                    next_action=("verify the alias exists on the user and retry"),
                ) from exc
        for alias_email in add_user_aliases:

            def _run_user_alias_add(
                _alias: str = alias_email,
                _email: str = email,
                enterprise_user_command_cls: Any = enterprise_user_command_cls,
            ) -> Any:
                _params = ctx.active_params()
                return enterprise_user_command_cls().execute(
                    _params, email=[_email], add_alias=_alias, force=True
                )

            try:
                self._with_keeper_session_refresh(_run_user_alias_add)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family=rt,
                    command="enterprise-user",
                    exc=exc,
                    reason=(f"Enterprise user alias add failed: {type(exc).__name__}: {exc}"),
                    uid_ref=change.uid_ref or "",
                    next_action=(
                        "verify Commander enterprise admin permissions and alias "
                        "domain reservation, then retry"
                    ),
                ) from exc

    def _apply_enterprise_user_update(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
        payload_before: dict[str, Any],
        *,
        email: str,
        enterprise_user_command_cls: Any,
        rt: str,
    ) -> ApplyOutcome:
        user_update_kwargs, add_user_aliases, delete_user_aliases = _enterprise_user_update_plan(
            change, ctx.manifest, payload_after, payload_before, email=email
        )

        def _run_user_update(
            _user_update_kwargs: Any = user_update_kwargs,
            enterprise_user_command_cls: Any = enterprise_user_command_cls,
        ) -> Any:
            _params = ctx.active_params()
            _cmd = enterprise_user_command_cls()
            return _cmd.execute(_params, **_user_update_kwargs)

        try:
            self._with_keeper_session_refresh(_run_user_update)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-user",
                exc=exc,
                reason=f"Enterprise user update failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action=(
                    "verify Commander enterprise admin permissions, target user "
                    "acceptance state, and role/team identifiers, then retry"
                ),
            ) from exc
        self._apply_enterprise_user_alias_mutations(
            change,
            ctx,
            email=email,
            delete_user_aliases=delete_user_aliases,
            add_user_aliases=add_user_aliases,
            enterprise_user_command_cls=enterprise_user_command_cls,
            rt=rt,
        )
        return outcome(change, "update", {"email": email, "commander": "enterprise-user"})

    def _apply_enterprise_user_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
    ) -> ApplyOutcome:
        rt = change.resource_type
        payload_before = dict(change.before) if change.before else {}
        # ``change.title`` carries the user's full email for enterprise_user changes
        # (``_title_for`` puts the email there). ``_field_delta`` only emits CHANGED
        # fields, so ``email`` is absent from both ``before`` and ``after`` when it
        # did not change (e.g. role-only UPDATE). Falling through to ``change.uid_ref``
        # would give Commander the bare uid_ref slug instead of the real email.
        email = str(
            payload_after.get("email")
            or payload_before.get("email")
            or change.title
            or change.uid_ref
            or ""
        )
        if ctx.dry_run:
            return outcome(
                change,
                "create" if change.kind is ChangeKind.CREATE else "update",
                {"dry_run": True, "email": email},
            )
        try:
            enterprise_user_command_cls = enterprise_user_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-user",
                exc=exc,
                reason=("keeper-enterprise.v1 user apply requires Commander EnterpriseUserCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseUserCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()

        if change.kind is ChangeKind.CREATE:
            return self._apply_enterprise_user_create(
                change,
                ctx,
                payload_after,
                email=email,
                enterprise_user_command_cls=enterprise_user_command_cls,
                rt=rt,
            )
        return self._apply_enterprise_user_update(
            change,
            ctx,
            payload_after,
            payload_before,
            email=email,
            enterprise_user_command_cls=enterprise_user_command_cls,
            rt=rt,
        )

    def _apply_enterprise_role_enforcements_inline(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
        *,
        role_name: str,
        enterprise_role_command_cls: Any,
        rt: str,
    ) -> None:
        desired_enf: dict[str, Any] = payload_after.get("enforcements") or {}
        before_enf: dict[str, Any] = (change.before or {}).get("enforcements") or {}
        if not desired_enf and not before_enf:
            return
        enforcement_flags = _build_enforcement_flags(desired_enf, before_enf)
        if not enforcement_flags:
            return
        # Use ctx.active_params() to stay inside the MC context
        # (same as _run_role_op above).  apply_role_enforcements
        # uses get_keeper_params() which is the MSP base and
        # cannot see MC-local roles; inline the call instead.
        enf_role_name = role_name
        enf_flags_copy = list(enforcement_flags)

        def _run_role_enf(
            _enf_flags_copy: Any = enf_flags_copy,
            _enf_role_name: Any = enf_role_name,
            change: Any = change,
            enterprise_role_command_cls: Any = enterprise_role_command_cls,
            rt: Any = rt,
        ) -> Any:
            _params = ctx.active_params()
            _ensure_enterprise_snapshot_for_role_enforcement(
                _params,
                uid_ref=change.uid_ref or "",
                resource_type=rt,
            )
            _cmd = enterprise_role_command_cls()
            return _cmd.execute(
                _params,
                role=[_enf_role_name],
                enforcements=_enf_flags_copy,
                force=True,
            )

        try:
            self._with_keeper_session_refresh(_run_role_enf)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-role --enforcement",
                exc=exc,
                reason=f"role enforcement update failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander session has enforcement-edit permissions",
            ) from exc

    def _apply_enterprise_role_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
    ) -> ApplyOutcome:
        rt = change.resource_type
        is_external_role = (
            bool(payload_after.get("external")) or (change.uid_ref or "") in ctx.external_role_uids
        )
        if is_external_role:
            # Option 3 (Phase D-post): external rows are tenant-pre-existing - apply
            # never calls EnterpriseRoleCommand for them, even if a CREATE row sneaks in.
            return outcome(
                change,
                "adopt",
                {"dry_run": ctx.dry_run, "external": True, "resource_type": rt},
            )
        role_name = str(payload_after.get("name") or change.title or change.uid_ref or "")
        node_ref = _resolve_node_ref_to_display_name(
            ctx.manifest,
            str(payload_after.get("node_uid_ref") or ""),
            node_map=ctx.node_uid_to_name,
        )
        if ctx.dry_run:
            return outcome(
                change,
                "create" if change.kind is ChangeKind.CREATE else "update",
                {"dry_run": True, "role_name": role_name},
            )
        try:
            enterprise_role_command_cls = enterprise_role_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-role",
                exc=exc,
                reason=("keeper-enterprise.v1 role apply requires Commander EnterpriseRoleCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseRoleCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        is_role_create = change.kind is ChangeKind.CREATE
        role_kwargs = _build_enterprise_role_command_kwargs(
            change,
            payload_after,
            role_name=role_name,
            node_ref=node_ref,
        )

        def _run_role_op(
            _role_kwargs: Any = role_kwargs,
            enterprise_role_command_cls: Any = enterprise_role_command_cls,
        ) -> Any:
            _params = ctx.active_params()
            _cmd = enterprise_role_command_cls()
            return _cmd.execute(_params, **_role_kwargs)

        try:
            self._with_keeper_session_refresh(_run_role_op)
        except CapabilityError:
            raise
        except Exception as exc:
            op = "create" if is_role_create else "update"
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-role",
                exc=exc,
                reason=f"Enterprise role {op} failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc

        self._apply_enterprise_role_enforcements_inline(
            change,
            ctx,
            payload_after,
            role_name=role_name,
            enterprise_role_command_cls=enterprise_role_command_cls,
            rt=rt,
        )
        return outcome(
            change,
            "create" if is_role_create else "update",
            {"role_name": role_name},
        )

    def _apply_enterprise_node_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
    ) -> ApplyOutcome:
        rt = change.resource_type
        node_name = str(payload_after.get("name") or change.uid_ref or "")
        if change.uid_ref and node_name:
            ctx.node_uid_to_name[_strip_node_ref(str(change.uid_ref))] = node_name
        is_external_node = (
            bool(payload_after.get("external")) or (change.uid_ref or "") in ctx.external_node_uids
        )
        if is_external_node:
            # Option 3 (Phase D-post): external nodes are tenant-pre-existing - apply
            # never calls EnterpriseNodeCommand for them, even if a CREATE row sneaks in.
            return outcome(
                change,
                "adopt",
                {"dry_run": ctx.dry_run, "external": True, "resource_type": rt},
            )
        parent_ref = _resolve_node_ref_to_display_name(
            ctx.manifest,
            str(payload_after.get("parent_uid_ref") or ""),
            node_map=ctx.node_uid_to_name,
        )
        if ctx.dry_run:
            return outcome(
                change,
                "create" if change.kind is ChangeKind.CREATE else "update",
                {"dry_run": True, "node_name": node_name},
            )
        if change.kind is not ChangeKind.CREATE:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-node",
                reason="keeper-enterprise.v1 node update is not wired to Commander yet",
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "manage node renames/moves via Keeper Admin Console or "
                    "Commander enterprise-node verbs"
                ),
            )
        try:
            enterprise_node_command_cls = enterprise_node_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-node",
                exc=exc,
                reason=(
                    "keeper-enterprise.v1 node create requires Commander EnterpriseNodeCommand"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseNodeCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        node_kwargs: dict[str, Any] = {
            "node": [node_name],
            "add": True,
            "name": node_name,
            "force": True,
        }
        if parent_ref:
            node_kwargs["parent"] = parent_ref

        def _run_node_op(
            _node_kwargs: Any = node_kwargs,
            enterprise_node_command_cls: Any = enterprise_node_command_cls,
        ) -> Any:
            _params = ctx.active_params()
            _cmd = enterprise_node_command_cls()
            res = _cmd.execute(_params, **_node_kwargs)
            if isinstance(getattr(_params, "enterprise", None), dict):
                try:
                    keeper_api_module().query_enterprise(_params)
                except Exception:  # noqa: BLE001 - best-effort snapshot refresh after node create
                    pass
            return res

        try:
            self._with_keeper_session_refresh(_run_node_op)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-node",
                exc=exc,
                reason=f"Enterprise node create failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc
        return outcome(change, "create", {"node_name": node_name})

    def _apply_enterprise_alias_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
    ) -> ApplyOutcome:
        rt = change.resource_type
        payload_before, payload_alias, alias_email, user_ref, action = (
            _resolve_enterprise_alias_payload(change, payload_after)
        )
        user_email = _resolve_user_email(ctx.manifest, user_ref)
        if ctx.dry_run:
            return outcome(
                change,
                action,
                {
                    "dry_run": True,
                    "email": alias_email,
                    "user_email": user_email,
                    "resource_type": rt,
                },
            )
        if not alias_email or not user_email:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-user",
                reason=(
                    "keeper-enterprise.v1 alias apply requires email and a resolvable user_uid_ref"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "declare aliases[].email and aliases[].user_uid_ref pointing at a "
                    "users[] row with email"
                ),
            )
        try:
            enterprise_user_command_cls = enterprise_user_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-user",
                exc=exc,
                reason=(
                    "keeper-enterprise.v1 alias apply requires Commander EnterpriseUserCommand"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "EnterpriseUserCommand --add-alias/--delete-alias"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        alias_kwargs: dict[str, Any] = {"email": [user_email], "force": True}
        if change.kind is ChangeKind.DELETE:
            alias_kwargs["delete_alias"] = alias_email
        elif (
            change.kind is ChangeKind.UPDATE
            and payload_before.get("email")
            and str(payload_before.get("email")) != alias_email
        ):

            def _run_alias_delete(
                _old: str = str(payload_before.get("email")),
                _user: str = user_email,
                enterprise_user_command_cls: Any = enterprise_user_command_cls,
            ) -> Any:
                _params = ctx.active_params()
                return enterprise_user_command_cls().execute(
                    _params, email=[_user], delete_alias=_old, force=True
                )

            try:
                self._with_keeper_session_refresh(_run_alias_delete)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family=rt,
                    command="enterprise-user",
                    exc=exc,
                    reason=(
                        f"Enterprise alias delete-before-rename failed: {type(exc).__name__}: {exc}"
                    ),
                    uid_ref=change.uid_ref or "",
                    next_action=("verify the prior alias exists on the user and retry"),
                ) from exc
            alias_kwargs["add_alias"] = alias_email
        else:
            alias_kwargs["add_alias"] = alias_email

        def _run_alias_op(
            alias_kwargs: Any = alias_kwargs,
            enterprise_user_command_cls: Any = enterprise_user_command_cls,
        ) -> Any:
            _params = ctx.active_params()
            return enterprise_user_command_cls().execute(_params, **alias_kwargs)

        try:
            self._with_keeper_session_refresh(_run_alias_op)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-user",
                exc=exc,
                reason=f"Enterprise alias apply failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action=(
                    "verify Commander enterprise admin permissions and that the "
                    "target user exists, then retry"
                ),
            ) from exc
        return outcome(
            change,
            action,
            {
                "email": alias_email,
                "user_email": user_email,
                "commander": "enterprise-user",
            },
        )

    def _apply_enterprise_enforcement_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
    ) -> ApplyOutcome:
        rt = change.resource_type
        if ctx.dry_run:
            return noop_outcome(change, {"dry_run": True, "resource_type": rt})
        raise CapabilityError.from_command(
            family="keeper-enterprise.v1",
            reason="keeper-enterprise.v1 enterprise_enforcement apply is not wired to Commander yet",
            uid_ref=change.uid_ref or "",
            resource_type=rt,
            next_action=(
                "manage enforcements via Keeper Admin Console until declarative hooks land"
            ),
        )

    def _apply_enterprise_fallback_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        rt: str,
    ) -> ApplyOutcome:
        if rt in _ENTERPRISE_CONFIG_RESOURCE_TYPES:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                reason=_ENTERPRISE_CONFIG_UNSUPPORTED_REASON,
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "keep enterprise-config policy rows classified upstream-gap until "
                    "Commander ships a policy writer such as `enterprise-info edit/set`"
                ),
            )
        return noop_outcome(change, {"dry_run": ctx.dry_run, "skipped": rt})

    def _enterprise_apply_handlers(
        self,
        ctx: _EnterpriseApplyCtx,
    ) -> dict[str, Callable[..., ApplyOutcome]]:
        return {
            "enterprise_team": lambda c, p: self._apply_enterprise_team_change(c, ctx, p),
            "enterprise_user": lambda c, p: self._apply_enterprise_user_change(c, ctx, p),
            "enterprise_role": lambda c, p: self._apply_enterprise_role_change(c, ctx, p),
            "enterprise_node": lambda c, p: self._apply_enterprise_node_change(c, ctx, p),
            "enterprise_alias": lambda c, p: self._apply_enterprise_alias_change(c, ctx, p),
            "enterprise_enforcement": lambda c, p: self._apply_enterprise_enforcement_change(
                c, ctx
            ),
        }

    def apply_enterprise_plan_inner(
        self,
        plan: Plan,
        manifest: Any,
        mc_params: Any,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Inner body of :meth:`apply_enterprise_plan` - see that method's docstring.

        ``mc_params`` is the MC-scoped ``KeeperParams`` produced by Commander's
        ``SwitchToMcCommand`` (see ``_with_mc_context``). When ``None`` the
        provider falls back to ``get_keeper_params()`` (MSP-direct apply).

        ``manifest`` is consulted for the ``external: true`` adoption marker on
        role / node rows (Option 3, Phase D-post). Rows flagged external are
        short-circuited to a NOOP-shaped outcome - apply never invokes
        ``EnterpriseRoleCommand`` / ``EnterpriseNodeCommand`` for them - and
        their display ``name`` is forwarded to ``EnterpriseUserCommand
        --add-role/--remove-role`` instead of the stripped uid_ref slug.
        """
        external_role_uids = _resolve_external_role_uid_refs(manifest)
        external_node_uids = _resolve_external_node_uid_refs(manifest)
        node_uid_to_name: dict[str, str] = {}
        if manifest is not None:
            nodes_iter = (
                getattr(manifest, "nodes", None)
                if hasattr(manifest, "nodes")
                else (manifest.get("nodes") if isinstance(manifest, dict) else None)
            )
            for node in nodes_iter or []:
                n_uid = _row_field(node, "uid_ref")
                n_name = _row_field(node, "name")
                if n_uid and n_name:
                    node_uid_to_name[_strip_node_ref(str(n_uid))] = str(n_name)
        for chg in plan.changes:
            if chg.resource_type == "enterprise_node" and chg.uid_ref:
                chg_name = (
                    (chg.after or {}).get("name") or (chg.before or {}).get("name") or chg.title
                )
                if chg_name:
                    node_uid_to_name[_strip_node_ref(str(chg.uid_ref))] = str(chg_name)

        def active_params() -> Any:
            return mc_params if mc_params is not None else self._get_keeper_params()

        ctx = _EnterpriseApplyCtx(
            manifest=manifest,
            active_params=active_params,
            dry_run=dry_run,
            external_role_uids=external_role_uids,
            external_node_uids=external_node_uids,
            node_uid_to_name=node_uid_to_name,
        )
        handlers = self._enterprise_apply_handlers(ctx)
        outcomes: list[ApplyOutcome] = []
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue

            if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP):
                outcomes.append(skipped_kind_outcome(change, dry_run))
                continue

            rt = change.resource_type
            payload_after = dict(change.after) if change.after else {}
            handler = handlers.get(rt)
            if handler is not None:
                outcomes.append(handler(change, payload_after))
                continue
            outcomes.append(self._apply_enterprise_fallback_change(change, ctx, rt))

        return outcomes

    def discover_governance_transfer(self, manifest_source: Any) -> dict[str, Any]:  # noqa: ARG002
        """Commander readback for governance_transfer not yet available."""
        raise CapabilityError.from_command(
            family="keeper-enterprise.v1",
            reason="governance-transfer discover is upstream-gap - no Commander governance-transfer readback API",
            resource_type="keeper-enterprise.v1",
            next_action="manually transfer or review governance ownership until Commander exposes a readback API",
        )

    def apply_governance_transfer_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply governance ownership-transfer rows through Commander."""

        outcomes: list[ApplyOutcome] = []
        for change in _all_plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue
            if change.resource_type != GOVERNANCE_TRANSFER_RESOURCE:
                outcomes.append(
                    noop_outcome(change, {"dry_run": dry_run, "skipped": change.resource_type})
                )
                continue
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(skipped_kind_outcome(change, dry_run))
                continue

            transfer = governance_transfer_from_change(change)
            if transfer.object_type != "record":
                raise CapabilityError.from_command(
                    family="keeper-enterprise.v1",
                    command="share-record --action owner",
                    reason=_GOVERNANCE_FOLDER_TRANSFER_UNSUPPORTED_REASON,
                    uid_ref=change.uid_ref or transfer.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action=(
                        "transfer record ownership with `share-record --action owner`; "
                        "manage folder ownership manually until Commander exposes a folder "
                        "ownership-transfer verb"
                    ),
                )
            if dry_run:
                outcomes.append(
                    outcome(
                        change,
                        "update",
                        {
                            "dry_run": True,
                            "command": [
                                "share-record",
                                "--action",
                                "owner",
                                "--email",
                                transfer.target_user,
                                transfer.object_uid,
                            ],
                        },
                        uid_ref=change.uid_ref or transfer.uid_ref or "",
                        keeper_uid=transfer.object_uid,
                    )
                )
                continue

            try:
                share_record_command_cls = share_record_command_class()
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="keeper-enterprise.v1",
                    command="share-record --action owner",
                    exc=exc,
                    reason=f"Commander ShareRecordCommand is unavailable: {exc}",
                    uid_ref=change.uid_ref or transfer.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action=(
                        "upgrade keepercommander to a version that provides "
                        "keepercommander.commands.register.ShareRecordCommand"
                    ),
                ) from exc

            def _run_transfer(
                change: Any = change,
                share_record_command_cls: Any = share_record_command_cls,
                transfer: Any = transfer,
            ) -> Any:
                params = self._get_keeper_params()
                command = share_record_command_cls()
                if not hasattr(command, "execute"):
                    raise CapabilityError.from_command(
                        family="keeper-enterprise.v1",
                        command="share-record --action owner",
                        reason="Commander ShareRecordCommand has no execute(params, **kwargs) API",
                        uid_ref=change.uid_ref or transfer.uid_ref or "",
                        resource_type=change.resource_type,
                        next_action=(
                            "need ShareRecordCommand.execute(params, record, email, action, force)"
                        ),
                    )
                return command.execute(
                    params,
                    record=transfer.object_uid,
                    email=[transfer.target_user],
                    action="owner",
                    force=True,
                    recursive=transfer.recursive,
                )

            try:
                self._with_keeper_session_refresh(_run_transfer)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family=change.resource_type,
                    command="share-record --action owner",
                    exc=exc,
                    reason=f"Governance record ownership transfer failed: {type(exc).__name__}: {exc}",
                    uid_ref=change.uid_ref or transfer.uid_ref or "",
                    next_action=(
                        "verify source ownership/share-admin rights and target user acceptance, "
                        "then retry"
                    ),
                ) from exc

            outcomes.append(
                outcome(
                    change,
                    "update",
                    {"dry_run": False, "target_user": transfer.target_user},
                    uid_ref=change.uid_ref or transfer.uid_ref or "",
                    keeper_uid=transfer.object_uid,
                )
            )
        return outcomes

    def apply_role_enforcements(
        self,
        role_identifier: str,
        enforcement_flags: list[str],
    ) -> None:
        try:
            enterprise_role_command_cls = enterprise_role_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-role --enforcement",
                exc=exc,
                reason=f"Commander EnterpriseRoleCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "`enterprise-role --enforcement`"
                ),
            ) from exc

        def run_once() -> Any:
            params = self._get_keeper_params()
            _ensure_enterprise_snapshot_for_role_enforcement(params)
            command = enterprise_role_command_cls()
            return command.execute(
                params,
                role=[role_identifier],
                enforcements=list(enforcement_flags),
                force=True,
            )

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                command="enterprise-role --enforcement",
                exc=exc,
                reason=f"role enforcement apply failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "verify the target role exists and the Commander session can run "
                    "`keeper enterprise-role --enforcement`"
                ),
                context={"role": role_identifier, "enforcements": enforcement_flags},
            ) from exc

    # ------------------------------------------------------------------ #
    # Discover / readback helpers                                          #
    # ------------------------------------------------------------------ #

    def discover_scim_endpoints(self, manifest_source: Any) -> dict[str, Any]:
        """Return live SCIM endpoints keyed by scim_id string.

        Calls ``ScimListCommand(format='json')`` and normalises the response
        into a dict of ``{str(scim_id): endpoint_row}`` for diff comparison.
        """
        _ = manifest_source
        try:
            params = self._get_keeper_params()
            self._ensure_keepercommander_version_for_apply()
            cmd = scim_list_command_class()()
        except (ImportError, AttributeError) as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim list",
                exc=exc,
                reason=f"Commander SCIM discovery is unavailable: {exc}",
                next_action="upgrade keepercommander or use --provider mock for offline planning",
            ) from exc
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim list",
                exc=exc,
                reason=f"Commander session unavailable for SCIM discovery: {type(exc).__name__}: {exc}",
                next_action="run keeper login or provide a valid Commander/KSM login helper",
            ) from exc

        try:
            self._with_keeper_session_refresh(lambda: None)
            raw = cmd.execute(params, format="json")
            if isinstance(raw, str):
                rows = json.loads(raw)
            elif isinstance(raw, list):
                rows = raw
            else:
                raise ValueError(f"unexpected SCIM list response type {type(raw).__name__}")
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim list",
                exc=exc,
                reason=f"Commander SCIM discovery failed: {type(exc).__name__}: {exc}",
                next_action="verify Commander login and SCIM list permissions",
            ) from exc

        result: dict[str, Any] = {}
        for row in rows or []:
            scim_id = row.get("scim_id")
            if scim_id is not None:
                result[str(scim_id)] = row
        return result

    def apply_device_approval_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Approve pending Keeper devices via ``enterprise/approve_user_devices``.

        Each CREATE change in the plan maps to one or more pending device
        requests for the declared user email.  Dry-run mode logs what would be
        approved without making Commander calls.
        """
        from keeper_manifest.providers._commander_mixins.device_approval import (
            approve_user_devices,
        )

        outcomes: list[ApplyOutcome] = []
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue
            if change.kind is ChangeKind.NOOP:
                outcomes.append(
                    noop_outcome(change, {"reason": change.reason or "already approved"})
                )
                continue
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(noop_outcome(change, {"skipped": change.kind.value}))
                continue

            email = (change.after or {}).get("email", "")
            device_id_raw = (change.after or {}).get("device_id")
            if dry_run:
                outcomes.append(
                    outcome(
                        change,
                        "create",
                        {"dry_run": True, "email": email, "family": "device-approval.v1"},
                    )
                )
                continue
            try:
                params = self._get_keeper_params()
                approve_user_devices(params, email, device_id=device_id_raw)
                outcomes.append(
                    outcome(
                        change,
                        "create",
                        {"approved": True, "email": email, "family": "device-approval.v1"},
                    )
                )
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family="msp-target-admin-bootstrap.v1",
                    exc=exc,
                    reason=f"device-approval apply failed for {email!r}: {type(exc).__name__}: {exc}",
                    next_action="verify enterprise admin role and Commander session",
                ) from exc
        return outcomes

    def discover_device_approval(self, manifest_source: Any) -> dict[str, Any]:  # noqa: ARG002
        """Return live pending device-approval state for the enterprise.

        Reads ``params.enterprise['devices_request_for_admin_approval']``
        (populated after :func:`api.query_enterprise`) and returns a dict
        keyed by a synthetic ``uid_ref`` so the planner can emit NOOP for
        entries that have already been approved.  An empty dict means no
        pending devices - every declared approval will be a NOOP on the
        next plan pass after a successful apply.
        """
        try:
            params = self._get_keeper_params()
            _api = keeper_api_module()

            _api.query_enterprise(params)
            enterprise = getattr(params, "enterprise", {}) or {}
            pending: list[dict[str, Any]] = (
                enterprise.get("devices_request_for_admin_approval") or []
            )
            users: list[dict[str, Any]] = enterprise.get("users") or []
            uid_by_id: dict[int, str] = {
                int(u.get("enterprise_user_id") or 0): str(
                    u.get("username") or u.get("email") or ""
                )
                for u in users
                if u.get("enterprise_user_id")
            }
            live: dict[str, Any] = {}
            for row in pending:
                enterprise_user_id = int(row.get("enterprise_user_id") or 0)
                email = uid_by_id.get(enterprise_user_id, "")
                if email:
                    live[f"pending.{email}"] = {"approved": False, "email": email}
            return live
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError.from_command(
                family="msp-target-admin-bootstrap.v1",
                exc=exc,
                reason=f"discover_device_approval failed: {type(exc).__name__}: {exc}",
                next_action="verify Commander session and enterprise admin role",
            ) from exc
