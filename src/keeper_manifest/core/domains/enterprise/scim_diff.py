"""Offline diff for ``keeper-scim.v1`` manifests."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.models_scim import (
    ScimManifestV1,
    ScimNode,
)


def extract_enterprise_node_info(row: Mapping[str, Any]) -> tuple[str, str, str]:
    """Return ``(node_id, display_name, parent_id)`` strings from a Commander node row."""
    node_id = str(row.get("node_id") or "").strip()
    raw_parent = row.get("parent_id")
    parent_id = "" if raw_parent in (None, "", 0, "0") else str(raw_parent).strip()
    data = row.get("data")
    display_name = ""
    if isinstance(data, Mapping):
        display_name = str(data.get("displayname") or data.get("name") or "").strip()
    if not display_name:
        display_name = str(row.get("name") or row.get("displayname") or "").strip()
    return node_id, display_name, parent_id


def extract_enterprise_role_info(row: Mapping[str, Any]) -> tuple[str, str, str]:
    """Return ``(role_id, display_name, node_id)`` strings from a Commander role row."""
    role_id = str(row.get("role_id") or "").strip()
    raw_node = row.get("node_id")
    node_id = "" if raw_node in (None, "", 0, "0") else str(raw_node).strip()
    data = row.get("data")
    display_name = ""
    if isinstance(data, Mapping):
        display_name = str(data.get("displayname") or data.get("name") or "").strip()
    if not display_name:
        display_name = str(row.get("name") or row.get("displayname") or "").strip()
    return role_id, display_name, node_id


def extract_enterprise_team_info(row: Mapping[str, Any]) -> tuple[str, str, str]:
    """Return ``(team_uid, name, node_id)`` strings from a Commander team row."""
    team_uid = str(row.get("team_uid") or "").strip()
    raw_node = row.get("node_id")
    node_id = "" if raw_node in (None, "", 0, "0") else str(raw_node).strip()
    name = str(row.get("name") or "").strip()
    if not name:
        data = row.get("data")
        if isinstance(data, Mapping):
            name = str(data.get("name") or data.get("displayname") or "").strip()
    if not name:
        name = str(row.get("displayname") or "").strip()
    return team_uid, name, node_id


def extract_enterprise_user_info(row: Mapping[str, Any]) -> tuple[str, str, str]:
    """Return ``(enterprise_user_id, email, node_id)`` strings from a Commander user row."""
    user_id = str(row.get("enterprise_user_id") or row.get("user_id") or "").strip()
    raw_node = row.get("node_id")
    node_id = "" if raw_node in (None, "", 0, "0") else str(raw_node).strip()
    email = str(row.get("username") or row.get("email") or "").strip()
    return user_id, email, node_id


def _index_live_nodes(
    raw_nodes: list[Any],
) -> tuple[
    dict[str, tuple[str, str, str, Mapping[str, Any]]],
    dict[str, list[tuple[str, str, str, Mapping[str, Any]]]],
    set[str],
]:
    by_id: dict[str, tuple[str, str, str, Mapping[str, Any]]] = {}
    by_name: dict[str, list[tuple[str, str, str, Mapping[str, Any]]]] = {}
    root_ids: set[str] = set()
    for item in raw_nodes:
        if not isinstance(item, Mapping):
            continue
        nid, dname, pid = extract_enterprise_node_info(item)
        entry = (nid, dname, pid, item)
        if nid:
            by_id[nid] = entry
            if not pid:
                root_ids.add(nid)
        if dname:
            by_name.setdefault(dname.casefold(), []).append(entry)
    return by_id, by_name, root_ids


def _parent_matches(
    parent_ref_raw: str | None,
    live_pid: str,
    *,
    by_id: dict[str, tuple[str, str, str, Mapping[str, Any]]],
    by_name: dict[str, list[tuple[str, str, str, Mapping[str, Any]]]],
    root_ids: set[str],
    manifest_nodes_by_ref: dict[str, ScimNode],
) -> tuple[bool, str]:
    parent_ref = (parent_ref_raw or "").strip()
    if not parent_ref or parent_ref.casefold() == "node.root":
        if root_ids:
            ok = live_pid in root_ids
            return ok, f"expected root parent {sorted(root_ids)}, live parent_id={live_pid!r}"
        ok = not live_pid
        return ok, f"expected root parent (no root node in snapshot), live parent_id={live_pid!r}"

    expected_pid = ""
    if parent_ref in manifest_nodes_by_ref:
        parent_node = manifest_nodes_by_ref[parent_ref]
        parent_matches = by_name.get(parent_node.name.casefold(), [])
        if len(parent_matches) == 1 and parent_matches[0][0]:
            expected_pid = parent_matches[0][0]
    elif parent_ref in by_id:
        expected_pid = parent_ref
    elif parent_ref.casefold() in by_name:
        parent_matches = by_name[parent_ref.casefold()]
        if len(parent_matches) == 1 and parent_matches[0][0]:
            expected_pid = parent_matches[0][0]
    else:
        expected_pid = parent_ref

    if not expected_pid:
        return False, f"unable to resolve expected parent {parent_ref!r} to a unique live node_id"
    ok = live_pid == expected_pid
    return ok, f"expected parent_id={expected_pid!r} ({parent_ref!r}), live parent_id={live_pid!r}"


def _classify_scim_structural(
    *,
    uid_ref: str,
    resource_type: str,
    label: str,
    match_key: str,
    title: str,
    after: dict[str, Any],
    parent_ref: str | None,
    live_rows: list[tuple[str, str, str, Mapping[str, Any]]],
    id_field_name: str,
    key_field_name: str,
    parent_field_name: str,
    manifest_name: str,
    by_id: dict[str, tuple[str, str, str, Mapping[str, Any]]],
    by_name: dict[str, list[tuple[str, str, str, Mapping[str, Any]]]],
    root_ids: set[str],
    manifest_nodes_by_ref: dict[str, ScimNode],
) -> Change:
    """Classify any structural SCIM object (node/role/team/user) fail-closed (C328)."""
    if not live_rows:
        return Change(
            kind=ChangeKind.CREATE,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
            before={},
            after=after,
            manifest_name=manifest_name,
        )
    if len(live_rows) > 1:
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
            before={},
            after=after,
            reason=(
                f"ambiguous live enterprise {label}s share {key_field_name} {match_key!r} "
                f"({len(live_rows)} matches) (C328)"
            ),
            manifest_name=manifest_name,
        )
    live_uid, live_key_val, live_pid, live_row = live_rows[0]
    before: dict[str, Any] = {
        id_field_name: live_uid,
        key_field_name: live_key_val,
        parent_field_name: live_pid,
    }
    if not live_uid:
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
            before=before,
            after=after,
            reason=(
                f"existing enterprise {label} {match_key!r} is missing a stable "
                f"{id_field_name} (C328)"
            ),
            manifest_name=manifest_name,
        )
    live_uid_ref = live_row.get("uid_ref")
    if live_uid_ref not in (None, "") and str(live_uid_ref).strip() != uid_ref:
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
            keeper_uid=live_uid,
            before=before,
            after=after,
            reason=(
                f"existing enterprise {label} {match_key!r} carries mismatched uid_ref binding "
                f"{live_uid_ref!r} (expected {uid_ref!r}) (C328)"
            ),
            manifest_name=manifest_name,
        )
    parent_ok, parent_detail = _parent_matches(
        parent_ref,
        live_pid,
        by_id=by_id,
        by_name=by_name,
        root_ids=root_ids,
        manifest_nodes_by_ref=manifest_nodes_by_ref,
    )
    if not parent_ok:
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
            keeper_uid=live_uid,
            before=before,
            after=after,
            reason=(
                f"existing same-{key_field_name} enterprise {label} {match_key!r} has wrong "
                f"parent: {parent_detail} (C328)"
            ),
            manifest_name=manifest_name,
        )
    sidecar_parent_id = live_row.get("_sidecar_parent_id")
    if sidecar_parent_id not in (None, "") and str(sidecar_parent_id).strip() != live_pid:
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
            keeper_uid=live_uid,
            before=before,
            after=after,
            reason=(
                f"existing enterprise {label} {match_key!r} live parent_id {live_pid!r} "
                f"diverges from sidecar binding parent_id {str(sidecar_parent_id).strip()!r} (C328)"
            ),
            manifest_name=manifest_name,
        )
    if live_uid_ref in (None, "") or not str(live_uid_ref).strip():
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
            keeper_uid=live_uid,
            before=before,
            after=after,
            reason=(
                f"existing same-{key_field_name} enterprise {label} {match_key!r} has no "
                f"uid_ref binding (expected {uid_ref!r}); refusing silent adoption without "
                f"exact binding (C328)"
            ),
            manifest_name=manifest_name,
        )
    return Change(
        kind=ChangeKind.NOOP,
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=title,
        keeper_uid=live_uid,
        before=before,
        after=after,
        reason=f"enterprise {label} matches desired {key_field_name}, uid_ref binding, and parent",
        manifest_name=manifest_name,
    )


def _index_live_structural(
    raw_items: list[Any],
    extractor: Any,
    *,
    casefold_key: bool = False,
) -> dict[str, list[tuple[str, str, str, Mapping[str, Any]]]]:
    out: dict[str, list[tuple[str, str, str, Mapping[str, Any]]]] = {}
    for item in raw_items:
        if not isinstance(item, Mapping):
            continue
        uid, key_val, pid = extractor(item)
        if key_val:
            norm = key_val.casefold() if casefold_key else key_val
            out.setdefault(norm, []).append((uid, key_val, pid, item))
    return out


def scim_apply_order(manifest: ScimManifestV1) -> list[str]:
    """Deterministic apply order: nodes, roles, teams, users, then SCIM pushes."""
    order: list[str] = []
    for node in manifest.nodes:
        order.append(node.uid_ref)
    for role in manifest.roles:
        order.append(role.uid_ref)
    for team in manifest.teams:
        order.append(team.uid_ref)
    for user in manifest.users:
        order.append(user.uid_ref)
    for ep in manifest.endpoints:
        order.append(ep.uid_ref or f"scim.push:{ep.node_id}")
    return order


def compute_scim_diff(
    manifest: ScimManifestV1,
    live: dict[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Declare desired SCIM objects vs live enterprise and SCIM endpoint readback."""
    _ = allow_delete
    manifest_name = manifest_name or manifest.name
    changes: list[Change] = []
    raw_nodes: list[Any] = []
    raw_roles: list[Any] = []
    raw_teams: list[Any] = []
    raw_users: list[Any] = []
    if isinstance(live, Mapping):
        if isinstance(live.get("nodes"), list):
            raw_nodes = live["nodes"]
        if isinstance(live.get("roles"), list):
            raw_roles = live["roles"]
        if isinstance(live.get("teams"), list):
            raw_teams = live["teams"]
        if isinstance(live.get("users"), list):
            raw_users = live["users"]
    by_id, by_name, root_ids = _index_live_nodes(raw_nodes)
    roles_by_name = _index_live_structural(
        raw_roles, extract_enterprise_role_info, casefold_key=True
    )
    teams_by_name = _index_live_structural(
        raw_teams, extract_enterprise_team_info, casefold_key=True
    )
    users_by_email = _index_live_structural(
        raw_users, extract_enterprise_user_info, casefold_key=True
    )
    role_ids = {
        uid.casefold() for rows in roles_by_name.values() for uid, _k, _p, _r in rows if uid
    }
    team_ids = {
        uid.casefold() for rows in teams_by_name.values() for uid, _k, _p, _r in rows if uid
    }
    node_ids = {nid.casefold() for nid in by_id if nid}
    manifest_nodes_by_ref = {n.uid_ref: n for n in manifest.nodes}
    common_kwargs: dict[str, Any] = {
        "manifest_name": manifest_name,
        "by_id": by_id,
        "by_name": by_name,
        "root_ids": root_ids,
        "manifest_nodes_by_ref": manifest_nodes_by_ref,
    }
    for node in manifest.nodes:
        node_live = by_name.get(node.name.casefold(), [])
        node_key_cf = node.name.strip().casefold()
        if node_key_cf in node_ids and (
            len(node_live) != 1 or node_live[0][0].casefold() != node_key_cf
        ):
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=node.uid_ref,
                    resource_type="scim_node",
                    title=node.name,
                    before={},
                    after=node.model_dump(mode="json", exclude_none=True),
                    reason=f"SCIM node name {node.name!r} collides with live node_id",
                    manifest_name=manifest_name,
                )
            )
            continue
        changes.append(
            _classify_scim_structural(
                uid_ref=node.uid_ref,
                resource_type="scim_node",
                label="node",
                match_key=node.name,
                title=node.name,
                after=node.model_dump(mode="json", exclude_none=True),
                parent_ref=node.parent_uid_ref,
                live_rows=node_live,
                id_field_name="node_id",
                key_field_name="name",
                parent_field_name="parent_id",
                **common_kwargs,
            )
        )
    for role in manifest.roles:
        role_live = roles_by_name.get(role.name.casefold(), [])
        role_key_cf = role.name.strip().casefold()
        if role_key_cf in role_ids and (
            len(role_live) != 1 or role_live[0][0].casefold() != role_key_cf
        ):
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=role.uid_ref,
                    resource_type="scim_role",
                    title=role.name,
                    before={},
                    after=role.model_dump(mode="json", exclude_none=True),
                    reason=f"SCIM role name {role.name!r} collides with live role_id",
                    manifest_name=manifest_name,
                )
            )
            continue
        changes.append(
            _classify_scim_structural(
                uid_ref=role.uid_ref,
                resource_type="scim_role",
                label="role",
                match_key=role.name,
                title=role.name,
                after=role.model_dump(mode="json", exclude_none=True),
                parent_ref=role.node_uid_ref,
                live_rows=role_live,
                id_field_name="role_id",
                key_field_name="name",
                parent_field_name="node_id",
                **common_kwargs,
            )
        )
    for team in manifest.teams:
        team_live = teams_by_name.get(team.name.casefold(), [])
        team_key_cf = team.name.strip().casefold()
        if team_key_cf in team_ids and (
            len(team_live) != 1 or team_live[0][0].casefold() != team_key_cf
        ):
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=team.uid_ref,
                    resource_type="scim_team",
                    title=team.name,
                    before={},
                    after=team.model_dump(mode="json", exclude_none=True),
                    reason=f"SCIM team name {team.name!r} collides with live team_uid",
                    manifest_name=manifest_name,
                )
            )
            continue
        changes.append(
            _classify_scim_structural(
                uid_ref=team.uid_ref,
                resource_type="scim_team",
                label="team",
                match_key=team.name,
                title=team.name,
                after=team.model_dump(mode="json", exclude_none=True),
                parent_ref=team.node_uid_ref,
                live_rows=team_live,
                id_field_name="team_uid",
                key_field_name="name",
                parent_field_name="node_id",
                **common_kwargs,
            )
        )
    for user in manifest.users:
        display = user.display_name or user.email
        changes.append(
            _classify_scim_structural(
                uid_ref=user.uid_ref,
                resource_type="scim_user",
                label="user",
                match_key=user.email,
                title=display,
                after=user.model_dump(mode="json", exclude_none=True),
                parent_ref=user.node_uid_ref,
                live_rows=users_by_email.get(user.email.casefold(), []),
                id_field_name="enterprise_user_id",
                key_field_name="email",
                parent_field_name="node_id",
                **common_kwargs,
            )
        )
    # Build a lookup of live SCIM endpoints by node_id string for NOOP detection.
    # ``live`` is keyed by scim_id string (from ``discover_scim_endpoints``), or
    # carries an ``"endpoints"`` mapping alongside ``"nodes"`` readback.
    live_by_node: dict[str, tuple[str, dict[str, Any]]] = {}
    endpoint_source: Mapping[str, Any] | None = None
    if isinstance(live, Mapping):
        nested_endpoints = live.get("endpoints")
        endpoint_source = nested_endpoints if isinstance(nested_endpoints, Mapping) else live
    if endpoint_source:
        for scim_id_str, row in endpoint_source.items():
            if not isinstance(row, Mapping):
                continue
            node_id = str(row.get("node_id") or "")
            if node_id:
                live_by_node[node_id] = (scim_id_str, dict(row))

    for ep in manifest.endpoints:
        uid = ep.uid_ref or f"scim.push:{ep.node_id}"
        after = ep.model_dump(mode="json", exclude_none=True)
        node_id_str = str(ep.node_id)
        live_match = live_by_node.get(node_id_str)
        if live_match is not None:
            keeper_uid, live_row = live_match
            before: dict[str, Any] = {
                k: live_row[k] for k in ("node_id", "prefix") if k in live_row
            }
            # Normalise node_id to str for comparison
            if "node_id" in before:
                before["node_id"] = str(before["node_id"])
            active = _scim_endpoint_active(live_row)
            if active is not None:
                before["active"] = active
            desired_prefix = ep.prefix or ""
            live_prefix = str(before.get("prefix") or "")
            kind = (
                ChangeKind.NOOP
                if live_prefix == desired_prefix and active is not False
                else ChangeKind.UPDATE
            )
            changes.append(
                Change(
                    kind=kind,
                    uid_ref=uid,
                    resource_type="scim_push",
                    title=f"scim push {ep.node_id}",
                    keeper_uid=keeper_uid,
                    before=before,
                    after=after,
                    reason="no drift" if kind is ChangeKind.NOOP else None,
                    manifest_name=manifest_name,
                )
            )
        else:
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=uid,
                    resource_type="scim_push",
                    title=f"scim push {ep.node_id}",
                    before={},
                    after=after,
                    manifest_name=manifest_name,
                )
            )
    return changes


def _scim_endpoint_active(row: dict[str, Any]) -> bool | None:
    raw = row.get("active")
    if raw is None:
        raw = row.get("enabled")
    if raw is None:
        raw = row.get("status")
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    text = str(raw).strip().lower()
    if text in {"active", "enabled", "true", "1", "yes", "on"}:
        return True
    if text in {"inactive", "disabled", "false", "0", "no", "off"}:
        return False
    return None
