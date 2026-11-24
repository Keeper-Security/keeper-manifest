"""Internal helpers for the enterprise resource family.

Used by :class:`keeper_manifest.providers.commander_cli.CommanderCliProvider`.
Not a public API.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from keeper_manifest.providers.commander_cli import _TRUTHY_ENV_VALUES

_ENTERPRISE_BLOCKS = ("nodes", "users", "roles", "teams", "enforcements", "aliases")
_ENTERPRISE_STATUS = {
    "active": "active",
    "invited": "invited",
    "disabled": "disabled",
    "locked": "locked",
}


def _enterprise_manifest_from_commander_rows(
    *,
    nodes: list[dict[str, Any]],
    users: list[dict[str, Any]],
    roles: list[dict[str, Any]],
    teams: list[dict[str, Any]],
    aliases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Normalise ``enterprise-info`` JSON rows into keeper-enterprise.v1 shape."""

    node_uid_by_name: dict[str, list[str]] = {}
    node_uid_by_path: dict[str, str] = {}
    node_uid_refs: set[str] = set()
    root_node_uid: str | None = None
    out_nodes: list[dict[str, Any]] = []

    for row in nodes:
        uid_ref = _enterprise_uid_ref("node", row.get("node_id") or row.get("id") or row.get("uid"))
        node_uid_refs.add(uid_ref)
        name = _enterprise_clean(row.get("name")) or uid_ref
        node_uid_by_name.setdefault(name.casefold(), []).append(uid_ref)
        if root_node_uid is None:
            root_node_uid = uid_ref

    for row in nodes:
        uid_ref = _enterprise_uid_ref("node", row.get("node_id") or row.get("id") or row.get("uid"))
        name = _enterprise_clean(row.get("name")) or uid_ref
        parent_name = _enterprise_clean(row.get("parent_node"))
        out: dict[str, Any] = {
            "uid_ref": uid_ref,
            "keeper_uid": str(row.get("node_id") or row.get("id") or uid_ref),
            "name": name,
        }
        parent_uid: str | None = None
        if row.get("parent_id") is not None:
            cand = _enterprise_uid_ref("node", row.get("parent_id"))
            if cand in node_uid_refs:
                parent_uid = cand
        if not parent_uid and parent_name:
            parent_uid = node_uid_by_path.get(parent_name.casefold())
            if not parent_uid:
                parent_uid = _enterprise_unique_lookup(node_uid_by_name, parent_name)
            if not parent_uid:
                parts = _enterprise_path_parts(parent_name)
                if parts:
                    parent_uid = _enterprise_unique_lookup(node_uid_by_name, parts[-1])
        if parent_uid:
            out["parent_uid_ref"] = _enterprise_ref("nodes", parent_uid)
            if parent_name:
                node_uid_by_path[f"{parent_name}\\{name}".casefold()] = uid_ref
        elif not parent_name:
            node_uid_by_path[name.casefold()] = uid_ref
        out_nodes.append(out)

    def node_ref(value: Any) -> str | None:
        if isinstance(value, Mapping):
            node_id = value.get("node_id") or value.get("id") or value.get("uid")
            if node_id is not None:
                uid_ref = _enterprise_uid_ref("node", node_id)
                if uid_ref in node_uid_refs:
                    return _enterprise_ref("nodes", uid_ref)
            value = value.get("node_name") or value.get("name")
        path = "\\".join(_enterprise_path_parts(value))
        if path:
            uid = node_uid_by_path.get(path.casefold())
            if uid:
                return _enterprise_ref("nodes", uid)
            last = _enterprise_path_parts(path)[-1]
            uid = _enterprise_unique_lookup(node_uid_by_name, last)
            if uid:
                return _enterprise_ref("nodes", uid)
        if root_node_uid:
            return _enterprise_ref("nodes", root_node_uid)
        return None

    user_uid_by_email: dict[str, str] = {}
    out_users: list[dict[str, Any]] = []
    for row in users:
        uid_ref = _enterprise_uid_ref("user", row.get("user_id") or row.get("id") or row.get("uid"))
        email = str(row.get("email") or "").strip()
        if email:
            user_uid_by_email[email.casefold()] = uid_ref
        out = {
            "uid_ref": uid_ref,
            "keeper_uid": str(row.get("user_id") or row.get("id") or uid_ref),
            "email": email or f"{uid_ref}@example.invalid",
        }
        name = _enterprise_clean(row.get("name"))
        if name:
            out["name"] = name
        nref = node_ref(row.get("node"))
        if nref:
            out["node_uid_ref"] = nref
        status = _ENTERPRISE_STATUS.get(str(row.get("status") or "").strip().lower())
        if status:
            out["status"] = status
        out_users.append(out)

    role_uid_by_name: dict[str, list[str]] = {}
    out_roles: list[dict[str, Any]] = []
    for row in roles:
        uid_ref = _enterprise_uid_ref("role", row.get("role_id") or row.get("id") or row.get("uid"))
        role_uid_by_name.setdefault(
            (_enterprise_clean(row.get("name")) or uid_ref).casefold(), []
        ).append(uid_ref)

    for row in roles:
        uid_ref = _enterprise_uid_ref("role", row.get("role_id") or row.get("id") or row.get("uid"))
        out = {
            "uid_ref": uid_ref,
            "keeper_uid": str(row.get("role_id") or row.get("id") or uid_ref),
            "name": _enterprise_clean(row.get("name")) or uid_ref,
            "node_uid_ref": node_ref(row.get("node"))
            or _enterprise_ref("nodes", root_node_uid or "root"),
        }
        user_refs = [
            _enterprise_ref("users", user_uid_by_email[email.casefold()])
            for email in _enterprise_string_list(row.get("users"))
            if email.casefold() in user_uid_by_email
        ]
        if user_refs:
            out["user_uid_refs"] = user_refs
        if "visible_below" in row:
            out["visible_below"] = _enterprise_bool(row.get("visible_below"))
        if "default_role" in row:
            out["new_user_inherit"] = _enterprise_bool(row.get("default_role"))
        if "admin" in row:
            out["manage_nodes"] = _enterprise_bool(row.get("admin"))
        out_roles.append(out)

    out_teams: list[dict[str, Any]] = []
    for row in teams:
        uid_ref = _enterprise_uid_ref(
            "team", row.get("team_uid") or row.get("id") or row.get("uid")
        )
        out = {
            "uid_ref": uid_ref,
            "keeper_uid": str(row.get("team_uid") or row.get("id") or uid_ref),
            "name": _enterprise_clean(row.get("name")) or uid_ref,
            "node_uid_ref": node_ref(row.get("node"))
            or _enterprise_ref("nodes", root_node_uid or "root"),
        }
        user_refs = [
            _enterprise_ref("users", user_uid_by_email[email.casefold()])
            for email in _enterprise_string_list(row.get("users"))
            if email.casefold() in user_uid_by_email
        ]
        if user_refs:
            out["user_uid_refs"] = user_refs
        role_refs: list[str] = []
        for role_name in _enterprise_string_list(row.get("roles")):
            hits = role_uid_by_name.get(role_name.casefold()) or []
            if len(hits) == 1:
                role_refs.append(_enterprise_ref("roles", hits[0]))
        if role_refs:
            out["role_uid_refs"] = role_refs
        restrict_tokens = set(str(row.get("restricts") or "").replace(",", " ").split())
        out["restrict_view"] = "R" in restrict_tokens
        out["restrict_edit"] = "W" in restrict_tokens
        out["restrict_share"] = "S" in restrict_tokens
        out_teams.append(out)

    return {
        "schema": "keeper-enterprise.v1",
        "nodes": out_nodes,
        "users": out_users,
        "roles": out_roles,
        "teams": out_teams,
        "enforcements": [],
        "aliases": list(aliases or []),
    }


def _enterprise_manifest_from_commander_payload(
    payload: Mapping[str, Any],
) -> dict[str, Any] | None:
    rows = {block: payload.get(block) for block in _ENTERPRISE_BLOCKS}
    if not any(isinstance(rows.get(block), list) for block in ("nodes", "users", "roles", "teams")):
        return None
    return _enterprise_manifest_from_commander_rows(
        nodes=[dict(row) for row in rows.get("nodes") or [] if isinstance(row, Mapping)],
        users=[dict(row) for row in rows.get("users") or [] if isinstance(row, Mapping)],
        roles=[dict(row) for row in rows.get("roles") or [] if isinstance(row, Mapping)],
        teams=[dict(row) for row in rows.get("teams") or [] if isinstance(row, Mapping)],
    )


def _enterprise_uid_ref(prefix: str, value: Any) -> str:
    raw = str(value or "").strip()
    token = re.sub(r"[^A-Za-z0-9_.:-]+", "-", raw).strip(".:-")
    return f"{prefix}.{token or 'unknown'}"


def _enterprise_ref(block: str, uid_ref: str) -> str:
    return f"keeper-enterprise:{block}:{uid_ref}"


def _enterprise_clean(value: Any) -> str:
    return " ".join(str(value or "").split())


def _enterprise_path_parts(value: Any) -> list[str]:
    return [
        _enterprise_clean(part) for part in str(value or "").split("\\") if _enterprise_clean(part)
    ]


def _enterprise_unique_lookup(index: Mapping[str, list[str]], name: str) -> str | None:
    hits = index.get(_enterprise_clean(name).casefold()) or []
    return hits[0] if len(hits) == 1 else None


def _enterprise_string_list(value: Any) -> list[str]:
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            if isinstance(item, Mapping):
                item = (
                    item.get("team_name")
                    or item.get("role_name")
                    or item.get("name")
                    or item.get("team_uid")
                    or item.get("role_id")
                )
            cleaned = _enterprise_clean(item)
            if cleaned:
                out.append(cleaned)
        return out
    if isinstance(value, str) and value.strip():
        return [_enterprise_clean(value)]
    return []


def _enterprise_aliases_from_params(
    params: Any,
    *,
    users: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Lift ``params.enterprise['user_aliases']`` into keeper-enterprise.v1 aliases rows."""
    enterprise = getattr(params, "enterprise", None)
    if not isinstance(enterprise, Mapping):
        return []
    raw_aliases = enterprise.get("user_aliases") or []
    if not isinstance(raw_aliases, list) or not raw_aliases:
        return []

    email_by_id: dict[str, str] = {}
    uid_ref_by_email: dict[str, str] = {}
    for user in users:
        email = _enterprise_clean(user.get("email") or user.get("username"))
        uid_ref = _enterprise_clean(user.get("uid_ref"))
        user_id = str(user.get("enterprise_user_id") or user.get("user_id") or "")
        if email and uid_ref:
            uid_ref_by_email[email.casefold()] = uid_ref
        if user_id and email:
            email_by_id[user_id] = email

    # Also index from enterprise users blob when present.
    for row in enterprise.get("users") or []:
        if not isinstance(row, Mapping):
            continue
        user_id = str(row.get("enterprise_user_id") or "")
        email = _enterprise_clean(row.get("username") or row.get("email"))
        if user_id and email:
            email_by_id.setdefault(user_id, email)

    out: list[dict[str, Any]] = []
    for row in raw_aliases:
        if not isinstance(row, Mapping):
            continue
        alias_email = _enterprise_clean(row.get("username") or row.get("alias") or row.get("email"))
        user_id = str(row.get("enterprise_user_id") or "")
        primary_email = email_by_id.get(user_id, "")
        if not alias_email or not primary_email:
            continue
        if alias_email.casefold() == primary_email.casefold():
            continue
        user_uid_ref = uid_ref_by_email.get(primary_email.casefold())
        if not user_uid_ref:
            user_uid_ref = _enterprise_uid_ref("user", primary_email)
        out.append(
            {
                "uid_ref": _enterprise_uid_ref("alias", f"{user_uid_ref}.{alias_email}"),
                "user_uid_ref": _enterprise_ref("users", user_uid_ref),
                "email": alias_email,
            }
        )
    out.sort(key=lambda row: (str(row.get("user_uid_ref")), str(row.get("email"))))
    return out


def _enterprise_role_enforcements_from_params(
    params: Any,
) -> dict[str, dict[str, Any]]:
    """Extract ``params.enterprise['role_enforcements']`` keyed by role_id and uid_ref."""
    enterprise = getattr(params, "enterprise", None)
    if not isinstance(enterprise, Mapping):
        return {}
    raw_enfs = enterprise.get("role_enforcements") or []
    if not isinstance(raw_enfs, list) or not raw_enfs:
        return {}
    by_role: dict[str, dict[str, Any]] = {}
    for row in raw_enfs:
        if not isinstance(row, Mapping):
            continue
        role_id = row.get("role_id")
        enfs = row.get("enforcements")
        if role_id is None or not isinstance(enfs, Mapping) or not enfs:
            continue
        cleaned_enfs = {str(k): v for k, v in enfs.items() if k is not None}
        if not cleaned_enfs:
            continue
        role_id_str = str(role_id)
        by_role[role_id_str] = cleaned_enfs
        by_role[_enterprise_uid_ref("role", role_id_str)] = cleaned_enfs
    return by_role


def _enterprise_role_managed_nodes_and_privileges_from_params(
    params: Any,
) -> dict[str, dict[str, Any]]:
    """Extract ``managed_node_uid_refs``, ``cascade_node_management``, and ``privileges`` per role.

    Hydrates from Commander's ``params.enterprise['managed_nodes']`` and
    ``params.enterprise['role_privileges']`` tables so ``discover_enterprise()``
    returns complete role administration state and avoids perpetual drift.
    """
    enterprise = getattr(params, "enterprise", None)
    if not isinstance(enterprise, Mapping):
        return {}
    raw_managed = enterprise.get("managed_nodes") or []
    raw_privs = enterprise.get("role_privileges") or []
    if not isinstance(raw_managed, list):
        raw_managed = []
    if not isinstance(raw_privs, list):
        raw_privs = []

    nodes_by_role: dict[str, set[str]] = {}
    cascade_by_role: dict[str, list[bool]] = {}
    for row in raw_managed:
        if not isinstance(row, Mapping):
            continue
        role_id = row.get("role_id")
        managed_node_id = row.get("managed_node_id")
        if role_id is None or managed_node_id is None:
            continue
        rid = str(role_id)
        node_ref = _enterprise_ref("nodes", _enterprise_uid_ref("node", managed_node_id))
        nodes_by_role.setdefault(rid, set()).add(node_ref)
        cascade_by_role.setdefault(rid, []).append(
            _enterprise_bool(row.get("cascade_node_management", False))
        )

    privs_by_role: dict[str, set[str]] = {}
    for row in raw_privs:
        if not isinstance(row, Mapping):
            continue
        role_id = row.get("role_id")
        privilege = row.get("privilege")
        if role_id is None or not privilege:
            continue
        cleaned_priv = str(privilege).strip().lower()
        if not cleaned_priv:
            continue
        privs_by_role.setdefault(str(role_id), set()).add(cleaned_priv)

    by_role: dict[str, dict[str, Any]] = {}
    all_rids = set(nodes_by_role) | set(privs_by_role)
    for rid in all_rids:
        entry: dict[str, Any] = {}
        if rid in nodes_by_role:
            entry["managed_node_uid_refs"] = sorted(nodes_by_role[rid])
            cascades = cascade_by_role.get(rid) or []
            entry["cascade_node_management"] = any(cascades)
        if rid in privs_by_role:
            entry["privileges"] = sorted(privs_by_role[rid])
        if entry:
            by_role[rid] = entry
            by_role[_enterprise_uid_ref("role", rid)] = entry
    return by_role


def _enterprise_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in _TRUTHY_ENV_VALUES
    return bool(value)


def _enterprise_sidecar_enterprise_id(params: Any) -> str:
    enterprise = getattr(params, "enterprise", None)
    if isinstance(enterprise, Mapping):
        for key in ("enterprise_id", "mc_enterprise_id"):
            val = enterprise.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()
        for node in enterprise.get("nodes") or []:
            if (
                isinstance(node, Mapping)
                and "parent_id" not in node
                and node.get("node_id") is not None
            ):
                return f"root-{node['node_id']}"
    raw = getattr(params, "enterprise_id", None)
    return str(raw).strip() if raw is not None else "default"


def _enterprise_sidecar_title(params: Any, manifest_name: str) -> str:
    eid = _enterprise_sidecar_enterprise_id(params)
    mname = (manifest_name or "keeper-enterprise").strip() or "keeper-enterprise"
    return f"km_sidecar_index::enterprise::{eid}::{mname}"


def _load_enterprise_ownership_index(
    params: Any, manifest_name: str
) -> dict[str, dict[str, dict[str, Any]]]:
    """Load persisted enterprise ownership sidecar index from admin vault ``record_cache``."""
    import json

    empty: dict[str, dict[str, dict[str, Any]]] = {
        "nodes": {},
        "roles": {},
        "teams": {},
        "users": {},
    }
    record_cache = getattr(params, "record_cache", None)
    if not isinstance(record_cache, Mapping):
        return empty
    title = _enterprise_sidecar_title(params, manifest_name)
    for rec in record_cache.values():
        if not isinstance(rec, Mapping):
            continue
        raw = rec.get("data_unencrypted")
        if not raw:
            continue
        try:
            data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(data, Mapping) or data.get("title") != title:
            continue
        notes = data.get("notes")
        if not isinstance(notes, str) or not notes.strip():
            continue
        try:
            parsed = json.loads(notes)
        except Exception:  # noqa: BLE001
            continue
        managed = parsed.get("managed") if isinstance(parsed, Mapping) else None
        if isinstance(managed, Mapping):
            out: dict[str, dict[str, dict[str, Any]]] = {k: {} for k in empty}
            for block in out:
                block_entries = managed.get(block)
                if isinstance(block_entries, Mapping):
                    out[block] = {
                        str(k): dict(v) for k, v in block_entries.items() if isinstance(v, Mapping)
                    }
            return out
    return empty


def _save_enterprise_ownership_index(
    params: Any,
    manifest_name: str,
    managed: Mapping[str, Mapping[str, Any]],
) -> bool:
    """Persist enterprise ownership index sidecar note in the admin vault."""
    import json

    title = _enterprise_sidecar_title(params, manifest_name)
    eid = _enterprise_sidecar_enterprise_id(params)
    payload = json.dumps(
        {
            "kind": "km_sidecar_index",
            "family": "keeper-enterprise.v1",
            "enterprise_id": eid,
            "manifest": manifest_name or "keeper-enterprise",
            "managed": {
                block: {str(k): dict(v) for k, v in (managed.get(block) or {}).items()}
                for block in ("nodes", "roles", "teams", "users")
            },
        },
        sort_keys=True,
    )
    try:
        from keepercommander import api as kc_api  # type: ignore[import-not-found]
        from keepercommander import record_management, vault  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001
        return False

    record_cache = getattr(params, "record_cache", None)
    existing_uid: str | None = None
    if isinstance(record_cache, Mapping):
        for uid, rec in record_cache.items():
            if not isinstance(rec, Mapping):
                continue
            raw = rec.get("data_unencrypted")
            if not raw:
                continue
            try:
                data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
            except Exception:  # noqa: BLE001
                continue
            if isinstance(data, Mapping) and data.get("title") == title:
                existing_uid = str(uid)
                break

    try:
        if (
            existing_uid
            and hasattr(vault, "KeeperRecord")
            and hasattr(record_management, "update_record")
        ):
            rec_obj = vault.KeeperRecord.load(params, existing_uid)
            if rec_obj is not None:
                rec_obj.notes = payload
                record_management.update_record(params, rec_obj)
                if hasattr(kc_api, "sync_down"):
                    kc_api.sync_down(params)
                return True
        if hasattr(vault, "TypedRecord") and hasattr(record_management, "add_record_to_folder"):
            note_rec = vault.TypedRecord()
            note_rec.type_name = "general"
            note_rec.title = title
            note_rec.notes = payload
            record_management.add_record_to_folder(params, note_rec)
            if hasattr(kc_api, "sync_down"):
                kc_api.sync_down(params)
            return True
    except Exception:  # noqa: BLE001
        return False
    return False


def _apply_enterprise_ownership_markers(
    provisional: dict[str, Any],
    params: Any,
    manifest_name: str,
) -> dict[str, Any]:
    """Attach ownership markers from the admin-vault sidecar index onto discovered rows."""
    index = _load_enterprise_ownership_index(params, manifest_name)
    for block in ("nodes", "roles", "teams", "users"):
        entries = index.get(block) or {}
        if not entries:
            continue
        by_id: dict[str, dict[str, Any]] = {}
        by_name: dict[str, dict[str, Any]] = {}
        for key, entry in entries.items():
            marker = entry.get("marker")
            if not isinstance(marker, Mapping):
                continue
            eid = str(entry.get("keeper_uid") or key).strip()
            if eid:
                by_id[eid] = dict(marker)
            ename = str(entry.get("name") or entry.get("email") or "").strip().casefold()
            if ename:
                by_name[ename] = dict(marker)
        for row in provisional.get(block) or []:
            if not isinstance(row, dict) or row.get("marker"):
                continue
            kuid = str(row.get("keeper_uid") or "").strip()
            name_val = str(row.get("name") or row.get("email") or "").strip().casefold()
            matched = by_id.get(kuid) or (by_name.get(name_val) if name_val else None)
            if matched is not None:
                marker_copy = dict(matched)
                if row.get("uid_ref"):
                    marker_copy["uid_ref"] = str(row["uid_ref"])
                row["marker"] = marker_copy
    return provisional


def _sync_enterprise_ownership_sidecar_index(
    plan: Any,
    ctx: Any,
    outcomes: list[Any],
    *,
    strip_node_ref: Any,
) -> None:
    """Persist managed enterprise node/role/team/user ownership in admin-vault sidecar."""
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.metadata import encode_marker

    mutated = [
        c
        for c in plan.ordered()
        if c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE)
        and c.resource_type
        in ("enterprise_node", "enterprise_role", "enterprise_team", "enterprise_user")
        and not (
            (c.after or {}).get("external")
            or (c.uid_ref or "") in (ctx.external_node_uids | ctx.external_role_uids)
        )
    ]
    if not mutated:
        return
    try:
        params = ctx.active_params()
    except Exception:  # noqa: BLE001
        return
    manifest_name = plan.manifest_name or "keeper-enterprise"
    managed = _load_enterprise_ownership_index(params, manifest_name)
    enterprise = getattr(params, "enterprise", None)
    if not isinstance(enterprise, Mapping):
        enterprise = {}

    rt_to_block = {
        "enterprise_node": ("nodes", "node_id"),
        "enterprise_role": ("roles", "role_id"),
        "enterprise_team": ("teams", "team_uid"),
        "enterprise_user": ("users", "enterprise_user_id"),
    }
    outcome_uids = {o.uid_ref: o.keeper_uid for o in outcomes if o.uid_ref and o.keeper_uid}

    for change in mutated:
        block, id_field = rt_to_block[change.resource_type]
        block_map = managed.setdefault(block, {})
        if change.kind is ChangeKind.DELETE:
            target_id = str(change.keeper_uid or "").strip()
            target_name = (
                str(
                    (change.before or {}).get("name")
                    or (change.before or {}).get("email")
                    or change.title
                    or ""
                )
                .strip()
                .casefold()
            )
            for k in list(block_map):
                entry = block_map[k]
                if (
                    target_id
                    and (k == target_id or str(entry.get("keeper_uid") or "") == target_id)
                ) or (
                    target_name
                    and str(entry.get("name") or entry.get("email") or "").strip().casefold()
                    == target_name
                ):
                    block_map.pop(k, None)
            continue

        display_name = str(
            (change.after or {}).get("name")
            or (change.after or {}).get("email")
            or ctx.node_uid_to_name.get(strip_node_ref(str(change.uid_ref or "")), "")
            or (change.before or {}).get("name")
            or change.title
            or ""
        ).strip()
        kuid = str(
            change.keeper_uid
            or outcome_uids.get(change.uid_ref or "", "")
            or ctx.created_team_uids.get(str(change.uid_ref or ""), "")
            or ""
        ).strip()
        if not kuid and display_name:
            for row in enterprise.get(block) or []:
                if not isinstance(row, Mapping):
                    continue
                row_label = str(
                    row.get("username")
                    if block == "users"
                    else (row.get("data") or {}).get("displayname") or row.get("name") or ""
                ).strip()
                if (
                    row_label.casefold() == display_name.casefold()
                    and row.get(id_field) is not None
                ):
                    kuid = str(row[id_field])
                    break
        entry_key = kuid or str(change.uid_ref or display_name)
        if not entry_key:
            continue
        marker = encode_marker(
            uid_ref=str(change.uid_ref or entry_key),
            manifest=manifest_name,
            resource_type=change.resource_type,
            last_applied_at="",
        )
        block_map[entry_key] = {
            "uid_ref": str(change.uid_ref or entry_key),
            "keeper_uid": kuid,
            "name": display_name,
            "marker": marker,
        }

    _save_enterprise_ownership_index(params, manifest_name, managed)


def _verify_created_team_uid(
    *,
    change: Any,
    team_name: str,
    rt: str,
    create_result: Any,
    params_after: Any,
    captured_stderr: str,
) -> str:
    from keeper_manifest.core.errors import CapabilityError

    resolved = str(change.keeper_uid or "").strip()
    if isinstance(create_result, str) and create_result.strip():
        resolved = create_result.strip()
    ent_after = getattr(params_after, "enterprise", None) if params_after is not None else None
    if isinstance(ent_after, Mapping) and isinstance(ent_after.get("teams"), list):
        matched_teams = [
            row
            for row in ent_after["teams"]
            if isinstance(row, Mapping)
            and (
                (resolved and str(row.get("team_uid")) == resolved)
                or str(row.get("name") or "").strip().casefold() == team_name.casefold()
            )
        ]
        if not matched_teams:
            err_hint = captured_stderr.strip() or "Commander returned without creating the team"
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-team",
                reason=(
                    f"Enterprise team create for {team_name!r} did not materialize in "
                    f"enterprise teams: {err_hint}"
                ),
                uid_ref=change.uid_ref or "",
                next_action="inspect Commander stderr/node name and retry",
            )
        return str(matched_teams[0].get("team_uid") or resolved)
    if captured_stderr.strip() and any(
        tok in captured_stderr.lower() for tok in ("error", "failed", "cannot", "not found")
    ):
        raise CapabilityError.from_command(
            family=rt,
            command="enterprise-team",
            reason=f"Enterprise team create failed for {team_name!r}: {captured_stderr.strip()}",
            uid_ref=change.uid_ref or "",
            next_action="inspect Commander stderr and retry",
        )
    return resolved


def _discover_device_approval_state(params: Any, api_mod: Any) -> dict[str, Any]:
    """Build live pending device-approval map from enterprise state & Notification Center."""
    api_mod.query_enterprise(params)
    enterprise = getattr(params, "enterprise", {}) or {}
    pending: list[dict[str, Any]] = enterprise.get("devices_request_for_admin_approval") or []
    users: list[dict[str, Any]] = enterprise.get("users") or []
    uid_by_id: dict[int, str] = {
        int(u.get("enterprise_user_id") or 0): str(u.get("username") or u.get("email") or "")
        for u in users
        if u.get("enterprise_user_id")
    }
    live: dict[str, Any] = {}
    for row in pending:
        enterprise_user_id = int(row.get("enterprise_user_id") or 0)
        email = uid_by_id.get(enterprise_user_id, "")
        if email:
            live[f"pending.{email}"] = {"approved": False, "email": email}
    try:
        from keeper_manifest.providers._commander_mixins.device_approval import (
            discover_notification_center_approvals,
        )

        for nc_row in discover_notification_center_approvals(
            params, notification_type="device_approval"
        ):
            nc_uid = str(nc_row.get("uid") or "").strip()
            if nc_uid:
                live[f"notification.{nc_uid}"] = {
                    "approved": False,
                    "notification_uid": nc_uid,
                    "summary": nc_row.get("summary", ""),
                }
    except Exception:  # noqa: BLE001
        pass
    return live


def _ensure_enterprise_snapshot_for_role_enforcement_impl(
    params: Any,
    *,
    api_getter: Any,
    uid_ref: str = "",
    resource_type: str = "enterprise_role",
) -> None:
    from keeper_manifest.core.errors import CapabilityError

    if not hasattr(params, "enterprise"):
        return
    if isinstance(getattr(params, "enterprise", None), dict):
        return
    try:
        _api_role_enforcement_qe = api_getter()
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
