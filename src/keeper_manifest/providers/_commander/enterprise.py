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
        if parent_name:
            parent_uid = _enterprise_unique_lookup(node_uid_by_name, parent_name)
            if parent_uid:
                out["parent_uid_ref"] = _enterprise_ref("nodes", parent_uid)
                node_uid_by_path[f"{parent_name}\\{name}".casefold()] = uid_ref
        else:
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
            if isinstance(node, Mapping) and "parent_id" not in node and node.get("node_id") is not None:
                return f"root-{node['node_id']}"
    raw = getattr(params, "enterprise_id", None)
    return str(raw).strip() if raw is not None else "default"


def _enterprise_sidecar_title(params: Any, manifest_name: str) -> str:
    eid = _enterprise_sidecar_enterprise_id(params)
    mname = (manifest_name or "keeper-enterprise").strip() or "keeper-enterprise"
    return f"km_sidecar_index::enterprise::{eid}::{mname}"


def _load_enterprise_ownership_index(params: Any, manifest_name: str) -> dict[str, dict[str, dict[str, Any]]]:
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
            out = {k: {} for k in empty}
            for block in out:
                block_entries = managed.get(block)
                if isinstance(block_entries, Mapping):
                    out[block] = {
                        str(k): dict(v)
                        for k, v in block_entries.items()
                        if isinstance(v, Mapping)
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
        if existing_uid and hasattr(vault, "KeeperRecord") and hasattr(record_management, "update_record"):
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
