"""Internal helpers for the enterprise resource family.

Used by :class:`keeper_manifest.providers.commander_cli.CommanderCliProvider`.
Not a public API.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.errors import CapabilityError, ManifestError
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
        merged = by_role.setdefault(role_id_str, {})
        merged.update(cleaned_enfs)
        by_role[_enterprise_uid_ref("role", role_id_str)] = merged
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
    cascade_by_node_by_role: dict[str, dict[str, bool]] = {}
    privs_by_node_by_role: dict[str, dict[str, set[str]]] = {}
    unscoped_priv_roles: set[str] = set()
    duplicate_cascade_conflict_roles: set[str] = set()
    for row in raw_managed:
        if not isinstance(row, Mapping):
            continue
        role_id = row.get("role_id")
        managed_node_id = row.get("managed_node_id")
        if role_id is None or managed_node_id is None:
            continue
        rid = str(role_id).strip()
        nid = str(managed_node_id).strip()
        node_ref = _enterprise_ref("nodes", _enterprise_uid_ref("node", managed_node_id))
        cascade_val = _enterprise_bool(row.get("cascade_node_management", False))
        nodes_by_role.setdefault(rid, set()).add(node_ref)
        cascade_by_role.setdefault(rid, []).append(cascade_val)
        role_cascades = cascade_by_node_by_role.setdefault(rid, {})
        if nid in role_cascades:
            if role_cascades[nid] != cascade_val:
                duplicate_cascade_conflict_roles.add(rid)
            role_cascades[nid] = role_cascades[nid] or cascade_val
        else:
            role_cascades[nid] = cascade_val
        privs_by_node_by_role.setdefault(rid, {}).setdefault(nid, set())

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
        rid = str(role_id).strip()
        privs_by_role.setdefault(rid, set()).add(cleaned_priv)
        managed_node_id = row.get("managed_node_id")
        if managed_node_id is not None:
            privs_by_node_by_role.setdefault(rid, {}).setdefault(
                str(managed_node_id).strip(), set()
            ).add(cleaned_priv)
        else:
            unscoped_priv_roles.add(rid)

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
        cascade_by_node = cascade_by_node_by_role.get(rid) or {}
        privs_by_node = privs_by_node_by_role.get(rid) or {}
        has_dup_cascade_conflict = rid in duplicate_cascade_conflict_roles
        has_orphan_priv = bool(set(privs_by_node) - set(cascade_by_node))
        if (
            len(cascade_by_node) > 1
            or len(privs_by_node) > 1
            or has_dup_cascade_conflict
            or has_orphan_priv
        ):
            entry["_privileges_by_managed_node"] = {
                nid: sorted(privs) for nid, privs in sorted(privs_by_node.items())
            }
            entry["_cascade_by_managed_node"] = {
                nid: bool(c) for nid, c in sorted(cascade_by_node.items())
            }
            entry["_has_heterogeneous_privileges"] = (
                (len(privs_by_node) > 1 and len({frozenset(p) for p in privs_by_node.values()}) > 1)
                or (rid in unscoped_priv_roles and len(cascade_by_node) > 1)
                or has_orphan_priv
            )
            entry["_has_heterogeneous_cascade"] = (
                len(cascade_by_node) > 1 and len(set(cascade_by_node.values())) > 1
            ) or has_dup_cascade_conflict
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
                and node.get("parent_id") in (None, "", 0, "0")
                and node.get("node_id") is not None
            ):
                return f"root-{node['node_id']}"
    raw = getattr(params, "enterprise_id", None)
    return str(raw).strip() if raw is not None else "default"


def _enterprise_sidecar_title(params: Any, manifest_name: str) -> str:
    eid = _enterprise_sidecar_enterprise_id(params)
    mname = (manifest_name or "keeper-enterprise").strip() or "keeper-enterprise"
    return f"km_sidecar_index::enterprise::{eid}::{mname}"


def _enterprise_sidecar_folder_is_shared(params: Any, folder_uid: str | None) -> bool:
    if not folder_uid:
        return False
    shared_folders = getattr(params, "shared_folder_cache", None)
    folder_cache = getattr(params, "folder_cache", None)
    seen: set[str] = set()
    cur: str | None = str(folder_uid)
    while cur and cur not in seen:
        seen.add(cur)
        if isinstance(shared_folders, Mapping) and cur in shared_folders:
            return True
        if not isinstance(folder_cache, Mapping):
            break
        node = folder_cache.get(cur)
        if node is None:
            break
        if getattr(node, "type", None) in {"shared_folder", "shared_folder_folder"}:
            return True
        parent = getattr(node, "parent_uid", None)
        cur = str(parent) if isinstance(parent, str) and parent else None
    return False


def _enterprise_sidecar_is_shared(params: Any, uid: str, rec: Mapping[str, Any]) -> bool:
    if rec.get("shared") is True:
        return True
    shared_folders = getattr(params, "shared_folder_cache", None)
    sub_cache = getattr(params, "subfolder_record_cache", None)
    if isinstance(shared_folders, Mapping):
        for sf_uid, sf in shared_folders.items():
            if isinstance(sf, Mapping):
                for entry in sf.get("records") or ():
                    r_uid = (
                        entry.get("record_uid") or entry.get("uid")
                        if isinstance(entry, Mapping)
                        else entry
                    )
                    if str(r_uid or "") == uid:
                        return True
            if isinstance(sub_cache, Mapping):
                sub_records = sub_cache.get(sf_uid)
                if isinstance(sub_records, (set, frozenset, list, tuple, Mapping)) and (
                    uid in sub_records
                ):
                    return True
    sfr_cache = getattr(params, "shared_folder_record_cache", None)
    if isinstance(sfr_cache, Mapping):
        if uid in sfr_cache:
            return True
        for val in sfr_cache.values():
            if isinstance(val, (set, frozenset, list, tuple, Mapping)) and uid in val:
                return True
    if isinstance(sub_cache, Mapping):
        for f_uid, rec_uids in sub_cache.items():
            if (
                f_uid
                and isinstance(rec_uids, (set, frozenset, list, tuple, Mapping))
                and uid in rec_uids
                and _enterprise_sidecar_folder_is_shared(params, str(f_uid))
            ):
                return True
    return False


def _enterprise_sidecar_record(
    params: Any, manifest_name: str, *, title: str | None = None
) -> tuple[str, Mapping[str, Any]] | None:
    """Select one unshared sidecar only when native sync metadata proves its ownership."""
    import json

    from keeper_manifest.core.errors import CapabilityError

    record_cache = getattr(params, "record_cache", None)
    if not isinstance(record_cache, Mapping):
        raise CapabilityError("Enterprise sidecar requires a native vault snapshot")
    title = title or _enterprise_sidecar_title(params, manifest_name)
    matches: list[tuple[str, Mapping[str, Any], Mapping[str, Any]]] = []
    for uid, rec in record_cache.items():
        if not isinstance(rec, Mapping):
            continue
        raw = rec.get("data_unencrypted")
        try:
            data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        except (ValueError, TypeError):
            continue
        if isinstance(data, Mapping) and data.get("title") == title:
            matches.append((str(uid), rec, data))
    if not matches:
        return None
    if len(matches) != 1:
        raise CapabilityError("Enterprise sidecar title is ambiguous; inspect vault and re-plan")
    uid, rec, data = matches[0]
    if not uid:
        raise CapabilityError("Enterprise sidecar native record ownership is unproven")
    if _enterprise_sidecar_is_shared(params, uid, rec):
        raise CapabilityError(
            "Enterprise sidecar record is shared; refusing to trust or overwrite it"
        )
    owners = getattr(params, "record_owner_cache", None)
    owner = owners.get(uid) if isinstance(owners, Mapping) else None
    if getattr(owner, "owner", None) is not True:
        raise CapabilityError("Enterprise sidecar native record ownership is unproven")
    return uid, data


def _validate_enterprise_sidecar_doc_header(
    parsed: Any,
    params: Any,
    manifest_name: str,
) -> bool:
    """Validate optional top-level ``enterprise_id`` / ``manifest`` bindings on a sidecar doc."""
    if not isinstance(parsed, Mapping):
        return False
    clean_manifest = (manifest_name or "").strip() or "keeper-enterprise"
    eid = _enterprise_sidecar_enterprise_id(params)
    doc_eid = parsed.get("enterprise_id")
    doc_manifest = parsed.get("manifest")
    if doc_eid is not None and str(doc_eid).strip() != eid:
        return False
    if doc_manifest is not None and str(doc_manifest).strip() != clean_manifest:
        return False
    return True


_ENTERPRISE_BLOCK_TO_RESOURCE_TYPE: dict[str, str] = {
    "nodes": "enterprise_node",
    "roles": "enterprise_role",
    "teams": "enterprise_team",
    "users": "enterprise_user",
}


def _is_valid_enterprise_sidecar_entry(
    key: str,
    entry: Any,
    *,
    block: str,
    params: Any,
    manifest_name: str,
) -> bool:
    """Validate per-entry ownership & structural bindings on an enterprise sidecar entry."""
    from keeper_manifest.core.metadata import is_accepted_manager
    from keeper_manifest.providers._write_leases import params_tenant_context

    if not key or not isinstance(entry, Mapping):
        return False
    marker = entry.get("marker")
    if not isinstance(marker, Mapping) or not is_accepted_manager(marker.get("manager")):
        return False
    eid_val = str(entry.get("keeper_uid") or "").strip()
    if not eid_val or eid_val != key:
        return False
    native_val = entry.get("native_id")
    if native_val is not None and str(native_val).strip() != eid_val:
        return False

    clean_manifest = (manifest_name or "").strip() or "keeper-enterprise"
    marker_manifest = marker.get("manifest")
    if not isinstance(marker_manifest, str) or marker_manifest.strip() != clean_manifest:
        return False
    entry_manifest = entry.get("manifest")
    if entry_manifest is not None and str(entry_manifest).strip() != clean_manifest:
        return False

    expected_rt = _ENTERPRISE_BLOCK_TO_RESOURCE_TYPE[block]
    marker_rt = marker.get("resource_type")
    if marker_rt is not None and str(marker_rt).strip() != expected_rt:
        return False
    entry_rt = entry.get("resource_type")
    if entry_rt is not None and str(entry_rt).strip() != expected_rt:
        return False

    entry_uref = entry.get("uid_ref")
    if entry_uref is not None:
        clean_uref = str(entry_uref).strip()
        if not clean_uref:
            return False
        marker_uref = marker.get("uid_ref")
        if marker_uref is not None and str(marker_uref).strip() != clean_uref:
            return False

    entry_eid = entry.get("enterprise_id")
    if entry_eid is not None and str(entry_eid).strip() != _enterprise_sidecar_enterprise_id(
        params
    ):
        return False

    tenant_id, mc_context_id = params_tenant_context(params)
    if entry.get("tenant_id") is not None and str(entry.get("tenant_id")).strip() != tenant_id:
        return False
    if (
        entry.get("mc_context_id") is not None
        and str(entry.get("mc_context_id")).strip() != mc_context_id
    ):
        return False
    return True


def _other_manifest_claims_enterprise_id(
    params: Any,
    manifest_name: str,
    block: str,
    keeper_uid: str,
) -> str | None:
    """Return the claiming manifest name if another owned enterprise sidecar owns *keeper_uid*."""
    import json

    record_cache = getattr(params, "record_cache", None)
    owners = getattr(params, "record_owner_cache", None)
    if not isinstance(record_cache, Mapping) or not isinstance(owners, Mapping):
        return None
    eid = _enterprise_sidecar_enterprise_id(params)
    prefix = f"km_sidecar_index::enterprise::{eid}::"
    current_title = _enterprise_sidecar_title(params, manifest_name)
    for uid, rec in record_cache.items():
        if not isinstance(rec, Mapping):
            continue
        raw = rec.get("data_unencrypted")
        try:
            data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        except (ValueError, TypeError):
            continue
        if not isinstance(data, Mapping):
            continue
        title = str(data.get("title") or "")
        if not title.startswith(prefix) or title == current_title:
            continue
        if _enterprise_sidecar_is_shared(params, str(uid), rec):
            continue
        owner = owners.get(str(uid))
        if getattr(owner, "owner", None) is not True:
            continue
        notes = data.get("notes")
        if not isinstance(notes, str) or not notes.strip():
            continue
        try:
            parsed = json.loads(notes)
        except (ValueError, TypeError):
            continue
        if not isinstance(parsed, Mapping):
            continue
        other_manifest = str(parsed.get("manifest") or title.removeprefix(prefix)).strip()
        if not other_manifest:
            continue
        if not _validate_enterprise_sidecar_doc_header(parsed, params, other_manifest):
            continue
        managed = parsed.get("managed")
        if not isinstance(managed, Mapping):
            continue
        entries = managed.get(block)
        if not isinstance(entries, Mapping):
            continue
        entry = entries.get(keeper_uid)
        if _is_valid_enterprise_sidecar_entry(
            keeper_uid,
            entry,
            block=block,
            params=params,
            manifest_name=other_manifest,
        ):
            return other_manifest
    return None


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
    selected = _enterprise_sidecar_record(params, manifest_name)
    if selected is None:
        return empty
    notes = selected[1].get("notes")
    if not isinstance(notes, str) or not notes.strip():
        return empty
    try:
        parsed = json.loads(notes)
    except (ValueError, TypeError):
        return empty
    if not _validate_enterprise_sidecar_doc_header(parsed, params, manifest_name):
        return empty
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


def _enterprise_sidecar_notes_match(
    data: Mapping[str, Any], expected_doc: Mapping[str, Any]
) -> bool:
    import json

    notes = data.get("notes")
    if not isinstance(notes, str) or not notes.strip():
        return False
    try:
        parsed = json.loads(notes)
    except (ValueError, TypeError):
        return False
    return isinstance(parsed, Mapping) and parsed == expected_doc


def _save_enterprise_ownership_index(
    params: Any,
    manifest_name: str,
    managed: Mapping[str, Mapping[str, Any]],
) -> bool:
    """Persist enterprise ownership index sidecar note in the admin vault."""
    import json

    title = _enterprise_sidecar_title(params, manifest_name)
    eid = _enterprise_sidecar_enterprise_id(params)
    expected_doc: dict[str, Any] = {
        "kind": "km_sidecar_index",
        "family": "keeper-enterprise.v1",
        "enterprise_id": eid,
        "manifest": manifest_name or "keeper-enterprise",
        "managed": {
            block: {str(k): dict(v) for k, v in (managed.get(block) or {}).items()}
            for block in ("nodes", "roles", "teams", "users")
        },
    }
    payload = json.dumps(expected_doc, sort_keys=True)
    return _write_owned_sidecar(
        params,
        title,
        expected_doc,
        entity_label="enterprise ownership sidecar",
        _payload=payload,
    )


def _write_owned_sidecar(
    params: Any,
    title: str,
    expected_doc: Mapping[str, Any],
    *,
    entity_label: str = "ownership sidecar",
    _payload: str | None = None,
) -> bool:
    """Create or update one private unshared note via the sealed gateway and verify readback."""
    import json

    payload = _payload if _payload is not None else json.dumps(expected_doc, sort_keys=True)
    try:
        from keeper_manifest.providers._commander_facade import (
            keeper_api_module,
            keeper_record_management_module,
            keeper_vault_module,
        )

        kc_api = keeper_api_module()
        keeper_record_management_module()
        keeper_vault_module()
    except (ImportError, AttributeError, CapabilityError):
        return False

    try:
        from keeper_manifest.providers._gateway.authority import IntentAuthorityIssuer
        from keeper_manifest.providers._gateway.executor import execute_sealed_operation
        from keeper_manifest.providers._gateway.operations import (
            VaultRecordCreateIntent,
            VaultRecordUpdateIntent,
        )
        from keeper_manifest.providers._gateway.scope import startup_scope_from_params
        from keeper_manifest.providers._write_leases import (
            acquire_create_lease,
            acquire_write_lease,
        )

        # Keep native ownership validation and the write on the same params, without
        # a command wrapper that could refresh/retry after the check.
        kc_api.sync_down(params)
        selected = _enterprise_sidecar_record(params, "", title=title)
        scope = startup_scope_from_params(params)
        if selected is not None:
            existing_uid = selected[0]
            rec_cache = getattr(params, "record_cache", None)
            cached_entry = rec_cache.get(existing_uid) if isinstance(rec_cache, Mapping) else None
            raw_rev = cached_entry.get("revision") if isinstance(cached_entry, Mapping) else None
            observed_rev = (
                str(raw_rev).strip()
                if raw_rev is not None and not isinstance(raw_rev, bool) and str(raw_rev).strip()
                else "verified-owner-preflight"
            )
            _verified, write_lease = acquire_write_lease(
                [{"uid": existing_uid, "title": title}],
                id_key=lambda item: str(item["uid"]),
                name_key=lambda item: str(item["title"]),
                action="update",
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                resource_type="general",
                observed_revision=observed_rev,
                owner_proof=True,
                target_id=existing_uid,
                entity_label=entity_label,
            )
            update_intent = VaultRecordUpdateIntent(
                target_uid=existing_uid,
                update_mode="record_object",
                expected_record_type="general",
                expected_title=title,
                expected_notes=payload,
                notes_compare_json=True,
                require_unshared=True,
            )
            update_authority = IntentAuthorityIssuer.issue_direct_cli(
                update_intent,
                canonical_bytes=json.dumps(
                    {
                        "action": "sidecar-update",
                        "target_uid": existing_uid,
                        "title": title,
                        "notes": payload,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
                params=params,
                scope=scope,
                lease=write_lease,
                observed_revision=observed_rev,
            )

            def _readback_sidecar_update(
                target_uid: str,
                _out: Any,
                *,
                bypass_cache: bool = True,  # noqa: ARG001
            ) -> Any:
                kc_api.sync_down(params)
                rb = _enterprise_sidecar_record(params, "", title=title)
                if (
                    rb is None
                    or rb[0] != target_uid
                    or rb[1].get("title") != title
                    or not _enterprise_sidecar_notes_match(rb[1], expected_doc)
                ):
                    raise CapabilityError(
                        reason=f"{entity_label} update readback verification failed"
                    )
                return params

            execute_sealed_operation(
                update_authority,
                scope=scope,
                params=params,
                lease=write_lease,
                readback=_readback_sidecar_update,
                observed_revision=observed_rev,
                uid_ref=title,
                resource_type="general",
            )
            return True

        before_cache = getattr(params, "record_cache", None)
        before_uids = (
            frozenset(str(k) for k in before_cache)
            if isinstance(before_cache, Mapping)
            else frozenset()
        )
        create_lease = acquire_create_lease(
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            resource_type="general",
            uid_ref=title,
            owner_proof=True,
        )
        create_intent = VaultRecordCreateIntent(
            folder_uid="",
            allow_root=True,
            record_type="general",
            title=title,
            notes=payload,
            use_add_record_to_folder=True,
            preexisting_uids=before_uids,
            uid_ref=title,
        )
        create_authority = IntentAuthorityIssuer.issue_direct_cli(
            create_intent,
            canonical_bytes=json.dumps(
                {"action": "sidecar-create", "title": title, "notes": payload},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8"),
            params=params,
            scope=scope,
            lease=create_lease,
            observed_revision="create",
        )

        def _readback_sidecar(
            target_uid: str,
            _out: Any,
            *,
            bypass_cache: bool = True,  # noqa: ARG001
        ) -> Any:
            kc_api.sync_down(params)
            rb = _enterprise_sidecar_record(params, "", title=title)
            if (
                rb is None
                or rb[0] != target_uid
                or rb[1].get("title") != title
                or not _enterprise_sidecar_notes_match(rb[1], expected_doc)
            ):
                raise CapabilityError(reason=f"{entity_label} create readback verification failed")
            return params

        execute_sealed_operation(
            create_authority,
            scope=scope,
            params=params,
            lease=create_lease,
            readback=_readback_sidecar,
            observed_revision="create",
            uid_ref=title,
            resource_type="general",
        )
        return True
    except ManifestError:
        return False


def _apply_enterprise_ownership_markers(
    provisional: dict[str, Any],
    params: Any,
    manifest_name: str,
) -> dict[str, Any]:
    """Attach ownership markers from the admin-vault sidecar index onto discovered rows."""
    clean_manifest = (manifest_name or "").strip() or "keeper-enterprise"
    index = _load_enterprise_ownership_index(params, clean_manifest)
    for block in ("nodes", "roles", "teams", "users"):
        entries = index.get(block) or {}
        if not entries:
            continue
        by_id: dict[str, dict[str, Any]] = {}
        for key, entry in entries.items():
            key_str = str(key or "").strip()
            if not _is_valid_enterprise_sidecar_entry(
                key_str,
                entry,
                block=block,
                params=params,
                manifest_name=clean_manifest,
            ):
                continue
            by_id[key_str] = dict(entry["marker"])
        for row in provisional.get(block) or []:
            if not isinstance(row, dict) or row.get("marker"):
                continue
            kuid = str(row.get("keeper_uid") or "").strip()
            matched = by_id.get(kuid)
            if matched is not None:
                marker_copy = dict(matched)
                if row.get("uid_ref"):
                    marker_copy["uid_ref"] = str(row["uid_ref"])
                row["marker"] = marker_copy
    return provisional


_SCIM_STRUCTURAL_BLOCK_MAP: dict[str, tuple[str, str]] = {
    "scim_node": ("nodes", "node_id"),
    "scim_role": ("roles", "role_id"),
    "scim_team": ("teams", "team_uid"),
    "scim_user": ("users", "enterprise_user_id"),
}


def _persist_scim_structural_binding(
    params: Any,
    *,
    manifest_name: str,
    resource_type: str,
    uid_ref: str,
    native_id: str,
    parent_id: str,
    display_name: str,
) -> None:
    """Persist durable SCIM structural native-ID binding in the enterprise sidecar (C328)."""
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._write_leases import params_tenant_context

    mapping = _SCIM_STRUCTURAL_BLOCK_MAP.get(resource_type)
    if mapping is None:
        raise CapabilityError(
            reason=f"Unsupported SCIM structural resource_type for sidecar binding: {resource_type!r}",
            uid_ref=uid_ref,
            resource_type=resource_type,
        )
    block, _id_field = mapping
    clean_native_id = str(native_id or "").strip()
    clean_uid_ref = str(uid_ref or "").strip()
    clean_manifest = (manifest_name or "").strip() or "keeper-enterprise"
    clean_parent_id = str(parent_id or "").strip()
    if not clean_native_id or not clean_uid_ref:
        raise CapabilityError(
            reason=(
                f"SCIM {resource_type} sidecar binding requires exact native_id and uid_ref "
                f"(got native_id={clean_native_id!r}, uid_ref={clean_uid_ref!r}) (C328)"
            ),
            uid_ref=clean_uid_ref,
            resource_type=resource_type,
        )

    tenant_id, mc_context_id = params_tenant_context(params)
    eid = _enterprise_sidecar_enterprise_id(params)
    try:
        managed = _load_enterprise_ownership_index(params, clean_manifest)
    except CapabilityError as exc:
        raise CapabilityError.from_command(
            family="keeper-scim.v1",
            reason=(
                f"SCIM {resource_type} sidecar binding failed after creating native ID "
                f"[{block}:{clean_native_id}]: {exc.reason}; partial effect remains (C328)"
            ),
            uid_ref=clean_uid_ref,
            resource_type=resource_type,
            next_action=(
                f"inspect live enterprise {block} native ID {clean_native_id} and admin-vault "
                "sidecar before re-planning"
            ),
        ) from exc

    block_map = managed.setdefault(block, {})
    marker = encode_marker(
        uid_ref=clean_uid_ref,
        manifest=clean_manifest,
        resource_type=resource_type,
        last_applied_at="",
    )
    block_map[clean_native_id] = {
        "uid_ref": clean_uid_ref,
        "keeper_uid": clean_native_id,
        "native_id": clean_native_id,
        "parent_id": clean_parent_id,
        "resource_type": resource_type,
        "tenant_id": tenant_id,
        "mc_context_id": mc_context_id,
        "enterprise_id": eid,
        "manifest": clean_manifest,
        "name": str(display_name or "").strip(),
        "marker": marker,
    }
    if not _save_enterprise_ownership_index(params, clean_manifest, managed):
        raise CapabilityError.from_command(
            family="keeper-scim.v1",
            reason=(
                f"SCIM {resource_type} sidecar binding persistence was not verified; partial or "
                f"uncertain effect for native IDs [{block}:{clean_native_id}]; inspect vault before "
                "re-planning (C328)"
            ),
            uid_ref=clean_uid_ref,
            resource_type=resource_type,
            next_action=(
                f"inspect live enterprise {block} native ID {clean_native_id} and admin-vault "
                "sidecar before re-planning"
            ),
        )


def _attach_scim_structural_bindings(
    snapshot: dict[str, list[dict[str, Any]]],
    params: Any,
    manifest_name: str,
) -> dict[str, list[dict[str, Any]]]:
    """Attach verified sidecar ``uid_ref`` bindings to live SCIM structural rows (C328).

    Only binds when the sidecar is single/owned/unshared, top-level ``enterprise_id``
    and ``manifest`` match, entry immutable tuple ``(tenant_id, mc_context_id,
    manifest, resource_type, uid_ref)`` matches, and the live row's exact native ID
    matches. Corrupt/missing/mismatched bindings leave rows unbound (``CONFLICT``).
    """
    import json

    from keeper_manifest.providers._write_leases import params_tenant_context

    record_cache = getattr(params, "record_cache", None)
    if not isinstance(record_cache, Mapping):
        return snapshot
    clean_manifest = (manifest_name or "").strip() or "keeper-enterprise"
    selected = _enterprise_sidecar_record(params, clean_manifest)
    if selected is None:
        return snapshot
    notes = selected[1].get("notes")
    if not isinstance(notes, str) or not notes.strip():
        return snapshot
    try:
        parsed = json.loads(notes)
    except (ValueError, TypeError):
        return snapshot
    if not isinstance(parsed, Mapping):
        return snapshot

    tenant_id, mc_context_id = params_tenant_context(params)
    eid = _enterprise_sidecar_enterprise_id(params)
    doc_eid = parsed.get("enterprise_id")
    doc_manifest = parsed.get("manifest")
    if doc_eid is not None and str(doc_eid).strip() != eid:
        return snapshot
    if doc_manifest is not None and str(doc_manifest).strip() != clean_manifest:
        return snapshot
    managed = parsed.get("managed")
    if not isinstance(managed, Mapping):
        return snapshot

    rt_by_block = {
        block: (rt, id_field) for rt, (block, id_field) in _SCIM_STRUCTURAL_BLOCK_MAP.items()
    }
    for block, (expected_rt, id_field) in rt_by_block.items():
        raw_entries = managed.get(block)
        if not isinstance(raw_entries, Mapping):
            continue
        by_native_id: dict[str, tuple[str, str]] = {}
        uid_ref_counts: dict[str, int] = {}
        for key, entry in raw_entries.items():
            if not isinstance(entry, Mapping):
                continue
            key_str = str(key or "").strip()
            entry_native = str(entry.get("native_id") or "").strip()
            entry_kuid = str(entry.get("keeper_uid") or "").strip()
            entry_uref = str(entry.get("uid_ref") or "").strip()
            entry_rt = str(entry.get("resource_type") or "").strip()
            entry_tenant = str(entry.get("tenant_id") or "").strip()
            entry_mc = str(entry.get("mc_context_id") or "").strip()
            entry_eid = str(entry.get("enterprise_id") or "").strip()
            entry_manifest = str(entry.get("manifest") or "").strip()
            if (
                not key_str
                or not entry_uref
                or entry_native != key_str
                or entry_kuid != key_str
                or entry_rt != expected_rt
                or entry_tenant != tenant_id
                or entry_mc != mc_context_id
                or entry_eid != eid
                or entry_manifest != clean_manifest
            ):
                continue
            entry_parent = str(entry.get("parent_id") or "").strip()
            by_native_id[key_str] = (entry_uref, entry_parent)
            uid_ref_counts[entry_uref] = uid_ref_counts.get(entry_uref, 0) + 1
        for row in snapshot.get(block) or []:
            if not isinstance(row, dict) or row.get("uid_ref"):
                continue
            live_id = str(row.get(id_field) or "").strip()
            if not live_id:
                continue
            bound = by_native_id.get(live_id)
            if bound is None:
                continue
            bound_uref, bound_parent = bound
            if uid_ref_counts.get(bound_uref) != 1:
                continue
            row["uid_ref"] = bound_uref
            if bound_parent:
                row["_sidecar_parent_id"] = bound_parent
    return snapshot


def _sync_enterprise_ownership_sidecar_index(
    plan: Any,
    ctx: Any,
    outcomes: list[Any],
    *,
    strip_node_ref: Any,
) -> None:
    """Persist managed enterprise node/role/team/user ownership in admin-vault sidecar."""
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._write_leases import params_tenant_context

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
    except (CapabilityError, AttributeError):
        return
    manifest_name = (
        (plan.manifest_name or "").strip()
        or (getattr(ctx, "manifest_name", None) or "").strip()
        or "keeper-enterprise"
    )
    managed = _load_enterprise_ownership_index(params, manifest_name)
    eid = _enterprise_sidecar_enterprise_id(params)
    tenant_id, mc_context_id = params_tenant_context(params)
    created_by_block = getattr(ctx, "created_ids_by_block", None) or {}
    adopted_by_block = getattr(ctx, "adopted_ids_by_block", None) or {}
    adopt_active = getattr(ctx, "adopt", False) is True
    enterprise = getattr(params, "enterprise", None)
    if not isinstance(enterprise, Mapping):
        enterprise = {}

    rt_to_block = {
        "enterprise_node": ("nodes", "node_id"),
        "enterprise_role": ("roles", "role_id"),
        "enterprise_team": ("teams", "team_uid"),
        "enterprise_user": ("users", "enterprise_user_id"),
    }
    for change in mutated:
        block, id_field = rt_to_block[change.resource_type]
        block_map = managed.setdefault(block, {})
        if change.kind is ChangeKind.DELETE:
            target_id = str(change.keeper_uid or "").strip()
            if not target_id:
                raise CapabilityError("Enterprise sidecar delete requires an exact native UID")
            for k in list(block_map):
                entry = block_map[k]
                if k == target_id and str(entry.get("keeper_uid") or "") == target_id:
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
        matching_outcomes = [
            o for o in outcomes if o.uid_ref == change.uid_ref and o.action == change.kind.value
        ]
        kuid = str(change.keeper_uid or "").strip()
        if change.kind is ChangeKind.CREATE:
            if (
                len(matching_outcomes) != 1
                or not matching_outcomes[0].accepted
                or not matching_outcomes[0].observed
                or not matching_outcomes[0].keeper_uid
            ):
                raise CapabilityError("Enterprise sidecar create requires one native outcome UID")
            outcome_uid = str(matching_outcomes[0].keeper_uid).strip()
            if kuid and kuid != outcome_uid:
                raise CapabilityError("Enterprise sidecar create native UID disagrees with plan")
            kuid = outcome_uid
        matches = [
            row
            for row in enterprise.get(block) or []
            if isinstance(row, Mapping) and kuid and str(row.get(id_field)) == kuid
        ]
        if not kuid or len(matches) != 1:
            raise CapabilityError(
                "Enterprise sidecar requires unambiguous exact native UID readback"
            )
        if change.kind is ChangeKind.UPDATE:
            already_owned = _is_valid_enterprise_sidecar_entry(
                kuid,
                block_map.get(kuid),
                block=block,
                params=params,
                manifest_name=manifest_name,
            )
            created_in_run = kuid in (created_by_block.get(block) or ())
            adopted_in_run = (
                adopt_active
                and change.reason == "adoption: write ownership marker"
                and kuid in (adopted_by_block.get(block) or ())
            )
            if not (already_owned or created_in_run or adopted_in_run):
                raise CapabilityError(
                    reason=(
                        f"Refusing to claim ownership of unowned {change.resource_type} "
                        f"{kuid!r} on UPDATE"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                )
        marker = encode_marker(
            uid_ref=str(change.uid_ref or kuid),
            manifest=manifest_name,
            resource_type=change.resource_type,
            last_applied_at="",
        )
        block_map[kuid] = {
            "uid_ref": str(change.uid_ref or kuid),
            "keeper_uid": kuid,
            "native_id": kuid,
            "resource_type": change.resource_type,
            "manifest": manifest_name,
            "enterprise_id": eid,
            "tenant_id": tenant_id,
            "mc_context_id": mc_context_id,
            "name": display_name,
            "marker": marker,
        }

    if not _save_enterprise_ownership_index(params, manifest_name, managed):
        affected_ids: list[str] = []
        for change in mutated:
            block, _id_field = rt_to_block[change.resource_type]
            cid = str(change.keeper_uid or "").strip()
            if not cid and change.kind is ChangeKind.CREATE:
                matches_out = [
                    o
                    for o in outcomes
                    if o.uid_ref == change.uid_ref and o.action == change.kind.value
                ]
                if len(matches_out) == 1 and matches_out[0].keeper_uid:
                    cid = str(matches_out[0].keeper_uid).strip()
            if cid:
                affected_ids.append(f"{block}:{cid}")
        id_detail = ", ".join(affected_ids) if affected_ids else "unknown"
        raise CapabilityError(
            "Enterprise sidecar persistence was not verified; partial or uncertain effect "
            f"for native IDs [{id_detail}]; inspect vault before re-planning"
        )


def _verify_created_team_uid(
    *,
    change: Any,
    team_name: str,
    rt: str,
    create_result: Any,
    params_after: Any,
    captured_stderr: str,
    pre_team_uids: set[str] | None = None,
) -> str:
    from keeper_manifest.core.errors import CapabilityError

    resolved = create_result.strip() if isinstance(create_result, str) else ""
    ent_after = getattr(params_after, "enterprise", None) if params_after is not None else None
    if isinstance(ent_after, Mapping) and isinstance(ent_after.get("teams"), list):
        if resolved:
            matched_teams = [
                row
                for row in ent_after["teams"]
                if isinstance(row, Mapping) and str(row.get("team_uid") or "") == resolved
            ]
        elif pre_team_uids is not None:
            # Commander versions may create a team without returning a bare str UID.
            # Only accept an unambiguous single newly created UID matching team_name.
            matched_teams = [
                row
                for row in ent_after["teams"]
                if isinstance(row, Mapping)
                and str(row.get("team_uid") or "").strip()
                and str(row.get("team_uid") or "").strip() not in pre_team_uids
                and str(row.get("name") or "") == team_name
            ]
            if len(matched_teams) == 1:
                resolved = str(matched_teams[0]["team_uid"]).strip()
        else:
            matched_teams = []
        if len(matched_teams) != 1 or not resolved:
            err_hint = captured_stderr.strip() or "Commander returned without creating the team"
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-team",
                reason=(
                    f"Enterprise team create for {team_name!r} did not materialize in "
                    f"enterprise teams: {err_hint}"
                ),
                uid_ref=change.uid_ref or "",
                next_action="inspect enterprise state before re-planning; no name-based adoption",
            )
        return resolved
    raise CapabilityError.from_command(
        family=rt,
        command="enterprise-team",
        reason="Enterprise team create did not materialize with exact native UID readback",
        uid_ref=change.uid_ref or "",
        next_action="inspect enterprise state before re-planning; no name-based adoption",
    )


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
    except (ImportError, AttributeError, TypeError, ValueError, CapabilityError):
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
