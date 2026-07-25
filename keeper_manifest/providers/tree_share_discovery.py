"""Parse Commander ``tree --format=json`` share permissions (release tip / future tags).

Maps classic + NSF folder nodes into ACL dicts compatible with
``_discover_shared_folder_acl`` consumers (``users`` / ``teams`` with
``manage_records`` / ``manage_users``).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

_CLASSIC_MU = "MU"
_CLASSIC_MR = "MR"
_OWNER = "OW"


def parse_tree_json_payload(raw: str | bytes | dict[str, Any]) -> dict[str, Any]:
    """Normalize Commander tree JSON (single tree or ``{\"trees\": [...]}``)."""
    if isinstance(raw, dict):
        payload = raw
    else:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
        loaded = json.loads(text)
        if not isinstance(loaded, dict):
            raise ValueError("tree JSON root must be an object")
        payload = loaded
    if "tree" in payload:
        return payload
    trees = payload.get("trees")
    if isinstance(trees, list) and trees:
        first = trees[0]
        if isinstance(first, dict) and "tree" in first:
            return first
        if isinstance(first, dict):
            return {"tree": first}
    raise ValueError("tree JSON missing 'tree' root")


def iter_share_folder_nodes(payload: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Yield classic ``shared_folder`` and NSF ``nested_share_folder`` nodes with UIDs."""
    root = payload.get("tree")
    if not isinstance(root, dict):
        return
    stack: list[dict[str, Any]] = [root]
    while stack:
        node = stack.pop()
        kind = str(node.get("kind") or "")
        uid = node.get("uid")
        if kind in {"shared_folder", "nested_share_folder"} and isinstance(uid, str) and uid:
            yield node
        children = node.get("children")
        if isinstance(children, list):
            for child in reversed(children):
                if isinstance(child, dict):
                    stack.append(child)


def acl_from_tree_share_node(node: dict[str, Any]) -> dict[str, Any]:
    """Convert one tree node ``share_permissions`` blob into get-style ACL dict."""
    share = node.get("share_permissions")
    if not isinstance(share, dict):
        return {"users": [], "teams": [], "records": [], "default": {}}

    kind = str(node.get("kind") or "")
    users: list[dict[str, Any]] = []
    teams: list[dict[str, Any]] = []

    for entry in share.get("users") or []:
        if not isinstance(entry, dict):
            continue
        email = str(entry.get("email") or entry.get("username") or "").strip()
        perms = _perm_list(entry.get("permissions"))
        if not email:
            continue
        if kind == "nested_share_folder":
            # NSF roles are not classic MU/MR; expose membership for discovery.
            users.append(
                {
                    "username": email,
                    "user_email": email,
                    "manage_records": _OWNER in perms or "FM" in perms or "CM" in perms,
                    "manage_users": _OWNER in perms or "FM" in perms or "SM" in perms,
                    "nsf_permissions": perms,
                }
            )
        else:
            users.append(
                {
                    "username": email,
                    "user_email": email,
                    "manage_records": _CLASSIC_MR in perms,
                    "manage_users": _CLASSIC_MU in perms,
                }
            )

    for entry in share.get("teams") or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        team_uid = str(entry.get("uid") or entry.get("team_uid") or "").strip()
        perms = _perm_list(entry.get("permissions"))
        if not name and not team_uid:
            continue
        row: dict[str, Any] = {
            "name": name or team_uid,
            "manage_records": _CLASSIC_MR in perms or "FM" in perms or "CM" in perms,
            "manage_users": _CLASSIC_MU in perms or "FM" in perms or "SM" in perms,
        }
        if team_uid:
            row["team_uid"] = team_uid
        if kind == "nested_share_folder":
            row["nsf_permissions"] = perms
        teams.append(row)

    user_defaults = _perm_list(share.get("user_permissions"))
    record_defaults = _perm_list(share.get("record_permissions"))
    return {
        "users": users,
        "teams": teams,
        "records": [],
        "default": {
            "manage_records": _CLASSIC_MR in user_defaults,
            "manage_users": _CLASSIC_MU in user_defaults,
            "can_edit": "CE" in record_defaults,
            "can_share": "CS" in record_defaults,
        },
        "source": "tree --format=json",
        "folder_kind": kind,
    }


def build_acl_index_from_tree_json(raw: str | bytes | dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return ``{folder_uid: acl_dict}`` from a tree JSON payload."""
    payload = parse_tree_json_payload(raw)
    index: dict[str, dict[str, Any]] = {}
    for node in iter_share_folder_nodes(payload):
        uid = str(node["uid"])
        index[uid] = acl_from_tree_share_node(node)
    return index


def normalize_nsf_get_team_permissions(
    team_permissions: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Prefer team UID + name from ``nsf-get`` ``team_permissions`` JSON (KC-1354)."""
    rows: list[dict[str, Any]] = []
    if not team_permissions:
        return rows
    for entry in team_permissions:
        if not isinstance(entry, dict):
            continue
        team_uid = str(entry.get("team_uid") or entry.get("uid") or "").strip()
        name = str(entry.get("name") or entry.get("team_name") or "").strip()
        if not team_uid and not name:
            continue
        rows.append(
            {
                "team_uid": team_uid or None,
                "name": name or team_uid,
                "manage_records": bool(entry.get("manage_records", False)),
                "manage_users": bool(entry.get("manage_users", False)),
            }
        )
    return rows


def _perm_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [p.strip() for p in value.replace("|", ",").split(",") if p.strip()]
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_perm_list(item))
        return out
    return [str(value)]


__all__ = [
    "acl_from_tree_share_node",
    "build_acl_index_from_tree_json",
    "iter_share_folder_nodes",
    "normalize_nsf_get_team_permissions",
    "parse_tree_json_payload",
]
