"""Pure helper constants and functions for the PAM-core Commander handler."""

from __future__ import annotations

import json
import os
import re
from collections import deque
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import (
    CapabilityError,
)
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.providers._commander_cli_helpers import (
    _normalize_subfolder_path,
    _record_from_get,
)

_PAM_EXTEND_BATCH_SIZE_ENV = "KEEPER_MANIFEST_PAM_EXTEND_BATCH_SIZE"
_DEFAULT_PAM_EXTEND_BATCH_SIZE = 25
_PAM_EXTEND_USERS_BATCH_SIZE = 50
_VAULT_UID_22_RE = re.compile(r"^[A-Za-z0-9_\-]{22}$")
_THROTTLE_ERROR_MARKERS = ("403", "429", "too many requests", "rate limit", "throttl")
_SUBFOLDER_ENTRY_TYPES = frozenset({"folder", "shared_folder_folder", "shared_folder"})


def _pam_extend_batch_size() -> int:
    raw = os.environ.get(_PAM_EXTEND_BATCH_SIZE_ENV)
    if raw is None or not raw.strip():
        return _DEFAULT_PAM_EXTEND_BATCH_SIZE
    try:
        return max(0, int(raw.strip()))
    except ValueError:
        return _DEFAULT_PAM_EXTEND_BATCH_SIZE


def _is_throttle_error(exc: Exception) -> bool:
    text = f"{type(exc).__name__}: {exc}".lower()
    if isinstance(exc, CapabilityError):
        ctx = exc.context or {}
        text += " " + str(ctx.get("stderr") or "").lower()
        text += " " + str(ctx.get("stdout") or "").lower()
    return any(marker in text for marker in _THROTTLE_ERROR_MARKERS)


def _is_default_provider_method(bound_or_fn: Any, expected_func: Any) -> bool:
    if bound_or_fn is None:
        return False
    return getattr(bound_or_fn, "__func__", None) is expected_func


def _is_default_run_cmd_fn(run_cmd_attr: Any) -> bool:
    from keeper_manifest.providers._commander_mixins.transport import _TransportMixin

    return _is_default_provider_method(run_cmd_attr, _TransportMixin._run_cmd)


def _is_default_write_marker_fn(write_marker_attr: Any) -> bool:
    from keeper_manifest.providers._commander_mixins.vault import _VaultMixin

    return _is_default_provider_method(write_marker_attr, _VaultMixin._write_marker)


def _manifest_subfolder_paths_by_ref(manifest: Mapping[str, Any]) -> dict[str, str]:
    """Map each declared ``uid_ref`` to its effective relative ``subfolder_path``."""
    out: dict[str, str] = {}
    if not isinstance(manifest, Mapping):
        return out
    shared_folders = manifest.get("shared_folders")
    default_res_sub = ""
    default_usr_sub = ""
    if isinstance(shared_folders, Mapping):
        res_sf = shared_folders.get("resources")
        usr_sf = shared_folders.get("users")
        if isinstance(res_sf, Mapping):
            default_res_sub = _normalize_subfolder_path(res_sf.get("subfolder_path"))
        if isinstance(usr_sf, Mapping):
            default_usr_sub = _normalize_subfolder_path(usr_sf.get("subfolder_path"))
    for res in manifest.get("resources") or []:
        if not isinstance(res, Mapping):
            continue
        res_ref = str(res.get("uid_ref") or res.get("title") or "")
        res_sub = _normalize_subfolder_path(res.get("subfolder_path")) or default_res_sub
        if res_ref and res_sub:
            out[res_ref] = res_sub
        for usr in res.get("users") or []:
            if not isinstance(usr, Mapping):
                continue
            usr_ref = str(usr.get("uid_ref") or usr.get("title") or "")
            usr_sub = _normalize_subfolder_path(usr.get("subfolder_path")) or default_usr_sub
            if usr_ref and usr_sub:
                out[usr_ref] = usr_sub
    for usr in manifest.get("users") or []:
        if not isinstance(usr, Mapping):
            continue
        usr_ref = str(usr.get("uid_ref") or usr.get("title") or "")
        usr_sub = _normalize_subfolder_path(usr.get("subfolder_path")) or default_usr_sub
        if usr_ref and usr_sub:
            out[usr_ref] = usr_sub
    return out


def _resolve_target_folder_uid_from_cache(
    params: Any,
    root_folder_uid: str | None,
    subfolder_path: str,
) -> str | None:
    """Resolve ``root_folder_uid`` + relative ``subfolder_path`` via Commander folder caches."""
    if not root_folder_uid:
        return None
    norm = _normalize_subfolder_path(subfolder_path)
    if not norm:
        return root_folder_uid
    if params is None:
        return None
    from keeper_manifest.providers._commander.pam_fast_batch import (  # noqa: PLC0415
        _build_subfolder_index,
    )

    index = _build_subfolder_index(params)
    current = root_folder_uid
    for seg in norm.split("/"):
        nxt = index.get((current, seg))
        if not nxt:
            return None
        current = nxt
    return current


def _disambiguate_post_apply_matches(
    matches: list[LiveRecord],
    *,
    change: Change,
    expected_folder_uid: str | None = None,
    created_uid: str | None = None,
) -> list[LiveRecord]:
    """Narrow duplicate-title post-apply matches using unambiguous signals (P6).

    Order of preference:
      0. Known exact keeper_uid (from fast-batch creation or UPDATE change).
      1. Existing ownership marker whose ``uid_ref == change.uid_ref``.
      2. Matching target ``folder_uid`` (resolves cross-folder duplicate titles).
      3. Single unmarked newly created record when all other candidates carry
         markers owned by different ``uid_ref`` handles.

    If multiple unmarked or ambiguous candidates remain, returns the original
    list unchanged so the caller still raises :class:`CollisionError`.
    """
    if len(matches) <= 1:
        return matches

    exact_uid = created_uid or (change.keeper_uid or "")
    if exact_uid:
        uid_hits = [m for m in matches if m.keeper_uid == exact_uid]
        if len(uid_hits) == 1:
            return uid_hits

    if change.uid_ref:
        marker_hits = [m for m in matches if (m.marker or {}).get("uid_ref") == change.uid_ref]
        if len(marker_hits) == 1:
            return marker_hits

    candidates = list(matches)
    if expected_folder_uid:
        folder_hits = [m for m in candidates if m.folder_uid == expected_folder_uid]
        if len(folder_hits) == 1:
            return folder_hits
        if folder_hits:
            candidates = folder_hits

    if change.uid_ref:
        other_marked = [
            m
            for m in candidates
            if (m.marker or {}).get("uid_ref") and (m.marker or {}).get("uid_ref") != change.uid_ref
        ]
        if other_marked:
            unmarked = [m for m in candidates if not m.marker]
            if len(unmarked) == 1:
                return unmarked

    return matches


def _discover_folder_tree_in_memory(
    params: Any,
    root_folder_uids: list[str],
) -> list[LiveRecord] | None:
    """Fast-path recursive folder discover using synced ``params`` caches (zero per-record RPCs).

    Returns ``None`` if caches are incomplete so the caller cleanly falls back to
    Commander ``ls`` / ``get`` commands.
    """
    rec_cache = getattr(params, "record_cache", None)
    subfolder_records = getattr(params, "subfolder_record_cache", None)
    subfolder_cache = getattr(params, "subfolder_cache", None)
    if (
        not isinstance(rec_cache, Mapping)
        or not rec_cache
        or not isinstance(subfolder_records, Mapping)
        or not isinstance(subfolder_cache, Mapping)
    ):
        return None
    if not any(uid in subfolder_records or uid in subfolder_cache for uid in root_folder_uids):
        return None

    # Build parent -> child folder index once so BFS traversal is O(F).
    # Commander stores top-level `shared_folder_folder` entries in `subfolder_cache`
    # with `parent_uid=None` and links them via `shared_folder_uid` (and also lists
    # child UIDs under `folder_cache[uid].subfolders`). Read all three so nested
    # shared-folder subtrees are never skipped.
    children_by_parent: dict[str, list[str]] = {}
    for sf_uid, sf_node in subfolder_cache.items():
        if not sf_uid:
            continue
        sf_uid_s = str(sf_uid)
        parent = (
            sf_node.get("parent_uid")
            if isinstance(sf_node, Mapping)
            else getattr(sf_node, "parent_uid", None)
        )
        if not parent:
            parent = (
                sf_node.get("shared_folder_uid")
                if isinstance(sf_node, Mapping)
                else getattr(sf_node, "shared_folder_uid", None)
            )
        if parent and str(parent) != sf_uid_s:
            children_by_parent.setdefault(str(parent), []).append(sf_uid_s)

    folder_cache = getattr(params, "folder_cache", None)
    if isinstance(folder_cache, Mapping):
        for f_uid, f_node in folder_cache.items():
            if not f_uid:
                continue
            f_uid_s = str(f_uid)
            subfolders = (
                f_node.get("subfolders")
                if isinstance(f_node, Mapping)
                else getattr(f_node, "subfolders", None)
            )
            if isinstance(subfolders, (list, set, tuple)):
                bucket = children_by_parent.setdefault(f_uid_s, [])
                for child_uid in subfolders:
                    child_s = str(child_uid or "")
                    if child_s and child_s != f_uid_s and child_s not in bucket:
                        bucket.append(child_s)

    records: list[LiveRecord] = []
    seen_uids: set[str] = set()
    visited_folders: set[str] = set()
    queue: deque[str] = deque(root_folder_uids)

    while queue:
        fuid = queue.popleft()
        if not fuid or fuid in visited_folders:
            continue
        visited_folders.add(fuid)

        for child_uid in children_by_parent.get(fuid, ()):
            if child_uid not in visited_folders:
                queue.append(child_uid)

        for rec_uid_raw in subfolder_records.get(fuid) or ():
            rec_uid = str(rec_uid_raw)
            if not rec_uid or rec_uid in seen_uids:
                continue
            seen_uids.add(rec_uid)
            cached = rec_cache.get(rec_uid)
            if not isinstance(cached, Mapping):
                return None
            raw_data = cached.get("data_unencrypted")
            if raw_data is None:
                return None
            try:
                decoded = (
                    raw_data.decode("utf-8")
                    if isinstance(raw_data, (bytes, bytearray))
                    else str(raw_data)
                )
                parsed = json.loads(decoded)
            except Exception:
                return None
            if not isinstance(parsed, dict):
                return None
            item: dict[str, Any] = {
                "record_uid": rec_uid,
                "title": parsed.get("title") or "",
                "type": parsed.get("type") or "",
                "fields": parsed.get("fields") or [],
                "custom": parsed.get("custom") or [],
            }
            if parsed.get("notes"):
                item["notes"] = parsed["notes"]
            listing_entry = {
                "uid": rec_uid,
                "type": "record",
                "name": item["title"],
                "folder_uid": fuid,
            }
            record = _record_from_get(item, listing_entry=listing_entry)
            if record is not None:
                owners_map = getattr(params, "record_owner_cache", None)
                if isinstance(owners_map, Mapping):
                    from dataclasses import replace  # noqa: PLC0415

                    owner_verified = getattr(owners_map.get(rec_uid), "owner", None) is True
                    record = replace(
                        record,
                        owned=owner_verified,
                        payload={**record.payload, "_vault_owner_verified": owner_verified},
                    )
                records.append(record)
    records.sort(key=lambda r: (r.title.casefold(), r.keeper_uid))
    return records


SessionRefresh = Callable[[Callable[[], Any]], Any]
McContext = Callable[[Any, Callable[[Any], Any]], Any]
GetManifestSource = Callable[[], dict[str, Any]]
GetOptionalStr = Callable[[], "str | None"]
SetOptionalStr = Callable[["str | None"], None]
GetProviderAttr = Callable[[str], Any]
SetProviderAttr = Callable[[str, Any], None]
NoArgNone = Callable[[], None]
GatewayRows = Callable[[], "list[dict[str, str]]"]
ConfigRows = Callable[[], "list[dict[str, str]]"]
PlanApply = Callable[..., "list[ApplyOutcome]"]
ManifestSourcePredicate = Callable[[object], bool]
DiscoverRecords = Callable[[], "list[LiveRecord]"]
UtcTimestamp = Callable[[], str]
BoolGate = Callable[[], bool]
ToPamImportJson = Callable[[Any], dict[str, Any]]
DetectUnsupportedCapabilities = Callable[..., "list[str]"]
