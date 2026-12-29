"""Immutable startup scope lease and drift enforcement for provider gateways."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from keeper_manifest.providers._write_leases import params_tenant_context

_MAX_FOLDER_PARENT_DEPTH = 64
_CANONICAL_NATIVE_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_VALID_WITNESS_TARGET_KINDS: frozenset[str] = frozenset(
    {"record", "folder", "drive_record", "drive_folder"}
)
_TYPED_WITNESS_TARGET_KIND = "typed"
_FOLDER_SCOPE_MODE_CREATE_IN_PIN = "create_in_pin"
_FOLDER_SCOPE_MODE_TARGET_IN_PIN = "target_in_pin"
_FOLDER_SCOPE_MODE_BATCH_TARGETS_IN_PIN = "batch_targets_in_pin"
_FOLDER_SCOPE_MODE_NON_FOLDER_SCOPED = "non_folder_scoped"
_VALID_WITNESS_EXECUTION_MODES: frozenset[str] = frozenset(
    {
        _FOLDER_SCOPE_MODE_CREATE_IN_PIN,
        _FOLDER_SCOPE_MODE_TARGET_IN_PIN,
        _FOLDER_SCOPE_MODE_BATCH_TARGETS_IN_PIN,
        _FOLDER_SCOPE_MODE_NON_FOLDER_SCOPED,
    }
)


def _normalize_optional_id(raw: Any) -> str | None:
    if raw is None:
        return None
    text = str(raw).strip()
    return text if text else None


def _live_enterprise_id(params: Any) -> str | None:
    return _normalize_optional_id(getattr(params, "enterprise_id", None))


def _live_active_mc_id(params: Any) -> str | None:
    """Return Commander's active MSP MC ID if set, checking both module state and params."""
    msp_mod = sys.modules.get("keepercommander.commands.msp")
    if msp_mod is not None:
        mod_mc = _normalize_optional_id(getattr(msp_mod, "current_mc_id", None))
        if mod_mc is not None:
            return mod_mc
    for attr in ("mc_enterprise_id", "managed_company_id", "mc_context_id"):
        val = _normalize_optional_id(getattr(params, attr, None))
        if val is not None:
            return val
    return None


@dataclass(frozen=True)
class ImmutableStartupScope:
    """Immutable tenant/MC/folder scope captured at startup before manifest effects.

    Manifest-supplied identifiers (``folder_uid``, ``target_mc``, ``tenant_id``,
    ``mc_context_id``) may never expand a startup scope beyond these bounds.
    """

    tenant_id: str
    mc_context_id: str
    startup_folder_uid: str | None = None
    allowed_target_mcs: frozenset[str] = field(default_factory=frozenset)
    enterprise_id: str | None = None
    active_mc_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not self.tenant_id.strip():
            raise ValueError("ImmutableStartupScope requires non-empty tenant_id")
        if not isinstance(self.mc_context_id, str) or not self.mc_context_id.strip():
            raise ValueError("ImmutableStartupScope requires non-empty mc_context_id")
        object.__setattr__(self, "tenant_id", self.tenant_id.strip())
        object.__setattr__(self, "mc_context_id", self.mc_context_id.strip())
        if self.startup_folder_uid is not None:
            if not isinstance(self.startup_folder_uid, str) or not self.startup_folder_uid.strip():
                raise ValueError(
                    "ImmutableStartupScope startup_folder_uid must be None or non-empty string"
                )
            object.__setattr__(self, "startup_folder_uid", self.startup_folder_uid.strip())
        if self.enterprise_id is not None:
            object.__setattr__(self, "enterprise_id", _normalize_optional_id(self.enterprise_id))
        if self.active_mc_id is not None:
            object.__setattr__(self, "active_mc_id", _normalize_optional_id(self.active_mc_id))
        if not isinstance(self.allowed_target_mcs, frozenset):
            raise TypeError("ImmutableStartupScope allowed_target_mcs must be a frozenset")
        cleaned_mcs = frozenset(
            mc.strip() for mc in self.allowed_target_mcs if isinstance(mc, str) and mc.strip()
        )
        if len(cleaned_mcs) != len(self.allowed_target_mcs):
            raise ValueError(
                "ImmutableStartupScope allowed_target_mcs must contain only non-empty strings"
            )
        object.__setattr__(self, "allowed_target_mcs", cleaned_mcs)


def startup_scope_from_params(
    params: Any,
    *,
    startup_folder_uid: str | None = None,
    allowed_target_mcs: frozenset[str] = frozenset(),
) -> ImmutableStartupScope:
    """Build an :class:`ImmutableStartupScope` from active Commander session params."""
    tenant_id, mc_context_id = params_tenant_context(params)
    folder = (
        startup_folder_uid.strip()
        if isinstance(startup_folder_uid, str) and startup_folder_uid.strip()
        else None
    )
    return ImmutableStartupScope(
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        startup_folder_uid=folder,
        allowed_target_mcs=allowed_target_mcs,
        enterprise_id=_live_enterprise_id(params),
        active_mc_id=_live_active_mc_id(params),
    )


def assert_scope_preserved(
    scope: ImmutableStartupScope,
    *,
    params: Any = None,
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
    tenant_id: str | None = None,
    mc_context_id: str | None = None,
) -> None:
    """Fail closed if a target or live session attempts to escape or expand ``scope``."""
    if not isinstance(scope, ImmutableStartupScope):
        raise TypeError("gateway operation requires an ImmutableStartupScope")
    if params is not None:
        live_tenant, live_mc = params_tenant_context(params)
        if live_tenant != scope.tenant_id:
            raise PermissionError(
                "startup scope violation: live session tenant_id does not match "
                "ImmutableStartupScope"
            )
        if live_mc != scope.mc_context_id:
            raise PermissionError(
                "startup scope violation: live session mc_context_id does not match "
                "ImmutableStartupScope"
            )
        live_eid = _live_enterprise_id(params)
        if scope.enterprise_id is not None and live_eid != scope.enterprise_id:
            raise PermissionError(
                "startup scope violation: live session enterprise_id does not match "
                "ImmutableStartupScope"
            )
        live_active_mc = _live_active_mc_id(params)
        if live_active_mc != scope.active_mc_id and not (
            scope.active_mc_id is None and live_active_mc == scope.mc_context_id
        ):
            raise PermissionError(
                "startup scope violation: live active MC context does not match "
                "ImmutableStartupScope"
            )
    if tenant_id is not None:
        if not isinstance(tenant_id, str) or tenant_id.strip() != scope.tenant_id:
            raise PermissionError(
                "startup scope violation: tenant_id does not match ImmutableStartupScope"
            )
    if mc_context_id is not None:
        if not isinstance(mc_context_id, str) or mc_context_id.strip() != scope.mc_context_id:
            raise PermissionError(
                "startup scope violation: mc_context_id does not match ImmutableStartupScope"
            )
    if target_mc is not None:
        if not isinstance(target_mc, str) or not target_mc.strip():
            raise PermissionError("startup scope violation: target_mc must be a non-empty string")
        normalized_mc = target_mc.strip()
        if normalized_mc != scope.mc_context_id and normalized_mc not in scope.allowed_target_mcs:
            raise PermissionError(
                f"startup scope violation: target_mc {normalized_mc!r} is outside "
                "ImmutableStartupScope"
            )
    if target_folder_uid is not None:
        if not isinstance(target_folder_uid, str) or not target_folder_uid.strip():
            raise PermissionError(
                "startup scope violation: target_folder_uid must be a non-empty string"
            )
        normalized_folder = target_folder_uid.strip()
        if scope.startup_folder_uid is not None and normalized_folder != scope.startup_folder_uid:
            raise PermissionError(
                f"startup scope violation: target_folder_uid {normalized_folder!r} escapes "
                f"startup_folder_uid {scope.startup_folder_uid!r}"
            )


def _target_folder_arg(raw_folder: Any, scope: ImmutableStartupScope) -> str | None:
    """Preserve empty/missing ``folder_uid`` for rejection when ``scope`` is folder-pinned."""
    if not isinstance(scope, ImmutableStartupScope):
        raise TypeError("gateway operation requires an ImmutableStartupScope")
    if scope.startup_folder_uid is not None:
        if not isinstance(raw_folder, str) or not raw_folder.strip():
            raise PermissionError(
                "startup scope violation: empty or root folder_uid escapes startup_folder_uid"
            )
        return raw_folder
    return raw_folder or None


def _collect_membership_from_map(
    mapping: Mapping[Any, Any],
    uid: str,
    *,
    label: str,
) -> set[str]:
    """Return every folder UID key in *mapping* containing *uid* (preserving ``''`` root)."""
    parents: set[str] = set()
    for raw_fuid, members in mapping.items():
        if not isinstance(members, (set, frozenset, list, tuple, Mapping)):
            raise PermissionError(
                f"startup scope violation: {label} entry for folder key is invalid"
            )
        if uid in members:
            if not isinstance(raw_fuid, str):
                raise PermissionError(
                    f"startup scope violation: {label} contains non-string folder key"
                )
            parents.add(raw_fuid.strip())
    return parents


def _collect_shared_folder_record_parents(
    sf_cache: Mapping[Any, Any],
    uid: str,
) -> set[str]:
    """Return every shared folder UID in *sf_cache* whose ``records`` list contains *uid*."""
    parents: set[str] = set()
    for raw_sf_uid, sf_entry in sf_cache.items():
        if sf_entry is None:
            continue
        if not isinstance(sf_entry, Mapping):
            raise PermissionError(
                "startup scope violation: shared_folder_cache entry is not a mapping"
            )
        records = sf_entry.get("records")
        if records is None:
            continue
        if not isinstance(records, (list, tuple, set, frozenset)):
            raise PermissionError(
                "startup scope violation: shared_folder_cache records entry is invalid"
            )
        for entry in records:
            r_uid = (
                entry.get("record_uid") or entry.get("uid") if isinstance(entry, Mapping) else entry
            )
            if str(r_uid or "") == uid:
                if not isinstance(raw_sf_uid, str):
                    raise PermissionError(
                        "startup scope violation: shared_folder_cache contains non-string key"
                    )
                parents.add(raw_sf_uid.strip())
    return parents


def _collect_record_parents_classic(params: Any, uid: str) -> set[str]:
    """Collect all live containing folder UIDs for a classic vault record."""
    sub_cache = getattr(params, "subfolder_record_cache", None)
    sf_cache = getattr(params, "shared_folder_cache", None)
    saw_cache = False
    parents: set[str] = set()
    if sub_cache is not None:
        if not isinstance(sub_cache, Mapping):
            raise PermissionError(
                "startup scope violation: subfolder_record_cache is not a mapping"
            )
        saw_cache = True
        parents |= _collect_membership_from_map(sub_cache, uid, label="subfolder_record_cache")
    if sf_cache is not None:
        if not isinstance(sf_cache, Mapping):
            raise PermissionError("startup scope violation: shared_folder_cache is not a mapping")
        saw_cache = True
        parents |= _collect_shared_folder_record_parents(sf_cache, uid)
    if not saw_cache:
        raise PermissionError(
            "startup scope violation: missing live folder membership caches "
            "(subfolder_record_cache / shared_folder_cache)"
        )
    return parents


def _require_canonical_native_uid(raw: Any, *, label: str) -> str:
    """Require an exact 22-character canonical base64url native UID (no whitespace/flags)."""
    if not isinstance(raw, str):
        raise PermissionError(f"startup scope violation: {label} must be a canonical UID string")
    if not raw or raw != raw.strip() or raw.startswith("-"):
        raise PermissionError(
            f"startup scope violation: {label} must be an exact canonical native UID"
        )
    if not _CANONICAL_NATIVE_UID_RE.fullmatch(raw):
        raise PermissionError(
            f"startup scope violation: {label} must be a canonical 22-character native UID"
        )
    try:
        canonical = (
            base64.urlsafe_b64encode(base64.urlsafe_b64decode(raw + "=="))
            .decode("ascii")
            .rstrip("=")
        )
    except Exception as exc:  # noqa: BLE001
        raise PermissionError(
            f"startup scope violation: {label} is not valid canonical base64url"
        ) from exc
    if canonical != raw:
        raise PermissionError(
            f"startup scope violation: {label} is not a canonical 22-character native UID"
        )
    return raw


def _extract_folder_node_type(node: Any) -> str | None:
    """Extract folder node type from ``type`` / ``folder_type``, failing closed on conflict."""
    if isinstance(node, Mapping):
        raw_type = node.get("type")
        raw_folder_type = node.get("folder_type")
    else:
        raw_type = getattr(node, "type", None)
        raw_folder_type = getattr(node, "folder_type", None)
    values: list[str] = []
    for raw in (raw_type, raw_folder_type):
        if raw is None:
            continue
        if not isinstance(raw, str):
            raise PermissionError("startup scope violation: folder_cache node type is not a string")
        cleaned = raw.strip()
        if cleaned:
            values.append(cleaned)
    if len(values) == 2 and values[0] != values[1]:
        raise PermissionError(
            "startup scope violation: folder_cache node type and folder_type disagree"
        )
    return values[0] if values else None


def resolve_ksm_secret_typed_targets(
    params: Any,
    secret_uids: Sequence[str],
) -> tuple[tuple[str, str], ...]:
    """Resolve KSM share target UIDs to typed ``(kind, native_uid)`` pairs from live caches.

    Supports all four Commander KSM secret kinds (``record``, ``folder``,
    ``drive_record``, ``drive_folder``) with Commander ``18.2.1`` parity:

    - Classic ``folder`` requires an authoritative ``shared_folder_cache`` entry
      (matching ``api.is_shared_folder``) and rejects contradictory ``folder_cache``
      node types and ``folder_cache``-only entries.
    - Keeper Drive ``drive_record`` / ``drive_folder`` require authoritative
      ``nested_share_records`` / ``nested_share_folders`` entries while allowing
      Commander ``sync_down`` mirrors (``subfolder_record_cache``, ``record_cache``
      entries tagged ``source='nested_share_folder'``, and ``folder_cache`` nodes
      with ``type='nested_share_folder'``).
    - Rejects non-canonical UIDs, duplicates, orphan nested mirrors, cross-kind
      cache collisions across all pairs of the four kinds, membership disagreement
      between ``nested_share_folder_records`` and ``subfolder_record_cache``,
      non-shared regular folders, and unknown/missing UIDs with
      :class:`PermissionError`.
    """
    if params is None:
        raise PermissionError(
            "startup scope violation: live session params are required to resolve KSM share targets"
        )
    if not secret_uids:
        raise PermissionError(
            "startup scope violation: KSM share target resolution requires non-empty secret_uids"
        )
    rec_cache = getattr(params, "record_cache", None)
    sub_cache = getattr(params, "subfolder_record_cache", None)
    sf_cache = getattr(params, "shared_folder_cache", None)
    folder_cache = getattr(params, "folder_cache", None)
    nsf_rec_cache = getattr(params, "nested_share_records", None)
    nsf_folder_cache = getattr(params, "nested_share_folders", None)
    nsf_folder_rec_cache = getattr(params, "nested_share_folder_records", None)
    caches = (
        ("record_cache", rec_cache),
        ("subfolder_record_cache", sub_cache),
        ("shared_folder_cache", sf_cache),
        ("folder_cache", folder_cache),
        ("nested_share_records", nsf_rec_cache),
        ("nested_share_folders", nsf_folder_cache),
        ("nested_share_folder_records", nsf_folder_rec_cache),
    )
    for attr_name, cache in caches:
        if cache is not None and not isinstance(cache, Mapping):
            raise PermissionError(f"startup scope violation: {attr_name} is not a mapping")
    if all(cache is None for _name, cache in caches):
        raise PermissionError(
            "startup scope violation: live vault caches are required to resolve KSM share targets"
        )

    resolved: list[tuple[str, str]] = []
    seen_uids: set[str] = set()
    for raw_uid in secret_uids:
        uid = _require_canonical_native_uid(raw_uid, label="KSM share target UID")
        if uid in seen_uids:
            raise PermissionError(
                f"startup scope violation: duplicate KSM share target UID {uid!r}"
            )
        seen_uids.add(uid)

        in_nsf_record = isinstance(nsf_rec_cache, Mapping) and uid in nsf_rec_cache
        in_nsf_folder = isinstance(nsf_folder_cache, Mapping) and uid in nsf_folder_cache
        in_nsf_folder_records = bool(
            isinstance(nsf_folder_rec_cache, Mapping)
            and _collect_membership_from_map(
                nsf_folder_rec_cache, uid, label="nested_share_folder_records"
            )
        )

        in_rec_cache = isinstance(rec_cache, Mapping) and uid in rec_cache
        rec_cache_entry = rec_cache[uid] if in_rec_cache else None  # type: ignore[index]
        rec_cache_is_nsf_mirror = (
            isinstance(rec_cache_entry, Mapping)
            and rec_cache_entry.get("source") == "nested_share_folder"
        )
        in_classic_rec_cache = in_rec_cache and not rec_cache_is_nsf_mirror
        in_sub_cache = bool(
            isinstance(sub_cache, Mapping)
            and _collect_membership_from_map(sub_cache, uid, label="subfolder_record_cache")
        )
        in_sf_records = bool(
            isinstance(sf_cache, Mapping) and _collect_shared_folder_record_parents(sf_cache, uid)
        )

        in_sf_cache = isinstance(sf_cache, Mapping) and uid in sf_cache
        in_folder_cache = isinstance(folder_cache, Mapping) and uid in folder_cache
        folder_node_type = (
            _extract_folder_node_type(folder_cache[uid])  # type: ignore[index]
            if in_folder_cache
            else None
        )
        folder_cache_is_nsf_mirror = in_folder_cache and folder_node_type == "nested_share_folder"
        in_classic_folder_cache = in_folder_cache and not folder_cache_is_nsf_mirror

        if rec_cache_is_nsf_mirror and not in_nsf_record:
            raise PermissionError(
                f"startup scope violation: KSM share target {uid!r} has nested_share_folder "
                "mirror in record_cache without nested_share_records entry"
            )
        if folder_cache_is_nsf_mirror and not in_nsf_folder:
            raise PermissionError(
                f"startup scope violation: KSM share target {uid!r} has nested_share_folder "
                "mirror in folder_cache without nested_share_folders entry"
            )

        is_classic_record = (
            in_classic_rec_cache or in_sf_records or (in_sub_cache and not in_nsf_record)
        )
        is_classic_folder = in_sf_cache or in_classic_folder_cache
        is_drive_record = in_nsf_record
        is_drive_folder = in_nsf_folder

        matched_kinds: list[str] = []
        if is_classic_record:
            matched_kinds.append("record")
        if is_classic_folder:
            matched_kinds.append("folder")
        if is_drive_record:
            matched_kinds.append("drive_record")
        if is_drive_folder:
            matched_kinds.append("drive_folder")

        if len(matched_kinds) > 1 or (
            in_nsf_folder_records and not in_nsf_record and matched_kinds
        ):
            raise PermissionError(
                f"startup scope violation: cross-kind cache collision for KSM share target {uid!r}"
            )
        if not matched_kinds:
            raise PermissionError(
                f"startup scope violation: KSM share target {uid!r} is absent from live "
                "record, shared-folder, and nested-share caches"
            )

        kind = matched_kinds[0]
        if kind == "folder":
            if not in_sf_cache:
                if folder_node_type == "shared_folder":
                    raise PermissionError(
                        f"startup scope violation: KSM share target {uid!r} lacks authoritative "
                        "shared_folder_cache entry"
                    )
                raise PermissionError(
                    f"startup scope violation: KSM share target {uid!r} is a non-shared folder "
                    f"(type={folder_node_type!r})"
                )
            if (
                in_folder_cache
                and folder_node_type is not None
                and folder_node_type != "shared_folder"
            ):
                raise PermissionError(
                    f"startup scope violation: KSM share target {uid!r} has conflicting "
                    f"folder_cache type {folder_node_type!r}"
                )
        elif kind == "drive_record":
            if isinstance(nsf_folder_rec_cache, Mapping) and isinstance(sub_cache, Mapping):
                _collect_record_parents_drive(params, uid)

        resolved.append((kind, uid))
    return tuple(resolved)


def _collect_record_parents_drive(params: Any, uid: str) -> set[str]:
    """Collect all live containing folder UIDs for a Keeper Drive record with cross-check."""
    nf_rec_cache = getattr(params, "nested_share_folder_records", None)
    if not isinstance(nf_rec_cache, Mapping):
        raise PermissionError(
            "startup scope violation: Drive nested_share_folder_records cache is missing or invalid"
        )
    nf_parents = _collect_membership_from_map(
        nf_rec_cache, uid, label="nested_share_folder_records"
    )
    sub_cache = getattr(params, "subfolder_record_cache", None)
    if sub_cache is not None:
        if not isinstance(sub_cache, Mapping):
            raise PermissionError(
                "startup scope violation: subfolder_record_cache is not a mapping"
            )
        sub_parents = _collect_membership_from_map(sub_cache, uid, label="subfolder_record_cache")
        if sub_parents != nf_parents:
            raise PermissionError(
                "startup scope violation: Drive nested_share_folder_records and "
                "subfolder_record_cache disagree on live record membership"
            )
    return nf_parents


def _extract_node_next_parent(node: Any, cur: str, *, drive: bool) -> str | None:
    """Extract the next ancestor UID from a folder cache node, or ``None`` if invalid/root."""
    if drive:
        if isinstance(node, Mapping):
            raw_parent = node.get("parent_uid")
        elif hasattr(node, "parent_uid"):
            raw_parent = getattr(node, "parent_uid")
        else:
            return None
        if not isinstance(raw_parent, str):
            return None
        parent = raw_parent.strip()
        return parent if parent else None

    if isinstance(node, Mapping):
        raw_parent = node.get("parent_uid")
        raw_sf = node.get("shared_folder_uid")
    else:
        raw_parent = getattr(node, "parent_uid", None)
        raw_sf = getattr(node, "shared_folder_uid", None)
    if raw_parent is not None:
        if not isinstance(raw_parent, str):
            return None
        parent = raw_parent.strip()
        if parent:
            return parent
        return None
    if raw_sf is not None:
        if not isinstance(raw_sf, str):
            return None
        sf_uid = raw_sf.strip()
        if sf_uid and sf_uid != cur:
            return sf_uid
    return None


def _folder_in_pin_subtree(
    params: Any,
    folder_uid: str,
    pin: str,
    *,
    drive: bool,
) -> bool:
    """Return True iff *folder_uid* equals *pin* or walks cycle-free within depth bound to *pin*."""
    if not isinstance(folder_uid, str):
        return False
    cur = folder_uid.strip()
    if not cur:
        return False
    if cur == pin:
        return True
    cache_attr = "nested_share_folders" if drive else "folder_cache"
    folder_cache = getattr(params, cache_attr, None)
    if not isinstance(folder_cache, Mapping):
        return False
    visited: set[str] = set()
    while True:
        if cur == pin:
            return True
        if cur in visited or len(visited) >= _MAX_FOLDER_PARENT_DEPTH:
            return False
        visited.add(cur)
        if cur not in folder_cache:
            return False
        node = folder_cache[cur]
        next_parent = _extract_node_next_parent(node, cur, drive=drive)
        if next_parent is None:
            return False
        cur = next_parent


def _resolve_unique_child_in_cache(
    folder_cache: Mapping[Any, Any],
    cur_parent: str,
    segment: str,
) -> str | None:
    """Return the unique folder UID under *cur_parent* matching *segment*, else ``None``."""
    matches: list[str] = []
    for fuid, node in folder_cache.items():
        if not isinstance(fuid, str):
            continue
        node_parent = _extract_node_next_parent(node, fuid, drive=False)
        is_root_match = cur_parent == "" and node_parent is None
        is_child_match = cur_parent != "" and node_parent == cur_parent
        if not (is_root_match or is_child_match):
            continue
        node_name = node.get("name") if isinstance(node, Mapping) else getattr(node, "name", None)
        if fuid == segment or str(node_name or "") == segment:
            matches.append(fuid)
    return matches[0] if len(matches) == 1 else None


def _assert_create_folder_path_in_pin(
    folder_path: Any,
    pin: str,
    params: Any,
) -> str:
    """Fail closed if a ``mkdir`` creation path could escape *pin*."""
    if not isinstance(folder_path, str) or not folder_path.strip():
        raise PermissionError(
            "startup scope violation: create folder path must be a non-empty string"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in folder_path):
        raise PermissionError(
            "startup scope violation: create folder path contains control characters"
        )
    if "\\" in folder_path:
        raise PermissionError(
            "startup scope violation: create folder path with backslashes escapes startup_folder_uid"
        )
    clean_path = folder_path.strip()
    is_absolute = clean_path.startswith("/")
    stripped = clean_path[1:] if is_absolute else clean_path
    segments = stripped.split("/")
    if any(not seg or seg in {".", ".."} for seg in segments):
        raise PermissionError(
            "startup scope violation: create folder path traversal escapes startup_folder_uid"
        )
    if is_absolute:
        if len(segments) < 2:
            raise PermissionError(
                "startup scope violation: root create folder path escapes startup_folder_uid"
            )
        folder_cache = getattr(params, "folder_cache", None) if params is not None else None
        if not isinstance(folder_cache, Mapping):
            raise PermissionError(
                "startup scope violation: absolute create folder path requires live folder_cache"
            )
        cur_parent = ""
        for seg in segments[:-1]:
            matched = _resolve_unique_child_in_cache(folder_cache, cur_parent, seg)
            if matched is None:
                raise PermissionError(
                    "startup scope violation: absolute create folder path parent could not be "
                    "unambiguously resolved inside startup_folder_uid"
                )
            cur_parent = matched
        if not _folder_in_pin_subtree(params, cur_parent, pin, drive=False):
            raise PermissionError(
                "startup scope violation: absolute create folder path parent escapes "
                "startup_folder_uid"
            )
        return clean_path
    if len(segments) == 1:
        return clean_path
    if segments[0] != pin:
        raise PermissionError(
            "startup scope violation: multi-segment create folder path must start with "
            "startup_folder_uid"
        )
    if len(segments) > 2:
        folder_cache = getattr(params, "folder_cache", None) if params is not None else None
        if not isinstance(folder_cache, Mapping):
            raise PermissionError(
                "startup scope violation: nested create folder path requires live folder_cache"
            )
        cur_parent = pin
        for seg in segments[1:-1]:
            matched = _resolve_unique_child_in_cache(folder_cache, cur_parent, seg)
            if matched is None or not _folder_in_pin_subtree(params, matched, pin, drive=False):
                raise PermissionError(
                    "startup scope violation: nested create folder path parent could not be "
                    "unambiguously verified inside startup_folder_uid"
                )
            cur_parent = matched
    return clean_path


def _verify_single_witness_target(
    params: Any,
    pin: str,
    target_kind: str,
    uid: str,
    clean_declared_target: str | None,
) -> set[str]:
    """Verify one typed ``(target_kind, uid)`` witness target inside *pin*."""
    drive = target_kind in {"drive_record", "drive_folder"}
    is_folder_target = target_kind in {"folder", "drive_folder"}
    if is_folder_target:
        cache_attr = "nested_share_folders" if drive else "folder_cache"
        folder_cache = getattr(params, cache_attr, None)
        if not isinstance(folder_cache, Mapping):
            raise PermissionError(
                f"startup scope violation: live {cache_attr} cache is missing or invalid"
            )
        if uid == pin:
            parents: set[str] = {pin}
        else:
            if uid not in folder_cache or not _folder_in_pin_subtree(params, uid, pin, drive=drive):
                raise PermissionError(
                    f"startup scope violation: target folder {uid!r} is not proven "
                    f"inside startup_folder_uid {pin!r}"
                )
            direct_parent = _extract_node_next_parent(folder_cache[uid], uid, drive=drive)
            if not direct_parent:
                raise PermissionError(
                    f"startup scope violation: target folder {uid!r} lacks a verified parent "
                    f"inside startup_folder_uid {pin!r}"
                )
            parents = {direct_parent}
    else:
        parents = (
            _collect_record_parents_drive(params, uid)
            if drive
            else _collect_record_parents_classic(params, uid)
        )
        if not parents:
            raise PermissionError(
                f"startup scope violation: target {uid!r} is unlinked or absent from live "
                "folder membership caches"
            )
        for fuid in parents:
            if not fuid:
                raise PermissionError(
                    f"startup scope violation: target {uid!r} is linked at vault root, "
                    f"outside startup_folder_uid {pin!r}"
                )
            if not _folder_in_pin_subtree(params, fuid, pin, drive=drive):
                raise PermissionError(
                    f"startup scope violation: target {uid!r} has live parent folder "
                    f"{fuid!r} outside startup_folder_uid {pin!r}"
                )
    if clean_declared_target is not None and clean_declared_target not in parents:
        raise PermissionError(
            f"startup scope violation: declared folder_uid {clean_declared_target!r} does "
            f"not match live verified parent(s) for {uid!r}"
        )
    return parents


def assert_folder_scope_witness(
    scope: ImmutableStartupScope,
    params: Any,
    *,
    mode: str,
    target_kind: str,
    target_uids: Sequence[str],
    declared_folder_uid: str | None = None,
    folder_path: str | None = None,
    typed_targets: Sequence[tuple[str, str]] | None = None,
) -> str | None:
    """Enforce the closed gateway folder-pin scope witness and return its SHA-256 digest.

    Returns ``None`` only when *scope* is unpinned (``startup_folder_uid is None``)
    or *mode* is explicitly ``non_folder_scoped``. Fails closed with
    :class:`PermissionError` on missing caches, unlinked/root targets, any
    multi-folder parent outside the pinned subtree, cycles, depth overflow,
    cache disagreement, spoofed ``declared_folder_uid``, or escaping ``folder_path``.

    When *typed_targets* is supplied, each ``(kind, native_uid)`` entry is verified
    against its own kind's authoritative witness path and bound as
    ``[kind, native_uid, sorted_parents]`` inside the SHA-256 digest.
    """
    if not isinstance(scope, ImmutableStartupScope):
        raise TypeError("assert_folder_scope_witness requires an ImmutableStartupScope")
    mode_value = str(mode.value if hasattr(mode, "value") else mode)
    if mode_value not in _VALID_WITNESS_EXECUTION_MODES:
        raise PermissionError(
            f"startup scope violation: unsupported folder scope mode {mode_value!r}"
        )
    if typed_targets is None:
        if target_kind not in _VALID_WITNESS_TARGET_KINDS:
            raise PermissionError(
                f"startup scope violation: unsupported folder scope target_kind {target_kind!r}"
            )
    elif (
        target_kind not in _VALID_WITNESS_TARGET_KINDS and target_kind != _TYPED_WITNESS_TARGET_KIND
    ):
        raise PermissionError(
            f"startup scope violation: unsupported folder scope target_kind {target_kind!r}"
        )
    pin = scope.startup_folder_uid
    if pin is None or mode_value == _FOLDER_SCOPE_MODE_NON_FOLDER_SCOPED:
        return None
    if params is None:
        raise PermissionError(
            "startup scope violation: live session params are required to prove folder scope"
        )

    if mode_value == _FOLDER_SCOPE_MODE_CREATE_IN_PIN:
        if typed_targets is not None:
            raise PermissionError(
                "startup scope violation: create_in_pin does not accept typed_targets"
            )
        if not isinstance(declared_folder_uid, str) or not declared_folder_uid.strip():
            raise PermissionError(
                "startup scope violation: create operation requires declared folder_uid "
                "equal to startup_folder_uid"
            )
        clean_declared = declared_folder_uid.strip()
        if clean_declared != pin:
            raise PermissionError(
                f"startup scope violation: declared folder_uid {clean_declared!r} escapes "
                f"startup_folder_uid {pin!r}"
            )
        clean_path: str | None = None
        if folder_path is not None:
            clean_path = _assert_create_folder_path_in_pin(folder_path, pin, params)
        payload: dict[str, Any] = {
            "mode": mode_value,
            "pin": pin,
            "target_kind": target_kind,
            "declared_folder_uid": clean_declared,
            "targets": [],
        }
        if clean_path is not None:
            payload["folder_path"] = clean_path
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    if declared_folder_uid is not None:
        if not isinstance(declared_folder_uid, str) or not declared_folder_uid.strip():
            raise PermissionError(
                "startup scope violation: empty or root declared folder_uid escapes "
                "startup_folder_uid"
            )
        clean_declared_target: str | None = declared_folder_uid.strip()
    else:
        clean_declared_target = None

    if typed_targets is not None:
        if target_uids:
            raise PermissionError(
                "startup scope violation: pass either typed_targets or target_uids, not both"
            )
        if not typed_targets:
            raise PermissionError(
                "startup scope violation: target-scoped operation requires non-empty typed_targets"
            )
        typed_entries: list[list[Any]] = []
        seen_typed_uids: set[str] = set()
        for entry in typed_targets:
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise PermissionError(
                    "startup scope violation: typed target entry must be a (kind, uid) tuple"
                )
            entry_kind, raw_uid = entry
            if not isinstance(entry_kind, str) or entry_kind not in _VALID_WITNESS_TARGET_KINDS:
                raise PermissionError(
                    f"startup scope violation: unsupported typed target kind {entry_kind!r}"
                )
            uid = _require_canonical_native_uid(raw_uid, label="typed target UID")
            if uid in seen_typed_uids:
                raise PermissionError(
                    f"startup scope violation: duplicate typed target UID {uid!r}"
                )
            seen_typed_uids.add(uid)
            parents = _verify_single_witness_target(
                params, pin, entry_kind, uid, clean_declared_target
            )
            typed_entries.append([entry_kind, uid, sorted(parents)])
        typed_entries.sort(key=lambda item: (item[0], item[1]))
        payload = {
            "mode": mode_value,
            "pin": pin,
            "target_kind": _TYPED_WITNESS_TARGET_KIND,
            "targets": typed_entries,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    if not target_uids:
        raise PermissionError(
            "startup scope violation: target-scoped operation requires non-empty target_uids"
        )

    witness_entries: list[list[Any]] = []
    seen_uids: set[str] = set()
    for raw_uid in target_uids:
        if not isinstance(raw_uid, str) or not raw_uid.strip():
            raise PermissionError("startup scope violation: target UID must be a non-empty string")
        uid = raw_uid.strip()
        if uid in seen_uids:
            continue
        seen_uids.add(uid)
        parents = _verify_single_witness_target(
            params, pin, target_kind, uid, clean_declared_target
        )
        witness_entries.append([uid, sorted(parents)])

    witness_entries.sort(key=lambda item: item[0])
    payload = {
        "mode": mode_value,
        "pin": pin,
        "target_kind": target_kind,
        "targets": witness_entries,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


__all__ = [
    "ImmutableStartupScope",
    "_assert_create_folder_path_in_pin",
    "assert_folder_scope_witness",
    "assert_scope_preserved",
    "resolve_ksm_secret_typed_targets",
    "startup_scope_from_params",
]
