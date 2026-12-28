"""Declarative diff kernel for collection-based manifest families.

Uses ``core.boundaries.identity.index_unique_by_key`` so duplicate identity keys
in live snapshots fail closed instead of silently selecting a single row.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar

from keeper_manifest.core.boundaries.identity import (
    index_unique_by_key,
    select_unique_by_key,
)
from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    owned_artifact_orphan_changes,
)
from keeper_manifest.core.errors import OwnershipError

_DEFAULT_LIVE_ID_KEYS: tuple[str, ...] = (
    "uid_ref",
    "name",
    "server_name",
    "mcp_server_id",
    "spiffe_id",
    "practice_id",
    "article",
    "control_id",
    "repo",
    "framework",
    "uid",
    "record_uid",
    "network_uid",
    "queue_id",
    "cnappQueueId",
)

_SINGLE_OBJECT_SENTINELS: tuple[str, ...] = (
    "uid_ref",
    "name",
    "source",
    "finding_rules",
)

_SINGLE_OBJECT_ID_KEYS: tuple[str, ...] = (
    "uid_ref",
    "name",
    "source",
    "network_uid",
)

# Optional human display aliases that may legitimately collide across rows
# carrying distinct stable IDs (e.g. two skills both named "lint" with unique
# uid_ref values; C330). Uniqueness is enforced on fallback lookup instead.
_DISPLAY_ALIAS_KEYS: frozenset[str] = frozenset({"name"})


def _ownership_error(message: str) -> OwnershipError:
    return OwnershipError(reason=message)


def _default_uid_ref(attr: str) -> Callable[[Any, str, int], str]:
    def _extract(item: Any, manifest_name: str, idx: int) -> str:
        raw = getattr(item, "uid_ref", None)
        return str(raw) if raw is not None else f"{manifest_name}.{attr}.{idx}"

    return _extract


def _default_title(item: Any, _manifest_name: str, _idx: int, uid_ref: str) -> str:
    raw = getattr(item, "name", None)
    return str(raw) if raw is not None else uid_ref


def _default_payload(item: Any, _manifest: Any) -> dict[str, Any]:
    return item.model_dump(mode="python", exclude_none=True)


@dataclass(frozen=True)
class CollectionDiffSpec:
    """Declarative specification for diffing one collection attribute on a manifest."""

    attr: str
    resource_type: str
    uid_ref_fn: Callable[[Any, str, int], str] | None = None
    title_fn: Callable[[Any, str, int, str], str] | None = None
    payload_fn: Callable[[Any, Any], dict[str, Any]] | None = None
    match_keys_fn: Callable[[Any], tuple[str, ...]] | None = None


@dataclass(frozen=True)
class FamilyDiffSpec:
    """Declarative specification for diffing a manifest family against live state."""

    live_keys: tuple[str, ...]
    live_unsupported_error: str
    collections: tuple[CollectionDiffSpec, ...]
    default_manifest_name: str | None = None
    include_orphans: bool = False
    id_keys: tuple[str, ...] = _DEFAULT_LIVE_ID_KEYS


def _insert_owned(
    indexed: dict[str, dict[str, Any]],
    owners: dict[str, int],
    key: str,
    row: dict[str, Any],
    owner_id: int,
    *,
    entity_label: str,
    error_factory: Callable[[str], Exception],
) -> None:
    if key in indexed and owners[key] != owner_id:
        raise error_factory(
            f"{entity_label} '{key}' is ambiguous (duplicate key across distinct live entries)"
        )
    indexed[key] = row
    owners[key] = owner_id


def _build_live_collection_indexes(
    live: Mapping[str, Any] | None,
    allowed_keys: tuple[str, ...],
    error_message: str,
    *,
    id_keys: tuple[str, ...] = _DEFAULT_LIVE_ID_KEYS,
    error_factory: Callable[[str], Exception] = _ownership_error,
    fail_on_duplicate_aliases: bool = True,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """Build primary stable-ID index plus optional display-alias buckets (C330)."""
    if not live:
        return {}, {}
    if not isinstance(live, Mapping) or not any(k in live for k in allowed_keys):
        raise NotImplementedError(error_message)

    indexed: dict[str, dict[str, Any]] = {}
    owners: dict[str, int] = {}
    alias_rows: dict[str, list[dict[str, Any]]] = {}
    alias_owner_ids: dict[str, set[int]] = {}
    for key in allowed_keys:
        raw = live.get(key)
        if isinstance(raw, Mapping):
            if any(isinstance(v, Mapping) for v in raw.values()) and not any(
                sentinel in raw for sentinel in _SINGLE_OBJECT_SENTINELS
            ):
                for entry_key, entry_val in raw.items():
                    if isinstance(entry_val, Mapping):
                        row = dict(entry_val)
                        _insert_owned(
                            indexed,
                            owners,
                            str(entry_key),
                            row,
                            id(row),
                            entity_label=f"live {key}",
                            error_factory=error_factory,
                        )
            else:
                row = dict(raw)
                owner_id = id(row)
                _insert_owned(
                    indexed,
                    owners,
                    key,
                    row,
                    owner_id,
                    entity_label=f"live {key}",
                    error_factory=error_factory,
                )
                for id_key in _SINGLE_OBJECT_ID_KEYS:
                    val = raw.get(id_key)
                    if val not in (None, ""):
                        _insert_owned(
                            indexed,
                            owners,
                            str(val),
                            row,
                            owner_id,
                            entity_label=f"live {key} ({id_key})",
                            error_factory=error_factory,
                        )
        elif isinstance(raw, list):
            dict_rows: list[dict[str, Any]] = []
            for item in raw:
                if isinstance(item, Mapping):
                    dict_rows.append(dict(item))
                elif isinstance(item, str) and item:
                    row = {"value": item, "repo": item, "framework": item}
                    _insert_owned(
                        indexed,
                        owners,
                        item,
                        row,
                        id(row),
                        entity_label=f"live {key}",
                        error_factory=error_factory,
                    )
            if dict_rows:
                # Fail closed on duplicate primary stable IDs across distinct rows.
                # Optional display aliases (e.g. "name") are deferred to fallback
                # resolution when fail_on_duplicate_aliases is False (C330).
                for id_key in id_keys:
                    if not fail_on_duplicate_aliases and id_key in _DISPLAY_ALIAS_KEYS:
                        for row in dict_rows:
                            raw_val = row.get(id_key)
                            if raw_val in (None, ""):
                                continue
                            s_val = str(raw_val).strip()
                            if not s_val:
                                continue
                            seen = alias_owner_ids.setdefault(s_val, set())
                            if id(row) not in seen:
                                seen.add(id(row))
                                alias_rows.setdefault(s_val, []).append(row)
                        continue

                    def _row_id(r: Mapping[str, Any], _k: str = id_key) -> str:
                        return "" if r.get(_k) in (None, "") else str(r.get(_k))

                    keyed = index_unique_by_key(
                        dict_rows,
                        _row_id,
                        entity_label=f"live {key} ({id_key})",
                        error_factory=error_factory,
                    )
                    for k_val, row in keyed.items():
                        _insert_owned(
                            indexed,
                            owners,
                            k_val,
                            row,
                            id(row),
                            entity_label=f"live {key} ({id_key})",
                            error_factory=error_factory,
                        )
    return indexed, alias_rows


def index_live_collection_unique(
    live: Mapping[str, Any] | None,
    allowed_keys: tuple[str, ...],
    error_message: str,
    *,
    id_keys: tuple[str, ...] = _DEFAULT_LIVE_ID_KEYS,
    error_factory: Callable[[str], Exception] = _ownership_error,
    fail_on_duplicate_aliases: bool = True,
) -> dict[str, dict[str, Any]]:
    """Index a live snapshot collection, failing closed on duplicate keys.

    Raises ``NotImplementedError`` when ``live`` is non-empty and lacks all
    ``allowed_keys``. Raises ``error_factory(message)`` when two distinct live
    entries share the same primary identity key (and on optional display alias
    duplicates when ``fail_on_duplicate_aliases=True``).
    """
    indexed, alias_rows = _build_live_collection_indexes(
        live,
        allowed_keys,
        error_message,
        id_keys=id_keys,
        error_factory=error_factory,
        fail_on_duplicate_aliases=fail_on_duplicate_aliases,
    )
    if not fail_on_duplicate_aliases:
        for alias_key, rows in alias_rows.items():
            if len(rows) == 1 and alias_key not in indexed:
                indexed[alias_key] = rows[0]
    return indexed


def select_live_unique(
    rows: Iterable[Mapping[str, Any]],
    target: str,
    *,
    key: Callable[[Mapping[str, Any]], str],
    entity_label: str = "live item",
    casefold: bool = False,
    error_factory: Callable[[str], Exception] = _ownership_error,
) -> Mapping[str, Any] | None:
    """Select one unique live row matching ``target`` or fail closed on ambiguity."""
    return select_unique_by_key(
        rows,
        key,
        target,
        entity_label=entity_label,
        casefold=casefold,
        error_factory=error_factory,
    )


def compute_family_diff(
    spec: FamilyDiffSpec,
    manifest: Any,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
    error_factory: Callable[[str], Exception] = _ownership_error,
) -> list[Change]:
    """Compute declarative diff rows for a manifest described by ``spec``."""
    primary_index, alias_rows = _build_live_collection_indexes(
        live,
        spec.live_keys,
        spec.live_unsupported_error,
        id_keys=spec.id_keys,
        error_factory=error_factory,
        fail_on_duplicate_aliases=False,
    )
    name = manifest_name or spec.default_manifest_name or str(getattr(manifest, "name", ""))
    changes: list[Change] = []

    for col in spec.collections:
        uid_ref_fn = col.uid_ref_fn or _default_uid_ref(col.attr)
        title_fn = col.title_fn or _default_title
        payload_fn = col.payload_fn or _default_payload
        items = getattr(manifest, col.attr)
        for idx, item in enumerate(items):
            payload = payload_fn(item, manifest)
            uid_ref = uid_ref_fn(item, name, idx)
            title = title_fn(item, name, idx, uid_ref)
            match_keys = col.match_keys_fn(item) if col.match_keys_fn is not None else ()
            item_index: Mapping[str, dict[str, Any]] = primary_index
            if uid_ref not in primary_index:
                item_index = {}
                for mk in (*match_keys, title):
                    if not mk:
                        continue
                    primary_match = primary_index.get(mk)
                    alias_matches = alias_rows.get(mk) or ()
                    if primary_match is None and not alias_matches:
                        continue
                    matched_by_id: dict[int, dict[str, Any]] = {}
                    if primary_match is not None:
                        matched_by_id[id(primary_match)] = primary_match
                    for row in alias_matches:
                        matched_by_id.setdefault(id(row), row)
                    if len(matched_by_id) > 1:
                        raise error_factory(
                            f"live {col.attr} key '{mk}' is ambiguous "
                            f"({len(matched_by_id)} matches across distinct live entries)"
                        )
                    item_index = {mk: next(iter(matched_by_id.values()))}
                    break
            changes.append(
                classify_live_item_change(
                    uid_ref=uid_ref,
                    resource_type=col.resource_type,
                    title=title,
                    payload=payload,
                    manifest_name=name,
                    live_index=item_index,
                    match_keys=match_keys,
                )
            )

    if spec.include_orphans:
        changes.extend(
            owned_artifact_orphan_changes(
                changes,
                primary_index,
                manifest_name=name,
                allow_delete=allow_delete,
            )
        )
    return changes


_ManifestT = TypeVar("_ManifestT", contravariant=True)


class FamilyDiffFunc(Protocol[_ManifestT]):
    """Signature for declarative ``compute_*_diff`` family entrypoints."""

    def __call__(
        self,
        manifest: _ManifestT,
        live: Mapping[str, Any] | None = None,
        *,
        manifest_name: str | None = None,
        allow_delete: bool = False,
    ) -> list[Change]: ...


def make_family_diff(
    spec: FamilyDiffSpec,
    manifest_type: type[_ManifestT],
    *,
    name: str,
    doc: str,
    module: str | None = None,
) -> FamilyDiffFunc[_ManifestT]:
    """Build a typed ``compute_*_diff`` wrapper bound to ``spec``."""

    def _compute(
        manifest: _ManifestT,
        live: Mapping[str, Any] | None = None,
        *,
        manifest_name: str | None = None,
        allow_delete: bool = False,
    ) -> list[Change]:
        return compute_family_diff(
            spec, manifest, live, manifest_name=manifest_name, allow_delete=allow_delete
        )

    _compute.__name__ = name
    _compute.__qualname__ = name
    _compute.__doc__ = doc
    if module is not None:
        _compute.__module__ = module
    _compute.__annotations__ = {
        "manifest": manifest_type,
        "live": Mapping[str, Any] | None,
        "manifest_name": str | None,
        "allow_delete": bool,
        "return": list[Change],
    }
    return _compute


__all__ = [
    "CollectionDiffSpec",
    "FamilyDiffFunc",
    "FamilyDiffSpec",
    "compute_family_diff",
    "index_live_collection_unique",
    "make_family_diff",
    "select_live_unique",
]
