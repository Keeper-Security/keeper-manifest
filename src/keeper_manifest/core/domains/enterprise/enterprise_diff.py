"""Desired-vs-live diff for ``keeper-enterprise.v1`` offline manifests."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.models_enterprise import EnterpriseManifestV1
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _marker_value,
    _owned_by_current_manifest,
)
from keeper_manifest.core.metadata import MANAGER_NAME, is_accepted_manager

_BLOCK_ORDER = ("nodes", "users", "roles", "teams", "enforcements", "aliases")
_RESOURCE_BY_BLOCK = {
    "nodes": "enterprise_node",
    "users": "enterprise_user",
    "roles": "enterprise_role",
    "teams": "enterprise_team",
    "enforcements": "enterprise_enforcement",
    "aliases": "enterprise_alias",
}
_DELETE_SKIP_REASON = "unmanaged enterprise object; pass allow_delete=True to remove"
_KIND_ORDER = {
    ChangeKind.CREATE: 0,
    ChangeKind.UPDATE: 1,
    ChangeKind.NOOP: 2,
    ChangeKind.DELETE: 3,
    ChangeKind.SKIP: 3,
    ChangeKind.CONFLICT: 4,
}


def compute_enterprise_diff(
    manifest: EnterpriseManifestV1,
    live_enterprise: EnterpriseManifestV1 | Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
    adopt: bool = False,
) -> list[Change]:
    """Classify desired enterprise state against an offline live snapshot.

    For ``enterprise_user`` rows the matching falls back to a case-insensitive
    ``email`` lookup when the primary ``uid_ref`` does not align with any live
    row. This closes the false-CREATE noise that surfaces when manifests use
    symbolic uid_refs (e.g. ``<mc-slug>-admin``) while the tenant returns
    synthetic ``user.<keeper_uid>`` for the same person. Identity collisions
    between primary and secondary matches surface as CONFLICT rather than a
    silent merge.
    """
    desired = _index_objects(_payload_from_manifest(manifest))
    live, duplicate_live = _index_live(_payload_from_live(live_enterprise))
    live_user_by_email = _index_users_by_email(live)
    live_role_by_name = _index_roles_by_name(live)
    manifest_name = manifest_name or "keeper-enterprise"
    node_ref_remap = _build_node_ref_remap(desired, live)
    live_root_refs = _live_root_node_refs(live, node_ref_remap)
    matched_live_keys: set[str] = set()

    changes: list[Change] = []
    matched_pairs: list[tuple[_EnterpriseObject, _EnterpriseObject]] = []
    for key, desired_obj in desired.items():
        if key in duplicate_live:
            continue
        live_obj = live.get(key)

        live_obj, conflict = _resolve_user_live_match(
            desired_obj,
            live_obj,
            live_user_by_email,
            matched_live_keys,
            manifest_name,
        )
        if conflict is not None:
            changes.append(conflict)
            continue

        live_obj, conflict = _resolve_role_live_match(
            desired_obj,
            live_obj,
            live_role_by_name,
            matched_live_keys,
            manifest_name,
        )
        if conflict is not None:
            changes.append(conflict)
            continue

        if desired_obj.block in {"nodes", "teams"} and not desired_obj.is_external:
            name_key = str(desired_obj.payload.get("name") or "").strip().casefold()
            candidates = [
                candidate
                for candidate in live.values()
                if candidate.block == desired_obj.block
                and str(candidate.payload.get("name") or "").strip().casefold() == name_key
                and (candidate.uid_ref not in desired or candidate.uid_ref == desired_obj.uid_ref)
            ]
            if (
                len(candidates) > 1
                or (
                    live_obj is not None
                    and candidates
                    and candidates[0].uid_ref != live_obj.uid_ref
                )
                or (live_obj is None and candidates and candidates[0].uid_ref in matched_live_keys)
            ):
                matched_live_keys.update(candidate.uid_ref for candidate in candidates)
                if live_obj is not None:
                    matched_live_keys.add(live_obj.uid_ref)
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=desired_obj.uid_ref,
                        resource_type=desired_obj.resource_type,
                        title=desired_obj.title,
                        after=desired_obj.payload,
                        reason="ambiguous enterprise identity or a live object already claimed by another desired row",
                        manifest_name=manifest_name,
                    )
                )
                continue
            if live_obj is None and candidates:
                live_obj = candidates[0]
            if live_obj is not None:
                matched_live_keys.add(live_obj.uid_ref)

        if live_obj is None:
            changes.append(_change_for_desired_without_live(desired_obj, manifest_name))
            continue

        if desired_obj.block in {"nodes", "users", "roles", "teams"}:
            node_ref_remap[f"keeper-enterprise:{desired_obj.block}:{live_obj.uid_ref}"] = (
                f"keeper-enterprise:{desired_obj.block}:{desired_obj.uid_ref}"
            )
        matched_pairs.append((desired_obj, live_obj))

    for desired_obj, live_obj in matched_pairs:
        changes.append(
            _change_for_desired_with_live(
                desired_obj,
                live_obj,
                adopt=adopt,
                manifest_name=manifest_name,
                node_ref_remap=node_ref_remap,
                live_root_refs=live_root_refs,
            )
        )

    changes.extend(
        _orphan_live_changes(
            live,
            desired,
            duplicate_live,
            matched_live_keys,
            allow_delete,
            manifest_name,
        )
    )
    changes.extend(_duplicate_live_conflict_changes(duplicate_live, manifest_name))

    return sorted(changes, key=_change_sort_key)


class _EnterpriseObject:
    def __init__(
        self,
        *,
        block: str,
        payload: dict[str, Any],
        marker: dict[str, Any] | None = None,
    ) -> None:
        self.block = block
        keeper_uid = payload.get("keeper_uid")
        raw_marker = marker or _extract_live_marker(payload)
        self.marker = dict(raw_marker) if raw_marker else None
        self.manager = _manager_from_payload(payload)
        # ``external`` is read from the raw payload before normalisation strips
        # ``None``-valued fields. Default ``False`` matches the schema default.
        self.is_external = bool(payload.get("external", False))
        self.payload = _normalise_payload(payload)
        self.uid_ref = str(self.payload["uid_ref"])
        self.resource_type = _RESOURCE_BY_BLOCK[block]
        self.title = _title_for(block, self.payload)
        self.keeper_uid = str(keeper_uid) if keeper_uid is not None else None


def _payload_from_manifest(manifest: EnterpriseManifestV1) -> dict[str, Any]:
    return manifest.model_dump(mode="python", exclude_none=True, by_alias=True)


def _payload_from_live(
    live_enterprise: EnterpriseManifestV1 | Mapping[str, Any] | None,
) -> dict[str, Any]:
    if live_enterprise is None:
        return {block: [] for block in _BLOCK_ORDER}
    if isinstance(live_enterprise, EnterpriseManifestV1):
        return live_enterprise.model_dump(mode="python", exclude_none=True, by_alias=True)
    return dict(live_enterprise)


def _index_objects(payload: Mapping[str, Any]) -> dict[str, _EnterpriseObject]:
    out: dict[str, _EnterpriseObject] = {}
    for block in _BLOCK_ORDER:
        for row in payload.get(block) or []:
            if not isinstance(row, Mapping):
                continue
            obj = _EnterpriseObject(block=block, payload=dict(row))
            out[obj.uid_ref] = obj
    return out


def _index_live(
    payload: Mapping[str, Any],
) -> tuple[dict[str, _EnterpriseObject], dict[str, list[_EnterpriseObject]]]:
    grouped: dict[str, list[_EnterpriseObject]] = defaultdict(list)
    top_markers = payload.get("_markers") if isinstance(payload.get("_markers"), Mapping) else {}
    for block in _BLOCK_ORDER:
        for row in payload.get(block) or []:
            if not isinstance(row, Mapping):
                continue
            raw_uid_ref = str(row.get("uid_ref") or "")
            fallback_marker = (
                _marker_value(top_markers.get(f"{block}:{raw_uid_ref}"))
                if top_markers and raw_uid_ref
                else None
            )
            obj = _EnterpriseObject(
                block=block,
                payload=dict(row),
                marker=_extract_live_marker(row) or fallback_marker,
            )
            grouped[obj.uid_ref].append(obj)

    live: dict[str, _EnterpriseObject] = {}
    duplicate: dict[str, list[_EnterpriseObject]] = {}
    for key, rows in grouped.items():
        if len(rows) > 1:
            duplicate[key] = rows
        else:
            live[key] = rows[0]
    return live, duplicate


def _index_users_by_email(
    live: Mapping[str, _EnterpriseObject],
) -> dict[str, _EnterpriseObject]:
    """Build a case-insensitive ``email -> live user row`` map for users.

    Only the ``users`` block participates - roles, teams, nodes have no
    natural secondary key in this design. The map is deterministic per
    tenant snapshot: when two live rows share an email (rare; usually a
    tenant data anomaly) the first encountered row wins, mirroring the
    'declared order, first match' rule applied on the manifest side.
    """
    by_email: dict[str, _EnterpriseObject] = {}
    for obj in live.values():
        if obj.block != "users":
            continue
        email = obj.payload.get("email") or ""
        if not isinstance(email, str):
            continue
        key = email.strip().casefold()
        if not key or key in by_email:
            continue
        by_email[key] = obj
    return by_email


def _index_roles_by_name(
    live: Mapping[str, _EnterpriseObject],
) -> dict[str, list[_EnterpriseObject]]:
    """Build a case-insensitive ``name -> [live role rows]`` map for roles.

    Commander assigns synthetic ``role.<keeper_uid>`` uid_refs when roles
    are created, but manifests declare semantic uid_refs like ``platform-engineer``.
    Without a secondary name-match the diff produces false CREATE rows on every
    re-plan after the first apply.  This map supports the same
    name-secondary-match pattern used by the user/email path.

    Returns lists (not single values) so the caller can detect duplicate role
    names (tenant anomaly → CONFLICT instead of silent merge).
    """
    by_name: dict[str, list[_EnterpriseObject]] = {}
    for obj in live.values():
        if obj.block != "roles":
            continue
        name = obj.payload.get("name") or ""
        if not isinstance(name, str):
            continue
        key = name.strip().casefold()
        if not key:
            continue
        by_name.setdefault(key, []).append(obj)
    return by_name


def _resolve_user_live_match(
    desired_obj: _EnterpriseObject,
    live_obj: _EnterpriseObject | None,
    live_user_by_email: Mapping[str, _EnterpriseObject],
    matched_live_keys: set[str],
    manifest_name: str,
) -> tuple[_EnterpriseObject | None, Change | None]:
    """Resolve user rows via email secondary key; return a CONFLICT when ambiguous."""
    if desired_obj.block != "users":
        return live_obj, None

    email_key = (desired_obj.payload.get("email") or "").strip().casefold()
    secondary = live_user_by_email.get(email_key) if email_key else None
    if live_obj is not None and secondary is not None and secondary.uid_ref != live_obj.uid_ref:
        matched_live_keys.add(live_obj.uid_ref)
        matched_live_keys.add(secondary.uid_ref)
        return live_obj, Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            keeper_uid=live_obj.keeper_uid,
            before={
                "primary_uid_ref": live_obj.uid_ref,
                "primary_keeper_uid": live_obj.keeper_uid,
                "secondary_uid_ref": secondary.uid_ref,
                "secondary_keeper_uid": secondary.keeper_uid,
            },
            after=desired_obj.payload,
            reason=(
                f"identity ambiguity: manifest uid_ref {desired_obj.uid_ref!r} "
                f"matches live row {live_obj.uid_ref!r} but manifest email "
                f"{desired_obj.payload.get('email')!r} matches a different live "
                f"row {secondary.uid_ref!r}; reconcile before re-running"
            ),
            manifest_name=manifest_name,
        )

    if live_obj is None and secondary is not None and secondary.uid_ref not in matched_live_keys:
        matched_live_keys.add(secondary.uid_ref)
        return secondary, None

    return live_obj, None


def _resolve_role_live_match(
    desired_obj: _EnterpriseObject,
    live_obj: _EnterpriseObject | None,
    live_role_by_name: Mapping[str, list[_EnterpriseObject]],
    matched_live_keys: set[str],
    manifest_name: str,
) -> tuple[_EnterpriseObject | None, Change | None]:
    """Resolve role rows via case-insensitive name secondary key."""
    if desired_obj.block != "roles" or desired_obj.is_external:
        return live_obj, None

    name_key = (desired_obj.payload.get("name") or "").strip().casefold()
    name_candidates = live_role_by_name.get(name_key, []) if name_key else []
    name_candidates = [c for c in name_candidates if c.uid_ref not in matched_live_keys]
    if len(name_candidates) > 1:
        for candidate in name_candidates:
            matched_live_keys.add(candidate.uid_ref)
        return live_obj, Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            keeper_uid=name_candidates[0].keeper_uid,
            before={
                "name": desired_obj.payload.get("name"),
                "candidate_count": len(name_candidates),
                "candidate_uid_refs": [c.uid_ref for c in name_candidates],
            },
            after=desired_obj.payload,
            reason=(
                f"duplicate live role names for {desired_obj.payload.get('name')!r}; "
                f"candidates: {[c.uid_ref for c in name_candidates]}; "
                "reconcile duplicates before re-running"
            ),
            manifest_name=manifest_name,
        )

    secondary_role = name_candidates[0] if name_candidates else None
    if (
        live_obj is not None
        and secondary_role is not None
        and secondary_role.uid_ref != live_obj.uid_ref
    ):
        matched_live_keys.add(live_obj.uid_ref)
        matched_live_keys.add(secondary_role.uid_ref)
        return live_obj, Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            keeper_uid=live_obj.keeper_uid,
            before={
                "primary_uid_ref": live_obj.uid_ref,
                "primary_keeper_uid": live_obj.keeper_uid,
                "secondary_uid_ref": secondary_role.uid_ref,
                "secondary_keeper_uid": secondary_role.keeper_uid,
            },
            after=desired_obj.payload,
            reason=(
                f"identity ambiguity: manifest uid_ref {desired_obj.uid_ref!r} "
                f"matches live row {live_obj.uid_ref!r} but manifest name "
                f"{desired_obj.payload.get('name')!r} matches different live "
                f"row {secondary_role.uid_ref!r}; reconcile before re-running"
            ),
            manifest_name=manifest_name,
        )

    if live_obj is None and secondary_role is not None:
        matched_live_keys.add(secondary_role.uid_ref)
        return secondary_role, None

    return live_obj, None


def _change_for_desired_without_live(
    desired_obj: _EnterpriseObject,
    manifest_name: str,
) -> Change:
    if desired_obj.is_external:
        return Change(
            kind=ChangeKind.NOOP,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            before={},
            after=desired_obj.payload,
            reason="external: tenant-pre-existing object adopted by reference",
            manifest_name=manifest_name,
        )
    return Change(
        kind=ChangeKind.CREATE,
        uid_ref=desired_obj.uid_ref,
        resource_type=desired_obj.resource_type,
        title=desired_obj.title,
        before={},
        after=desired_obj.payload,
        manifest_name=manifest_name,
    )


def _change_for_desired_with_live(
    desired_obj: _EnterpriseObject,
    live_obj: _EnterpriseObject,
    *,
    adopt: bool,
    manifest_name: str,
    node_ref_remap: dict[str, str],
    live_root_refs: frozenset[str] = frozenset(),
) -> Change:
    live_manager = live_obj.manager
    if live_manager is not None:
        if not is_accepted_manager(live_manager):
            return Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=live_obj.keeper_uid,
                before={**live_obj.payload, "manager": live_manager},
                after=desired_obj.payload,
                reason=(f"managed by other manager {live_manager!r}; expected {MANAGER_NAME!r}"),
                manifest_name=manifest_name,
            )
        if adopt:
            return Change(
                kind=ChangeKind.NOOP,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=live_obj.keeper_uid,
                before={**live_obj.payload, "manager": live_manager},
                after=desired_obj.payload,
                reason="already managed by manifest manager",
                manifest_name=manifest_name,
            )

    if adopt:
        return Change(
            kind=ChangeKind.UPDATE,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            keeper_uid=live_obj.keeper_uid,
            before=live_obj.payload,
            after=desired_obj.payload,
            reason="adoption: write ownership marker",
            manifest_name=manifest_name,
        )

    live_payload = _apply_node_ref_remap(
        live_obj.payload,
        node_ref_remap,
        desired_payload=desired_obj.payload,
        live_root_refs=live_root_refs,
    )
    before, after = _field_delta(live_payload, desired_obj.payload)
    if before or after:
        return Change(
            kind=ChangeKind.UPDATE,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            keeper_uid=live_obj.keeper_uid,
            before=before,
            after=after,
            manifest_name=manifest_name,
        )

    return Change(
        kind=ChangeKind.NOOP,
        uid_ref=desired_obj.uid_ref,
        resource_type=desired_obj.resource_type,
        title=desired_obj.title,
        keeper_uid=live_obj.keeper_uid,
        before=live_payload,
        after=desired_obj.payload,
        reason="no drift",
        manifest_name=manifest_name,
    )


def _orphan_live_changes(
    live: Mapping[str, _EnterpriseObject],
    desired: Mapping[str, _EnterpriseObject],
    duplicate_live: Mapping[str, list[_EnterpriseObject]],
    matched_live_keys: set[str],
    allow_delete: bool,
    manifest_name: str,
) -> list[Change]:
    changes: list[Change] = []
    for key, live_obj in live.items():
        if key in desired or key in duplicate_live or key in matched_live_keys:
            continue
        owned = _owned_by_current_manifest(
            live_obj.marker,
            uid_ref=live_obj.uid_ref,
            manifest_name=manifest_name,
            resource_type=live_obj.resource_type,
        )
        if not owned:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=live_obj.uid_ref,
                    resource_type=live_obj.resource_type,
                    title=live_obj.title,
                    keeper_uid=live_obj.keeper_uid,
                    before=live_obj.payload,
                    reason=(
                        f"unmanaged {live_obj.resource_type} "
                        "(no keeper-manifest ownership marker); never deleted"
                    ),
                    manifest_name=manifest_name,
                )
            )
            continue
        kind = ChangeKind.DELETE if allow_delete else ChangeKind.SKIP
        changes.append(
            Change(
                kind=kind,
                uid_ref=live_obj.uid_ref,
                resource_type=live_obj.resource_type,
                title=live_obj.title,
                keeper_uid=live_obj.keeper_uid,
                before=live_obj.payload,
                reason=None if allow_delete else _DELETE_SKIP_REASON,
                manifest_name=manifest_name,
            )
        )
    return changes


def _duplicate_live_conflict_changes(
    duplicate_live: Mapping[str, list[_EnterpriseObject]],
    manifest_name: str,
) -> list[Change]:
    changes: list[Change] = []
    for rows in duplicate_live.values():
        first = rows[0]
        changes.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=first.uid_ref,
                resource_type=first.resource_type,
                title=first.title,
                before={"uid_ref": first.uid_ref, "count": len(rows)},
                reason=f"duplicate live enterprise uid_ref: {first.uid_ref}",
                manifest_name=manifest_name,
            )
        )
    return changes


def _normalise_payload(payload: dict[str, Any]) -> dict[str, Any]:
    out = {key: _normalise_value(value) for key, value in payload.items() if value is not None}
    out.pop("keeper_uid", None)
    out.pop("manager", None)
    out.pop("marker", None)
    # ``external`` is an author-side marker for adoption semantics. It never
    # appears in live tenant snapshots, so leaving it in the diff payload would
    # produce spurious ``before=None, after=False`` UPDATE rows on every
    # internal row when comparing against Commander-derived live state. The
    # adoption decision was already captured into ``_EnterpriseObject.is_external``
    # before normalisation, so dropping the field here keeps the diff stable.
    out.pop("external", None)
    return out


def _manager_from_payload(payload: Mapping[str, Any]) -> str | None:
    marker = payload.get("marker")
    if isinstance(marker, Mapping):
        marker_manager = marker.get("manager")
        if marker_manager is not None and str(marker_manager).strip():
            return str(marker_manager).strip()
    manager = payload.get("manager")
    if manager is not None and str(manager).strip():
        return str(manager).strip()
    return None


def _normalise_value(value: Any) -> Any:
    if isinstance(value, list):
        normalised = [_normalise_value(item) for item in value]
        if all(not isinstance(item, dict | list) for item in normalised):
            return sorted(normalised, key=str)
        return sorted(normalised, key=lambda item: json.dumps(item, sort_keys=True))
    if isinstance(value, dict):
        return {key: _normalise_value(value[key]) for key in sorted(value)}
    return value


def _build_node_ref_remap(
    desired: Mapping[str, _EnterpriseObject],
    live: Mapping[str, _EnterpriseObject],
) -> dict[str, str]:
    """Map live node uid_refs to manifest uid_refs for external (adopted) nodes.

    Commander assigns synthetic numeric uid_refs (e.g. ``node.123…``) to nodes
    it manages. Manifests declare symbolic uid_refs (e.g. ``hc-root``) for
    tenant-pre-existing nodes using ``external: true``. This function builds
    a ``keeper-enterprise:nodes:<live_ref>`` →
    ``keeper-enterprise:nodes:<manifest_ref>`` lookup table so that
    ``node_uid_ref`` fields in live role/user payloads can be normalised to
    their manifest equivalents before diff comparison.

    Matching uses a case-insensitive name lookup (same as the role secondary
    match). When no name match is found the live ref is left unchanged.
    """
    remap: dict[str, str] = {}
    _NODE_PREFIX = "keeper-enterprise:nodes:"

    # Index live nodes by name (case-insensitive) for fast lookup, and find root node(s).
    live_nodes_by_name: dict[str, str] = {}
    live_roots: list[str] = []
    for live_ref, live_obj in live.items():
        if live_obj.block != "nodes":
            continue
        name = (live_obj.payload.get("name") or "").strip().casefold()
        if name:
            live_nodes_by_name[name] = live_ref
        if not live_obj.payload.get("parent_uid_ref"):
            live_roots.append(live_ref)

    single_live_root = live_roots[0] if len(live_roots) == 1 else None

    for manifest_ref, desired_obj in desired.items():
        if desired_obj.block != "nodes" or not desired_obj.is_external:
            continue
        name = (desired_obj.payload.get("name") or "").strip().casefold()
        matched_live_ref = live_nodes_by_name.get(name) if name else None
        if (
            matched_live_ref is None
            and single_live_root is not None
            and not desired_obj.payload.get("parent_uid_ref")
        ):
            matched_live_ref = single_live_root
        if matched_live_ref is not None:
            # Full ref form used in node_uid_ref / parent_uid_ref values.
            remap[f"{_NODE_PREFIX}{matched_live_ref}"] = f"{_NODE_PREFIX}{manifest_ref}"

    return remap


def _live_root_node_refs(
    live: Mapping[str, _EnterpriseObject],
    node_ref_remap: Mapping[str, str],
) -> frozenset[str]:
    _NODE_PREFIX = "keeper-enterprise:nodes:"
    roots: set[str] = set()
    for live_ref, live_obj in live.items():
        if live_obj.block == "nodes" and not live_obj.payload.get("parent_uid_ref"):
            full = f"{_NODE_PREFIX}{live_ref}"
            roots.add(full)
            if full in node_ref_remap:
                roots.add(node_ref_remap[full])
    return frozenset(roots)


def _apply_node_ref_remap(
    payload: dict[str, Any],
    remap: dict[str, str],
    *,
    desired_payload: Mapping[str, Any] | None = None,
    live_root_refs: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Return a copy of *payload* with enterprise ref fields normalised to manifest uid_refs."""
    updated: dict[str, Any] | None = None
    for ref_key in ("node_uid_ref", "parent_uid_ref", "role_uid_ref", "user_uid_ref"):
        val = payload.get(ref_key)
        if isinstance(val, str) and val in remap:
            if updated is None:
                updated = dict(payload)
            updated[ref_key] = remap[val]
    for list_key in ("role_uid_refs", "team_uid_refs", "user_uid_refs", "managed_node_uid_refs"):
        val_list = payload.get(list_key)
        if isinstance(val_list, list) and val_list:
            mapped = [remap.get(item, item) if isinstance(item, str) else item for item in val_list]
            if mapped != val_list:
                if updated is None:
                    updated = dict(payload)
                updated[list_key] = (
                    sorted(mapped) if all(isinstance(x, str) for x in mapped) else mapped
                )
    # When a desired node omits parent_uid_ref (implicit root parent), normalise
    # a live parent_uid_ref pointing at the enterprise root node to None so
    # top-level nodes do not perpetually drift.
    if (
        desired_payload is not None
        and desired_payload.get("parent_uid_ref") is None
        and live_root_refs
    ):
        current_parent = (updated if updated is not None else payload).get("parent_uid_ref")
        if isinstance(current_parent, str) and current_parent in live_root_refs:
            if updated is None:
                updated = dict(payload)
            updated.pop("parent_uid_ref", None)
    return updated if updated is not None else payload


# Boolean fields on enterprise roles and teams that Commander always materialises as
# ``False`` even when not configured. Manifest omission results in ``None``
# (excluded by exclude_none in model_dump). Without special-casing, the
# comparison ``live=False`` vs ``desired=None`` drives a perpetual UPDATE.
# Both ``False`` and ``None/absent`` mean "use default" for these fields.
_ENTERPRISE_DEFAULT_FALSE_FIELDS = frozenset(
    {
        "manage_nodes",
        "cascade_node_management",
        "visible_below",
        "new_user_inherit",
        "restrict_view",
        "restrict_edit",
        "restrict_share",
    }
)

_ENTERPRISE_UNORDERED_STRING_LIST_FIELDS = frozenset(
    {
        "role_uid_refs",
        "team_uid_refs",
        "user_uid_refs",
        "managed_node_uid_refs",
        "privileges",
    }
)


def _field_delta(
    live_payload: dict[str, Any],
    desired_payload: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    keys = sorted(set(live_payload) | set(desired_payload))
    before: dict[str, Any] = {}
    after: dict[str, Any] = {}
    for key in keys:
        if key == "uid_ref":
            continue
        live_val = live_payload.get(key)
        des_val = desired_payload.get(key)
        if live_val == des_val:
            continue
        # For boolean fields that default to False in Commander, treat
        # ``False`` and ``None/absent`` as equivalent so that manifest
        # omission does not drive a perpetual update against the live default.
        if key in _ENTERPRISE_DEFAULT_FALSE_FIELDS:
            _live_default = live_val is None or live_val is False
            _des_default = des_val is None or des_val is False
            if _live_default and _des_default:
                continue
        # Commander's ``enterprise-info -r`` derives ``admin`` (mapped to ``manage_nodes``)
        # automatically as True whenever a role has managed_nodes. When the manifest omits
        # ``manage_nodes`` (declaring ``managed_node_uid_refs`` instead), live=True is
        # derived state, not drift.
        if (
            key == "manage_nodes"
            and des_val is None
            and live_val is True
            and bool(desired_payload.get("managed_node_uid_refs"))
        ):
            continue
        if key == "enforcements" and (
            isinstance(live_val, Mapping) or isinstance(des_val, Mapping)
        ):
            enf_before, enf_after = _role_enforcement_delta(
                live_val if isinstance(live_val, Mapping) else {},
                des_val if isinstance(des_val, Mapping) else {},
            )
            if enf_before or enf_after:
                before[key] = enf_before
                after[key] = enf_after
            continue
        if _is_empty(live_val) and _is_empty(des_val):
            continue
        if (
            key in _ENTERPRISE_UNORDERED_STRING_LIST_FIELDS
            and isinstance(live_val, list)
            and isinstance(des_val, list)
            and all(isinstance(item, str) for item in live_val)
            and all(isinstance(item, str) for item in des_val)
        ):
            norm_live = sorted(
                item.strip().lower() if key == "privileges" else item for item in live_val
            )
            norm_des = sorted(
                item.strip().lower() if key == "privileges" else item for item in des_val
            )
            if norm_live == norm_des:
                continue
        before[key] = live_val
        after[key] = des_val
    return before, after


def _role_enforcement_delta(
    live_enforcements: Mapping[str, Any],
    desired_enforcements: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    before: dict[str, Any] = {}
    after: dict[str, Any] = {}
    for key in sorted(set(live_enforcements) | set(desired_enforcements)):
        live_val = live_enforcements.get(key)
        desired_present = key in desired_enforcements
        desired_val = desired_enforcements.get(key)
        if live_val == desired_val:
            continue
        if _bool_enforcement_values_match(live_val, desired_val):
            continue
        if _int_enforcement_values_match(live_val, desired_val):
            continue
        if _is_empty(live_val) and _is_empty(desired_val):
            continue
        before[key] = live_val
        if desired_present:
            after[key] = desired_val
    return before, after


def _bool_enforcement_values_match(live_val: Any, desired_val: Any) -> bool:
    if not _is_bool_enforcement_default(live_val):
        return False
    if not _is_bool_enforcement_default(desired_val):
        return False
    return _normalise_bool_enforcement(live_val) == _normalise_bool_enforcement(desired_val)


def _int_enforcement_values_match(live_val: Any, desired_val: Any) -> bool:
    """Treat Commander stringified integers (e.g. '14') and YAML ints (14) as equal."""
    if isinstance(live_val, bool) or isinstance(desired_val, bool):
        return False
    if live_val is None or desired_val is None:
        return False
    if not (isinstance(live_val, (int, str)) and isinstance(desired_val, (int, str))):
        return False
    try:
        return int(str(live_val).strip()) == int(str(desired_val).strip())
    except ValueError:
        return False


def _is_bool_enforcement_default(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, str):
        return value.strip().lower() in ("true", "false")
    return False


def _normalise_bool_enforcement(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return bool(value)


def _is_empty(v: Any) -> bool:
    """Return True when v is semantically empty: None, [], or {}."""
    return v is None or v == [] or v == {}


def _title_for(block: str, payload: dict[str, Any]) -> str:
    if block in ("nodes", "roles", "teams"):
        return str(payload.get("name") or payload["uid_ref"])
    if block in ("users", "aliases"):
        return str(payload.get("email") or payload["uid_ref"])
    if block == "enforcements":
        return str(payload.get("key") or payload["uid_ref"])
    return str(payload["uid_ref"])


def _change_sort_key(change: Change) -> tuple[int, int, str]:
    block_rank = {
        resource: index for index, resource in enumerate(_RESOURCE_BY_BLOCK.values())
    }.get(change.resource_type, len(_RESOURCE_BY_BLOCK))
    if change.kind is ChangeKind.DELETE:
        # Delete dependent objects (aliases, enforcements, teams, roles, users) before parent nodes.
        block_rank = len(_RESOURCE_BY_BLOCK) - block_rank
    return (_KIND_ORDER[change.kind], block_rank, change.uid_ref or change.title)


__all__ = ["compute_enterprise_diff"]
