"""Desired-vs-live diff for ``keeper-enterprise.v1`` offline manifests."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.models_enterprise import EnterpriseManifestV1
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _marker_value,
    _owned_by_current_manifest,
)
from keeper_manifest.core.metadata import MANAGER_NAME, is_accepted_manager

_BLOCK_ORDER = ("nodes", "roles", "teams", "users", "enforcements", "aliases")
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
    live_roles = [obj for obj in live.values() if obj.block == "roles"]
    live_nodes = [obj for obj in live.values() if obj.block == "nodes"]
    live_teams = [obj for obj in live.values() if obj.block == "teams"]
    manifest_name = manifest_name or "keeper-enterprise"
    node_ref_remap = _build_node_ref_remap(desired, live)
    live_root_refs = _live_root_node_refs(live, node_ref_remap)
    matched_live_keys: set[str] = set()
    resolved_role_info: dict[str, tuple[str, str | None, bool]] = {}
    resolved_node_info: dict[str, tuple[str, str | None]] = {}
    for n in live_nodes:
        resolved_node_info[n.uid_ref] = (str(n.payload.get("name") or n.uid_ref), n.keeper_uid)
        if n.keeper_uid:
            resolved_node_info[n.keeper_uid] = (
                str(n.payload.get("name") or n.uid_ref),
                n.keeper_uid,
            )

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

        if desired_obj.block == "nodes" and desired_obj.is_external:
            ext_node_chg, matched_ext_node = _resolve_external_node_change(
                desired_obj,
                live_nodes=live_nodes,
                matched_live_keys=matched_live_keys,
                manifest_name=manifest_name,
            )
            if matched_ext_node is not None:
                node_ref_remap[f"keeper-enterprise:nodes:{matched_ext_node.uid_ref}"] = (
                    f"keeper-enterprise:nodes:{desired_obj.uid_ref}"
                )
                resolved_node_info[desired_obj.uid_ref] = (
                    str(matched_ext_node.payload.get("name") or desired_obj.uid_ref),
                    matched_ext_node.keeper_uid,
                )
            else:
                resolved_node_info[desired_obj.uid_ref] = (
                    str(desired_obj.payload.get("name") or desired_obj.uid_ref),
                    None,
                )
            changes.append(ext_node_chg)
            continue

        if desired_obj.block == "roles" and desired_obj.is_external:
            ext_change, matched_ext_live, role_info = _resolve_external_role_change(
                desired_obj,
                live_roles=live_roles,
                live_role_by_name=live_role_by_name,
                matched_live_keys=matched_live_keys,
                manifest_name=manifest_name,
                resolved_node_info=resolved_node_info,
            )
            if role_info is not None:
                resolved_role_info[desired_obj.uid_ref] = role_info
            if matched_ext_live is not None:
                node_ref_remap[f"keeper-enterprise:roles:{matched_ext_live.uid_ref}"] = (
                    f"keeper-enterprise:roles:{desired_obj.uid_ref}"
                )
            changes.append(ext_change)
            continue

        live_obj, conflict = _resolve_role_live_match(
            desired_obj,
            live_obj,
            live_role_by_name,
            matched_live_keys,
            manifest_name,
            live_roles=live_roles,
        )
        if conflict is not None:
            changes.append(conflict)
            continue

        if desired_obj.block == "roles":
            display_name = str(desired_obj.payload.get("name") or desired_obj.uid_ref)
            resolved_kid = live_obj.keeper_uid if live_obj is not None else None
            is_admin = _is_admin_role_payload(desired_obj.payload) or (
                live_obj is not None and _is_admin_role_payload(live_obj.payload)
            )
            resolved_role_info[desired_obj.uid_ref] = (display_name, resolved_kid, is_admin)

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
            # Detect node/team uid_ref or name collisions with a DIFFERENT live object.
            collision_rows = live_nodes if desired_obj.block == "nodes" else live_teams
            collision_id_label = "node_id" if desired_obj.block == "nodes" else "team_uid"
            uid_key = desired_obj.uid_ref.strip().casefold()
            collision_chg: Change | None = None
            for cand in collision_rows:
                if live_obj is not None and cand.uid_ref == live_obj.uid_ref:
                    continue
                cand_id = str(cand.keeper_uid or "").strip().casefold()
                cand_name = str(cand.payload.get("name") or "").strip().casefold()
                if cand_id and uid_key == cand_id:
                    matched_live_keys.add(cand.uid_ref)
                    collision_chg = Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=desired_obj.uid_ref,
                        resource_type=desired_obj.resource_type,
                        title=desired_obj.title,
                        keeper_uid=cand.keeper_uid,
                        before={
                            "uid_ref": desired_obj.uid_ref,
                            f"colliding_{collision_id_label}": cand.keeper_uid,
                            "colliding_name": cand.payload.get("name"),
                        },
                        after=desired_obj.payload,
                        reason=(
                            f"{desired_obj.resource_type} uid_ref {desired_obj.uid_ref!r} "
                            f"collides with live {collision_id_label} {cand.keeper_uid!r}"
                        ),
                        manifest_name=manifest_name,
                    )
                    break
                if cand_name and uid_key == cand_name:
                    matched_live_keys.add(cand.uid_ref)
                    collision_chg = Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=desired_obj.uid_ref,
                        resource_type=desired_obj.resource_type,
                        title=desired_obj.title,
                        keeper_uid=cand.keeper_uid,
                        before={
                            "uid_ref": desired_obj.uid_ref,
                            f"colliding_{collision_id_label}": cand.keeper_uid,
                            "colliding_name": cand.payload.get("name"),
                        },
                        after=desired_obj.payload,
                        reason=(
                            f"{desired_obj.resource_type} uid_ref {desired_obj.uid_ref!r} "
                            f"collides with live displayname {cand.payload.get('name')!r}"
                        ),
                        manifest_name=manifest_name,
                    )
                    break
                if cand_id and name_key and name_key == cand_id:
                    matched_live_keys.add(cand.uid_ref)
                    collision_chg = Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=desired_obj.uid_ref,
                        resource_type=desired_obj.resource_type,
                        title=desired_obj.title,
                        keeper_uid=cand.keeper_uid,
                        before={
                            "name": desired_obj.payload.get("name"),
                            f"colliding_{collision_id_label}": cand.keeper_uid,
                            "colliding_name": cand.payload.get("name"),
                        },
                        after=desired_obj.payload,
                        reason=(
                            f"{desired_obj.resource_type} name {desired_obj.payload.get('name')!r} "
                            f"collides with live {collision_id_label} {cand.keeper_uid!r}"
                        ),
                        manifest_name=manifest_name,
                    )
                    break
            if collision_chg is not None:
                changes.append(collision_chg)
                continue
            if live_obj is not None:
                matched_live_keys.add(live_obj.uid_ref)
            if desired_obj.block == "nodes":
                resolved_node_info[desired_obj.uid_ref] = (
                    str(desired_obj.payload.get("name") or desired_obj.uid_ref),
                    live_obj.keeper_uid if live_obj is not None else None,
                )

        if live_obj is None:
            chg = _change_for_desired_without_live(desired_obj, manifest_name)
            chg = _enrich_enterprise_change_reason(
                chg,
                desired_obj=desired_obj,
                live_obj=None,
                resolved_role_info=resolved_role_info,
                resolved_node_info=resolved_node_info,
                live_roles=live_roles,
                node_ref_remap=node_ref_remap,
                live_root_refs=live_root_refs,
            )
            changes.append(chg)
            continue

        if desired_obj.block in {"nodes", "users", "roles", "teams"}:
            node_ref_remap[f"keeper-enterprise:{desired_obj.block}:{live_obj.uid_ref}"] = (
                f"keeper-enterprise:{desired_obj.block}:{desired_obj.uid_ref}"
            )
        matched_pairs.append((desired_obj, live_obj))

    for desired_obj, live_obj in matched_pairs:
        chg = _change_for_desired_with_live(
            desired_obj,
            live_obj,
            adopt=adopt,
            manifest_name=manifest_name,
            node_ref_remap=node_ref_remap,
            live_root_refs=live_root_refs,
        )
        chg = _enrich_enterprise_change_reason(
            chg,
            desired_obj=desired_obj,
            live_obj=live_obj,
            resolved_role_info=resolved_role_info,
            resolved_node_info=resolved_node_info,
            live_roles=live_roles,
            node_ref_remap=node_ref_remap,
            live_root_refs=live_root_refs,
        )
        changes.append(chg)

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
        raw_priv_map = payload.get("_privileges_by_managed_node")
        self.privileges_by_managed_node: dict[str, list[str]] | None = (
            {str(k): list(v or []) for k, v in raw_priv_map.items()}
            if block == "roles" and isinstance(raw_priv_map, Mapping)
            else None
        )
        raw_cascade_map = payload.get("_cascade_by_managed_node")
        self.cascade_by_managed_node: dict[str, bool] | None = (
            {str(k): bool(v) for k, v in raw_cascade_map.items()}
            if block == "roles" and isinstance(raw_cascade_map, Mapping)
            else None
        )
        self.has_heterogeneous_privileges: bool | None = (
            bool(payload["_has_heterogeneous_privileges"])
            if block == "roles" and "_has_heterogeneous_privileges" in payload
            else None
        )
        self.has_heterogeneous_cascade: bool | None = (
            bool(payload["_has_heterogeneous_cascade"])
            if block == "roles" and "_has_heterogeneous_cascade" in payload
            else None
        )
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
) -> dict[str, list[_EnterpriseObject]]:
    """Build a case-insensitive ``email -> [live user rows]`` map for users."""
    by_email: dict[str, list[_EnterpriseObject]] = {}
    for obj in live.values():
        if obj.block != "users":
            continue
        email = obj.payload.get("email") or ""
        if not isinstance(email, str):
            continue
        key = email.strip().casefold()
        if not key:
            continue
        by_email.setdefault(key, []).append(obj)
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
    live_user_by_email: Mapping[str, list[_EnterpriseObject]],
    matched_live_keys: set[str],
    manifest_name: str,
) -> tuple[_EnterpriseObject | None, Change | None]:
    """Resolve user rows via email secondary key; return a CONFLICT when ambiguous."""
    if desired_obj.block != "users":
        return live_obj, None

    email_key = (desired_obj.payload.get("email") or "").strip().casefold()
    candidates = live_user_by_email.get(email_key, []) if email_key else []
    if len(candidates) > 1:
        matched_live_keys.update(c.uid_ref for c in candidates)
        if live_obj is not None:
            matched_live_keys.add(live_obj.uid_ref)
        return live_obj, Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            keeper_uid=candidates[0].keeper_uid,
            before={
                "email": desired_obj.payload.get("email"),
                "candidate_count": len(candidates),
                "candidate_uid_refs": [c.uid_ref for c in candidates],
            },
            after=desired_obj.payload,
            reason=(
                f"duplicate live user emails for {desired_obj.payload.get('email')!r}; "
                f"candidates: {[c.uid_ref for c in candidates]}; "
                "reconcile duplicates before re-running"
            ),
            manifest_name=manifest_name,
        )
    secondary = candidates[0] if candidates else None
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


def _is_admin_role_payload(payload: Mapping[str, Any]) -> bool:
    return bool(
        payload.get("managed_node_uid_refs")
        or payload.get("privileges")
        or payload.get("manage_nodes") is True
        or payload.get("cascade_node_management") is True
    )


def _admin_role_scope_summary(
    payload: Mapping[str, Any],
    *,
    resolved_node_info: Mapping[str, tuple[str, str | None]] | None = None,
) -> str:
    raw_managed = payload.get("managed_node_uid_refs") or []
    managed_labels: list[str] = []
    for ref in raw_managed:
        ref_str = str(ref)
        slug = ref_str.removeprefix("keeper-enterprise:nodes:")
        ninfo = resolved_node_info.get(slug) if resolved_node_info else None
        if ninfo is not None and ninfo[1]:
            managed_labels.append(f"{ninfo[0]} (node_id={ninfo[1]})")
        elif ninfo is not None:
            managed_labels.append(f"{ref_str} ({ninfo[0]})")
        else:
            managed_labels.append(ref_str)
    privs = payload.get("privileges") or []
    parts = [f"managed_nodes={managed_labels}", f"privileges={privs}"]
    if payload.get("manage_nodes") is True:
        parts.append("manage_nodes=true")
    if payload.get("cascade_node_management") is True:
        parts.append("cascade_node_management=true")
    return "ADMIN ROLE: " + ", ".join(parts)


def _resolve_external_node_change(
    desired_obj: _EnterpriseObject,
    *,
    live_nodes: list[_EnterpriseObject],
    matched_live_keys: set[str],
    manifest_name: str,
) -> tuple[Change, _EnterpriseObject | None]:
    """Resolve an ``external: true`` node strictly by exact unique displayname."""
    raw_name = str(desired_obj.payload.get("name") or "").strip()
    name_key = raw_name.casefold()
    uid_key = desired_obj.uid_ref.strip().casefold()
    name_candidates = (
        [n for n in live_nodes if str(n.payload.get("name") or "").strip().casefold() == name_key]
        if name_key
        else []
    )
    if len(name_candidates) > 1:
        matched_live_keys.update(n.uid_ref for n in name_candidates)
        return (
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=name_candidates[0].keeper_uid,
                before={
                    "name": raw_name,
                    "candidate_count": len(name_candidates),
                    "candidate_uid_refs": [n.uid_ref for n in name_candidates],
                },
                after=desired_obj.payload,
                reason=f"duplicate live node displaynames for external node {raw_name!r}",
                manifest_name=manifest_name,
            ),
            None,
        )
    unique_match = name_candidates[0] if len(name_candidates) == 1 else None
    for cand in live_nodes:
        if unique_match is not None and cand.uid_ref == unique_match.uid_ref:
            continue
        cand_id = str(cand.keeper_uid or "").strip().casefold()
        cand_name = str(cand.payload.get("name") or "").strip().casefold()
        if name_key and cand_id and name_key == cand_id:
            matched_live_keys.add(cand.uid_ref)
            if unique_match is not None:
                matched_live_keys.add(unique_match.uid_ref)
            return (
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=desired_obj.uid_ref,
                    resource_type=desired_obj.resource_type,
                    title=desired_obj.title,
                    keeper_uid=cand.keeper_uid,
                    before={"name": raw_name, "colliding_node_id": cand.keeper_uid},
                    after=desired_obj.payload,
                    reason=(
                        f"external node name {raw_name!r} collides with live node_id "
                        f"{cand.keeper_uid!r}"
                    ),
                    manifest_name=manifest_name,
                ),
                None,
            )
        if uid_key and cand_id and uid_key == cand_id:
            matched_live_keys.add(cand.uid_ref)
            if unique_match is not None:
                matched_live_keys.add(unique_match.uid_ref)
            return (
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=desired_obj.uid_ref,
                    resource_type=desired_obj.resource_type,
                    title=desired_obj.title,
                    keeper_uid=cand.keeper_uid,
                    before={"uid_ref": desired_obj.uid_ref, "colliding_node_id": cand.keeper_uid},
                    after=desired_obj.payload,
                    reason=(
                        f"external node uid_ref {desired_obj.uid_ref!r} collides with live "
                        f"node_id {cand.keeper_uid!r}"
                    ),
                    manifest_name=manifest_name,
                ),
                None,
            )
        if uid_key and cand_name and uid_key == cand_name:
            matched_live_keys.add(cand.uid_ref)
            if unique_match is not None:
                matched_live_keys.add(unique_match.uid_ref)
            return (
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=desired_obj.uid_ref,
                    resource_type=desired_obj.resource_type,
                    title=desired_obj.title,
                    keeper_uid=cand.keeper_uid,
                    before={
                        "uid_ref": desired_obj.uid_ref,
                        "colliding_name": cand.payload.get("name"),
                    },
                    after=desired_obj.payload,
                    reason=(
                        f"external node uid_ref {desired_obj.uid_ref!r} collides with live "
                        f"node displayname {cand.payload.get('name')!r}"
                    ),
                    manifest_name=manifest_name,
                ),
                None,
            )
    if unique_match is not None:
        matched_live_keys.add(unique_match.uid_ref)
        reason = "external: tenant-pre-existing object adopted by reference"
        if unique_match.keeper_uid:
            reason = _append_reason(reason, f"node_id={unique_match.keeper_uid}")
        return (
            Change(
                kind=ChangeKind.NOOP,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=unique_match.keeper_uid,
                before=unique_match.payload,
                after=desired_obj.payload,
                reason=reason,
                manifest_name=manifest_name,
            ),
            unique_match,
        )
    return (
        Change(
            kind=ChangeKind.NOOP,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            before={},
            after=desired_obj.payload,
            reason="external: tenant-pre-existing object adopted by reference",
            manifest_name=manifest_name,
        ),
        None,
    )


def _append_reason(existing: str | None, addition: str) -> str:
    if not existing:
        return addition
    if addition in existing:
        return existing
    return f"{existing} | {addition}"


def _resolve_external_role_change(
    desired_obj: _EnterpriseObject,
    *,
    live_roles: list[_EnterpriseObject],
    live_role_by_name: Mapping[str, list[_EnterpriseObject]],
    matched_live_keys: set[str],
    manifest_name: str,
    resolved_node_info: Mapping[str, tuple[str, str | None]] | None = None,
) -> tuple[Change, _EnterpriseObject | None, tuple[str, str | None, bool] | None]:
    """Resolve an ``external: true`` role strictly by unique exact displayname."""
    raw_name = str(desired_obj.payload.get("name") or "").strip()
    name_key = raw_name.casefold()
    name_candidates = list(live_role_by_name.get(name_key, [])) if name_key else []
    declared_admin = _is_admin_role_payload(desired_obj.payload)

    # Check if row.name matches multiple live roles by displayname -> CONFLICT
    if len(name_candidates) > 1:
        matched_live_keys.update(c.uid_ref for c in name_candidates)
        return (
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=name_candidates[0].keeper_uid,
                before={
                    "name": raw_name,
                    "candidate_count": len(name_candidates),
                    "candidate_uid_refs": [c.uid_ref for c in name_candidates],
                },
                after=desired_obj.payload,
                reason=(
                    f"duplicate live role displaynames for external role {raw_name!r}; "
                    f"candidates: {[c.uid_ref for c in name_candidates]}; "
                    "reconcile duplicates before re-running"
                ),
                manifest_name=manifest_name,
            ),
            None,
            None,
        )

    # Check if row.name matches an existing live role's native role_id (and not its unique
    # displayname, or matches a different role's role_id) -> CONFLICT.
    unique_match = name_candidates[0] if len(name_candidates) == 1 else None
    id_collisions = [
        c
        for c in live_roles
        if c.keeper_uid
        and c.keeper_uid.strip().casefold() == name_key
        and (unique_match is None or c.uid_ref != unique_match.uid_ref)
    ]
    if name_key and id_collisions:
        matched_live_keys.update(c.uid_ref for c in id_collisions)
        if unique_match is not None:
            matched_live_keys.add(unique_match.uid_ref)
        return (
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=id_collisions[0].keeper_uid,
                before={
                    "name": raw_name,
                    "colliding_role_id": id_collisions[0].keeper_uid,
                    "colliding_uid_ref": id_collisions[0].uid_ref,
                },
                after=desired_obj.payload,
                reason=(
                    f"external role name {raw_name!r} collides with live role_id "
                    f"{id_collisions[0].keeper_uid!r}; external roles match strictly by "
                    "unique displayname"
                ),
                manifest_name=manifest_name,
            ),
            None,
            None,
        )

    uid_key = desired_obj.uid_ref.strip().casefold()
    uid_collisions = [
        c
        for c in live_roles
        if (unique_match is None or c.uid_ref != unique_match.uid_ref)
        and (
            (c.keeper_uid and c.keeper_uid.strip().casefold() == uid_key)
            or (str(c.payload.get("name") or "").strip().casefold() == uid_key)
        )
    ]
    if uid_key and uid_collisions:
        matched_live_keys.update(c.uid_ref for c in uid_collisions)
        if unique_match is not None:
            matched_live_keys.add(unique_match.uid_ref)
        return (
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=uid_collisions[0].keeper_uid,
                before={
                    "uid_ref": desired_obj.uid_ref,
                    "colliding_role_id": uid_collisions[0].keeper_uid,
                    "colliding_name": uid_collisions[0].payload.get("name"),
                },
                after=desired_obj.payload,
                reason=(
                    f"external role uid_ref {desired_obj.uid_ref!r} collides with live role "
                    f"{uid_collisions[0].keeper_uid!r} ({uid_collisions[0].payload.get('name')!r})"
                ),
                manifest_name=manifest_name,
            ),
            None,
            None,
        )

    if unique_match is not None:
        matched_live_keys.add(unique_match.uid_ref)
        live_admin = _is_admin_role_payload(unique_match.payload)
        is_admin = live_admin or declared_admin
        reason = "external: tenant-pre-existing object adopted by reference"
        if unique_match.keeper_uid:
            reason = _append_reason(reason, f"role_id={unique_match.keeper_uid}")
        if is_admin:
            scope_payload = unique_match.payload if live_admin else desired_obj.payload
            reason = _append_reason(
                reason,
                _admin_role_scope_summary(scope_payload, resolved_node_info=resolved_node_info),
            )
        return (
            Change(
                kind=ChangeKind.NOOP,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=unique_match.keeper_uid,
                before=unique_match.payload,
                after=desired_obj.payload,
                reason=reason,
                manifest_name=manifest_name,
            ),
            unique_match,
            (raw_name or desired_obj.uid_ref, unique_match.keeper_uid, is_admin),
        )

    # Offline / empty live snapshot (or unmatched external role) keeps NOOP behavior.
    reason = "external: tenant-pre-existing object adopted by reference"
    if declared_admin:
        reason = _append_reason(
            reason,
            _admin_role_scope_summary(desired_obj.payload, resolved_node_info=resolved_node_info),
        )
    return (
        Change(
            kind=ChangeKind.NOOP,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            before={},
            after=desired_obj.payload,
            reason=reason,
            manifest_name=manifest_name,
        ),
        None,
        (raw_name or desired_obj.uid_ref, None, declared_admin),
    )


def _enrich_enterprise_change_reason(
    change: Change,
    *,
    desired_obj: _EnterpriseObject,
    live_obj: _EnterpriseObject | None,
    resolved_role_info: Mapping[str, tuple[str, str | None, bool]],
    resolved_node_info: Mapping[str, tuple[str, str | None]] | None = None,
    live_roles: list[_EnterpriseObject],
    node_ref_remap: dict[str, str],
    live_root_refs: frozenset[str],
) -> Change:
    """Annotate role admin scopes and user/team role grants on plan Change reasons."""
    reason = change.reason
    if change.resource_type == "enterprise_role" and change.kind in (
        ChangeKind.CREATE,
        ChangeKind.UPDATE,
    ):
        if _is_admin_role_payload(desired_obj.payload):
            reason = _append_reason(
                reason,
                _admin_role_scope_summary(
                    desired_obj.payload, resolved_node_info=resolved_node_info
                ),
            )
        elif live_obj is not None and _is_admin_role_payload(live_obj.payload):
            reason = _append_reason(
                reason,
                _admin_role_scope_summary(live_obj.payload, resolved_node_info=resolved_node_info),
            )
    elif change.resource_type in {"enterprise_user", "enterprise_team"} and change.kind in (
        ChangeKind.CREATE,
        ChangeKind.UPDATE,
    ):
        after_roles = set(desired_obj.payload.get("role_uid_refs") or [])
        if change.kind is ChangeKind.CREATE:
            added_roles = sorted(after_roles)
        else:
            before_payload = (
                _apply_node_ref_remap(
                    live_obj.payload,
                    node_ref_remap,
                    desired_payload=desired_obj.payload,
                    live_root_refs=live_root_refs,
                )
                if live_obj is not None
                else {}
            )
            before_roles = set(before_payload.get("role_uid_refs") or [])
            added_roles = sorted(after_roles - before_roles)
        if added_roles:
            live_by_ref = {r.uid_ref: r for r in live_roles}
            live_by_kid = {
                r.keeper_uid.strip(): r for r in live_roles if r.keeper_uid and r.keeper_uid.strip()
            }
            live_by_name = {
                str(r.payload.get("name") or "").strip().casefold(): r
                for r in live_roles
                if str(r.payload.get("name") or "").strip()
            }
            role_labels: list[str] = []
            for ref in added_roles:
                slug = str(ref).removeprefix("keeper-enterprise:roles:")
                info = resolved_role_info.get(slug)
                if info is not None:
                    dname, kid, is_admin = info
                else:
                    matched_live = (
                        live_by_ref.get(slug)
                        or live_by_kid.get(slug)
                        or live_by_name.get(slug.casefold())
                    )
                    if matched_live is not None:
                        dname = str(matched_live.payload.get("name") or slug)
                        kid = matched_live.keeper_uid
                        is_admin = _is_admin_role_payload(matched_live.payload)
                    else:
                        dname = slug
                        kid = None
                        is_admin = False
                label = f"{dname} (role_id={kid})" if kid else dname
                if is_admin:
                    label += " [ADMIN ROLE — transfers enterprise key]"
                role_labels.append(label)
            reason = _append_reason(reason, "grants role(s): " + "; ".join(role_labels))

    if reason == change.reason:
        return change
    return Change(
        kind=change.kind,
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        title=change.title,
        keeper_uid=change.keeper_uid,
        before=change.before,
        after=change.after,
        reason=reason,
        manifest_name=change.manifest_name,
    )


def _resolve_role_live_match(
    desired_obj: _EnterpriseObject,
    live_obj: _EnterpriseObject | None,
    live_role_by_name: Mapping[str, list[_EnterpriseObject]],
    matched_live_keys: set[str],
    manifest_name: str,
    *,
    live_roles: Sequence[_EnterpriseObject] = (),
) -> tuple[_EnterpriseObject | None, Change | None]:
    """Resolve role rows via case-insensitive name secondary key and detect collisions."""
    if desired_obj.block != "roles" or desired_obj.is_external:
        return live_obj, None

    raw_name = str(desired_obj.payload.get("name") or "").strip()
    name_key = raw_name.casefold()
    uid_key = desired_obj.uid_ref.strip().casefold()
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

    resolved_target = live_obj or secondary_role
    # Guard: a non-external role's uid_ref must not collide with a
    # DIFFERENT live role's native role_id or displayname.
    for candidate in live_roles:
        if resolved_target is not None and candidate.uid_ref == resolved_target.uid_ref:
            continue
        cand_id = str(candidate.keeper_uid or "").strip().casefold()
        cand_name = str(candidate.payload.get("name") or "").strip().casefold()
        if cand_id and uid_key == cand_id:
            matched_live_keys.add(candidate.uid_ref)
            return live_obj, Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=candidate.keeper_uid,
                before={
                    "uid_ref": desired_obj.uid_ref,
                    "colliding_role_id": candidate.keeper_uid,
                    "colliding_name": candidate.payload.get("name"),
                },
                after=desired_obj.payload,
                reason=(
                    f"role uid_ref {desired_obj.uid_ref!r} collides with live role_id "
                    f"{candidate.keeper_uid!r} ({candidate.payload.get('name')!r}); "
                    "choose a non-colliding uid_ref"
                ),
                manifest_name=manifest_name,
            )
        if cand_name and uid_key == cand_name:
            matched_live_keys.add(candidate.uid_ref)
            return live_obj, Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=candidate.keeper_uid,
                before={
                    "uid_ref": desired_obj.uid_ref,
                    "colliding_role_id": candidate.keeper_uid,
                    "colliding_name": candidate.payload.get("name"),
                },
                after=desired_obj.payload,
                reason=(
                    f"role uid_ref {desired_obj.uid_ref!r} collides with live role displayname "
                    f"{candidate.payload.get('name')!r} (role_id={candidate.keeper_uid!r}); "
                    "choose a non-colliding uid_ref"
                ),
                manifest_name=manifest_name,
            )
        if cand_id and name_key and name_key == cand_id:
            matched_live_keys.add(candidate.uid_ref)
            return live_obj, Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=candidate.keeper_uid,
                before={
                    "name": raw_name,
                    "colliding_role_id": candidate.keeper_uid,
                    "colliding_name": candidate.payload.get("name"),
                },
                after=desired_obj.payload,
                reason=(
                    f"role name {raw_name!r} collides with live role_id "
                    f"{candidate.keeper_uid!r} ({candidate.payload.get('name')!r}); "
                    "choose a non-colliding name"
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
    live_marker = live_obj.marker
    live_manager = live_obj.manager
    marker_manager = live_marker.get("manager") if isinstance(live_marker, Mapping) else None
    effective_manager = (
        live_manager
        if live_manager is not None
        else (
            str(marker_manager).strip()
            if marker_manager is not None and str(marker_manager).strip()
            else None
        )
    )
    if effective_manager is not None and not is_accepted_manager(effective_manager):
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            keeper_uid=live_obj.keeper_uid,
            before={**live_obj.payload, "manager": effective_manager},
            after=desired_obj.payload,
            reason=(f"managed by other manager {effective_manager!r}; expected {MANAGER_NAME!r}"),
            manifest_name=manifest_name,
        )

    owned = _owned_by_current_manifest(
        live_marker,
        uid_ref=live_obj.uid_ref,
        manifest_name=manifest_name,
        resource_type=live_obj.resource_type,
    )
    if not owned:
        marker_manifest = live_marker.get("manifest") if isinstance(live_marker, Mapping) else None
        if (
            isinstance(live_marker, Mapping)
            and isinstance(marker_manifest, str)
            and marker_manifest.strip()
        ):
            return Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=live_obj.keeper_uid,
                before={**live_obj.payload, "marker": dict(live_marker)},
                after=desired_obj.payload,
                reason=(
                    f"owned by other manifest {marker_manifest.strip()!r}; "
                    f"expected {manifest_name!r}"
                ),
                manifest_name=manifest_name,
            )
        if live_marker is not None or effective_manager is not None:
            return Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=live_obj.keeper_uid,
                before=live_obj.payload,
                after=desired_obj.payload,
                reason=(
                    "enterprise object has an incomplete ownership marker without a matching "
                    f"manifest ({manifest_name!r}); resolve ownership before updating"
                ),
                manifest_name=manifest_name,
            )

    live_payload = _apply_node_ref_remap(
        live_obj.payload,
        node_ref_remap,
        desired_payload=desired_obj.payload,
        live_root_refs=live_root_refs,
    )

    if not desired_obj.is_external and (not adopt or not owned):
        if desired_obj.block == "roles":
            live_node_ref = live_payload.get("node_uid_ref")
            desired_node_ref = desired_obj.payload.get("node_uid_ref")
            if live_node_ref != desired_node_ref:
                return Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=desired_obj.uid_ref,
                    resource_type=desired_obj.resource_type,
                    title=desired_obj.title,
                    keeper_uid=live_obj.keeper_uid,
                    before=live_payload,
                    after=desired_obj.payload,
                    reason=(
                        f"role placement mismatch: live node_uid_ref {live_node_ref!r} differs "
                        f"from declared {desired_node_ref!r}; refusing cross-node role hijack"
                    ),
                    manifest_name=manifest_name,
                )
        elif desired_obj.block == "nodes":
            live_parent_ref = live_payload.get("parent_uid_ref")
            desired_parent_ref = desired_obj.payload.get("parent_uid_ref")
            if live_parent_ref != desired_parent_ref:
                return Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=desired_obj.uid_ref,
                    resource_type=desired_obj.resource_type,
                    title=desired_obj.title,
                    keeper_uid=live_obj.keeper_uid,
                    before=live_payload,
                    after=desired_obj.payload,
                    reason=(
                        f"node parent mismatch: live parent_uid_ref {live_parent_ref!r} differs "
                        f"from declared {desired_parent_ref!r}; refusing cross-parent node move"
                    ),
                    manifest_name=manifest_name,
                )

    if not owned and not adopt:
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            keeper_uid=live_obj.keeper_uid,
            before=live_obj.payload,
            after=desired_obj.payload,
            reason=(
                "unmanaged enterprise object has no keeper-manifest ownership marker; "
                "pass --adopt to take ownership or mark external: true for reference-only use"
            ),
            manifest_name=manifest_name,
        )

    if owned and adopt:
        return Change(
            kind=ChangeKind.NOOP,
            uid_ref=desired_obj.uid_ref,
            resource_type=desired_obj.resource_type,
            title=desired_obj.title,
            keeper_uid=live_obj.keeper_uid,
            before={**live_obj.payload, "manager": effective_manager},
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

    before, after = _field_delta(live_payload, desired_obj.payload)
    if before or after:
        if desired_obj.block == "roles":
            mutated_admin_fields = sorted(
                (set(before) | set(after))
                & {"privileges", "cascade_node_management", "managed_node_uid_refs"}
            )
            if mutated_admin_fields:
                has_het_privs, has_het_cascade = _role_has_heterogeneous_per_node_state(live_obj)
                if has_het_privs or has_het_cascade:
                    het_dims: list[str] = []
                    if has_het_privs:
                        het_dims.append("privileges")
                    if has_het_cascade:
                        het_dims.append("cascade_node_management")
                    return Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=desired_obj.uid_ref,
                        resource_type=desired_obj.resource_type,
                        title=desired_obj.title,
                        keeper_uid=live_obj.keeper_uid,
                        before=before,
                        after=after,
                        reason=(
                            f"refusing flat role-level edit to {', '.join(mutated_admin_fields)}: "
                            f"live role manages multiple nodes with heterogeneous per-node "
                            f"{' and '.join(het_dims)}; flat edits risk broadcasting permissions "
                            "or cascade across nodes"
                        ),
                        manifest_name=manifest_name,
                    )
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


def _role_has_heterogeneous_per_node_state(live_obj: _EnterpriseObject) -> tuple[bool, bool]:
    """Return ``(has_het_privs, has_het_cascade)`` when a live role manages >1 node."""
    managed_refs = live_obj.payload.get("managed_node_uid_refs") or []
    priv_map = live_obj.privileges_by_managed_node
    cascade_map = live_obj.cascade_by_managed_node

    has_het_privs = bool(live_obj.has_heterogeneous_privileges)
    if not has_het_privs and isinstance(priv_map, Mapping) and len(priv_map) > 1:
        unique_priv_sets = {
            frozenset(str(p).strip().lower() for p in (privs or []) if p)
            for privs in priv_map.values()
        }
        has_het_privs = len(unique_priv_sets) > 1
    if (
        not live_obj.has_heterogeneous_privileges
        and len(managed_refs) <= 1
        and (not isinstance(priv_map, Mapping) or len(priv_map) <= 1)
    ):
        has_het_privs = False

    has_het_cascade = bool(live_obj.has_heterogeneous_cascade)
    if not has_het_cascade and isinstance(cascade_map, Mapping) and len(cascade_map) > 1:
        unique_cascades = {bool(v) for v in cascade_map.values()}
        has_het_cascade = len(unique_cascades) > 1
    if (
        not live_obj.has_heterogeneous_cascade
        and len(managed_refs) <= 1
        and (not isinstance(cascade_map, Mapping) or len(cascade_map) <= 1)
    ):
        has_het_cascade = False

    return has_het_privs, has_het_cascade


def _normalise_payload(payload: dict[str, Any]) -> dict[str, Any]:
    out = {key: _normalise_value(value) for key, value in payload.items() if value is not None}
    out.pop("keeper_uid", None)
    out.pop("manager", None)
    out.pop("marker", None)
    out.pop("_privileges_by_managed_node", None)
    out.pop("_cascade_by_managed_node", None)
    out.pop("_has_heterogeneous_privileges", None)
    out.pop("_has_heterogeneous_cascade", None)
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

    # Index live nodes by displayname (case-insensitive) preserving lists for uniqueness checks.
    live_nodes_by_name: dict[str, list[str]] = {}
    live_node_ids: dict[str, list[str]] = {}
    for live_ref, live_obj in live.items():
        if live_obj.block != "nodes":
            continue
        name = (live_obj.payload.get("name") or "").strip().casefold()
        if name:
            live_nodes_by_name.setdefault(name, []).append(live_ref)
        if live_obj.keeper_uid:
            live_node_ids.setdefault(live_obj.keeper_uid.strip().casefold(), []).append(live_ref)

    for manifest_ref, desired_obj in desired.items():
        if desired_obj.block != "nodes" or not desired_obj.is_external:
            continue
        name = (desired_obj.payload.get("name") or "").strip().casefold()
        if not name:
            continue
        hits = live_nodes_by_name.get(name, [])
        if len(hits) != 1:
            continue
        matched_live_ref = hits[0]
        id_hits = live_node_ids.get(name, [])
        if any(ref != matched_live_ref for ref in id_hits):
            continue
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
