"""Desired-vs-live diff for ``keeper-automator.v1`` manifests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.automation.models_automator import (
    AutomatorManifestV1,
    normalise_automator_id,
)
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)

_RESOURCE_TYPE = "automator"
_DELETE_SKIP_REASON = "unmanaged automator; pass allow_delete=True to remove"

_SKILL_ALIASES: dict[str, str] = {
    "device approval": "device",
    "team approval": "team",
    "team for user approval": "team_for_user",
    "device": "device",
    "team": "team",
    "team_for_user": "team_for_user",
    # Commander protobuf SkillType enum name → canonical slug
    "device_approval": "device",
    "team_approval": "team",
    "team_for_user_approval": "team_for_user",
}


def compute_automator_diff(
    manifest: AutomatorManifestV1,
    live: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Classify desired automators against Commander ``automator list`` output."""
    manifest_name = manifest_name or "keeper-automator"
    raw_rows = _raw_live_rows(live)
    live_rows_with_meta = [
        (_normalise_row(r), _extract_live_marker(r), str(r.get("uid_ref") or "")) for r in raw_rows
    ]
    live_rows = [item[0] for item in live_rows_with_meta]
    live_by_name = _index_by_name(live_rows)
    live_by_id = _index_by_id(live_rows)
    desired_names = {_name_key(a.name) for a in manifest.automators}

    changes: list[Change] = []
    consumed_row_indices: set[int] = set()

    duplicate_live_ids = {aid for aid, rows in live_by_id.items() if len(rows) > 1}
    duplicate_live_names = {nkey for nkey, rows in live_by_name.items() if len(rows) > 1}

    for entry in manifest.automators:
        desired_payload = entry.model_dump(mode="python", exclude_none=True)
        name_key = _name_key(entry.name)
        pin = entry.automator_id
        same_name_rows = live_by_name.get(name_key, [])

        if pin is None:
            if same_name_rows:
                for idx, (row, _m, _u) in enumerate(live_rows_with_meta):
                    if _name_key(str(row.get("name") or "")) == name_key:
                        consumed_row_indices.add(idx)
                reason = (
                    f"duplicate live automators named {entry.name!r}; explicit automator_id required"
                    if name_key in duplicate_live_names
                    else "existing automator requires explicit automator_id; name is not authority"
                )
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=entry.uid_ref,
                        resource_type=_RESOURCE_TYPE,
                        title=entry.name,
                        before={"candidate_count": len(same_name_rows), "name": entry.name},
                        after=desired_payload,
                        reason=reason,
                        manifest_name=manifest_name,
                    )
                )
                continue
            changes.append(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref=entry.uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=entry.name,
                    before={},
                    after=desired_payload,
                    manifest_name=manifest_name,
                )
            )
            continue

        pin_str = str(pin)
        id_matches = [
            (idx, item[0])
            for idx, item in enumerate(live_rows_with_meta)
            if item[0].get("automator_id") == pin_str
        ]
        for idx, _row in id_matches:
            consumed_row_indices.add(idx)

        conflict_reason: str | None = None
        if pin_str in duplicate_live_ids or len(id_matches) != 1:
            conflict_reason = (
                "automator_id target is missing or ambiguous; never adopt by name or recreate"
            )
        else:
            live_idx, live_row = id_matches[0]
            if any(
                other_idx != live_idx and _name_key(str(other_row.get("name") or "")) == name_key
                for other_idx, (other_row, _m, _u) in enumerate(live_rows_with_meta)
            ):
                conflict_reason = (
                    f"automator name {entry.name!r} collides with another live automator"
                )
            elif (
                entry.node_id
                and live_row.get("node_id")
                and int(live_row["node_id"]) != int(entry.node_id)
            ):
                conflict_reason = (
                    f"pinned automator_id {pin_str} belongs to node_id {live_row['node_id']}, "
                    f"not declared node_id {entry.node_id}"
                )

        if conflict_reason is not None:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=entry.uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=entry.name,
                    keeper_uid=pin_str,
                    before=dict(id_matches[0][1]) if len(id_matches) == 1 else {},
                    after=desired_payload,
                    reason=conflict_reason,
                    manifest_name=manifest_name,
                )
            )
            continue

        _live_idx, live_row = id_matches[0]
        before = dict(live_row)
        drift = _detect_drift(entry, live_row)
        if drift:
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=entry.uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=entry.name,
                    keeper_uid=pin_str,
                    before=before,
                    after=desired_payload,
                    manifest_name=manifest_name,
                )
            )
        else:
            changes.append(
                Change(
                    kind=ChangeKind.NOOP,
                    uid_ref=entry.uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=entry.name,
                    keeper_uid=pin_str,
                    before=before,
                    after=desired_payload,
                    manifest_name=manifest_name,
                )
            )

    reported_dup_orphan_names: set[str] = set()
    reported_dup_orphan_ids: set[str] = set()
    for idx, (live_row, live_marker, raw_uid_ref) in enumerate(live_rows_with_meta):
        if idx in consumed_row_indices:
            continue
        automator_id = str(live_row.get("automator_id") or "")
        name = str(live_row.get("name") or "")
        name_key = _name_key(name)
        if name_key in desired_names:
            continue
        uid_ref = raw_uid_ref or str(live_row.get("uid_ref") or name or automator_id)
        if automator_id and automator_id in duplicate_live_ids:
            if automator_id not in reported_dup_orphan_ids:
                reported_dup_orphan_ids.add(automator_id)
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=uid_ref,
                        resource_type=_RESOURCE_TYPE,
                        title=name,
                        keeper_uid=automator_id,
                        before=live_row,
                        after={},
                        reason=f"duplicate live automator_id {automator_id!r}",
                        manifest_name=manifest_name,
                    )
                )
            continue
        if name_key and name_key in duplicate_live_names:
            if name_key not in reported_dup_orphan_names:
                reported_dup_orphan_names.add(name_key)
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=uid_ref,
                        resource_type=_RESOURCE_TYPE,
                        title=name,
                        keeper_uid=automator_id,
                        before=live_row,
                        after={},
                        reason=f"duplicate live automators named {name!r}",
                        manifest_name=manifest_name,
                    )
                )
            continue
        owned = _owned_by_current_manifest(
            live_marker,
            uid_ref=uid_ref,
            manifest_name=manifest_name,
            resource_type=_RESOURCE_TYPE,
        )
        if not owned:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=name,
                    keeper_uid=automator_id,
                    before=live_row,
                    after={},
                    reason=(
                        "unmanaged automator (no keeper-manifest ownership marker); never deleted"
                    ),
                    manifest_name=manifest_name,
                )
            )
            continue
        if allow_delete:
            if normalise_automator_id(automator_id) is None:
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=uid_ref,
                        resource_type=_RESOURCE_TYPE,
                        title=name,
                        keeper_uid=automator_id,
                        before=live_row,
                        after={},
                        reason="automator deletion requires a positive numeric automator_id",
                        manifest_name=manifest_name,
                    )
                )
                continue
            changes.append(
                Change(
                    kind=ChangeKind.DELETE,
                    uid_ref=uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=name,
                    keeper_uid=automator_id,
                    before=live_row,
                    after={},
                    manifest_name=manifest_name,
                )
            )
        else:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=name,
                    keeper_uid=automator_id,
                    before=live_row,
                    after={},
                    reason=_DELETE_SKIP_REASON,
                    manifest_name=manifest_name,
                )
            )

    return changes


def _raw_live_rows(
    live: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None,
) -> list[Mapping[str, Any]]:
    if live is None:
        return []
    if isinstance(live, Mapping):
        for key in ("automators", "rows", "result"):
            rows = live.get(key)
            if isinstance(rows, Sequence) and not isinstance(rows, str | bytes | bytearray):
                return [row for row in rows if isinstance(row, Mapping)]
        return []
    return [row for row in live if isinstance(row, Mapping)]


def _live_rows(
    live: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    return [_normalise_row(row) for row in _raw_live_rows(live)]


def _normalise_row(row: Mapping[str, Any]) -> dict[str, Any]:
    raw_id = row.get("automator_id") or row.get("automatorId") or row.get("id") or row.get("uid")
    parsed_id = normalise_automator_id(raw_id)
    node_id = row.get("node_id") or row.get("nodeId")
    name = row.get("name") or ""
    skills_raw = row.get("skills") or row.get("automatorSkills") or []
    skills = _normalise_skills(skills_raw)
    return {
        "automator_id": str(parsed_id) if parsed_id is not None else "",
        "name": str(name),
        "node_id": int(node_id or 0) if node_id is not None else 0,
        "url": row.get("url"),
        "enabled": bool(row.get("enabled", True)),
        "skills": skills,
    }


def _normalise_skills(raw: Any) -> list[str]:
    if not raw:
        return []
    skills: list[str] = []
    for item in raw:
        if isinstance(item, str):
            alias = _SKILL_ALIASES.get(item.strip().lower(), item.strip().lower())
            if alias:
                skills.append(alias)
        elif isinstance(item, Mapping):
            skill_type = (
                str(item.get("skillType") or item.get("skill_type") or item.get("name") or "")
                .strip()
                .lower()
            )
            alias = _SKILL_ALIASES.get(skill_type, skill_type)
            if alias:
                skills.append(alias)
    return sorted(set(skills))


def _index_by_id(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        aid = str(row.get("automator_id") or "")
        if aid:
            out.setdefault(aid, []).append(row)
    return out


def _index_by_name(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        key = _name_key(str(row.get("name") or ""))
        if key:
            out.setdefault(key, []).append(row)
    return out


def _detect_drift(entry: Any, live_row: dict[str, Any]) -> bool:
    if entry.name.strip() != str(live_row.get("name") or "").strip():
        return True
    if entry.url is not None and entry.url != live_row.get("url"):
        return True
    if entry.enabled != bool(live_row.get("enabled", True)):
        return True
    desired_skills = sorted(entry.skills or [])
    live_skills = sorted(live_row.get("skills") or [])
    if desired_skills != live_skills:
        return True
    return False


def _name_key(name: str) -> str:
    return name.strip().casefold()


__all__ = ["compute_automator_diff"]
