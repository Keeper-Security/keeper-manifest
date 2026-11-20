"""Desired-vs-live diff for ``keeper-automator.v1`` manifests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.automation.models_automator import AutomatorManifestV1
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
    desired_names = {_name_key(a.name) for a in manifest.automators}

    changes: list[Change] = []
    matched_ids: set[str] = set()

    for entry in manifest.automators:
        desired_payload = entry.model_dump(mode="python", exclude_none=True)
        name_key = _name_key(entry.name)
        candidates = live_by_name.get(name_key, [])

        if not candidates:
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

        live_row = candidates[0]
        automator_id = str(live_row.get("automator_id") or "")
        matched_ids.add(automator_id)

        before = dict(live_row)
        drift = _detect_drift(entry, live_row)
        if drift:
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=entry.uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=entry.name,
                    keeper_uid=automator_id,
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
                    keeper_uid=automator_id,
                    before=before,
                    after=desired_payload,
                    manifest_name=manifest_name,
                )
            )

    for live_row, live_marker, raw_uid_ref in live_rows_with_meta:
        automator_id = str(live_row.get("automator_id") or "")
        name = str(live_row.get("name") or "")
        name_key = _name_key(name)
        if automator_id in matched_ids or name_key in desired_names:
            continue
        uid_ref = raw_uid_ref or str(live_row.get("uid_ref") or name)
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
    automator_id = (
        row.get("automator_id") or row.get("automatorId") or row.get("id") or row.get("uid")
    )
    node_id = row.get("node_id") or row.get("nodeId")
    name = row.get("name") or ""
    skills_raw = row.get("skills") or row.get("automatorSkills") or []
    skills = _normalise_skills(skills_raw)
    return {
        "automator_id": str(automator_id or ""),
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


def _index_by_name(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        key = _name_key(str(row.get("name") or ""))
        if key:
            out.setdefault(key, []).append(row)
    return out


def _detect_drift(entry: Any, live_row: dict[str, Any]) -> bool:
    if _name_key(entry.name) != _name_key(str(live_row.get("name") or "")):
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
