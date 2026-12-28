"""Desired-vs-live diff for ``keeper-tunnel.v1`` (offline)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import _live_rows
from keeper_manifest.core.domains.pam.models_tunnel import TunnelManifestV1


def _row_uid(key: str, row: Mapping[str, Any]) -> str:
    for field in ("uid_ref", "record_uid", "record_uid_ref", "keeper_uid", "tunnel_uid"):
        value = row.get(field)
        if value not in (None, ""):
            return str(value)
    return key


def _index_live_rows(
    live: Mapping[str, Any] | None,
) -> tuple[
    dict[str, tuple[str, dict[str, Any]]],
    set[str],
    dict[str, tuple[str, dict[str, Any]]],
    set[str],
]:
    by_uid: dict[str, tuple[str, dict[str, Any]]] = {}
    dup_uids: set[str] = set()
    by_title: dict[str, tuple[str, dict[str, Any]]] = {}
    dup_titles: set[str] = set()
    for key, row in _live_rows(live):
        uid = _row_uid(key, row)
        if uid in by_uid:
            dup_uids.add(uid)
        else:
            by_uid[uid] = (uid, row)
        title = row.get("name") or row.get("title")
        if title not in (None, ""):
            title_key = str(title)
            if title_key in by_title:
                dup_titles.add(title_key)
            else:
                by_title[title_key] = (uid, row)
    return by_uid, dup_uids, by_title, dup_titles


def _resolve_live_match(
    uid_ref: str,
    title: str,
    by_uid: Mapping[str, tuple[str, dict[str, Any]]],
    dup_uids: set[str],
    by_title: Mapping[str, tuple[str, dict[str, Any]]],
    dup_titles: set[str],
) -> tuple[tuple[str, dict[str, Any]] | None, str | None]:
    if uid_ref in dup_uids:
        return None, f"ambiguous live tunnel match: multiple live rows share uid {uid_ref!r}"
    if uid_ref in by_uid:
        return by_uid[uid_ref], None
    if title in dup_titles:
        return None, f"ambiguous live tunnel match: multiple live rows share title {title!r}"
    return by_title.get(title), None


def _classify_live_row(
    payload: Mapping[str, Any],
    live_row: Mapping[str, Any],
    fields: tuple[str, ...],
) -> tuple[ChangeKind, dict[str, Any]]:
    before = {field: live_row[field] for field in fields if field in live_row}
    desired_subset = {field: payload[field] for field in before if field in payload}
    if before and before == desired_subset:
        return ChangeKind.NOOP, before
    return ChangeKind.UPDATE, before


def compute_tunnel_diff(
    manifest: TunnelManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Classify desired tunnel resources against optional live readback."""
    name = manifest_name or "keeper-tunnel"
    changes: list[Change] = []
    by_uid, dup_uids, by_title, dup_titles = _index_live_rows(live)

    for idx, tunnel in enumerate(manifest.tunnels):
        payload = tunnel.model_dump(mode="python", exclude_none=True)
        uid_ref_value = getattr(tunnel, "uid_ref", None)
        uid_ref = str(uid_ref_value) if uid_ref_value is not None else f"{name}.tunnels.{idx}"
        title_value = getattr(tunnel, "name", None)
        title = str(title_value) if title_value is not None else uid_ref
        live_match, conflict_reason = _resolve_live_match(
            uid_ref, title, by_uid, dup_uids, by_title, dup_titles
        )
        if conflict_reason is not None:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=uid_ref,
                    resource_type="tunnel_config",
                    title=title,
                    before={},
                    after=payload,
                    reason=conflict_reason,
                    manifest_name=name,
                ),
            )
            continue
        if live_match is not None:
            keeper_uid, live_row = live_match
            kind, before = _classify_live_row(
                payload,
                live_row,
                ("name", "protocol", "enabled"),
            )
            changes.append(
                Change(
                    kind=kind,
                    uid_ref=uid_ref,
                    resource_type="tunnel_config",
                    title=title,
                    keeper_uid=keeper_uid,
                    before=before,
                    after=payload,
                    reason="no drift" if kind is ChangeKind.NOOP else None,
                    manifest_name=name,
                ),
            )
            continue
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=uid_ref,
                resource_type="tunnel_config",
                title=title,
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    for idx, binding in enumerate(manifest.gateway_bindings):
        payload = binding.model_dump(mode="python", exclude_none=True)
        uid_ref_value = getattr(binding, "uid_ref", None)
        uid_ref = (
            str(uid_ref_value) if uid_ref_value is not None else f"{name}.gateway_bindings.{idx}"
        )
        title_value = getattr(binding, "name", None)
        title = str(title_value) if title_value is not None else uid_ref
        live_match, conflict_reason = _resolve_live_match(
            uid_ref, title, by_uid, dup_uids, by_title, dup_titles
        )
        if conflict_reason is not None:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=uid_ref,
                    resource_type="tunnel_gateway_binding",
                    title=title,
                    before={},
                    after=payload,
                    reason=conflict_reason,
                    manifest_name=name,
                ),
            )
            continue
        if live_match is not None:
            keeper_uid, live_row = live_match
            kind, before = _classify_live_row(
                payload,
                live_row,
                ("tunnel_uid_ref", "gateway_uid_ref"),
            )
            changes.append(
                Change(
                    kind=kind,
                    uid_ref=uid_ref,
                    resource_type="tunnel_gateway_binding",
                    title=title,
                    keeper_uid=keeper_uid,
                    before=before,
                    after=payload,
                    reason="no drift" if kind is ChangeKind.NOOP else None,
                    manifest_name=name,
                ),
            )
            continue
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=uid_ref,
                resource_type="tunnel_gateway_binding",
                title=title,
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    for idx, mapping in enumerate(manifest.host_mappings):
        payload = mapping.model_dump(mode="python", exclude_none=True)
        uid_ref_value = getattr(mapping, "uid_ref", None)
        uid_ref = str(uid_ref_value) if uid_ref_value is not None else f"{name}.host_mappings.{idx}"
        title_value = getattr(mapping, "name", None)
        title = str(title_value) if title_value is not None else uid_ref
        live_match, conflict_reason = _resolve_live_match(
            uid_ref, title, by_uid, dup_uids, by_title, dup_titles
        )
        if conflict_reason is not None:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=uid_ref,
                    resource_type="tunnel_host_mapping",
                    title=title,
                    before={},
                    after=payload,
                    reason=conflict_reason,
                    manifest_name=name,
                ),
            )
            continue
        if live_match is not None:
            keeper_uid, live_row = live_match
            kind, before = _classify_live_row(
                payload,
                live_row,
                ("tunnel_uid_ref", "host", "port"),
            )
            changes.append(
                Change(
                    kind=kind,
                    uid_ref=uid_ref,
                    resource_type="tunnel_host_mapping",
                    title=title,
                    keeper_uid=keeper_uid,
                    before=before,
                    after=payload,
                    reason="no drift" if kind is ChangeKind.NOOP else None,
                    manifest_name=name,
                ),
            )
            continue
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=uid_ref,
                resource_type="tunnel_host_mapping",
                title=title,
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    return changes


__all__ = ["compute_tunnel_diff"]
