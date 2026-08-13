"""Offline diff for ``keeper-scim.v1`` manifests."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.models_scim import ScimManifestV1


def scim_apply_order(manifest: ScimManifestV1) -> list[str]:
    """Deterministic apply order: nodes, roles, teams, users, then SCIM pushes."""
    order: list[str] = []
    for node in manifest.nodes:
        order.append(node.uid_ref)
    for role in manifest.roles:
        order.append(role.uid_ref)
    for team in manifest.teams:
        order.append(team.uid_ref)
    for user in manifest.users:
        order.append(user.uid_ref)
    for ep in manifest.endpoints:
        order.append(ep.uid_ref or f"scim.push:{ep.node_id}")
    return order


def compute_scim_diff(
    manifest: ScimManifestV1,
    live: dict[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Declare desired SCIM objects vs offline live (default: empty → all creates)."""
    _ = live  # reserved for future enterprise readback
    _ = allow_delete
    manifest_name = manifest_name or manifest.name
    changes: list[Change] = []
    for node in manifest.nodes:
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=node.uid_ref,
                resource_type="scim_node",
                title=node.name,
                before={},
                after=node.model_dump(mode="json", exclude_none=True),
                manifest_name=manifest_name,
            )
        )
    for role in manifest.roles:
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=role.uid_ref,
                resource_type="scim_role",
                title=role.name,
                before={},
                after=role.model_dump(mode="json", exclude_none=True),
                manifest_name=manifest_name,
            )
        )
    for team in manifest.teams:
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=team.uid_ref,
                resource_type="scim_team",
                title=team.name,
                before={},
                after=team.model_dump(mode="json", exclude_none=True),
                manifest_name=manifest_name,
            )
        )
    for user in manifest.users:
        display = user.display_name or user.email
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=user.uid_ref,
                resource_type="scim_user",
                title=display,
                before={},
                after=user.model_dump(mode="json", exclude_none=True),
                manifest_name=manifest_name,
            )
        )
    # Build a lookup of live SCIM endpoints by node_id string for NOOP detection.
    # ``live`` is keyed by scim_id string (from ``discover_scim_endpoints``).
    live_by_node: dict[str, tuple[str, dict[str, Any]]] = {}
    if live:
        for scim_id_str, row in live.items():
            node_id = str(row.get("node_id") or "")
            if node_id:
                live_by_node[node_id] = (scim_id_str, dict(row))

    for ep in manifest.endpoints:
        uid = ep.uid_ref or f"scim.push:{ep.node_id}"
        after = ep.model_dump(mode="json", exclude_none=True)
        node_id_str = str(ep.node_id)
        live_match = live_by_node.get(node_id_str)
        if live_match is not None:
            keeper_uid, live_row = live_match
            before: dict[str, Any] = {
                k: live_row[k] for k in ("node_id", "prefix") if k in live_row
            }
            # Normalise node_id to str for comparison
            if "node_id" in before:
                before["node_id"] = str(before["node_id"])
            active = _scim_endpoint_active(live_row)
            if active is not None:
                before["active"] = active
            desired_prefix = ep.prefix or ""
            live_prefix = str(before.get("prefix") or "")
            kind = (
                ChangeKind.NOOP
                if live_prefix == desired_prefix and active is not False
                else ChangeKind.UPDATE
            )
            changes.append(
                Change(
                    kind=kind,
                    uid_ref=uid,
                    resource_type="scim_push",
                    title=f"scim push {ep.node_id}",
                    keeper_uid=keeper_uid,
                    before=before,
                    after=after,
                    reason="no drift" if kind is ChangeKind.NOOP else None,
                    manifest_name=manifest_name,
                )
            )
        else:
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=uid,
                    resource_type="scim_push",
                    title=f"scim push {ep.node_id}",
                    before={},
                    after=after,
                    manifest_name=manifest_name,
                )
            )
    return changes


def _scim_endpoint_active(row: dict[str, Any]) -> bool | None:
    raw = row.get("active")
    if raw is None:
        raw = row.get("enabled")
    if raw is None:
        raw = row.get("status")
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    text = str(raw).strip().lower()
    if text in {"active", "enabled", "true", "1", "yes", "on"}:
        return True
    if text in {"inactive", "disabled", "false", "0", "no", "off"}:
        return False
    return None
