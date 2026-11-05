"""Desired-vs-live diff for ``gateway-ha.v1`` (offline)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.pam.models_gateway_ha import GatewayHaManifestV1


def _match_live_gateway(
    live: Mapping[str, Any],
    *,
    gateway_uid_ref: str | None,
    name: str | None,
    uid_ref: str,
) -> Mapping[str, Any] | None:
    candidates = [
        str(val).strip()
        for val in (gateway_uid_ref, name, uid_ref)
        if val is not None and str(val).strip()
    ]
    for cand in candidates:
        entry = live.get(cand)
        if isinstance(entry, Mapping):
            return entry
    for entry in live.values():
        if not isinstance(entry, Mapping):
            continue
        entry_keys = {
            str(entry.get(k) or "").strip()
            for k in ("uid", "gateway_uid", "gateway", "name", "uid_ref")
            if entry.get(k)
        }
        if any(cand in entry_keys for cand in candidates):
            return entry
    return None


def compute_gateway_ha_diff(
    manifest: GatewayHaManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit desired-vs-live diff rows for declared gateway HA clusters."""
    if live and "clusters" in live:
        raise NotImplementedError(
            "gateway-ha.v1 live readback requires Commander gateway HA max_instances "
            "and topology export APIs - pass live=None",
        )

    name = manifest_name or manifest.name
    changes: list[Change] = []

    for idx, cluster in enumerate(manifest.clusters):
        payload = cluster.model_dump(mode="python", exclude_none=True, exclude_defaults=True)
        uid_ref_value = getattr(cluster, "uid_ref", None)
        uid_ref = str(uid_ref_value) if uid_ref_value is not None else f"{name}.clusters.{idx}"
        title_value = getattr(cluster, "name", None)
        title = str(title_value) if title_value is not None else uid_ref
        gw_ref = (
            getattr(cluster, "gateway_uid_ref", None)
            or getattr(cluster, "gateway_uid", None)
            or getattr(cluster, "gateway", None)
        )
        matched = (
            _match_live_gateway(
                live,
                gateway_uid_ref=str(gw_ref) if gw_ref else None,
                name=str(title_value) if title_value else None,
                uid_ref=uid_ref,
            )
            if live
            else None
        )
        if matched is not None and "max_instances" in matched and cluster.max_instances is not None:
            live_max = int(matched["max_instances"])
            desired_max = int(cluster.max_instances)
            keeper_uid = str(matched.get("uid") or matched.get("gateway_uid") or "")
            before_state = {**payload, "max_instances": live_max}
            kind = ChangeKind.NOOP if live_max == desired_max else ChangeKind.UPDATE
            changes.append(
                Change(
                    kind=kind,
                    uid_ref=uid_ref,
                    keeper_uid=keeper_uid or None,
                    resource_type="gateway_ha_cluster",
                    title=title,
                    before=before_state,
                    after=payload,
                    manifest_name=name,
                )
            )
            continue

        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=uid_ref,
                resource_type="gateway_ha_cluster",
                title=title,
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    return changes


__all__ = ["compute_gateway_ha_diff"]
