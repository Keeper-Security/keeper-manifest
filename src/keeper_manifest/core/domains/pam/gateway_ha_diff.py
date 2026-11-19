"""Desired-vs-live diff for ``gateway-ha.v1`` (offline)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.pam.models_gateway_ha import GatewayHaManifestV1
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ContextIdentity, ObservedSnapshot

_COMMAND = "pam gateway set-max-instances"
_UNSUPPORTED_NEXT_ACTION = "monitor Keeper Gateway HA API - no release date confirmed"
_ALLOWED_FIELDS = frozenset(
    {
        "uid_ref",
        "gateway",
        "gateway_uid",
        "gateway_uid_ref",
        "max_instances",
        "name",
    }
)
_IGNORED_DEFAULTS: dict[str, Any] = {
    "strategy": "active_passive",
    "members": [],
    "health_check": {
        "interval_seconds": 30,
        "timeout_seconds": 10,
        "failure_threshold": 3,
        "recovery_threshold": 2,
    },
    "failover_delay_seconds": 0,
    "session_persistence": False,
}


def _unsupported_field(payload: Mapping[str, Any]) -> str | None:
    for field, value in payload.items():
        if field in _ALLOWED_FIELDS:
            continue
        if field in _IGNORED_DEFAULTS and value == _IGNORED_DEFAULTS[field]:
            continue
        if value in (None, "", [], {}):
            continue
        return field
    return None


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
    observation: ObservedSnapshot[Any] | None = None,
    expected_context: ContextIdentity | None = None,
    now_monotonic: float | None = None,
) -> list[Change]:
    """Emit desired-vs-live diff rows for declared gateway HA clusters."""
    if live and "clusters" in live:
        raise NotImplementedError(
            "gateway-ha.v1 live readback requires Commander gateway HA max_instances "
            "and topology export APIs - pass live=None",
        )

    if observation is not None:
        evaluated = observation.evaluate(
            expected_context=expected_context,
            now_monotonic=now_monotonic,
        )
        if evaluated.status != "complete":
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command="pam gateway list",
                reason=(
                    f"gateway-ha.v1 live observation is {evaluated.status!r} "
                    f"({evaluated.reason or 'unverified snapshot'}); refusing to synthesize CREATE"
                ),
                resource_type="gateway_ha_cluster",
                next_action="verify Keeper session context and gateway discovery readback before planning",
            )
        if live is not None and len(live) == 0 and not evaluated.verified_empty:
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command="pam gateway list",
                reason="gateway-ha.v1 empty live state is not verified_empty; refusing to plan CREATE",
                resource_type="gateway_ha_cluster",
                next_action="verify Keeper gateway list readback completed without degraded sources",
            )

    name = manifest_name or manifest.name
    changes: list[Change] = []

    for idx, cluster in enumerate(manifest.clusters):
        payload = cluster.model_dump(mode="python", exclude_none=True, exclude_defaults=True)
        uid_ref_value = getattr(cluster, "uid_ref", None)
        uid_ref = str(uid_ref_value) if uid_ref_value is not None else f"{name}.clusters.{idx}"
        if live is not None:
            unsupported = _unsupported_field(payload)
            if unsupported:
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command=_COMMAND,
                    reason=f"gateway-ha.v1 field '{unsupported}' has no Commander verb",
                    uid_ref=uid_ref,
                    resource_type="gateway_ha_cluster",
                    next_action=_UNSUPPORTED_NEXT_ACTION,
                )
            if cluster.max_instances is None:
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command=_COMMAND,
                    reason="gateway-ha.v1 Commander apply supports only max_instances",
                    uid_ref=uid_ref,
                    resource_type="gateway_ha_cluster",
                    next_action=_UNSUPPORTED_NEXT_ACTION,
                )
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
        if matched is not None:
            raw_live_max = matched.get("max_instances")
            if isinstance(raw_live_max, bool) or raw_live_max is None:
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command="pam gateway list",
                    reason=(
                        f"gateway-ha.v1 live discovery did not report max_instances "
                        f"capacity for gateway '{title}'"
                    ),
                    uid_ref=uid_ref,
                    resource_type="gateway_ha_cluster",
                    next_action=(
                        "ensure Keeper Commander protobuf gateway readback "
                        "(`gateway_helper.get_all_gateways`) is available"
                    ),
                )
            try:
                live_max = int(raw_live_max)
            except (TypeError, ValueError) as exc:
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command="pam gateway list",
                    reason=(
                        f"gateway-ha.v1 live discovery reported invalid max_instances "
                        f"capacity for gateway '{title}'"
                    ),
                    uid_ref=uid_ref,
                    resource_type="gateway_ha_cluster",
                    next_action=(
                        "ensure Keeper Commander protobuf gateway readback "
                        "(`gateway_helper.get_all_gateways`) is available"
                    ),
                    exc=exc,
                ) from exc
            if live_max < 1:
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command="pam gateway list",
                    reason=(
                        f"gateway-ha.v1 live discovery did not report max_instances "
                        f"capacity for gateway '{title}'"
                    ),
                    uid_ref=uid_ref,
                    resource_type="gateway_ha_cluster",
                    next_action=(
                        "ensure Keeper Commander protobuf gateway readback "
                        "(`gateway_helper.get_all_gateways`) is available"
                    ),
                )
            assert cluster.max_instances is not None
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
