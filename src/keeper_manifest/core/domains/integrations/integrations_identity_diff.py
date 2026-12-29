"""Desired-vs-live diff for ``keeper-integrations-identity.v1`` offline manifests."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import (
    _block_rows,
    _field_delta,
    _normalise_value,
    _payload_for_delta,
    _roles_from_readback,
)
from keeper_manifest.core.domains.integrations.models_integrations_identity import (
    IdentityManifestV1,
)
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)

_BLOCK_ORDER = ("domains", "scim", "api_keys", "automators", "sso_providers", "outbound_email")
_RESOURCE_BY_BLOCK = {
    "domains": "identity_domain",
    "scim": "identity_scim",
    "api_keys": "identity_api_key",
    "automators": "identity_automator",
    "sso_providers": "identity_sso_provider",
    "outbound_email": "identity_outbound_email",
}
_DELETE_SKIP_REASON = "unmanaged identity object; pass allow_delete=True to remove"
_KIND_ORDER = {
    ChangeKind.CREATE: 0,
    ChangeKind.UPDATE: 1,
    ChangeKind.NOOP: 2,
    ChangeKind.DELETE: 3,
    ChangeKind.SKIP: 3,
    ChangeKind.CONFLICT: 4,
}


def compute_identity_diff(
    manifest: IdentityManifestV1,
    live_identity: IdentityManifestV1 | Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Classify desired identity state against an offline live snapshot."""
    desired = _index_objects(_payload_from_manifest(manifest))
    live, duplicate_live = _index_live(_payload_from_live(live_identity))
    manifest_name = manifest_name or "keeper-integrations-identity"

    changes: list[Change] = []
    used_live_keys: set[str] = set()
    for key, desired_obj in desired.items():
        if key in duplicate_live:
            continue
        live_obj = live.get(key)
        if live_obj is None:
            matches = _find_live_matches(desired_obj, live, used_live_keys)
            if len(matches) > 1:
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=desired_obj.uid_ref,
                        resource_type=desired_obj.resource_type,
                        title=desired_obj.title,
                        before={"candidate_count": len(matches), "name": desired_obj.title},
                        after=desired_obj.payload,
                        reason=(
                            f"ambiguous live {desired_obj.block} identity: "
                            f"found {len(matches)} matching objects"
                        ),
                        manifest_name=manifest_name,
                    )
                )
                used_live_keys.update(obj.key for obj in matches)
                continue
            live_obj = matches[0] if matches else None
        if live_obj is None:
            changes.append(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref=desired_obj.uid_ref,
                    resource_type=desired_obj.resource_type,
                    title=desired_obj.title,
                    before={},
                    after=desired_obj.payload,
                    manifest_name=manifest_name,
                )
            )
            continue

        used_live_keys.add(live_obj.key)
        live_payload = _payload_for_delta(
            live_obj,
            desired_obj,
            normalise_payload=_normalise_payload,
            has_readback_only_fields=_has_readback_only_fields,
        )
        before, after = _field_delta(live_payload, desired_obj.payload, desired_obj.key_field)
        if before or after:
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=desired_obj.uid_ref,
                    resource_type=desired_obj.resource_type,
                    title=desired_obj.title,
                    keeper_uid=live_obj.keeper_uid,
                    before=before,
                    after=after,
                    manifest_name=manifest_name,
                )
            )
            continue

        changes.append(
            Change(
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
        )

    for key, live_obj in live.items():
        if key in desired or key in duplicate_live or key in used_live_keys:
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

    for rows in duplicate_live.values():
        first = rows[0]
        changes.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=first.uid_ref,
                resource_type=first.resource_type,
                title=first.title,
                before={"key": first.key, "count": len(rows)},
                reason=f"duplicate live identity object key: {first.key}",
                manifest_name=manifest_name,
            )
        )

    return sorted(changes, key=_change_sort_key)


class _IdentityObject:
    def __init__(self, *, block: str, payload: dict[str, Any]) -> None:
        self.block = block
        keeper_uid = (
            payload.get("keeper_uid")
            or payload.get("scim_id")
            or payload.get("token_id")
            or payload.get("id")
        )
        raw_marker = _extract_live_marker(payload)
        self.marker = dict(raw_marker) if raw_marker else None
        self.payload = _normalise_payload(block, payload)
        self.resource_type = _RESOURCE_BY_BLOCK[block]
        self.key_field = _key_field_for(block)
        self.key = _key_for(block, self.payload)
        self.uid_ref = _uid_ref_for(block, self.payload)
        self.title = _title_for(block, self.payload)
        self.keeper_uid = str(keeper_uid) if keeper_uid is not None else None


def _payload_from_manifest(manifest: IdentityManifestV1) -> dict[str, Any]:
    return manifest.model_dump(mode="python", exclude_none=True, by_alias=True)


def _payload_from_live(
    live_identity: IdentityManifestV1 | Mapping[str, Any] | None,
) -> dict[str, Any]:
    if live_identity is None:
        return {block: [] for block in _BLOCK_ORDER if block != "outbound_email"}
    if isinstance(live_identity, IdentityManifestV1):
        return live_identity.model_dump(mode="python", exclude_none=True, by_alias=True)
    payload = dict(live_identity)
    if "scim" not in payload and "scim_endpoints" in payload:
        payload["scim"] = payload.get("scim_endpoints")
    return payload


def _index_objects(payload: Mapping[str, Any]) -> dict[str, _IdentityObject]:
    out: dict[str, _IdentityObject] = {}
    for block in ("domains", "scim", "api_keys", "automators", "sso_providers"):
        for row in _block_rows(payload, block):
            if not isinstance(row, Mapping):
                continue
            obj = _IdentityObject(block=block, payload=dict(row))
            out[obj.key] = obj

    outbound = payload.get("outbound_email")
    if isinstance(outbound, Mapping):
        obj = _IdentityObject(block="outbound_email", payload=dict(outbound))
        out[obj.key] = obj
    return out


def _index_live(
    payload: Mapping[str, Any],
) -> tuple[dict[str, _IdentityObject], dict[str, list[_IdentityObject]]]:
    grouped: dict[str, list[_IdentityObject]] = defaultdict(list)
    for block in ("domains", "scim", "api_keys", "automators", "sso_providers"):
        for row in _block_rows(payload, block):
            if not isinstance(row, Mapping):
                continue
            obj = _IdentityObject(block=block, payload=dict(row))
            grouped[obj.key].append(obj)

    outbound = payload.get("outbound_email")
    if isinstance(outbound, Mapping):
        obj = _IdentityObject(block="outbound_email", payload=dict(outbound))
        grouped[obj.key].append(obj)

    live: dict[str, _IdentityObject] = {}
    duplicate: dict[str, list[_IdentityObject]] = {}
    for key, rows in grouped.items():
        if len(rows) > 1:
            duplicate[key] = rows
        else:
            live[key] = rows[0]
    return live, duplicate


def _normalise_payload(block: str, payload: dict[str, Any]) -> dict[str, Any]:
    out = {key: _normalise_value(value) for key, value in payload.items() if value is not None}
    out.pop("keeper_uid", None)
    out.pop("marker", None)
    out.pop("manager", None)
    if "roles" not in out and "integration" in out:
        out["roles"] = _roles_from_readback(out["integration"])
    if block == "domains":
        out.setdefault("verified", False)
        out.setdefault("primary", False)
        aliases = out.get("aliases")
        if aliases is None:
            out["aliases"] = []
        elif isinstance(aliases, list):
            out["aliases"] = sorted({str(a) for a in aliases if str(a)})
    if block == "scim":
        out.setdefault(
            "uid_ref",
            str(out.get("name") or out.get("scim_id") or out.get("node_id") or ""),
        )
        if out.get("node_id") is not None:
            out["node_id"] = str(out["node_id"])
        out.setdefault("sync_groups", False)
        out.setdefault("unique_groups", False)
    if block == "api_keys":
        out.setdefault("uid_ref", str(out.get("name") or out.get("token_id") or ""))
        out.setdefault("expires", "never")
    if block == "automators":
        out.setdefault("skills", [])
    return out


def _find_live_matches(
    desired_obj: _IdentityObject,
    live: Mapping[str, _IdentityObject],
    used_live_keys: set[str],
) -> list[_IdentityObject]:
    desired_keys = _identity_match_key(desired_obj)
    if not desired_keys:
        return []
    matches: list[_IdentityObject] = []
    for live_obj in live.values():
        if live_obj.key in used_live_keys or live_obj.block != desired_obj.block:
            continue
        if desired_keys & _identity_match_key(live_obj):
            matches.append(live_obj)
    return matches


def _identity_match_key(obj: _IdentityObject) -> set[str]:
    payload = obj.payload
    values = [obj.uid_ref, payload.get("name")]
    if obj.block == "domains":
        values.append(payload.get("name"))
    if obj.block == "scim":
        values.extend((payload.get("node_id"), payload.get("prefix"), payload.get("scim_id")))
    if obj.block == "api_keys":
        values.extend((payload.get("token_id"), payload.get("name")))
    return {str(value).casefold() for value in values if value not in (None, "")}


def _has_readback_only_fields(payload: Mapping[str, Any]) -> bool:
    return any(
        key in payload
        for key in (
            "scim_id",
            "node_name",
            "status",
            "last_synced",
            "token_id",
            "issued_date",
            "expiration_date",
            "integration",
            "enterprise_id",
        )
    )


def _key_field_for(block: str) -> str:
    if block == "domains":
        return "name"
    if block == "outbound_email":
        return "uid_ref"
    return "uid_ref"


def _key_for(block: str, payload: dict[str, Any]) -> str:
    if block == "domains":
        return f"{block}:{str(payload['name']).casefold()}"
    if block == "outbound_email":
        return "outbound_email:singleton"
    return f"{block}:{payload['uid_ref']}"


def _uid_ref_for(block: str, payload: dict[str, Any]) -> str:
    if block == "domains":
        return str(payload["name"])
    if block == "outbound_email":
        return "outbound_email"
    return str(payload["uid_ref"])


def _title_for(block: str, payload: dict[str, Any]) -> str:
    if block == "domains":
        return str(payload["name"])
    if block == "outbound_email":
        return str(payload.get("from_address") or "outbound_email")
    return str(payload.get("name") or payload["uid_ref"])


def _change_sort_key(change: Change) -> tuple[int, int, str]:
    block_rank = {
        resource: index for index, resource in enumerate(_RESOURCE_BY_BLOCK.values())
    }.get(change.resource_type, len(_RESOURCE_BY_BLOCK))
    return (_KIND_ORDER[change.kind], block_rank, change.uid_ref or change.title)


__all__ = ["compute_identity_diff"]
