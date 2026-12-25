"""Desired-vs-live diff for ``keeper-ksm.v1`` offline manifests."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import _normalise_value
from keeper_manifest.core.domains.ksm.models_ksm import KsmManifestV1
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)

_BLOCK_ORDER = ("apps", "tokens", "clients", "record_shares", "config_outputs")
_RESOURCE_BY_BLOCK = {
    "apps": "ksm_app",
    "tokens": "ksm_token",
    "clients": "ksm_client",
    "record_shares": "ksm_record_share",
    "config_outputs": "ksm_config_output",
}
_DIFF_IGNORED_FIELDS_BY_BLOCK = {
    # Commander app readback only exposes identity/title. These app-level
    # declaration fields are useful for audit/templates but are not writable
    # or readable as KSM application metadata in Commander 18.0.0.
    "apps": {"allowed_ips", "owner_user_uid_ref", "scopes"},
    # client: creation-time and Commander-internal fields that cannot be edited
    # after creation and do not need drift detection:
    #   count / expiry - creation-only parameters not returned in live readback
    #   client_type - creation-only; defaults to 1
    #   client_id / short_id - Commander-internal identifiers added to the live
    #     snapshot row for correlation purposes; absent from the desired payload
    "clients": {
        "count",
        "first_access_expires_in_min",
        "access_expires_in_min",
        "client_type",
        "client_id",
        "short_id",
    },
}
_DELETE_SKIP_REASON = "unmanaged KSM object; pass allow_delete=True to remove"
_KIND_ORDER = {
    ChangeKind.CREATE: 0,
    ChangeKind.UPDATE: 1,
    ChangeKind.NOOP: 2,
    ChangeKind.DELETE: 3,
    ChangeKind.SKIP: 3,
    ChangeKind.CONFLICT: 4,
}


def compute_ksm_diff(
    manifest: KsmManifestV1,
    live_ksm: KsmManifestV1 | Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Classify desired KSM state against an offline live snapshot."""
    desired = _index_objects(_payload_from_manifest(manifest))
    live, duplicate_live = _index_live(_payload_from_live(live_ksm))
    manifest_name = manifest_name or "keeper-ksm"

    changes: list[Change] = []
    for key, desired_obj in desired.items():
        if key in duplicate_live:
            continue
        live_obj = live.get(key)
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

        before, after = _field_delta(
            live_obj.payload,
            desired_obj.payload,
            block=desired_obj.block,
        )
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

        noop_reason = "no drift"
        if desired_obj.block == "apps":
            unverified_app_fields = [
                field
                for field in ("scopes", "allowed_ips")
                if desired_obj.payload.get(field)
                and live_obj.payload.get(field) != desired_obj.payload.get(field)
            ]
            if unverified_app_fields:
                noop_reason = (
                    "warning: Commander KSM app API does not enforce/return "
                    f"{', '.join(unverified_app_fields)}; declared values are unverified live"
                )
        changes.append(
            Change(
                kind=ChangeKind.NOOP,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=live_obj.keeper_uid,
                before=live_obj.payload,
                after=desired_obj.payload,
                reason=noop_reason,
                manifest_name=manifest_name,
            )
        )

    for key, live_obj in live.items():
        if key in desired or key in duplicate_live:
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

    for key, rows in duplicate_live.items():
        first = rows[0]
        # Only surface a CONFLICT when the duplicate key overlaps with what the
        # manifest is managing.  Duplicate entries in unmanaged apps (i.e. apps
        # whose uid_ref is not referenced anywhere in the desired manifest) are
        # purely a live-vault data quality issue and should not block apply of
        # unrelated resources.
        if key not in desired:
            continue
        changes.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=first.uid_ref,
                resource_type=first.resource_type,
                title=first.title,
                before={"uid_ref": first.uid_ref, "count": len(rows)},
                reason=f"duplicate live KSM key: {first.key}",
                manifest_name=manifest_name,
            )
        )

    return sorted(changes, key=_change_sort_key)


class _KsmObject:
    def __init__(self, *, block: str, payload: dict[str, Any]) -> None:
        self.block = block
        keeper_uid = payload.get("keeper_uid")
        raw_marker = _extract_live_marker(payload)
        self.marker = dict(raw_marker) if raw_marker else None
        self.payload = _normalise_payload(payload)
        self.key = _key_for(block, self.payload)
        self.uid_ref = _uid_ref_for(block, self.payload)
        self.resource_type = _RESOURCE_BY_BLOCK[block]
        self.title = _title_for(block, self.payload)
        self.keeper_uid = str(keeper_uid) if keeper_uid is not None else None


def _payload_from_manifest(manifest: KsmManifestV1) -> dict[str, Any]:
    return manifest.model_dump(mode="python", exclude_none=True, by_alias=True)


def _payload_from_live(live_ksm: KsmManifestV1 | Mapping[str, Any] | None) -> dict[str, Any]:
    if live_ksm is None:
        return {block: [] for block in _BLOCK_ORDER}
    if isinstance(live_ksm, KsmManifestV1):
        return live_ksm.model_dump(mode="python", exclude_none=True, by_alias=True)
    return dict(live_ksm)


def _index_objects(payload: Mapping[str, Any]) -> dict[str, _KsmObject]:
    out: dict[str, _KsmObject] = {}
    for block in _BLOCK_ORDER:
        for row in payload.get(block) or []:
            if not isinstance(row, Mapping):
                continue
            obj = _KsmObject(block=block, payload=dict(row))
            out[obj.key] = obj
    return out


def _index_live(
    payload: Mapping[str, Any],
) -> tuple[dict[str, _KsmObject], dict[str, list[_KsmObject]]]:
    grouped: dict[str, list[_KsmObject]] = defaultdict(list)
    for block in _BLOCK_ORDER:
        for row in payload.get(block) or []:
            if not isinstance(row, Mapping):
                continue
            obj = _KsmObject(block=block, payload=dict(row))
            grouped[obj.key].append(obj)

    live: dict[str, _KsmObject] = {}
    duplicate: dict[str, list[_KsmObject]] = {}
    for key, rows in grouped.items():
        if len(rows) > 1:
            duplicate[key] = rows
        else:
            live[key] = rows[0]
    return live, duplicate


_LEGACY_SHARED_FOLDER_REF_PREFIX = "keeper-vault:shared-folders:"
_CANONICAL_SHARED_FOLDER_REF_PREFIX = "keeper-vault:shared_folders:"


def _canonicalise_ksm_value(value: Any) -> Any:
    if isinstance(value, str) and value.startswith(_LEGACY_SHARED_FOLDER_REF_PREFIX):
        suffix = value[len(_LEGACY_SHARED_FOLDER_REF_PREFIX) :]
        return f"{_CANONICAL_SHARED_FOLDER_REF_PREFIX}{suffix}"
    if isinstance(value, list):
        return [_canonicalise_ksm_value(item) for item in value]
    if isinstance(value, dict):
        return {k: _canonicalise_ksm_value(v) for k, v in value.items()}
    return value


def _normalise_payload(payload: dict[str, Any]) -> dict[str, Any]:
    out = {
        key: _canonicalise_ksm_value(_normalise_value(value))
        for key, value in payload.items()
        if value is not None
    }
    out.pop("keeper_uid", None)
    out.pop("marker", None)
    out.pop("manager", None)
    return out


def _field_delta(
    live_payload: dict[str, Any],
    desired_payload: dict[str, Any],
    *,
    block: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    ignored = _DIFF_IGNORED_FIELDS_BY_BLOCK.get(block, set())
    keys = sorted(set(live_payload) | set(desired_payload))
    before: dict[str, Any] = {}
    after: dict[str, Any] = {}
    for key in keys:
        if key == "uid_ref" or key in ignored:
            continue
        live_val = live_payload.get(key)
        desired_val = desired_payload.get(key)
        if live_val == desired_val:
            continue
        # Treat None and an empty list as equivalent: the live vault does not
        # return list fields when they are empty, so desired=[] vs live=None
        # is semantically a no-op and should not produce an UPDATE change.
        if isinstance(desired_val, list) and not desired_val and live_val is None:
            continue
        if isinstance(live_val, list) and not live_val and desired_val is None:
            continue
        before[key] = live_val
        after[key] = desired_val
    return before, after


def _key_for(block: str, payload: dict[str, Any]) -> str:
    if block in ("apps", "tokens"):
        return f"{block}:{payload['uid_ref']}"
    if block == "clients":
        # Scope by app so identically-named clients in different apps don't
        # collide and produce false-positive CONFLICT rows.
        app_ref = str(payload.get("app_uid_ref") or "")
        return f"{block}:{app_ref}:{payload['uid_ref']}"
    if block == "record_shares":
        return f"{block}:{payload['app_uid_ref']}|{_share_secret_ref(payload)}"
    if block == "config_outputs":
        return f"{block}:{payload['app_uid_ref']}|{payload['output_path']}"
    raise KeyError(block)


def _uid_ref_for(block: str, payload: dict[str, Any]) -> str:
    if block in ("apps", "tokens", "clients"):
        return str(payload["uid_ref"])
    if block == "record_shares":
        return f"share:{payload['app_uid_ref']}:{_share_secret_ref(payload)}"
    if block == "config_outputs":
        return f"config:{payload['app_uid_ref']}:{payload['output_path']}"
    raise KeyError(block)


def _title_for(block: str, payload: dict[str, Any]) -> str:
    if block in ("apps", "tokens", "clients"):
        return str(payload.get("name") or payload["uid_ref"])
    if block == "record_shares":
        return f"{payload['app_uid_ref']} -> {_share_secret_ref(payload)}"
    if block == "config_outputs":
        return str(payload["output_path"])
    return str(payload.get("uid_ref") or _key_for(block, payload))


def _share_secret_ref(payload: Mapping[str, Any]) -> str:
    for key in ("record_uid_ref", "secret_uid_ref", "shared_folder_uid_ref"):
        value = payload.get(key)
        if value not in (None, ""):
            return str(value)
    raise KeyError("record_shares row missing secret reference")


def _change_sort_key(change: Change) -> tuple[int, int, str]:
    block_rank = {
        resource: index for index, resource in enumerate(_RESOURCE_BY_BLOCK.values())
    }.get(change.resource_type, len(_RESOURCE_BY_BLOCK))
    return (_KIND_ORDER[change.kind], block_rank, change.uid_ref or change.title)


__all__ = ["compute_ksm_diff"]
