"""Desired-vs-live diff for ``keeper-epm.v1`` offline manifests."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import _field_delta, _normalise_value
from keeper_manifest.core.domains.pam.models_epm import (
    EPM_POLICY_FAMILY,
    EpmManifestV1,
    EpmPolicyManifestV1,
)
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)

_BLOCK_ORDER = ("watchlists", "policies", "approvers", "audit_config")
_RESOURCE_BY_BLOCK = {
    "watchlists": "epm_watchlist",
    "policies": "epm_policy",
    "approvers": "epm_approver",
    "audit_config": "epm_audit_config",
}
_DELETE_SKIP_REASON = "unmanaged EPM object; pass allow_delete=True to remove"
_KIND_ORDER = {
    ChangeKind.CREATE: 0,
    ChangeKind.UPDATE: 1,
    ChangeKind.NOOP: 2,
    ChangeKind.DELETE: 3,
    ChangeKind.SKIP: 3,
    ChangeKind.CONFLICT: 4,
}


def _watchlist_alias_groups(
    desired_payload: Mapping[str, Any],
    live_payload: Mapping[str, Any],
) -> list[set[str]]:
    """Build equivalence sets linking each watchlist's keeper_uid, name, and uid_ref."""
    groups: list[set[str]] = []

    def _merge(tokens: set[str]) -> None:
        clean = {tok for tok in tokens if tok}
        if not clean:
            return
        matching: list[set[str]] = []
        remaining: list[set[str]] = []
        for group in groups:
            if group & clean:
                matching.append(group)
            else:
                remaining.append(group)
        merged = set(clean)
        for group in matching:
            merged |= group
        remaining.append(merged)
        groups[:] = remaining

    for source in (desired_payload, live_payload):
        for row in source.get("watchlists") or []:
            if not isinstance(row, Mapping):
                continue
            tokens = {
                str(row[key]).strip()
                for key in ("keeper_uid", "name", "uid_ref")
                if row.get(key) not in (None, "")
            }
            _merge(tokens)
    return groups


def _align_policy_live_payload(
    live_payload: dict[str, Any],
    desired_payload: dict[str, Any],
    alias_groups: list[set[str]],
) -> dict[str, Any]:
    """Align live policy target_groups aliases and PEDM wildcard defaults to desired shape."""
    updated: dict[str, Any] | None = None

    # PEDM defaults omitted user/app/collection filters to ["*"] on create; treat ["*"] as
    # equivalent to an omitted ([]) filter on desired, while still flagging any concrete drift.
    for wildcard_field in ("target_users", "application_patterns", "target_groups"):
        if desired_payload.get(wildcard_field) == [] and live_payload.get(wildcard_field) == ["*"]:
            if updated is None:
                updated = dict(live_payload)
            updated[wildcard_field] = []

    if not alias_groups:
        return updated if updated is not None else live_payload
    cur = updated if updated is not None else live_payload
    live_groups = cur.get("target_groups")
    desired_groups = desired_payload.get("target_groups")
    if not isinstance(live_groups, list) or not isinstance(desired_groups, list):
        return cur
    desired_set = {str(item) for item in desired_groups}
    aligned: list[str] = []
    changed = False
    for item in live_groups:
        token = str(item)
        mapped = token
        if token not in desired_set:
            for group in alias_groups:
                if token in group:
                    preferred = sorted(group & desired_set)
                    if len(preferred) == 1:
                        mapped = preferred[0]
                        changed = True
                    break
        aligned.append(mapped)
    if not changed:
        return cur
    if updated is None:
        updated = dict(live_payload)
    updated["target_groups"] = sorted(aligned, key=str)
    return updated


def compute_epm_diff(
    manifest: EpmManifestV1,
    live_epm: EpmManifestV1 | Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Classify desired EPM state against an offline live snapshot."""
    desired_payload = _payload_from_manifest(manifest)
    live_payload = _payload_from_live(live_epm)
    desired = _index_objects(desired_payload)
    live, duplicate_live = _index_live(live_payload)
    alias_groups = _watchlist_alias_groups(desired_payload, live_payload)
    manifest_name = manifest_name or "keeper-epm"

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

        compare_live_payload = (
            _align_policy_live_payload(live_obj.payload, desired_obj.payload, alias_groups)
            if desired_obj.block == "policies"
            else live_obj.payload
        )
        before, after = _field_delta(
            compare_live_payload, desired_obj.payload, desired_obj.key_field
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

        changes.append(
            Change(
                kind=ChangeKind.NOOP,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=live_obj.keeper_uid,
                before=live_obj.payload,
                after=desired_obj.payload,
                reason="no drift",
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

    for rows in duplicate_live.values():
        first = rows[0]
        changes.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=first.uid_ref,
                resource_type=first.resource_type,
                title=first.title,
                before={"key": first.key, "count": len(rows)},
                reason=f"duplicate live EPM object key: {first.key}",
                manifest_name=manifest_name,
            )
        )

    return sorted(changes, key=_change_sort_key)


class _EpmObject:
    def __init__(self, *, block: str, payload: dict[str, Any]) -> None:
        self.block = block
        raw_keeper_uid = payload.get("keeper_uid")
        raw_marker = _extract_live_marker(payload)
        self.marker = dict(raw_marker) if raw_marker else None
        self.payload = _normalise_payload(block, payload)
        self.resource_type = _RESOURCE_BY_BLOCK[block]
        self.key_field = "uid_ref"
        self.key = _key_for(block, self.payload)
        self.uid_ref = _uid_ref_for(block, self.payload)
        self.title = _title_for(block, self.payload)
        self.keeper_uid = str(raw_keeper_uid) if raw_keeper_uid is not None else None


def _payload_from_manifest(manifest: EpmManifestV1) -> dict[str, Any]:
    return manifest.model_dump(mode="python", exclude_none=True, by_alias=True)


def _payload_from_live(live_epm: EpmManifestV1 | Mapping[str, Any] | None) -> dict[str, Any]:
    if live_epm is None:
        return {block: [] for block in _BLOCK_ORDER if block != "audit_config"}
    if isinstance(live_epm, EpmManifestV1):
        return live_epm.model_dump(mode="python", exclude_none=True, by_alias=True)
    return dict(live_epm)


def _index_objects(payload: Mapping[str, Any]) -> dict[str, _EpmObject]:
    out: dict[str, _EpmObject] = {}
    for block in ("watchlists", "policies", "approvers"):
        for row in payload.get(block) or []:
            if not isinstance(row, Mapping):
                continue
            obj = _EpmObject(block=block, payload=dict(row))
            out[obj.key] = obj

    audit_config = payload.get("audit_config")
    if isinstance(audit_config, Mapping):
        obj = _EpmObject(block="audit_config", payload=dict(audit_config))
        out[obj.key] = obj
    return out


def _index_live(
    payload: Mapping[str, Any],
) -> tuple[dict[str, _EpmObject], dict[str, list[_EpmObject]]]:
    grouped: dict[str, list[_EpmObject]] = defaultdict(list)
    for block in ("watchlists", "policies", "approvers"):
        for row in payload.get(block) or []:
            if not isinstance(row, Mapping):
                continue
            obj = _EpmObject(block=block, payload=dict(row))
            grouped[obj.key].append(obj)

    audit_config = payload.get("audit_config")
    if isinstance(audit_config, Mapping):
        obj = _EpmObject(block="audit_config", payload=dict(audit_config))
        grouped[obj.key].append(obj)

    live: dict[str, _EpmObject] = {}
    duplicate: dict[str, list[_EpmObject]] = {}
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
    if block == "watchlists":
        out.setdefault("description", "")
        out.setdefault("entries", [])
    if block == "policies":
        out.setdefault("target_users", [])
        out.setdefault("target_groups", [])
        out.setdefault("application_patterns", [])
    if block == "approvers":
        out.setdefault("scope_uid_refs", [])
    return out


def _key_for(block: str, payload: dict[str, Any]) -> str:
    if block == "audit_config":
        return "audit_config"
    return f"{block}:{payload['uid_ref']}"


def _uid_ref_for(block: str, payload: dict[str, Any]) -> str:
    if block == "audit_config":
        return "audit_config"
    return str(payload["uid_ref"])


def _title_for(block: str, payload: dict[str, Any]) -> str:
    if block == "audit_config":
        return "audit_config"
    return str(payload.get("name") or payload["uid_ref"])


def _change_sort_key(change: Change) -> tuple[int, int, str]:
    block_rank = {
        resource: index for index, resource in enumerate(_RESOURCE_BY_BLOCK.values())
    }.get(change.resource_type, len(_RESOURCE_BY_BLOCK))
    return (_KIND_ORDER[change.kind], block_rank, change.uid_ref or change.title)


_EPM_POLICY_DOC_KEYS = frozenset(
    {"uid_ref", "keeper_uid", "policy_uid", "policy", "id", "description", "marker", "manager"}
)
_EPM_POLICY_CONTROL_KEYS = frozenset({"control", "controls", "default_effect"})
_EPM_POLICY_OPTIONAL_SET_KEYS = frozenset(
    {"collections", "target_users", "target_groups", "application_patterns"}
)
_EPM_POLICY_IMPLICIT_DEFAULTS: dict[str, Any] = {
    "policy_type": "elevation",
    "status": "enforce",
    "enable": "on",
}
_EPM_POLICY_TYPE_ALIASES: dict[str, str] = {
    "elevation": "elevation",
    "privilegeelevation": "elevation",
    "privilege_elevation": "elevation",
    "file_access": "file_access",
    "fileaccess": "file_access",
    "command": "command",
    "commandline": "command",
    "command_line": "command",
    "least_privilege": "least_privilege",
    "leastprivilege": "least_privilege",
    "agentic_privilege_elevation": "agentic_privilege_elevation",
    "agenticprivilegeelevation": "agentic_privilege_elevation",
    "agentic_ai": "agentic_ai",
    "agenticai": "agentic_ai",
    "agentic_access": "agentic_access",
    "agenticaccess": "agentic_access",
    "keeper_update": "keeper_update",
    "keeperupdate": "keeper_update",
}
_EPM_CONTROL_ALIASES: dict[str, str] = {
    "justification": "justify",
    "elevate": "allow",
    "denied": "deny",
    "operatorapproval": "operator_approval",
}


def _canonical_epm_policy_type(value: Any) -> str | None:
    if value in (None, ""):
        return None
    norm = str(value).strip().replace("-", "_").replace(" ", "_").lower()
    return _EPM_POLICY_TYPE_ALIASES.get(norm, norm)


def _normalise_epm_control_token(token: Any) -> str:
    norm = str(token).strip().replace("-", "_").lower()
    return _EPM_CONTROL_ALIASES.get(norm, norm)


def _normalise_epm_str_set(value: Any) -> frozenset[str]:
    if value in (None, ""):
        return frozenset()
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [str(item).strip() for item in value if str(item).strip()]
    else:
        items = [part.strip() for part in str(value).replace("\n", ",").split(",") if part.strip()]
    return frozenset(items)


def _epm_policy_desired_payload(policy: Any) -> dict[str, Any]:
    desired = dict(policy.model_dump(mode="json", exclude_unset=True))
    if "control" not in desired and "default_effect" not in desired:
        desired["default_effect"] = str(getattr(policy, "default_effect", "audit") or "audit")
    return desired


def _effective_epm_policy_controls(entry: Mapping[str, Any]) -> frozenset[str] | None:
    raw_ctrl = entry.get("control", entry.get("controls"))
    if isinstance(raw_ctrl, list) and raw_ctrl:
        vals = {_normalise_epm_control_token(x) for x in raw_ctrl if str(x).strip()}
        if vals:
            return frozenset(vals)
    elif isinstance(raw_ctrl, str) and raw_ctrl.strip():
        vals = {_normalise_epm_control_token(x) for x in raw_ctrl.split(",") if x.strip()}
        if vals:
            return frozenset(vals)
    eff = entry.get("default_effect")
    if eff not in (None, ""):
        return frozenset({_normalise_epm_control_token(eff)})
    return None


def _epm_policy_live_matches(desired: Mapping[str, Any], live_entry: Mapping[str, Any]) -> bool:
    if _effective_epm_policy_controls(desired) != _effective_epm_policy_controls(live_entry):
        return False
    skip_keys = _EPM_POLICY_DOC_KEYS | _EPM_POLICY_CONTROL_KEYS
    desired_disabled = str(desired.get("enable") or "").strip().lower() == "off"
    live_disabled = str(live_entry.get("enable") or "").strip().lower() == "off"
    for key, value in desired.items():
        if key in skip_keys:
            continue
        live_val = live_entry.get(key)
        if key == "policy_type":
            if _canonical_epm_policy_type(live_val) != _canonical_epm_policy_type(value):
                return False
            continue
        if key == "enable":
            desired_en = str(value).strip().lower()
            # When live omits enable but reports a non-off status, treat as implicitly enabled.
            if live_val in (None, ""):
                live_status = str(live_entry.get("status") or "").strip().lower()
                live_en = "off" if live_status == "off" else ("on" if live_status else "")
            else:
                live_en = str(live_val).strip().lower()
            if live_en != desired_en:
                return False
            continue
        if key == "status" and desired_disabled and live_disabled:
            # Commander overwrites Status to "off" while disabled; preserve desired status without false drift.
            if live_val in (None, "", "off"):
                continue
        if key in _EPM_POLICY_OPTIONAL_SET_KEYS:
            if _normalise_epm_str_set(live_val) != _normalise_epm_str_set(value):
                return False
            continue
        if live_val != value:
            return False
    for key, live_val in live_entry.items():
        if key in skip_keys or key in desired:
            continue
        if key in _EPM_POLICY_OPTIONAL_SET_KEYS:
            continue
        if key == "policy_type":
            if _canonical_epm_policy_type(live_val) != _EPM_POLICY_IMPLICIT_DEFAULTS["policy_type"]:
                return False
            continue
        if key in _EPM_POLICY_IMPLICIT_DEFAULTS:
            if live_val != _EPM_POLICY_IMPLICIT_DEFAULTS[key]:
                return False
            continue
        return False
    return True


def compute_epm_policy_diff(
    manifest: EpmPolicyManifestV1,
    live: Mapping[str, Any] | None,
    *,
    manifest_name: str = EPM_POLICY_FAMILY,
    allow_delete: bool = False,
) -> list[Change]:
    """Desired-vs-live diff for ``epm-policy.v1`` manifests."""
    if live is None:
        live = {}
    changes: list[Change] = []
    seen: set[str] = set()

    for policy in manifest.policies or []:
        policy_name = str(getattr(policy, "name", "") or "")
        uid_ref = str(getattr(policy, "uid_ref", None) or policy_name)
        seen.add(uid_ref)
        live_entry = live.get(uid_ref)
        if live_entry is None and policy_name and policy_name in live:
            live_entry = live.get(policy_name)
            seen.add(policy_name)
        desired = _epm_policy_desired_payload(policy)
        if live_entry is None:
            changes.append(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref=uid_ref,
                    resource_type="epm_policy_rule",
                    title=policy_name or uid_ref,
                    before={},
                    after=desired,
                    reason=None,
                    manifest_name=manifest_name,
                )
            )
        else:
            keeper_uid_raw = (
                live_entry.get("keeper_uid") or live_entry.get("policy_uid")
                if isinstance(live_entry, Mapping)
                else None
            )
            keeper_uid = str(keeper_uid_raw) if keeper_uid_raw not in (None, "") else None
            live_dict = dict(live_entry) if isinstance(live_entry, Mapping) else {}
            if not _epm_policy_live_matches(desired, live_dict):
                changes.append(
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref=uid_ref,
                        resource_type="epm_policy_rule",
                        title=policy_name or uid_ref,
                        keeper_uid=keeper_uid,
                        before=live_dict,
                        after=desired,
                        reason=None,
                        manifest_name=manifest_name,
                    )
                )
            else:
                changes.append(
                    Change(
                        kind=ChangeKind.NOOP,
                        uid_ref=uid_ref,
                        resource_type="epm_policy_rule",
                        title=policy_name or uid_ref,
                        keeper_uid=keeper_uid,
                        before=live_dict,
                        after=desired,
                        reason=None,
                        manifest_name=manifest_name,
                    )
                )
    resolved_manifest_name = (
        manifest.name
        if manifest_name == EPM_POLICY_FAMILY and manifest.name
        else (manifest_name or manifest.name or EPM_POLICY_FAMILY)
    )
    for uid_ref, live_entry in live.items():
        if uid_ref in seen:
            continue
        live_dict = dict(live_entry) if isinstance(live_entry, Mapping) else {}
        live_marker = _extract_live_marker(live_dict)
        clean_before = {k: v for k, v in live_dict.items() if k not in {"marker", "manager"}}
        keeper_uid_raw = live_dict.get("keeper_uid") or live_dict.get("policy_uid")
        keeper_uid_str = str(keeper_uid_raw) if keeper_uid_raw not in (None, "") else None
        owned = _owned_by_current_manifest(
            live_marker,
            uid_ref=uid_ref,
            manifest_name=resolved_manifest_name,
            resource_type="epm_policy_rule",
        )
        if not owned:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=uid_ref,
                    resource_type="epm_policy_rule",
                    title=uid_ref,
                    keeper_uid=keeper_uid_str,
                    before=clean_before,
                    after={},
                    reason=(
                        "unmanaged epm_policy_rule "
                        "(no keeper-manifest ownership marker); never deleted"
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
                    resource_type="epm_policy_rule",
                    title=uid_ref,
                    keeper_uid=keeper_uid_str,
                    before=clean_before,
                    after={},
                    reason=None,
                    manifest_name=manifest_name,
                )
            )
        else:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=uid_ref,
                    resource_type="epm_policy_rule",
                    title=uid_ref,
                    keeper_uid=keeper_uid_str,
                    before=clean_before,
                    after={},
                    reason=_DELETE_SKIP_REASON,
                    manifest_name=manifest_name,
                )
            )
    return changes


__all__ = ["compute_epm_diff", "compute_epm_policy_diff"]
