"""Observable Vault policy documents; these records do not enforce policy."""

from __future__ import annotations

import importlib
import json
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION, is_accepted_manager
from keeper_manifest.core.outcome_helpers import outcome
from keeper_manifest.providers._commander_cli_helpers import (
    _assert_pam_discovery_folder,
    _pam_shared_folder_owner_uids,
)

ARTIFACT_FAMILIES = frozenset(
    {
        "agentic-skill-policy.v1",
        "mcp-server-allowlist.v1",
        "secret-scanner-bridge.v1",
        "cspm-remediation.v1",
    }
)
ROADMAP_FAMILIES = frozenset(
    {"agent-memory-policy.v1", "ai-agent-trust-chain.v1", "pqc-policy.v1", "keeper-agent-kit.v1"}
)
LABEL = "keeper_manifest_policy"
# Schema collection/method identifiers, independent of credential values.
_REPOSITORY_BLOCK = "repos"
_MAPPING_BLOCK = "mappings"

_BLOCKS = {
    "agentic_skill": "skills",
    "agentic_skill_role_policy": "role_policies",
    "mcp_server_allowlist": "servers",
    "secret_scanner_repo": _REPOSITORY_BLOCK,
    "secret_scanner_mapping": _MAPPING_BLOCK,
    "cspm_webhook": "webhook",
    "cspm_remediation_policy": "policies",
}


def marker_from_data(raw: Any) -> dict[str, Any]:
    try:
        data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        for field in (data or {}).get("custom", []):
            if field.get("label") == LABEL and field.get("value"):
                marker = json.loads(field["value"][0])
                return marker if isinstance(marker, dict) else {}
    except (ValueError, TypeError, AttributeError):
        pass
    return {}


def scope(source: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        str(source.get("schema") or ""),
        str(source.get("name") or ""),
        str(source.get("target_mc") or ""),
    )


def owned(marker: Mapping[str, Any], identity: tuple[str, str, str]) -> bool:
    return (
        is_accepted_manager(marker.get("manager"))
        and marker.get("version") == MARKER_VERSION
        and (marker.get("family"), marker.get("manifest"), marker.get("target_mc", "")) == identity
    )


def _assert_artifact_folder_owned(params: Any, folder_uid: str) -> None:
    """Require native folder ownership (personal root ancestry or server ownerAccountUid)."""
    folders = getattr(params, "folder_cache", None)
    if not isinstance(folders, Mapping) or folder_uid not in folders:
        raise CapabilityError(
            reason="policy artifact native folder ownership authority is unavailable",
            next_action="set --folder-uid to an owned artifact folder with native readback",
        )
    pending = [folder_uid]
    proof_scope: set[str] = set()
    while pending:
        uid = pending.pop()
        if uid in proof_scope:
            continue
        proof_scope.add(uid)
        node = folders.get(uid)
        parent = getattr(node, "parent_uid", None) or getattr(node, "shared_folder_uid", None)
        if isinstance(parent, str) and parent and parent not in proof_scope:
            pending.append(parent)
    owner_uids = (
        _pam_shared_folder_owner_uids(params)
        if any(
            getattr(folders.get(uid), "type", None) in {"shared_folder", "shared_folder_folder"}
            for uid in proof_scope
        )
        else {}
    )
    try:
        _assert_pam_discovery_folder(
            params, folder_uid, owner_uids=owner_uids, allow_shared_members=True
        )
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError(
            reason=f"policy artifact folder ownership is unproven: {exc}",
            next_action="use an owned folder for policy artifacts",
        ) from exc


def _assert_artifact_record_owned(params: Any, uid: str, *, uid_ref: str | None = None) -> None:
    """Require explicit native record ownership (record_owner_cache[uid].owner is True)."""
    owners = getattr(params, "record_owner_cache", None)
    if not isinstance(owners, Mapping):
        raise CapabilityError(
            reason="policy artifact native record ownership authority is unavailable",
            uid_ref=uid_ref,
            next_action="sync vault ownership metadata before reading or mutating artifacts",
        )
    if getattr(owners.get(uid), "owner", None) is not True:
        raise CapabilityError(
            reason="policy artifact native record ownership is unproven",
            uid_ref=uid_ref,
            next_action="only artifacts natively owned by the current account may be managed",
        )


def _hydrate_vault_for_artifacts(provider: Any, params: Any) -> None:
    ensure_vault = getattr(provider, "_ensure_vault_synced", None)
    if callable(ensure_vault):
        ensure_vault(params)
        return
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _ensure_vault_session_synced,
    )

    _ensure_vault_session_synced(params)


def discover(
    provider: Any, source: Mapping[str, Any], collection: str, uid_keys: tuple[str, ...]
) -> dict[str, Any]:
    identity = scope(
        {**source, "name": getattr(provider, "_policy_manifest_name", None) or source.get("name")}
    )
    if identity[2]:
        raise CapabilityError(
            reason="policy artifacts require an already-scoped session; target_mc switching is unsupported for this family",
            next_action="use an explicit provider session in the target tenant",
        )
    if identity[0] in ROADMAP_FAMILIES:
        raise CapabilityError(
            reason=f"{identity[0]} is Roadmap: native policy enforcement is unsupported",
            next_action="use mock mode for offline validation",
        )
    if identity[0] not in ARTIFACT_FAMILIES:
        raise CapabilityError(
            reason=f"{identity[0]} has no verified native policy readback",
            next_action="use mock mode or a supported native family",
        )
    params = provider._get_keeper_params()
    _hydrate_vault_for_artifacts(provider, params)
    cache = getattr(params, "record_cache", None)
    if not isinstance(cache, Mapping):
        raise CapabilityError(
            reason="verified Vault record-cache readback is unavailable",
            next_action="authenticate a provider with native readback",
        )
    folder_uid = getattr(provider, "_folder_uid", None)
    folder_cache = getattr(params, "subfolder_record_cache", None)
    if not folder_uid or not isinstance(folder_cache, Mapping) or folder_uid not in folder_cache:
        raise CapabilityError(
            reason="declared policy artifact folder readback is unavailable",
            next_action="set --folder-uid to an observable artifact folder",
        )
    _assert_artifact_folder_owned(params, str(folder_uid))
    if not isinstance(getattr(params, "record_owner_cache", None), Mapping):
        raise CapabilityError(
            reason="policy artifact native record ownership authority is unavailable",
            next_action="sync vault ownership metadata before discovering artifacts",
        )
    scoped_uids = set(folder_cache[folder_uid])
    rows = []
    snapshot: dict[str, Any] = {}
    seen_refs: set[str] = set()
    for uid, record in cache.items():
        if uid not in scoped_uids:
            continue
        if not isinstance(record, Mapping):
            continue
        marker = marker_from_data(record.get("data_unencrypted"))
        if owned(marker, identity) and isinstance(marker.get("payload"), Mapping):
            ref = str(marker.get("uid_ref") or "")
            if ref in seen_refs or not ref or marker["payload"].get("uid_ref") != ref:
                raise CapabilityError(
                    reason="policy artifact identity is duplicate or corrupt",
                    next_action="repair owned artifact metadata before planning",
                )
            _assert_artifact_record_owned(params, str(uid), uid_ref=ref)
            seen_refs.add(ref)
            row = {
                **marker["payload"],
                "keeper_uid": str(uid),
                "_policy_artifact": True,
                "_artifact_resource_type": marker.get("resource_type"),
            }
            rows.append(row)
            block = _BLOCKS.get(str(marker.get("resource_type")), collection)
            if block == "webhook":
                snapshot[block] = row
            else:
                snapshot.setdefault(block, []).append(row)
    # A random record with the desired UID is not an observed policy.
    for item in source.get(collection) or []:
        if not isinstance(item, Mapping):
            continue
        for key in uid_keys:
            candidate = str(item.get(key) or "").rsplit(":", 1)[-1]
            if candidate in cache and not owned(
                marker_from_data(cache[candidate].get("data_unencrypted")), identity
            ):
                raise CapabilityError(
                    reason="record presence does not establish policy ownership or live readback",
                    next_action="use a managed policy artifact or a native discovery implementation",
                )
    return snapshot


def apply(
    provider: Any, plan: Any, family: str, dry_run: bool, *, validate_only: bool = False
) -> list[Any]:
    if family not in ARTIFACT_FAMILIES:
        raise CapabilityError(
            reason=f"{family} is unsupported: no complete native CRUD/readback contract",
            next_action="use mock mode for offline validation",
        )
    changes = list(plan.changes)
    if any(c.kind is ChangeKind.CONFLICT for c in changes):
        raise CapabilityError(
            reason="policy artifact plan has conflicts",
            next_action="resolve all conflicts before applying",
        )
    if any(c.kind is ChangeKind.DELETE for c in changes) and plan.allow_delete is not True:
        raise CapabilityError(
            reason="policy artifact removal requires allow-delete",
            next_action="replan with explicit deletion consent",
        )
    target = str(getattr(plan, "_mock_target_mc", "") or "")
    identity = (family, plan.manifest_name, target)
    params = provider._get_keeper_params()
    _hydrate_vault_for_artifacts(provider, params)
    cache = getattr(params, "record_cache", {})
    folder_uid = getattr(provider, "_folder_uid", None)
    folder_cache = getattr(params, "subfolder_record_cache", None)
    if (not dry_run or validate_only) and (
        not folder_uid or not isinstance(folder_cache, Mapping) or folder_uid not in folder_cache
    ):
        raise CapabilityError(
            reason="declared policy artifact folder readback is unavailable",
            next_action="set --folder-uid to an observable artifact folder",
        )
    if not dry_run or validate_only:
        _assert_artifact_folder_owned(params, str(folder_uid))
    scoped_uids = (
        set(folder_cache.get(folder_uid, ())) if isinstance(folder_cache, Mapping) else set()
    )
    if target:
        raise CapabilityError(
            reason="policy artifact target_mc requires a verified scoped provider session",
            next_action="use an explicit session in the target tenant",
        )
    # Validate every existing target before creating or modifying anything.
    for change in changes:
        if change.kind not in (ChangeKind.UPDATE, ChangeKind.DELETE):
            continue
        raw = cache.get(change.keeper_uid, {})
        marker = marker_from_data(raw.get("data_unencrypted"))
        if (
            change.keeper_uid not in scoped_uids
            or not owned(marker, identity)
            or marker.get("uid_ref") != change.uid_ref
        ):
            raise CapabilityError(
                reason="policy artifact ownership is unverified",
                uid_ref=change.uid_ref,
                next_action="rediscover the owned artifact before applying",
            )
        _assert_artifact_record_owned(params, str(change.keeper_uid), uid_ref=change.uid_ref)
    if validate_only:
        return []
    if dry_run:
        return [
            outcome(
                c,
                c.kind.value,
                {"dry_run": True, "enforcement": False, "storage": "vault-policy-artifact"},
            )
            for c in changes
        ]
    vault = importlib.import_module("keepercommander.vault")
    management = importlib.import_module("keepercommander.record_management")
    api = importlib.import_module("keepercommander.api")
    utils = importlib.import_module("keepercommander.utils")
    results = []
    for change in changes:
        if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
            results.append(outcome(change, "noop", {"enforcement": False}))
            continue
        uid = change.keeper_uid
        if change.kind is ChangeKind.DELETE:
            params.sync_data = True
            api.sync_down(params)
            _assert_artifact_folder_owned(params, str(folder_uid))
            live_folder_uids = set(
                getattr(params, "subfolder_record_cache", {}).get(folder_uid, ())
            )
            live_raw = getattr(params, "record_cache", {}).get(uid, {})
            live_marker = marker_from_data(
                live_raw.get("data_unencrypted") if isinstance(live_raw, Mapping) else None
            )
            if (
                uid not in live_folder_uids
                or not owned(live_marker, identity)
                or live_marker.get("uid_ref") != change.uid_ref
            ):
                raise CapabilityError(
                    reason="policy artifact ownership is unverified",
                    uid_ref=change.uid_ref,
                    next_action="rediscover the owned artifact before applying",
                )
            _assert_artifact_record_owned(params, str(uid), uid_ref=change.uid_ref)
            provider._run_cmd(["rm", "--force", str(uid)])
            params.sync_data = True
            api.sync_down(params)
            if uid in params.record_cache:
                raise CapabilityError(
                    reason="policy artifact delete readback failed", uid_ref=change.uid_ref
                )
        else:
            if change.kind is ChangeKind.CREATE:
                params.sync_data = True
                api.sync_down(params)
                _assert_artifact_folder_owned(params, str(folder_uid))
                record = vault.TypedRecord()
                uid = utils.generate_uid()
                record.record_uid = uid
                record.record_key = utils.generate_aes_key()
                record.load_record_data(
                    {"title": change.title, "type": "login", "fields": [], "custom": []}
                )
                payload = {"uid_ref": change.uid_ref, **(change.after or {})}
            else:
                params.sync_data = True
                api.sync_down(params)
                _assert_artifact_folder_owned(params, str(folder_uid))
                live_folder_uids = set(
                    getattr(params, "subfolder_record_cache", {}).get(folder_uid, ())
                )
                live_raw = getattr(params, "record_cache", {}).get(uid, {})
                live_marker = marker_from_data(
                    live_raw.get("data_unencrypted") if isinstance(live_raw, Mapping) else None
                )
                if (
                    uid not in live_folder_uids
                    or not owned(live_marker, identity)
                    or live_marker.get("uid_ref") != change.uid_ref
                ):
                    raise CapabilityError(
                        reason="policy artifact ownership is unverified",
                        uid_ref=change.uid_ref,
                        next_action="rediscover the owned artifact before applying",
                    )
                _assert_artifact_record_owned(params, str(uid), uid_ref=change.uid_ref)
                record = vault.KeeperRecord.load(params, uid)
                previous = live_marker
                payload = {**previous["payload"], **(change.after or {})}
            marker = {
                "manager": MANAGER_NAME,
                "version": MARKER_VERSION,
                "family": family,
                "resource_type": change.resource_type,
                "manifest": plan.manifest_name,
                "target_mc": target,
                "uid_ref": change.uid_ref,
                "payload": payload,
                "enforcement": False,
            }
            record.custom = [f for f in record.custom if f.label != LABEL]
            record.custom.append(
                vault.TypedField.new_field("text", json.dumps(marker, sort_keys=True), LABEL)
            )
            if change.kind is ChangeKind.CREATE:
                management.add_record_to_folder(
                    params, record, getattr(provider, "_folder_uid", None)
                )
            else:
                management.update_record(params, record)
            params.sync_data = True
            api.sync_down(params)
            observed = marker_from_data(params.record_cache.get(uid, {}).get("data_unencrypted"))
            if observed != marker or uid not in set(
                getattr(params, "subfolder_record_cache", {}).get(folder_uid, ())
            ):
                raise CapabilityError(
                    reason="policy artifact write readback failed",
                    uid_ref=change.uid_ref,
                    next_action="inspect the artifact before retrying",
                )
            _assert_artifact_folder_owned(params, str(folder_uid))
            _assert_artifact_record_owned(params, str(uid), uid_ref=change.uid_ref)
        results.append(
            outcome(
                change,
                change.kind.value,
                {"enforcement": False, "storage": "vault-policy-artifact"},
                keeper_uid=str(uid or ""),
            )
        )
    return results
