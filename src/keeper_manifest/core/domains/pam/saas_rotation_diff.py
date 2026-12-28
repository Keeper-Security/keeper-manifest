"""Desired-vs-live diff for ``keeper-saas-rotation.v1``."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import _live_rows
from keeper_manifest.core.domains.pam.models_saas_rotation import SaaSRotationManifestV1


def _ref_leaf(value: str, prefix: str) -> str:
    return value.removeprefix(prefix)


def _row_uid(key: str, row: Mapping[str, Any]) -> str:
    for field in ("uid_ref", "config_uid", "config_record_uid", "keeper_uid", "record_uid"):
        value = row.get(field)
        if value not in (None, ""):
            return str(value)
    return key


def _matching_kind(
    desired: Mapping[str, Any],
    live_row: Mapping[str, Any],
    fields: tuple[str, ...],
) -> tuple[ChangeKind, dict[str, Any]]:
    normalized = dict(live_row)
    if "provider" not in normalized:
        plugin = normalized.get("plugin") or normalized.get("plugin_name")
        if plugin not in (None, ""):
            normalized["provider"] = plugin
    before = {
        field: normalized[field] for field in fields if field in normalized and field in desired
    }
    desired_subset = {field: desired[field] for field in before if field in desired}
    if before and before == desired_subset:
        return ChangeKind.NOOP, before
    return ChangeKind.UPDATE, before


def compute_saas_rotation_diff(
    manifest: SaaSRotationManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Classify desired SaaS rotation rows against optional live config readback."""
    name = manifest_name or "keeper-saas-rotation"
    changes: list[Change] = []
    rows = _live_rows(live)
    by_uid: dict[str, tuple[str, dict[str, Any]]] = {}
    dup_uids: set[str] = set()
    by_name_provider: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}
    dup_name_provider: set[tuple[str, str]] = set()
    for key, row in rows:
        uid = _row_uid(key, row)
        if uid in by_uid:
            dup_uids.add(uid)
        else:
            by_uid[uid] = (uid, row)
        row_name = str(row.get("name") or row.get("title") or "")
        provider = str(row.get("provider") or row.get("plugin") or row.get("plugin_name") or "")
        if row_name and provider:
            np_key = (row_name, provider)
            if np_key in by_name_provider:
                dup_name_provider.add(np_key)
            else:
                by_name_provider[np_key] = (uid, row)

    rotation_live_uid: dict[str, str] = {}

    for rotation in manifest.rotations:
        payload = rotation.model_dump(mode="python", exclude_none=True)
        np_key = (rotation.name, rotation.provider)
        if rotation.uid_ref in dup_uids:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=rotation.uid_ref,
                    resource_type="saas_rotation_config",
                    title=str(rotation.name),
                    before={},
                    after=payload,
                    reason=(
                        "ambiguous live SaaS rotation match: multiple live rows share "
                        f"uid {rotation.uid_ref!r}"
                    ),
                    manifest_name=name,
                ),
            )
            continue
        if rotation.uid_ref in by_uid:
            live_match: tuple[str, dict[str, Any]] | None = by_uid[rotation.uid_ref]
        elif np_key in dup_name_provider:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=rotation.uid_ref,
                    resource_type="saas_rotation_config",
                    title=str(rotation.name),
                    before={},
                    after=payload,
                    reason=(
                        "ambiguous live SaaS rotation match: multiple live rows share "
                        f"name/provider {np_key!r}"
                    ),
                    manifest_name=name,
                ),
            )
            continue
        else:
            live_match = by_name_provider.get(np_key)
        if live_match is not None:
            keeper_uid, live_row = live_match
            kind, before = _matching_kind(
                payload,
                live_row,
                ("name", "provider", "schedule", "enabled"),
            )
            rotation_live_uid[rotation.uid_ref] = keeper_uid
            changes.append(
                Change(
                    kind=kind,
                    uid_ref=rotation.uid_ref,
                    resource_type="saas_rotation_config",
                    title=str(rotation.name),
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
                uid_ref=rotation.uid_ref,
                resource_type="saas_rotation_config",
                title=str(rotation.name),
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    for binding in manifest.bindings:
        payload = binding.model_dump(mode="python", exclude_none=True)
        rotation_uid = _ref_leaf(
            binding.rotation_uid_ref,
            "keeper-saas-rotation:rotations:",
        )
        config_uid = rotation_live_uid.get(rotation_uid)
        live_row = by_uid.get(config_uid, ("", {}))[1] if config_uid else {}
        user_uid = _ref_leaf(binding.record_uid_ref, "keeper-vault:records:")
        user_uids = {str(uid) for uid in live_row.get("user_uids") or []}
        accounts = {str(account) for account in live_row.get("accounts") or []}
        if user_uid in user_uids or (binding.account is not None and binding.account in accounts):
            before = {
                "rotation_uid_ref": binding.rotation_uid_ref,
                "record_uid_ref": binding.record_uid_ref,
            }
            if binding.account is not None:
                before["account"] = binding.account
            changes.append(
                Change(
                    kind=ChangeKind.NOOP,
                    uid_ref=binding.uid_ref,
                    resource_type="saas_rotation_binding",
                    title=str(binding.uid_ref),
                    keeper_uid=config_uid,
                    before=before,
                    after=payload,
                    reason="no drift",
                    manifest_name=name,
                ),
            )
            continue
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=binding.uid_ref,
                resource_type="saas_rotation_binding",
                title=str(binding.uid_ref),
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    return changes


__all__ = ["compute_saas_rotation_diff"]
