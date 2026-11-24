"""Shared helpers and utilities for workflow and EPM bridges."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.providers.commander_cli import _ref_leaf, _source_dict

_UPGRADE_MSG = "upgrade keepercommander to 18.1.9+ and verify Commander session permissions"


def _payload(change: Change) -> Mapping[str, Any]:
    raw = change.after if change.kind is not ChangeKind.DELETE else change.before
    return raw if isinstance(raw, Mapping) else {}


def _clean_ref(value: Any) -> str:
    text = str(value or "").strip()
    for prefix in (
        "keeper-vault:records:",
        "pam-environment:pam_configurations:",
        "keeper-ksm:apps:",
    ):
        text = _ref_leaf(text, prefix)
    return text


def _target_record(change: Change, payload: Mapping[str, Any]) -> str:
    for key in (
        "record_uid_ref",
        "resource_uid_ref",
        "database_record_uid_ref",
        "record_uid",
        "resource_uid",
        "record",
    ):
        val = payload.get(key)
        if val not in (None, ""):
            return _clean_ref(val)
    if change.keeper_uid:
        return _clean_ref(change.keeper_uid)
    return ""


def _config_uid(payload: Mapping[str, Any]) -> str:
    for key in (
        "pam_config_uid",
        "pam_config_uid_ref",
        "pam_configuration_uid_ref",
        "config_uid",
        "configuration_uid",
    ):
        val = payload.get(key)
        if val not in (None, ""):
            return _clean_ref(val)
    return ""


def _hydrate_cold_vault_params(params: Any) -> None:
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _ensure_vault_session_synced,
        _is_live_commander_params,
    )

    if _is_live_commander_params(params) and not bool(getattr(params, "record_cache", None)):
        _ensure_vault_session_synced(params)


def _discover_from_record_cache(
    provider: Any,
    manifest_source: Any,
    collection_key: str,
    uid_keys: tuple[str, ...],
) -> dict[str, Any]:
    """Read actual owned stored policy payloads; record existence is insufficient."""
    from keeper_manifest.providers._commander_mixins.policy_artifacts import discover

    return discover(provider, _source_dict(manifest_source), collection_key, uid_keys)
