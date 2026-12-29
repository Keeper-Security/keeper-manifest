"""Desired-vs-live diff for ``keeper-secrets-sync.v1`` (Universal Secrets Sync)."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import _live_rows
from keeper_manifest.core.domains.pam.models_secrets_sync import SecretsSyncManifestV1
from keeper_manifest.core.safe_text import safe_text

# Fields the Commander `pam universal-sync-config list --format json` readback
# reports reliably. Folder membership is only exposed as a count (not the UID
# list), so it is sent on apply but excluded from drift comparison.
_COMPARED_FIELDS: tuple[str, ...] = (
    "enabled",
    "dry_run",
    "sync_identity_uid",
    "vault_name",
    "object_storage_bucket",
)


def _network_uid(config: Any) -> str:
    return str(config.network_uid or config.network_uid_ref or "")


def _row_network_uid(key: str, row: Mapping[str, Any]) -> str:
    for field in ("network_uid", "record_uid", "network_uid_ref", "keeper_uid"):
        value = row.get(field)
        if value not in (None, ""):
            return str(value)
    return key


def _normalize_live(row: Mapping[str, Any]) -> dict[str, Any]:
    """Map a live USS list row onto the manifest field vocabulary for diffing."""
    out: dict[str, Any] = {}
    if "enabled" in row:
        out["enabled"] = bool(row["enabled"])
    dry = row.get("dry_run", row.get("dry_run_enabled"))
    if dry is not None:
        out["dry_run"] = bool(dry)
    folders = row.get("folders")
    if isinstance(folders, list):
        out["folders"] = [str(f) for f in folders]
    identity = row.get("sync_identity_uid", row.get("sync_identity"))
    if identity not in (None, "", "N/A"):
        out["sync_identity_uid"] = str(identity)
    vault_name = row.get("vault_name")
    if vault_name not in (None, "", "N/A"):
        out["vault_name"] = str(vault_name)
    bucket = row.get("object_storage_bucket")
    if bucket not in (None, "", "N/A"):
        out["object_storage_bucket"] = str(bucket)
    return out


def compute_secrets_sync_diff(
    manifest: SecretsSyncManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG001 - reserved for live-snapshot delete reconciliation
) -> list[Change]:
    """Classify desired USS configs against an optional live config readback."""
    name = manifest_name or "keeper-secrets-sync"
    changes: list[Change] = []

    source_live: Mapping[str, Any] | None = live
    if isinstance(live, Mapping):
        if isinstance(live.get("configs"), Mapping) and not any(
            k in live for k in ("network_uid", "record_uid", "enabled")
        ):
            source_live = live["configs"]
        elif isinstance(live.get("sync_configs"), Mapping) and not any(
            k in live for k in ("network_uid", "record_uid", "enabled")
        ):
            source_live = live["sync_configs"]

    by_network: dict[str, dict[str, Any]] = {}
    for key, row in _live_rows(source_live):
        by_network.setdefault(_row_network_uid(key, row), dict(row))

    for config in manifest.sync_configs:
        payload = config.model_dump(mode="python", exclude_none=True)
        network = _network_uid(config)
        live_row = by_network.get(network)
        if live_row is not None:
            normalized = _normalize_live(live_row)
            # Compare only over the fields BOTH sides expose, so unobservable
            # manifest fields (e.g. folder UID lists) never force perpetual drift.
            compared = [f for f in _COMPARED_FIELDS if f in payload]
            desired_subset = {f: payload[f] for f in compared}
            live_subset = {f: normalized.get(f) for f in compared}
            if (
                "dry_run" in desired_subset
                and desired_subset["dry_run"] is False
                and live_subset.get("dry_run") is None
            ):
                live_subset["dry_run"] = False
            kind = ChangeKind.NOOP if live_subset == desired_subset else ChangeKind.UPDATE
            changes.append(
                Change(
                    kind=kind,
                    uid_ref=config.uid_ref,
                    resource_type="secrets_sync_config",
                    title=network,
                    keeper_uid=network,
                    before=live_subset,
                    after=payload,
                    reason="no drift" if kind is ChangeKind.NOOP else None,
                    manifest_name=name,
                )
            )
            continue
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=config.uid_ref,
                resource_type="secrets_sync_config",
                title=network,
                before={},
                after=payload,
                manifest_name=name,
            )
        )

    return changes


_SAFE_SKIPPED_UID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# Exact USS Gateway reason_code values documented/observed in Commander 18.2.2 (91c88da5).
_USS_ALLOWED_REASON_CODES: dict[str, str] = {
    code: code for code in ("gateway_kdnrm_uss_invalid_property_file_json",)
}
_STATIC_LOG_REASON_CODES: tuple[str, ...] = (
    "gateway_kdnrm_uss_invalid_property_file_json",
    "unknown",
)


def _validate_skipped_uid(
    raw: Any,
    *,
    known_record_uids: AbstractSet[str] | None = None,
) -> str:
    cleaned = safe_text(raw if raw is not None else "", mode="plain", allow_newlines=False).strip()
    if not _SAFE_SKIPPED_UID_RE.fullmatch(cleaned):
        return "invalid" if known_record_uids is None else "unverified"
    if known_record_uids is not None:
        return cleaned if cleaned in known_record_uids else "unverified"
    return cleaned


def _validate_reason_code(raw: Any) -> str:
    cleaned = safe_text(raw if raw is not None else "", mode="plain", allow_newlines=False).strip()
    if cleaned in _USS_ALLOWED_REASON_CODES:
        return _USS_ALLOWED_REASON_CODES[cleaned]
    return "unknown"


def _normalize_skipped_entry(
    entry: Mapping[str, Any],
    *,
    known_record_uids: AbstractSet[str] | None = None,
) -> dict[str, str]:
    """Normalize one USS ``skipped_records`` entry without free-form title or reason text."""
    return {
        "record_uid": _validate_skipped_uid(
            entry.get("record_uid"),
            known_record_uids=known_record_uids,
        ),
        "reason_code": _validate_reason_code(entry.get("reason_code")),
    }


def extract_skipped_records(
    sync_result: Any,
    *,
    known_record_uids: AbstractSet[str] | None = None,
) -> list[dict[str, str]]:
    """Extract bounded, terminal-safe USS ``skipped_records`` from a live row or JSON ``data`` payload.

    Retains only validated ``record_uid`` (filtered against ``known_record_uids``
    when supplied, else ``"unverified"``; malformed UIDs become ``"invalid"`` when
    no allowlist is supplied) and allowlisted machine ``reason_code`` (else
    ``"unknown"``); omits free-form ``record_title`` and ``reason`` text so
    arbitrary secrets in error messages cannot leak.
    Handles both top-level ``skipped_records`` lists and JSON-encoded ``"data"``
    payload strings/bytes (matching Commander's ``get_skipped_records``).
    Non-dict inputs and malformed entries fail soft to ``[]``.
    """
    if not isinstance(sync_result, Mapping):
        return []
    skipped = sync_result.get("skipped_records")
    if skipped is None and sync_result.get("data"):
        data = sync_result.get("data")
        if isinstance(data, (str, bytes)):
            try:
                data = json.loads(data)
            except (TypeError, ValueError):
                data = None
        skipped = data.get("skipped_records") if isinstance(data, Mapping) else None
    if not isinstance(skipped, list):
        return []
    return [
        _normalize_skipped_entry(item, known_record_uids=known_record_uids)
        for item in skipped
        if isinstance(item, Mapping)
    ]


def format_skipped_record(
    skipped: Mapping[str, Any],
    *,
    known_record_uids: AbstractSet[str] | None = None,
) -> str:
    """Format one USS skipped record entry as a bounded, terminal-safe warning line."""
    uid = _validate_skipped_uid(
        skipped.get("record_uid"),
        known_record_uids=known_record_uids,
    )
    code = _validate_reason_code(skipped.get("reason_code"))
    return safe_text(f"{uid} [{code}]", mode="plain", allow_newlines=False)


def format_skipped_reason_summary(entries: Sequence[Mapping[str, Any]]) -> str:
    """Format static allowlisted reason-code counts safe for warning logs."""
    counts: dict[str, int] = dict.fromkeys(_STATIC_LOG_REASON_CODES, 0)
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        code = _validate_reason_code(entry.get("reason_code"))
        counts[code] += 1
    parts = [
        f"{static_code}={int(counts[static_code])}"
        for static_code in _STATIC_LOG_REASON_CODES
        if counts[static_code] > 0
    ]
    return ", ".join(parts)


__all__ = [
    "_USS_ALLOWED_REASON_CODES",
    "compute_secrets_sync_diff",
    "extract_skipped_records",
    "format_skipped_reason_summary",
    "format_skipped_record",
]
