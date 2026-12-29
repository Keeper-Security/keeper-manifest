"""Sharing plan helpers for the CLI runtime."""

from __future__ import annotations

from types import ModuleType
from typing import Any


def build_sharing_changes(
    runtime: ModuleType,
    provider: Any,
    manifest: Any,
    *,
    allow_delete: bool,
    manifest_name: str | None = None,
) -> list[Any]:
    live_by_type = sharing_live_rows_by_type(provider.discover())
    resolved_name = (
        manifest_name
        or getattr(provider, "_manifest_name", None)
        or getattr(manifest, "name", None)
    )
    if not isinstance(resolved_name, str) or not resolved_name.strip():
        raise runtime.CapabilityError(
            reason=(
                "unnamed keeper-vault-sharing.v1 manifest cannot fall back to shared "
                "'vault-sharing' ownership name"
            ),
            next_action="set explicit `name:` in the manifest or run via a named manifest file",
        )
    return runtime.compute_sharing_diff(
        manifest,
        live_folders=live_by_type["sharing_folder"],
        live_shared_folders=live_by_type["sharing_shared_folder"],
        live_share_records=live_by_type["sharing_record_share"],
        live_share_folders=live_by_type["sharing_share_folder"],
        manifest_name=resolved_name.strip(),
        allow_delete=allow_delete,
    )


def sharing_live_rows_by_type(live: list[Any]) -> dict[str, list[dict[str, Any]]]:
    rows: dict[str, list[dict[str, Any]]] = {
        "sharing_folder": [],
        "sharing_shared_folder": [],
        "sharing_record_share": [],
        "sharing_share_folder": [],
    }
    for record in live:
        if record.resource_type not in rows:
            continue
        rows[record.resource_type].append(
            {
                "keeper_uid": record.keeper_uid,
                "resource_type": record.resource_type,
                "title": record.title,
                "payload": dict(record.payload),
                "marker": dict(record.marker) if record.marker else None,
            }
        )
    return rows
