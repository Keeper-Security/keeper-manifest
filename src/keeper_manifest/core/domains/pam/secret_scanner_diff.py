"""Desired-vs-live diff for ``secret-scanner-bridge.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
    owned_artifact_orphan_changes,
)
from keeper_manifest.core.domains.pam.models_secret_scanner import SecretScannerBridgeManifestV1


def compute_secret_scanner_diff(
    manifest: SecretScannerBridgeManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared secret scanner bridge resource."""
    live_index = extract_live_collection(
        live,
        ("repos", "mappings"),
        "secret-scanner-bridge.v1 live readback requires a Keeper scanner-to-rotation "
        "bridge API - pass live=None",
    )

    name = manifest_name or manifest.name
    changes: list[Change] = []

    for idx, repo in enumerate(manifest.repos):
        uid_ref = f"{name}.repos.{idx}"
        title = str(repo)
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="secret_scanner_repo",
                title=title,
                payload={"repo": title},
                manifest_name=name,
                live_index=live_index,
            ),
        )

    for idx, mapping in enumerate(manifest.mappings):
        uid_ref = f"{name}.mappings.{idx}"
        payload = mapping.model_dump(mode="python", exclude_none=True)
        title = str(getattr(mapping, "name", getattr(mapping, "repo", uid_ref)))
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="secret_scanner_mapping",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    changes.extend(
        owned_artifact_orphan_changes(
            changes, live_index, manifest_name=name, allow_delete=allow_delete
        )
    )
    return changes


__all__ = ["compute_secret_scanner_diff"]
