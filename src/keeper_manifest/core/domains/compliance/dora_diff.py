"""Diff for ``dora-profile.v1`` mapping reports (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.compliance.models_dora import DoraProfileManifestV1


def compute_dora_diff(
    manifest: DoraProfileManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared DORA control resource."""
    live_index = extract_live_collection(
        live,
        ("controls",),
        "dora-profile.v1 live readback requires a Keeper compliance-profile "
        "writer/readback API - pass live=None",
    )

    name = manifest_name or "dora-profile.v1"
    changes: list[Change] = []

    for idx, control in enumerate(manifest.controls):
        payload = control.model_dump(mode="python", exclude_none=True)
        article = getattr(control, "article", None)
        paragraph = getattr(control, "paragraph", None)
        uid_ref = str(
            f"{article}.{paragraph}"
            if article and paragraph
            else article or getattr(control, "uid_ref", None) or f"{name}.{idx}"
        )
        payload["mode"] = "mapping-report-only"
        payload["output_dir"] = manifest.reporting.output_dir
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="dora_mapping_report",
                title=str(article) if article else uid_ref,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    return changes


__all__ = ["compute_dora_diff"]
