"""Desired-vs-live diff for ``spiffe-binding.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.spiffe.models_spiffe import SpiffeBindingManifestV1


def compute_spiffe_diff(
    manifest: SpiffeBindingManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared SPIFFE identity rule."""
    live_index = extract_live_collection(
        live,
        ("rules",),
        "spiffe-binding.v1 live readback requires a Keeper SPIFFE/SVID policy "
        "enforcement API - pass live=None",
    )

    name = manifest_name or "spiffe-binding"
    changes: list[Change] = []

    for idx, rule in enumerate(manifest.rules):
        payload = rule.model_dump(mode="python", exclude_none=True)
        uid_ref = str(getattr(rule, "uid_ref", None) or f"{name}.rules.{idx}")
        title = str(getattr(rule, "name", None) or uid_ref)
        spiffe_id = str(getattr(rule, "spiffe_id", "") or "")
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="spiffe_rule",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
                match_keys=(spiffe_id,) if spiffe_id else (),
            ),
        )

    return changes


__all__ = ["compute_spiffe_diff"]
