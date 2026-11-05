"""Desired-vs-live diff for ``pipeline-ephemeral-environment.v1`` (offline)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.pam.models_pipeline_env import PipelineEphemeralManifestV1


def compute_pipeline_env_diff(
    manifest: PipelineEphemeralManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared pipeline ephemeral environment."""
    live_index = extract_live_collection(
        live,
        ("environments",),
        "pipeline-ephemeral-environment.v1 live readback requires a Keeper/Commander "
        "pipeline-environment lifecycle API - pass live=None",
    )

    name = manifest_name or manifest.name
    changes: list[Change] = []

    for idx, environment in enumerate(manifest.environments):
        payload = environment.model_dump(mode="python", exclude_none=True)
        uid_ref_value = getattr(environment, "uid_ref", None)
        uid_ref = str(uid_ref_value) if uid_ref_value is not None else f"{name}.environments.{idx}"
        title_value = getattr(environment, "name", None)
        title = str(title_value) if title_value is not None else uid_ref
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="pipeline_ephemeral_env",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    return changes


__all__ = ["compute_pipeline_env_diff"]
