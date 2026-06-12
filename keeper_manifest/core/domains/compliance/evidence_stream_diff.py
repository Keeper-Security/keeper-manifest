"""Diff for ``continuous-evidence-stream.v1`` scheduled evidence exports."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.compliance.models_evidence_stream import (
    ContinuousEvidenceStreamManifestV1,
)


def compute_evidence_stream_diff(
    manifest: ContinuousEvidenceStreamManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit CREATE rows for every declared evidence stream resource."""
    if live:
        raise NotImplementedError(
            "continuous-evidence-stream.v1 live readback requires a Keeper scheduler "
            "or streaming evidence API - pass live=None",
        )

    name = manifest_name or manifest.name
    changes: list[Change] = []

    for idx, entry in enumerate(manifest.entries):
        uid_ref = f"{name}.entries.{idx}"
        payload = entry.model_dump(mode="python", exclude_none=True)
        payload["schedule"] = str(manifest.schedule)
        if manifest.cron:
            payload["cron"] = manifest.cron
        payload["storage"] = manifest.storage.model_dump(mode="python", exclude_none=True)
        payload["mode"] = "scheduled-evidence-export"
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=uid_ref,
                resource_type="evidence_export_schedule",
                title=uid_ref,
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    for idx, framework in enumerate(manifest.frameworks):
        uid_ref = f"{name}.frameworks.{idx}"
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=uid_ref,
                resource_type="evidence_framework",
                title=str(framework),
                before={},
                after={"framework": str(framework)},
                manifest_name=name,
            ),
        )

    return changes


__all__ = ["compute_evidence_stream_diff"]
