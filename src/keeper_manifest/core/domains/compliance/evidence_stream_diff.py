"""Desired-vs-live diff for ``continuous-evidence-stream.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.compliance.models_evidence_stream import (
    ContinuousEvidenceStreamManifestV1,
)


def _entry_payload(entry: Any, manifest: Any) -> dict[str, Any]:
    payload = entry.model_dump(mode="python", exclude_none=True)
    payload["schedule"] = str(manifest.schedule)
    if manifest.cron:
        payload["cron"] = manifest.cron
    payload["storage"] = manifest.storage.model_dump(mode="python", exclude_none=True)
    payload["alert_on_failure"] = bool(manifest.alert_on_failure)
    payload["mode"] = "scheduled-evidence-export"
    return payload


def _entry_match_keys(entry: Any) -> tuple[str, ...]:
    control_id = str(getattr(entry, "control_id", "") or "")
    return (control_id,) if control_id else ()


_SPEC = FamilyDiffSpec(
    live_keys=("entries", "frameworks"),
    live_unsupported_error=(
        "continuous-evidence-stream.v1 live readback requires a Keeper scheduler "
        "or streaming evidence API - pass live=None"
    ),
    collections=(
        CollectionDiffSpec(
            attr="entries",
            resource_type="evidence_export_schedule",
            uid_ref_fn=lambda _item, name, idx: f"{name}.entries.{idx}",
            title_fn=lambda _item, _name, _idx, uid_ref: uid_ref,
            payload_fn=_entry_payload,
            match_keys_fn=_entry_match_keys,
        ),
        CollectionDiffSpec(
            attr="frameworks",
            resource_type="evidence_framework",
            uid_ref_fn=lambda _item, name, idx: f"{name}.frameworks.{idx}",
            title_fn=lambda fw, _name, _idx, _uid_ref: str(fw),
            payload_fn=lambda fw, _manifest: {"framework": str(fw)},
        ),
    ),
)

compute_evidence_stream_diff = make_family_diff(
    _SPEC,
    ContinuousEvidenceStreamManifestV1,
    name="compute_evidence_stream_diff",
    doc="Emit diff rows for every declared evidence stream resource.",
    module=__name__,
)

__all__ = ["compute_evidence_stream_diff"]
