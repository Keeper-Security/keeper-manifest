"""Diff for ``dora-profile.v1`` mapping reports (offline; no tenant readback)."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.compliance.models_dora import DoraProfileManifestV1


def _dora_uid_ref(control: Any, name: str, idx: int) -> str:
    article = getattr(control, "article", None)
    paragraph = getattr(control, "paragraph", None)
    if article and paragraph:
        return f"{article}.{paragraph}"
    return str(article or getattr(control, "uid_ref", None) or f"{name}.{idx}")


def _dora_payload(control: Any, manifest: Any) -> dict[str, Any]:
    payload = control.model_dump(mode="python", exclude_none=True)
    payload["mode"] = "mapping-report-only"
    payload["output_dir"] = manifest.reporting.output_dir
    return payload


_SPEC = FamilyDiffSpec(
    live_keys=("controls",),
    live_unsupported_error=(
        "dora-profile.v1 live readback requires a Keeper compliance-profile "
        "writer/readback API - pass live=None"
    ),
    default_manifest_name="dora-profile.v1",
    collections=(
        CollectionDiffSpec(
            attr="controls",
            resource_type="dora_mapping_report",
            uid_ref_fn=_dora_uid_ref,
            title_fn=lambda ctrl, _name, _idx, uid_ref: str(
                getattr(ctrl, "article", None) or uid_ref
            ),
            payload_fn=_dora_payload,
        ),
    ),
)

compute_dora_diff = make_family_diff(
    _SPEC,
    DoraProfileManifestV1,
    name="compute_dora_diff",
    doc="Emit diff rows for every declared DORA control resource.",
    module=__name__,
)

__all__ = ["compute_dora_diff"]
